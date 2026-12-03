"""CyberSight – Active Directory Security Intelligence Platform.

Flask application factory. Creates and configures the app, registers blueprints,
initialises extensions and sets secure defaults.
"""
from __future__ import annotations

import logging
import os
import secrets
from pathlib import Path

from flask import Flask, redirect, url_for, request, jsonify
from flask_login import LoginManager
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from .auth import auth_bp
from .api import api_bp
from .dashboard import dashboard_bp
from .csrf import init_csrf
from .stage3.api import stage3_api_bp
from .stage3.dashboard import stage3_dashboard_bp

log = logging.getLogger("cybersight.app")

login_manager = LoginManager()
limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["200 per hour", "50 per minute"],
    storage_uri="memory://",
)


def create_app(config: dict | None = None) -> Flask:
    """Application factory — creates and returns the configured Flask app."""
    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
    )

    # ------------------------------------------------------------------ config
    testing_mode = bool(config and config.get("TESTING"))
    app.config["SECRET_KEY"] = (
        (config or {}).get("SECRET_KEY")
        or _load_or_create_secret_key(ephemeral=testing_mode)
    )
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    https_env = os.environ.get("CYBERSIGHT_HTTPS", os.environ.get("VEYTRIX_HTTPS", "false")).lower() == "true"
    app.config["SESSION_COOKIE_SECURE"] = https_env
    session_mins = int(os.environ.get("CYBERSIGHT_SESSION_MINUTES", "60") or "60")
    app.config["PERMANENT_SESSION_LIFETIME"] = max(5, session_mins) * 60
    app.config["MAX_CONTENT_LENGTH"] = 4 * 1024 * 1024       # 4 MB max upload

    # Allow caller overrides (useful for testing)
    if config:
        app.config.update(config)

    # ---------------------------------------------------------------- extensions
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"                   # type: ignore[assignment]
    login_manager.login_message = "Please sign in to access CyberSight."
    login_manager.login_message_category = "info"

    @login_manager.unauthorized_handler
    def unauthorized_callback():
        if request.path.startswith("/api/"):
            return jsonify({"error": "Authentication required.", "status": 401}), 401
        return redirect(url_for("auth.login", next=request.url))

    limiter.init_app(app)
    init_csrf(app)

    # ---------------------------------------------------------------- user loader & admin bootstrap
    from .models import load_user_by_id, ensure_default_admin
    login_manager.user_loader(load_user_by_id)
    with app.app_context():
        if not app.config.get("SKIP_DEFAULT_ADMIN"):
            ensure_default_admin()

    # ---------------------------------------------------------------- blueprints
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(api_bp, url_prefix="/api")
    app.register_blueprint(stage3_api_bp, url_prefix="/api/stage3")
    app.register_blueprint(stage3_dashboard_bp)

    # ---------------------------------------------------------------- root redirect
    @app.route("/")
    def index():                                               # type: ignore[misc]
        return redirect(url_for("stage3.overview"))

    # ---------------------------------------------------------------- security headers
    @app.after_request
    def set_security_headers(response):
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "base-uri 'self'; "
            "form-action 'self'; "
            "frame-ancestors 'self'; "
            "script-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com data:; "
            "img-src 'self' data:; "
            "connect-src 'self';"
        )
        if app.config.get("SESSION_COOKIE_SECURE"):
            hsts_secs = int(os.environ.get("CYBERSIGHT_HSTS_SECONDS", "31536000") or "31536000")
            response.headers["Strict-Transport-Security"] = f"max-age={hsts_secs}; includeSubDomains"
        if request.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    # ---------------------------------------------------------------- error handlers
    @app.errorhandler(403)
    def forbidden(e):                                          # type: ignore[misc]
        if request.path.startswith("/api/"):
            return jsonify({"error": "Access Denied", "status": 403}), 403
        from flask import render_template
        return render_template("error.html", code=403, message="Access Denied"), 403

    @app.errorhandler(404)
    def not_found(e):                                          # type: ignore[misc]
        if request.path.startswith("/api/"):
            return jsonify({"error": "Endpoint Not Found", "status": 404}), 404
        from flask import render_template
        return render_template("error.html", code=404, message="Page Not Found"), 404

    @app.errorhandler(429)
    def rate_limited(e):                                       # type: ignore[misc]
        if request.path.startswith("/api/"):
            return jsonify({"error": "Rate limit exceeded. Try again later.", "status": 429}), 429
        from flask import render_template
        return render_template("error.html", code=429, message="Too Many Requests"), 429

    @app.errorhandler(500)
    def server_error(e):                                       # type: ignore[misc]
        log.exception("Internal server error")
        if request.path.startswith("/api/"):
            return jsonify({"error": "Internal Server Error", "status": 500}), 500
        from flask import render_template
        return render_template("error.html", code=500, message="Internal Server Error"), 500

    return app


def _load_or_create_secret_key(ephemeral: bool = False) -> str:
    """Load the application secret key from environment or V3 data directory.

    Creates a new random key on first run and persists it safely unless ephemeral
    testing mode is active. Never uses hardcoded secret strings.
    """
    env_key = os.environ.get("CYBERSIGHT_SECRET_KEY", os.environ.get("VEYTRIX_SECRET_KEY", "")).strip()
    if env_key and not env_key.startswith("CHANGE_ME") and len(env_key) >= 32:
        return env_key
    if ephemeral:
        return secrets.token_hex(48)
    key_path = Path(__file__).resolve().parent.parent / "data" / "secret.key"
    key_path.parent.mkdir(parents=True, exist_ok=True)
    if key_path.is_file():
        key = key_path.read_text(encoding="ascii").strip()
        if len(key) >= 32:
            return key
    key = secrets.token_hex(48)
    key_path.write_text(key, encoding="ascii")
    try:
        key_path.chmod(0o600)
    except Exception:
        pass
    log.info("New application secret key generated at %s", key_path)
    return key
