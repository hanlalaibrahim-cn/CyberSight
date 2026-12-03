"""CyberSight V3 – CSRF Protection Module.

Implements token-based CSRF protection for all state-changing HTTP methods
(POST, PUT, PATCH, DELETE). Tokens are tied to the session and verified
in constant time.
"""
from __future__ import annotations

import logging
import secrets
from flask import Flask, abort, jsonify, render_template, request, session

log = logging.getLogger("cybersight.csrf")

_CSRF_SESSION_KEY = "_csrf_token"


def generate_csrf_token() -> str:
    """Generate or retrieve a cryptographically secure token for the session."""
    if _CSRF_SESSION_KEY not in session:
        session[_CSRF_SESSION_KEY] = secrets.token_hex(32)
    return session[_CSRF_SESSION_KEY]


def validate_csrf_token(token: str | None) -> bool:
    """Validate token against session token using constant-time comparison."""
    expected = session.get(_CSRF_SESSION_KEY)
    if not expected or not token:
        return False
    return secrets.compare_digest(expected, token)


def init_csrf(app: Flask) -> None:
    """Register CSRF validation and template helpers with the Flask application."""
    app.jinja_env.globals["csrf_token"] = generate_csrf_token

    @app.before_request
    def check_csrf():
        if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
            return None

        # Exclude only if explicitly exempted (e.g., if needed in future)
        # Attempt to find token in headers, form data, or JSON body
        token = request.headers.get("X-CSRF-Token") or request.headers.get("X-CSRFToken")
        if not token and request.form:
            token = request.form.get("csrf_token")
        if not token and request.is_json:
            json_body = request.get_json(silent=True) or {}
            if isinstance(json_body, dict):
                token = json_body.get("csrf_token")

        if not validate_csrf_token(token):
            log.warning("CSRF validation failed for %s %s from %s",
                        request.method, request.path, request.remote_addr)
            if request.is_json or request.path.startswith("/api/"):
                return jsonify({"error": "CSRF validation failed. Missing or invalid CSRF token."}), 403
            return render_template("error.html", code=403, message="CSRF validation failed. Please refresh and try again."), 403
        return None
