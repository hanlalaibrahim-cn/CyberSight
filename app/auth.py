"""CyberSight – Authentication blueprint.

Handles login, logout, and mandatory first-login password change.
All routes apply rate limiting.  No credentials appear in logs or responses.
"""
from __future__ import annotations

import logging

from flask import (
    Blueprint,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_login import (
    current_user,
    login_required,
    login_user,
    logout_user,
)

from .models import (
    authenticate,
    authenticate_with_status,
    change_password,
    PASSWORD_MIN_LEN,
)

log = logging.getLogger("cybersight.auth")
auth_bp = Blueprint("auth", __name__)

# Import limiter lazily to avoid circular imports
def _limiter():
    from . import limiter
    return limiter


# --------------------------------------------------------------------------- login

@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Login page.  Redirects authenticated users to the dashboard."""
    if current_user.is_authenticated:
        return redirect(url_for("stage3.overview"))

    error: str = ""
    if request.method == "POST":
        # Rate limit: enforce Flask-Limiter on login without swallowing 429 exceptions
        from werkzeug.exceptions import TooManyRequests
        try:
            lim = _limiter()
            if hasattr(lim, "check"):
                lim.check()
        except TooManyRequests:
            raise
        except RuntimeError:
            pass

        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""

        if not username or not password:
            error = "Username and password are required."
        else:
            user, auth_status = authenticate_with_status(username, password)
            if auth_status == "inactive":
                log.warning("Login attempt for deactivated user: %s from %s", username[:32], request.remote_addr)
                error = "Account is deactivated. Please contact an administrator."
            elif user is None or auth_status != "ok":
                log.warning("Failed login attempt for username: %s from %s",
                            username[:32], request.remote_addr)
                error = "Invalid username or password."
            else:
                import secrets as _secrets
                from urllib.parse import urlparse
                session.clear()
                session["_csrf_token"] = _secrets.token_hex(32)
                login_user(user, remember=False)
                session.permanent = True
                # Protect against session fixation
                session.modified = True
                log.info("Successful login: user_id=%s from %s", user.get_id(), request.remote_addr)

                next_page = request.args.get("next", "")
                parsed_next = urlparse(next_page) if next_page else None
                safe_next = (
                    bool(next_page)
                    and next_page.startswith("/")
                    and not next_page.startswith("//")
                    and not next_page.startswith("/\\")
                    and parsed_next is not None
                    and not parsed_next.netloc
                    and not parsed_next.scheme
                )
                if user.must_change_password:
                    if safe_next:
                        return redirect(url_for("auth.change_password_view", next=next_page))
                    return redirect(url_for("auth.change_password_view"))

                # Validate redirect target — allow only relative paths
                if safe_next:
                    return redirect(next_page)
                return redirect(url_for("stage3.overview"))

    return render_template("login.html", error=error)


# --------------------------------------------------------------------------- logout

@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    """Logout — invalidates the current session."""
    log.info("User logged out: user_id=%s", current_user.get_id())
    logout_user()
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.login"))


# --------------------------------------------------------------------------- password change

@auth_bp.route("/change-password", methods=["GET", "POST"])
@login_required
def change_password_view():
    """Mandatory and voluntary password change.

    Users with must_change_password=True are forced here before accessing
    any other page.
    """
    error: str = ""
    success: str = ""

    if request.method == "POST":
        current_pw = request.form.get("current_password") or ""
        new_pw = request.form.get("new_password") or ""
        confirm_pw = request.form.get("confirm_password") or ""

        if not current_pw or not new_pw or not confirm_pw:
            error = "All fields are required."
        elif new_pw != confirm_pw:
            error = "New passwords do not match."
        elif len(new_pw) < PASSWORD_MIN_LEN:
            error = f"New password must be at least {PASSWORD_MIN_LEN} characters."
        else:
            ok, msg = change_password(current_user.get_id(), current_pw, new_pw)
            if ok:
                log.info("Password changed for user_id=%s", current_user.get_id())
                # Refresh user object so must_change_password is cleared
                from .models import load_user_by_id
                refreshed = load_user_by_id(current_user.get_id())
                if refreshed:
                    login_user(refreshed)
                success = "Password changed successfully."
                next_page = request.args.get("next") or request.form.get("next") or ""
                if next_page and next_page.startswith("/") and not next_page.startswith("//"):
                    return redirect(next_page)
                return redirect(url_for("stage3.overview"))
            else:
                error = msg

    return render_template(
        "change_password.html",
        error=error,
        success=success,
        forced=current_user.must_change_password,
        min_len=PASSWORD_MIN_LEN,
    )
