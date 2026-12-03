"""CyberSight – Dashboard blueprint.

All routes require authentication.  Users with must_change_password=True
are redirected to the password-change page before accessing any view.
"""
from __future__ import annotations

import logging
from functools import wraps

from flask import Blueprint, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from .graph_service import (
    get_graph_stats,
    get_candidates,
    search_nodes,
    get_path_graph_data,
    get_principal_investigation_data,
)
from .attack_service import get_matrix_data, get_technique, dataset_available, get_metadata
from .mapping_engine import enrich_candidates, get_all_mappings
from .models import list_users, update_profile, update_username, ROLE_ADMIN
from .settings_service import get_all as get_settings, update as update_settings

log = logging.getLogger("cybersight.dashboard")
dashboard_bp = Blueprint("dashboard", __name__)


def require_password_changed(f):
    """Decorator: redirect users who must change their password."""
    @wraps(f)
    @login_required
    def decorated(*args, **kwargs):
        if current_user.must_change_password:
            return redirect(url_for("auth.change_password_view"))
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    """Decorator: 403 for non-admin users."""
    @wraps(f)
    @require_password_changed
    def decorated(*args, **kwargs):
        if not current_user.is_admin:
            return render_template("error.html", code=403, message="Administrator access required."), 403
        return f(*args, **kwargs)
    return decorated


# --------------------------------------------------------------------------- overview

@dashboard_bp.route("/dashboard")
@require_password_changed
def overview():
    stats = get_graph_stats()
    attack_meta = get_metadata()
    return render_template(
        "dashboard/overview.html",
        stats=stats,
        attack_available=dataset_available(),
        attack_meta=attack_meta,
    )


# --------------------------------------------------------------------------- attack paths

@dashboard_bp.route("/dashboard/attack-paths")
@require_password_changed
def attack_paths():
    raw_candidates = get_candidates()
    enriched = enrich_candidates(raw_candidates)
    paths = enriched.get("paths", [])
    summary = enriched.get("summary", {})
    return render_template(
        "dashboard/attack_paths.html",
        paths=paths,
        summary=summary,
    )


@dashboard_bp.route("/dashboard/attack-paths/<path_id>/graph")
@require_password_changed
def attack_path_graph(path_id: str):
    # path_id is validated by exact lookup — no filesystem access
    # Sanitise: only allow expected path ID format
    import re
    if not re.match(r"^P\d{1,6}$", path_id):
        return render_template("error.html", code=400, message="Invalid path ID."), 400
    graph_data = get_path_graph_data(path_id)
    if not graph_data:
        return render_template("error.html", code=404, message="Path not found."), 404
    return render_template(
        "dashboard/path_graph.html",
        graph_data=graph_data,
        path_id=path_id,
    )


# --------------------------------------------------------------------------- principal investigation

@dashboard_bp.route("/dashboard/investigate")
@require_password_changed
def investigate():
    query = request.args.get("q", "").strip()[:64]
    node_id = request.args.get("node_id", "").strip()
    results = []
    inv_data = None

    if query:
        results = search_nodes(query)
    if node_id:
        # Validate node_id is an actual node in the graph
        inv_data = get_principal_investigation_data(node_id)

    return render_template(
        "dashboard/investigate.html",
        query=query,
        results=results,
        inv_data=inv_data,
        node_id=node_id,
    )


# --------------------------------------------------------------------------- ATT&CK matrix

@dashboard_bp.route("/dashboard/attack-matrix")
@require_password_changed
def attack_matrix():
    matrix = get_matrix_data()
    mappings = get_all_mappings()
    return render_template(
        "dashboard/attack_matrix.html",
        matrix=matrix,
        mappings=mappings,
        dataset_available=dataset_available(),
    )


@dashboard_bp.route("/dashboard/attack-matrix/technique/<technique_id>")
@require_password_changed
def technique_detail(technique_id: str):
    import re
    if not re.match(r"^T\d{4}(\.\d{3})?$", technique_id):
        return render_template("error.html", code=400, message="Invalid technique ID."), 400
    technique = get_technique(technique_id)
    if not technique:
        return render_template("error.html", code=404, message="Technique not found."), 404
    from .attack_service import get_mappings_for_technique
    related_mappings = get_mappings_for_technique(technique_id)
    return render_template(
        "dashboard/technique_detail.html",
        technique=technique,
        related_mappings=related_mappings,
    )


# --------------------------------------------------------------------------- profile

@dashboard_bp.route("/dashboard/profile", methods=["GET", "POST"])
@require_password_changed
def profile():
    error = ""
    success = ""
    if request.method == "POST":
        action = request.form.get("action", "")
        if action == "update_display_name":
            display_name = (request.form.get("display_name") or "").strip()
            ok, msg = update_profile(current_user.get_id(), display_name)
            if ok:
                success = "Display name updated."
            else:
                error = msg
        elif action == "update_username":
            new_username = (request.form.get("username") or "").strip()
            ok, msg = update_username(current_user.get_id(), new_username)
            if ok:
                success = "Username updated."
            else:
                error = msg
    # Reload user data
    from .models import load_user_by_id
    user_data = load_user_by_id(current_user.get_id())
    return render_template(
        "dashboard/profile.html",
        user=user_data,
        error=error,
        success=success,
    )


# --------------------------------------------------------------------------- settings

@dashboard_bp.route("/dashboard/settings", methods=["GET", "POST"])
@require_password_changed
def settings():
    error = ""
    success = ""
    if request.method == "POST":
        updates = {}
        for key in ("theme", "graph_show_labels", "graph_show_derived", "session_timeout_minutes"):
            val = request.form.get(key)
            if val is not None:
                if key in ("graph_show_labels", "graph_show_derived"):
                    updates[key] = val == "true" or val == "1" or val == "on"
                elif key == "session_timeout_minutes":
                    try:
                        updates[key] = max(5, min(480, int(val)))
                    except (ValueError, TypeError):
                        pass
                else:
                    updates[key] = val
        if updates:
            ok, msg = update_settings(updates)
            if ok:
                success = "Settings saved."
            else:
                error = msg

    from .attack_service import get_metadata
    from .graph_service import get_graph_stats
    settings_data = get_settings()
    attack_meta = get_metadata()
    graph_stats = get_graph_stats()
    return render_template(
        "dashboard/settings.html",
        settings=settings_data,
        attack_meta=attack_meta,
        graph_stats=graph_stats,
        error=error,
        success=success,
    )


# --------------------------------------------------------------------------- Active Directory Inventory

@dashboard_bp.route("/dashboard/inventory")
@require_password_changed
def inventory():
    from .inventory_service import get_ad_inventory
    inv = get_ad_inventory()
    active_tab = request.args.get("tab", "all").lower()
    if active_tab not in ("all", "users", "computers", "groups"):
        active_tab = "all"
    return render_template(
        "dashboard/inventory.html",
        users=inv["users"],
        computers=inv["computers"],
        groups=inv["groups"],
        summary=inv["summary"],
        active_tab=active_tab,
    )


# --------------------------------------------------------------------------- admin: users

@dashboard_bp.route("/dashboard/admin/users")
@admin_required
def admin_users():
    users = list_users()
    return render_template("dashboard/admin_users.html", users=users)
