"""CyberSight – REST API blueprint.

All endpoints require authentication.  Responses are JSON.
Input is validated before any processing.  No stack traces are exposed.
"""
from __future__ import annotations

import logging
import re

from flask import Blueprint, jsonify, request
from flask_login import current_user, login_required

from .graph_service import (
    get_graph_stats,
    get_candidates,
    get_path_graph_data,
    get_principal_investigation_data,
    search_nodes,
    reload_graph,
)
from .attack_service import (
    get_tactics,
    get_techniques,
    get_technique,
    get_mappings,
    get_matrix_data,
    get_metadata,
)
from .mapping_engine import enrich_candidates, get_all_mappings
from .models import ROLE_ADMIN

log = logging.getLogger("cybersight.api")
api_bp = Blueprint("api", __name__)


def _json_error(msg: str, code: int = 400):
    return jsonify({"error": msg}), code


def _require_auth():
    """Return error response if not authenticated."""
    if not current_user.is_authenticated:
        return _json_error("Authentication required.", 401)
    return None


def _require_admin():
    """Return error response if not admin."""
    err = _require_auth()
    if err:
        return err
    if not current_user.is_admin:
        return _json_error("Administrator access required.", 403)
    return None


# --------------------------------------------------------------------------- graph

@api_bp.route("/graph/stats")
@login_required
def graph_stats():
    return jsonify(get_graph_stats())


@api_bp.route("/graph/search")
@login_required
def graph_search():
    q = (request.args.get("q") or "").strip()[:64]
    if len(q) < 2:
        return jsonify({"results": [], "query": q})
    results = search_nodes(q)
    return jsonify({"results": results, "query": q})


@api_bp.route("/graph/paths")
@login_required
def graph_paths():
    raw = get_candidates()
    enriched = enrich_candidates(raw)
    return jsonify(enriched)


@api_bp.route("/graph/paths/<path_id>")
@login_required
def graph_path_detail(path_id: str):
    if not re.match(r"^P\d{1,6}$", path_id):
        return _json_error("Invalid path ID format.")
    data = get_path_graph_data(path_id)
    if not data:
        return _json_error("Path not found.", 404)
    return jsonify(data)


@api_bp.route("/graph/node/<node_id>/investigate")
@login_required
def node_investigate(node_id: str):
    # Validate node_id: allow alphanumeric, hyphens, colons, at-signs, dots
    if not re.match(r"^[a-zA-Z0-9\-_:@\.\{\}]{1,200}$", node_id):
        return _json_error("Invalid node ID format.")
    data = get_principal_investigation_data(node_id)
    if not data:
        return _json_error("Node not found.", 404)
    return jsonify(data)


@api_bp.route("/graph/reload", methods=["POST"])
@login_required
def graph_reload():
    err = _require_admin()
    if err:
        return err
    G = reload_graph()
    return jsonify({
        "status": "reloaded",
        "nodes": len(G.nodes),
        "edges": len(G.edges),
    })


# --------------------------------------------------------------------------- ATT&CK

@api_bp.route("/attack/metadata")
@login_required
def attack_metadata():
    return jsonify(get_metadata())


@api_bp.route("/attack/tactics")
@login_required
def attack_tactics():
    return jsonify({"tactics": get_tactics()})


@api_bp.route("/attack/techniques")
@login_required
def attack_techniques():
    return jsonify({"techniques": get_techniques()})


@api_bp.route("/attack/technique/<technique_id>")
@login_required
def attack_technique(technique_id: str):
    if not re.match(r"^T\d{4}(\.\d{3})?$", technique_id):
        return _json_error("Invalid technique ID format.")
    tech = get_technique(technique_id)
    if not tech:
        return _json_error("Technique not found.", 404)
    return jsonify(tech)


@api_bp.route("/attack/matrix")
@login_required
def attack_matrix():
    return jsonify(get_matrix_data())


@api_bp.route("/attack/mappings")
@login_required
def attack_mappings():
    return jsonify({"mappings": get_all_mappings()})


# --------------------------------------------------------------------------- current user info

@api_bp.route("/me")
@login_required
def me():
    return jsonify(current_user.to_profile_dict())
