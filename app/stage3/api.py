"""CyberSight Stage 3 — REST API blueprint.

All endpoints require authentication. Input is validated. No stack traces exposed.
"""
from __future__ import annotations

import logging
import re
import uuid

from flask import Blueprint, jsonify, request
from flask_login import current_user, login_required

log = logging.getLogger("cybersight.stage3.api")
stage3_api_bp = Blueprint("stage3_api", __name__)


def _json_error(msg: str, code: int = 400):
    return jsonify({"error": msg}), code


def _require_analyst_or_admin():
    """Verify that current user is authenticated and holds analyst or admin rights."""
    if not current_user.is_authenticated:
        return _json_error("Authentication required.", 401)
    if getattr(current_user, "is_readonly", False) or getattr(current_user, "role", "") in ("readonly", "read_only", "auditor", "viewer"):
        return _json_error("Insufficient permissions. Read-only users cannot perform validation actions.", 403)
    if not (getattr(current_user, "is_admin", False) or getattr(current_user, "is_analyst", False)):
        return _json_error("Analyst or Administrator access required.", 403)
    return None


def _require_admin_role():
    """Verify that current user is authenticated and is an administrator."""
    if not current_user.is_authenticated:
        return _json_error("Authentication required.", 401)
    if not getattr(current_user, "is_admin", False):
        return _json_error("Administrator access required to perform this action.", 403)
    return None


# --------------------------------------------------------------------------- helpers

def _get_paths():
    from .path_engine import build_stage3_paths
    return build_stage3_paths()


def _get_findings():
    from .findings_engine import generate_findings
    return generate_findings()


# --------------------------------------------------------------------------- findings

@stage3_api_bp.route("/findings")
@login_required
def findings():
    severity = request.args.get("severity", "").strip().lower()
    confidence = request.args.get("confidence", "").strip().lower()
    finding_type = request.args.get("type", "").strip()
    all_findings = _get_findings()

    filtered = all_findings
    if severity:
        filtered = [f for f in filtered if f.get("severity") == severity]
    if confidence:
        filtered = [f for f in filtered if f.get("confidence") == confidence]
    if finding_type:
        filtered = [f for f in filtered if f.get("finding_type") == finding_type]

    return jsonify({
        "findings": filtered,
        "total": len(filtered),
        "cve_data_available": False,
        "cvss_data_available": False,
    })


@stage3_api_bp.route("/findings/<finding_id>")
@login_required
def finding_detail(finding_id: str):
    if not re.match(r"^F-[a-f0-9]{12}$", finding_id):
        return _json_error("Invalid finding ID format.")
    from .findings_engine import get_finding
    f = get_finding(finding_id)
    if not f:
        return _json_error("Finding not found.", 404)
    return jsonify(f)


@stage3_api_bp.route("/weaknesses/summary")
@login_required
def weaknesses_summary():
    from .findings_engine import get_findings_summary
    return jsonify(get_findings_summary())


# --------------------------------------------------------------------------- paths

@stage3_api_bp.route("/paths")
@login_required
def paths():
    from .priority_engine import prioritize
    risk_cat = request.args.get("risk_category", "").strip()
    target = request.args.get("target", "").strip()
    start = request.args.get("start", "").strip()
    technique = request.args.get("technique", "").strip()
    validation = request.args.get("validation_status", "").strip()
    feasibility = request.args.get("feasibility", "").strip()
    try:
        limit = max(1, min(500, int(request.args.get("limit", 100))))
        offset = max(0, int(request.args.get("offset", 0)))
        min_score_raw = request.args.get("min_score")
        min_score = float(min_score_raw) if min_score_raw else None
        max_hops_raw = request.args.get("max_hops")
        max_hops = int(max_hops_raw) if max_hops_raw else None
    except ValueError:
        return _json_error("Invalid numeric parameter.")

    all_paths = _get_paths().get("paths", [])
    result = prioritize(
        all_paths,
        risk_category=risk_cat or None,
        target_id=target or None,
        start_id=start or None,
        technique_id=technique or None,
        validation_status=validation or None,
        feasibility=feasibility or None,
        min_score=min_score,
        max_hops=max_hops,
        limit=limit,
        offset=offset,
    )
    return jsonify(result)


@stage3_api_bp.route("/paths/<path_id>")
@login_required
def path_detail(path_id: str):
    if not re.match(r"^SP-[a-f0-9]{10}$", path_id):
        return _json_error("Invalid Stage 3 path ID format. Expected SP-<hex>.")
    from .path_engine import get_path
    from .validation_store import apply_validation_to_path
    p = get_path(path_id)
    if not p:
        return _json_error("Path not found.", 404)
    p = apply_validation_to_path(p)
    return jsonify(p)


@stage3_api_bp.route("/paths/<path_id>/risk")
@login_required
def path_risk(path_id: str):
    if not re.match(r"^SP-[a-f0-9]{10}$", path_id):
        return _json_error("Invalid path ID format.")
    from .path_engine import get_path
    p = get_path(path_id)
    if not p:
        return _json_error("Path not found.", 404)
    return jsonify(p.get("risk", {}))


# --------------------------------------------------------------------------- priority

@stage3_api_bp.route("/priority")
@login_required
def priority():
    from .priority_engine import prioritize, get_prioritization_summary
    all_paths = _get_paths().get("paths", [])
    try:
        limit = max(1, min(200, int(request.args.get("limit", 20))))
        offset = max(0, int(request.args.get("offset", 0)))
    except ValueError:
        return _json_error("Invalid limit/offset.")
    ranked = prioritize(all_paths, limit=limit, offset=offset)
    summary = get_prioritization_summary(all_paths)
    return jsonify({"priority": ranked, "summary": summary})


# --------------------------------------------------------------------------- validation

@stage3_api_bp.route("/validation")
@login_required
def validation_list():
    from .validation_store import get_validation_records, get_validation_summary
    path_id = request.args.get("path_id", "").strip()
    records = get_validation_records(path_id=path_id or None)
    summary = get_validation_summary()
    return jsonify({"records": records, "summary": summary})


@stage3_api_bp.route("/validation", methods=["POST"])
@login_required
def validation_create():
    auth_err = _require_analyst_or_admin()
    if auth_err:
        return auth_err
    from .validation_store import create_validation_record
    if not request.is_json:
        return _json_error("Content-Type must be application/json.")
    data = request.get_json(silent=True) or {}

    path_id = str(data.get("path_id", "")).strip()[:200]
    target_host = str(data.get("target_host", "")).strip()[:200]
    test_performed = str(data.get("test_performed", "")).strip()[:2000]
    notes = str(data.get("notes", "")).strip()[:2000]

    try:
        step_index = int(data["step_index"]) if data.get("step_index") is not None else None
    except (ValueError, TypeError):
        return _json_error("step_index must be an integer or null.")

    if not path_id:
        return _json_error("path_id is required.")
    if not target_host:
        return _json_error("target_host is required.")
    if not test_performed:
        return _json_error("test_performed is required.")

    record, error = create_validation_record(
        path_id=path_id,
        step_index=step_index,
        target_host=target_host,
        analyst=current_user.username,
        test_performed=test_performed,
        notes=notes,
    )
    if error:
        return _json_error(error, 400)
    return jsonify(record), 201


@stage3_api_bp.route("/validation/<validation_id>", methods=["PUT"])
@login_required
def validation_update(validation_id: str):
    auth_err = _require_analyst_or_admin()
    if auth_err:
        return auth_err
    from .validation_store import update_validation_record
    if not re.match(r"^[0-9a-f-]{36}$", validation_id):
        return _json_error("Invalid validation ID format.")
    if not request.is_json:
        return _json_error("Content-Type must be application/json.")
    data = request.get_json(silent=True) or {}

    result, error = update_validation_record(
        validation_id,
        result=str(data.get("result", "")).strip() or None,
        evidence_reference=str(data.get("evidence_reference", "")).strip() or None,
        obtained_access=str(data.get("obtained_access", "")).strip() or None,
        failure_reason=str(data.get("failure_reason", "")).strip() or None,
        notes=str(data.get("notes", "")).strip() or None,
        analyst=current_user.username,
    )
    if error:
        return _json_error(error, 400)
    return jsonify(result)


@stage3_api_bp.route("/validation/<validation_id>")
@login_required
def validation_detail(validation_id: str):
    from .validation_store import get_validation_record
    if not re.match(r"^[0-9a-f-]{36}$", validation_id):
        return _json_error("Invalid validation ID format.")
    record = get_validation_record(validation_id)
    if not record:
        return _json_error("Validation record not found.", 404)
    return jsonify(record)


# --------------------------------------------------------------------------- evidence

@stage3_api_bp.route("/evidence")
@login_required
def evidence():
    from .evidence_service import build_evidence_records, get_evidence_summary
    from .validation_store import get_validation_records
    findings = _get_findings()
    paths = _get_paths().get("paths", [])
    val_records = get_validation_records()
    ev_records = build_evidence_records(findings, paths, val_records)

    path_id = request.args.get("path_id", "").strip()
    if path_id:
        ev_records = [e for e in ev_records if path_id in e.get("related_attack_path_ids", [])]

    summary = get_evidence_summary(ev_records)
    return jsonify({"evidence": ev_records, "summary": summary, "total": len(ev_records)})


# --------------------------------------------------------------------------- report

@stage3_api_bp.route("/report/summary")
@login_required
def report_summary():
    from .findings_engine import get_findings_summary
    from .priority_engine import get_prioritization_summary
    from .validation_store import get_validation_summary
    from app.graph_service import get_graph_stats
    return jsonify({
        "findings": get_findings_summary(),
        "paths": get_prioritization_summary(_get_paths().get("paths", [])),
        "validation": get_validation_summary(),
        "graph": get_graph_stats(),
    })


@stage3_api_bp.route("/report/generate", methods=["POST"])
@login_required
def report_generate():
    auth_err = _require_admin_role()
    if auth_err:
        return auth_err
    from .report_service import generate_report, list_reports
    from .findings_engine import generate_findings
    from .validation_store import get_validation_records
    from .evidence_service import build_evidence_records
    from app.graph_service import get_graph_stats
    from app.mapping_engine import get_all_mappings

    findings = generate_findings()
    paths = _get_paths().get("paths", [])
    graph_stats = get_graph_stats()
    val_records = get_validation_records()
    ev_records = build_evidence_records(findings, paths, val_records)
    attack_mappings = get_all_mappings()

    report = generate_report(
        findings=findings,
        paths=paths,
        graph_stats=graph_stats,
        validation_records=val_records,
        evidence_records=ev_records,
        attack_mappings=attack_mappings,
        analyst=current_user.username,
    )
    return jsonify({"report_id": report["report_id"], "generated_at": report["generated_at"]}), 201


@stage3_api_bp.route("/report/list")
@login_required
def report_list():
    from .report_service import list_reports
    return jsonify({"reports": list_reports()})


@stage3_api_bp.route("/report/<report_id>")
@login_required
def report_detail(report_id: str):
    from .report_service import get_report
    from ..file_security import validate_report_id
    if not validate_report_id(report_id):
        return _json_error("Invalid report ID format.")
    report = get_report(report_id)
    if not report:
        return _json_error("Report not found.", 404)
    return jsonify(report)


@stage3_api_bp.route("/report/profiles", methods=["GET"])
@login_required
def report_profiles():
    from ..reporting import list_report_profiles
    return jsonify({"profiles": list_report_profiles()})


@stage3_api_bp.route("/report/pdf/generate", methods=["POST"])
@login_required
def report_pdf_generate():
    from ..reporting import generate_pdf_report
    from ..reporting.report_permissions import can_generate_pdf
    allowed, reason = can_generate_pdf(current_user)
    if not allowed:
        return _json_error(reason, 403)
    data = request.get_json(silent=True) or {}
    profile_id = str(data.get("profile_id", "comprehensive_technical")).strip() or "comprehensive_technical"
    custom_title = str(data.get("title", "")).strip()
    try:
        result = generate_pdf_report(
            profile_id=profile_id,
            analyst=getattr(current_user, "username", "administrator"),
            custom_title=custom_title,
        )
    except ValueError as exc:
        return _json_error(str(exc), 400)
    art = result["artifact"]
    return jsonify({
        "status": "generated",
        "report_id": art["report_id"],
        "profile_id": art["profile_id"],
        "filename": art["filename"],
        "sha256": art["sha256"],
        "page_count": art["page_count"],
        "qa_passed": art["qa_passed"],
        "download_url": f"/api/stage3/report/{art['report_id']}/pdf",
    }), 201


@stage3_api_bp.route("/report/pdf/list", methods=["GET"])
@login_required
def report_pdf_list():
    from ..reporting import list_pdf_reports
    return jsonify({"pdf_reports": list_pdf_reports()})


@stage3_api_bp.route("/report/<report_id>/pdf", methods=["GET"])
@login_required
def report_pdf_download(report_id: str):
    from flask import send_file
    from ..file_security import validate_report_id
    from ..reporting import get_pdf_file_for_download
    from ..reporting.report_permissions import can_view_or_download_pdf
    allowed, reason = can_view_or_download_pdf(current_user)
    if not allowed:
        return _json_error(reason, 403)
    if not validate_report_id(report_id):
        return _json_error("Invalid report ID format.", 400)
    pdf_path = get_pdf_file_for_download(report_id)
    if not pdf_path:
        return _json_error("PDF report not found.", 404)
    return send_file(
        str(pdf_path),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"{report_id}.pdf",
    )


@stage3_api_bp.route("/report/<report_id>/pdf/verify", methods=["GET"])
@login_required
def report_pdf_verify(report_id: str):
    from ..file_security import validate_report_id
    from ..reporting import verify_pdf_report
    if not validate_report_id(report_id):
        return _json_error("Invalid report ID format.", 400)
    res = verify_pdf_report(report_id)
    code = 200 if res.get("valid") else (404 if res.get("status") == "missing" else 400)
    return jsonify(res), code


# --------------------------------------------------------------------------- dataset quality

@stage3_api_bp.route("/dataset/quality")
@login_required
def dataset_quality():
    from .data_service import get_dataset_summary, get_data_quality_notes
    return jsonify({
        "dataset_summary": get_dataset_summary(),
        "data_quality_notes": get_data_quality_notes(),
        "limitations": [
            "CVE and CVSS data not available — no vulnerability scanner output.",
            "EPSS and KEV data not available.",
            "Kerberoast SPN list partially lost in CSV export.",
            "MinPasswordLength redacted.",
            "Multiple Nmap scan passes merged per unique host IP; not all discovered hosts are enrolled in AD normalization.",
        ],
    })


# --------------------------------------------------------------------------- stage3 graph stats

@stage3_api_bp.route("/stats")
@login_required
def stage3_stats():
    from .findings_engine import get_findings_summary
    from .priority_engine import get_prioritization_summary
    from .validation_store import get_validation_summary
    all_paths = _get_paths().get("paths", [])
    f_summary = get_findings_summary()
    p_summary = get_prioritization_summary(all_paths)
    v_summary = get_validation_summary()
    return jsonify({
        "total_findings": f_summary.get("total", 0),
        "critical_high_findings": (
            f_summary.get("by_severity", {}).get("critical", 0) +
            f_summary.get("by_severity", {}).get("high", 0)
        ),
        "total_paths": p_summary.get("total", 0),
        "highest_risk_score": p_summary.get("highest_score", 0.0),
        "validation_records": v_summary.get("total_records", 0),
        "validated_paths": v_summary.get("by_result", {}).get("success", 0),
        "by_risk_category": p_summary.get("by_category", {}),
        "by_feasibility": p_summary.get("by_feasibility", {}),
        "cve_data_available": False,
        "cvss_data_available": False,
    })


# --------------------------------------------------------------------------- graph views

# --------------------------------------------------------------------------- graph views & modes

def _format_node_element(n: dict) -> dict:
    nid = n.get("node_id") or n.get("id")
    props = n.get("properties", {})
    idents = n.get("identifiers", {})
    label = n.get("label") or n.get("name") or nid
    ntype = n.get("node_type") or n.get("type", "ad_object")
    is_dc = bool(props.get("is_dc"))
    is_priv = bool(n.get("flags", {}).get("is_privileged") or "admin" in label.lower() or is_dc)
    return {
        "data": {
            "id": nid,
            "label": label,
            "type": ntype,
            "name": n.get("name", label),
            "is_dc": is_dc,
            "is_privileged": is_priv,
            "domain": props.get("domain", "sevenkingdoms.local"),
            "sid": idents.get("sid", ""),
            "dn": idents.get("dn", ""),
        }
    }


def _format_edge_element(e: dict) -> dict:
    eid = e.get("id") or e.get("edge_id")
    src = e.get("source") or e.get("source_id")
    tgt = e.get("target") or e.get("target_id")
    cat = e.get("category", "")
    etype = e.get("edge_type") or e.get("type", "")
    lbl = e.get("label") or etype or cat
    is_derived = bool(e.get("derived") or e.get("is_derived"))
    is_danger = (
        cat in ("admin", "rdp") or
        any(k in str(lbl) or k in str(etype) for k in ("GenericAll", "WriteDacl", "WriteOwner", "GenericWrite", "Owns", "ForceChangePassword", "AllExtendedRights"))
    )
    return {
        "data": {
            "id": eid,
            "source": src,
            "target": tgt,
            "label": lbl,
            "category": cat,
            "edge_type": etype,
            "derived": is_derived,
            "isDangerous": is_danger,
        }
    }


@stage3_api_bp.route("/graph/mode/<mode_name>")
@login_required
def graph_by_mode(mode_name: str):
    """Return Cytoscape-formatted graph elements for specific analytical modes."""
    from app.graph_service import get_graph
    import ag_views as V

    G = get_graph()
    mode = (mode_name or "").lower().strip()

    if mode in ("overview", "ad_overview"):
        view = V.view_overview(G)
        nodes = [_format_node_element(n) for n in view.get("nodes", [])]
        edges = [_format_edge_element(e) for e in view.get("edges", [])]
        return jsonify({
            "view": "ad_overview",
            "title": "Active Directory Overview",
            "description": "Curated forest backbone: domain, users, computers, Enterprise CA, and core privileged groups.",
            "elements": {"nodes": nodes, "edges": edges},
            "stats": {"node_count": len(nodes), "edge_count": len(edges)},
            "notes": view.get("notes", []),
        })

    elif mode in ("acls", "dangerous_acls", "acl"):
        view = V.view_acls(G)
        nodes = [_format_node_element(n) for n in view.get("nodes", [])]
        edges = [_format_edge_element(e) for e in view.get("edges", [])]
        return jsonify({
            "view": "dangerous_acls",
            "title": "Dangerous ACL Analysis",
            "description": "Principal → permission → target. Actionable Allow ACEs with default admin baseline noise isolated.",
            "elements": {"nodes": nodes, "edges": edges},
            "stats": {"node_count": len(nodes), "edge_count": len(edges)},
            "hidden_default_acl_counts": view.get("hidden_default_acl_counts", {}),
            "notes": view.get("notes", []),
        })

    elif mode in ("adcs", "adcs_graph"):
        view = V.view_adcs(G)
        nodes = [_format_node_element(n) for n in view.get("nodes", [])]
        edges = [_format_edge_element(e) for e in view.get("edges", [])]
        return jsonify({
            "view": "adcs_graph",
            "title": "ADCS Attack Graph",
            "description": "Enterprise CA → published certificate templates, plus principals holding non-baseline rights.",
            "elements": {"nodes": nodes, "edges": edges},
            "stats": {"node_count": len(nodes), "edge_count": len(edges)},
            "notes": view.get("notes", []),
        })

    elif mode in ("paths", "candidate_paths"):
        return graph_candidate_paths()

    elif mode in ("complete", "full"):
        # Full authoritative environment telemetry
        type_filter = request.args.get("type", "").strip()
        cat_filter = request.args.get("category", "").strip()
        search_filter = request.args.get("q", "").strip().lower()

        filtered_nodes = {}
        for nid, n in G.nodes.items():
            if type_filter and n.get("node_type") != type_filter:
                continue
            if search_filter and (search_filter not in n.get("label", "").lower() and search_filter not in nid.lower()):
                continue
            filtered_nodes[nid] = n

        node_id_set = set(filtered_nodes.keys())
        filtered_edges = []
        for e in G.edges:
            if cat_filter and e.get("category") != cat_filter:
                continue
            if e.get("source_id") in node_id_set and e.get("target_id") in node_id_set:
                filtered_edges.append(e)

        nodes = [_format_node_element(n) for n in filtered_nodes.values()]
        edges = [_format_edge_element(e) for e in filtered_edges]
        return jsonify({
            "view": "complete",
            "title": "Complete Environment Telemetry Graph",
            "description": "Full authoritative Active Directory topology across all 296 nodes and 5,347 relationships.",
            "elements": {"nodes": nodes, "edges": edges},
            "stats": {"node_count": len(nodes), "edge_count": len(edges), "total_nodes": len(G.nodes), "total_edges": len(G.edges)},
        })

    return _json_error(f"Unknown graph mode: '{mode}'. Valid modes: overview, acls, adcs, paths, complete.", 400)


@stage3_api_bp.route("/graph/neighborhood/<path:node_id>")
@login_required
def graph_neighborhood(node_id: str):
    """Retrieve 1st-degree neighbors and incident relationships for dynamic graph expansion."""
    from app.graph_service import get_graph
    G = get_graph()

    target_node = G.nodes.get(node_id)
    if not target_node:
        # Try case-insensitive lookup
        for nid, nd in G.nodes.items():
            if nid.lower() == node_id.lower() or nd.get("label", "").lower() == node_id.lower():
                target_node = nd
                node_id = nid
                break

    if not target_node:
        return _json_error("Target node not found in authoritative graph.", 404)

    # Collect incident edges
    incident_edges = []
    neighbor_ids = {node_id}
    for e in G.edges:
        src = e.get("source_id")
        tgt = e.get("target_id")
        if src == node_id or tgt == node_id:
            incident_edges.append(e)
            if src:
                neighbor_ids.add(src)
            if tgt:
                neighbor_ids.add(tgt)

    nodes = [_format_node_element(G.nodes[nid]) for nid in neighbor_ids if nid in G.nodes]
    edges = [_format_edge_element(e) for e in incident_edges]

    return jsonify({
        "target_node_id": node_id,
        "target_label": target_node.get("label", node_id),
        "elements": {
            "nodes": nodes,
            "edges": edges,
        },
        "stats": {
            "neighbors_count": len(nodes),
            "edges_count": len(edges),
        }
    })


@stage3_api_bp.route("/graph/complete")
@login_required
def graph_complete():
    """Backward-compatible endpoint returning the curated Active Directory Overview."""
    return graph_by_mode("overview")


@stage3_api_bp.route("/graph/paths")
@login_required
def graph_candidate_paths():
    """Return Cytoscape-formatted graph elements representing candidate attack paths."""
    from .path_engine import build_stage3_paths
    paths_data = build_stage3_paths()
    paths = paths_data.get("paths", [])
    nodes = []
    edges = []
    seen_nodes = set()
    seen_edges = set()

    for p in paths:
        for st in p.get("steps", []):
            f_node = st.get("from", {})
            t_node = st.get("to", {})
            if f_node.get("id") and f_node["id"] not in seen_nodes:
                seen_nodes.add(f_node["id"])
                nodes.append({
                    "data": {
                        "id": f_node["id"],
                        "label": f_node.get("label", f_node["id"]),
                        "type": f_node.get("type", "ad_object"),
                    }
                })
            if t_node.get("id") and t_node["id"] not in seen_nodes:
                seen_nodes.add(t_node["id"])
                nodes.append({
                    "data": {
                        "id": t_node["id"],
                        "label": t_node.get("label", t_node["id"]),
                        "type": t_node.get("type", "ad_object"),
                    }
                })
            for rel in st.get("relationships", []):
                ekey = f"{f_node.get('id')}_{t_node.get('id')}_{rel.get('edge_type')}"
                if ekey not in seen_edges:
                    seen_edges.add(ekey)
                    edges.append({
                        "data": {
                            "id": rel.get("edge_id") or ekey,
                            "source": f_node.get("id"),
                            "target": t_node.get("id"),
                            "label": rel.get("edge_type", ""),
                            "isDangerous": any(k in (rel.get("edge_type") or "") for k in ("GenericAll", "WriteDacl", "GenericWrite", "Owns")),
                        }
                    })
    return jsonify({
        "view": "candidate_attack_paths",
        "title": "Candidate Attack Paths Graph",
        "description": "Multi-hop candidate attack paths leading to high-value assets",
        "elements": {
            "nodes": nodes,
            "edges": edges,
        },
        "stats": {
            "node_count": len(nodes),
            "edge_count": len(edges),
            "paths_count": len(paths),
        }
    })


# --------------------------------------------------------------------------- Active Directory Inventory
@stage3_api_bp.route("/inventory", methods=["GET"])
@login_required
def api_inventory():
    """Authoritative Active Directory inventory separated into Users, Computers, and Groups."""
    from ..inventory_service import get_ad_inventory
    return jsonify(get_ad_inventory())


@stage3_api_bp.route("/inventory/object/<path:node_id>", methods=["GET"])
@login_required
def api_inventory_object(node_id: str):
    """Categorized relationship inspection for a specific Active Directory object."""
    from ..inventory_service import get_object_relationships
    rels = get_object_relationships(node_id)
    if not rels:
        return _json_error("Active Directory object not found.", 404)
    return jsonify(rels)


# --------------------------------------------------------------------------- Module 8: Vulnerability & Exposure
@stage3_api_bp.route("/vulnerability/overview", methods=["GET"])
@login_required
def api_vulnerability_overview():
    """Return consolidated vulnerability, exposure, and open service correlation."""
    from ..vulnerability_engine import get_vulnerability_overview
    return jsonify(get_vulnerability_overview())


# --------------------------------------------------------------------------- Module 9: Detection Engineering
@stage3_api_bp.route("/detections", methods=["GET"])
@login_required
def api_detections_list():
    """List detection analytics with optional filters (technique_id, severity)."""
    from ..detection_engine import list_detections, get_detection_summary
    tech_id = request.args.get("technique")
    sev = request.args.get("severity")
    return jsonify({
        "summary": get_detection_summary(),
        "detections": list_detections(tech_id, sev),
    })


@stage3_api_bp.route("/detections/test", methods=["GET", "POST"])
@login_required
def api_detection_test_suite():
    """Execute offline positive/negative log fixtures against detection rules."""
    from ..detection_engine import run_detection_test_suite
    rule_id = request.args.get("rule_id")
    if rule_id and not re.match(r"^DET-\d{3}$", rule_id):
        return _json_error("Invalid detection rule ID format.", 400)
    return jsonify(run_detection_test_suite(rule_id=rule_id))


@stage3_api_bp.route("/detections/export", methods=["GET"])
@login_required
def api_detection_export():
    """Export validated Sigma/SIEM detection catalog."""
    from flask import Response
    from ..detection_engine import export_detection_bundle
    fmt = request.args.get("format", "json").lower()
    if fmt == "yaml":
        return Response(export_detection_bundle("yaml"), mimetype="application/x-yaml")
    return Response(export_detection_bundle("json"), mimetype="application/json")


@stage3_api_bp.route("/detections/<detection_id>", methods=["GET"])
@login_required
def api_detection_detail(detection_id: str):
    """Retrieve details and queries for a specific detection rule."""
    if not re.match(r"^DET-\d{3}$", detection_id):
        return _json_error("Invalid detection ID format.", 400)
    from ..detection_engine import get_detection
    rule = get_detection(detection_id)
    if not rule:
        return _json_error("Detection rule not found.", 404)
    return jsonify(rule)


# --------------------------------------------------------------------------- Module 10: Remediation & What-If
@stage3_api_bp.route("/remediation/recommendations", methods=["GET"])
@login_required
def api_remediation_list():
    """List recommended remediation actions."""
    from ..remediation_engine import list_remediation_actions
    return jsonify({"remediations": list_remediation_actions()})


@stage3_api_bp.route("/remediation/simulate", methods=["POST"])
@login_required
def api_remediation_simulate():
    """Execute isolated graph-copy What-If simulation for specified remediation action IDs."""
    data = request.get_json(silent=True) or {}
    action_ids = data.get("action_ids", [])
    if not isinstance(action_ids, list) or not all(isinstance(x, str) and re.match(r"^REM-\d{3}$", x) for x in action_ids):
        return _json_error("action_ids must be a list of valid REM-XXX identifiers.", 400)
    from ..remediation_engine import simulate_remediations
    return jsonify(simulate_remediations(action_ids))


@stage3_api_bp.route("/remediation/optimize", methods=["GET"])
@login_required
def api_remediation_optimize():
    """Rank remediation actions by ROI and path suppression impact."""
    from ..remediation_engine import get_ranked_remediations
    return jsonify({"ranked_remediations": get_ranked_remediations()})


# --------------------------------------------------------------------------- Module 11: Historical Analysis
@stage3_api_bp.route("/historical/snapshots", methods=["GET"])
@login_required
def api_historical_snapshots():
    """Return catalog of historical snapshots."""
    from ..historical_engine import list_snapshots
    return jsonify({"snapshots": list_snapshots()})


@stage3_api_bp.route("/historical/capture", methods=["POST"])
@login_required
def api_historical_capture():
    """Capture a persistent point-in-time Active Directory snapshot (Analyst/Admin only)."""
    auth_err = _require_analyst_or_admin()
    if auth_err:
        return auth_err
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "Active Assessment Snapshot")).strip() or "Active Assessment Snapshot"
    from ..historical_engine import capture_snapshot
    snap = capture_snapshot(name=name, created_by=getattr(current_user, "username", "analyst"))
    return jsonify({"status": "captured", "snapshot": snap}), 201


@stage3_api_bp.route("/historical/compare", methods=["POST"])
@login_required
def api_historical_compare():
    """Compare two persisted snapshots and return delta analysis."""
    data = request.get_json(silent=True) or {}
    snap_a = data.get("snapshot_a")
    snap_b = data.get("snapshot_b")
    if not snap_a or not snap_b:
        return _json_error("snapshot_a and snapshot_b identifiers are required.")
    from ..historical_engine import compare_snapshots
    res = compare_snapshots(str(snap_a), str(snap_b))
    status = res.get("status")
    if status == "invalid_input":
        return jsonify(res), 400
    if status == "not_found":
        return jsonify(res), 404
    if status == "insufficient_data":
        return jsonify(res), 409
    return jsonify(res)


@stage3_api_bp.route("/historical/timeline", methods=["GET"])
@login_required
def api_historical_timeline():
    """Return factual assessment event timeline."""
    from ..historical_engine import get_timeline
    return jsonify({"timeline": get_timeline()})


# --------------------------------------------------------------------------- Module 12: Investigation Center
@stage3_api_bp.route("/investigation/cases", methods=["GET"])
@login_required
def api_investigation_cases():
    """List investigation cases."""
    from ..investigation_engine import list_investigations
    return jsonify({"cases": list_investigations()})


@stage3_api_bp.route("/investigation/cases/<case_id>", methods=["GET"])
@login_required
def api_investigation_detail(case_id: str):
    """Retrieve case by ID with strict identifier validation."""
    from ..file_security import validate_case_id
    if not validate_case_id(case_id):
        return _json_error("Invalid investigation case ID format.", 400)
    from ..investigation_engine import get_investigation
    case = get_investigation(case_id)
    if not case:
        return _json_error("Investigation case not found.", 404)
    return jsonify(case)


@stage3_api_bp.route("/investigation/cases/create", methods=["POST"])
@login_required
def api_investigation_create():
    """Create a new investigation case (Analyst/Admin only)."""
    auth_err = _require_analyst_or_admin()
    if auth_err:
        return auth_err

    data = request.get_json(silent=True) or {}
    title = str(data.get("title", "")).strip()
    subj_type = str(data.get("subject_type", "Identity")).strip()
    subj_id = str(data.get("subject_id", "")).strip()
    priority = str(data.get("priority", "High")).strip()
    note = str(data.get("initial_note", "")).strip()
    assignee = str(data.get("assigned_analyst", "")).strip() or None
    finding_ids = data.get("finding_ids") if isinstance(data.get("finding_ids"), list) else None
    path_ids = data.get("path_ids") if isinstance(data.get("path_ids"), list) else None
    evidence_ids = data.get("evidence_ids") if isinstance(data.get("evidence_ids"), list) else None

    if not title or not subj_id:
        return _json_error("title and subject_id are required fields.")

    from ..investigation_engine import create_investigation
    analyst_name = getattr(current_user, "username", "analyst")
    new_case = create_investigation(
        title=title,
        subject_type=subj_type,
        subject_id=subj_id,
        priority=priority,
        analyst=analyst_name,
        initial_note=note,
        assigned_analyst=assignee,
        finding_ids=finding_ids,
        path_ids=path_ids,
        evidence_ids=evidence_ids,
    )
    return jsonify({"status": "created", "case": new_case}), 201


@stage3_api_bp.route("/investigation/cases/<case_id>/status", methods=["POST"])
@login_required
def api_investigation_status(case_id: str):
    """Update investigation case status (Analyst/Admin only)."""
    auth_err = _require_analyst_or_admin()
    if auth_err:
        return auth_err
    from ..file_security import validate_case_id
    if not validate_case_id(case_id):
        return _json_error("Invalid investigation case ID format.", 400)
    data = request.get_json(silent=True) or {}
    new_status = str(data.get("status", "")).strip()
    reason = str(data.get("reason", "")).strip()
    from ..investigation_engine import update_investigation_status, get_investigation
    ok = update_investigation_status(case_id, new_status, analyst=getattr(current_user, "username", "analyst"), reason=reason)
    if not ok:
        return _json_error("Unable to update case status (not found or invalid status).", 400)
    return jsonify({"status": "updated", "case": get_investigation(case_id)})


@stage3_api_bp.route("/investigation/cases/<case_id>/reopen", methods=["POST"])
@login_required
def api_investigation_reopen(case_id: str):
    """Reopen a closed/resolved investigation case (Analyst/Admin only)."""
    auth_err = _require_analyst_or_admin()
    if auth_err:
        return auth_err
    from ..file_security import validate_case_id
    if not validate_case_id(case_id):
        return _json_error("Invalid investigation case ID format.", 400)
    data = request.get_json(silent=True) or {}
    reason = str(data.get("reason", "")).strip()
    from ..investigation_engine import reopen_investigation, get_investigation
    ok = reopen_investigation(case_id, reason=reason, analyst=getattr(current_user, "username", "analyst"))
    if not ok:
        return _json_error("Investigation case not found.", 404)
    return jsonify({"status": "reopened", "case": get_investigation(case_id)})


@stage3_api_bp.route("/investigation/cases/<case_id>/assign", methods=["POST"])
@login_required
def api_investigation_assign(case_id: str):
    """Assign an investigation case to an analyst (Analyst/Admin only)."""
    auth_err = _require_analyst_or_admin()
    if auth_err:
        return auth_err
    from ..file_security import validate_case_id
    if not validate_case_id(case_id):
        return _json_error("Invalid investigation case ID format.", 400)
    data = request.get_json(silent=True) or {}
    assignee = str(data.get("assignee", "")).strip()
    if not assignee:
        return _json_error("assignee is required.", 400)
    from ..investigation_engine import assign_investigation, get_investigation
    ok = assign_investigation(case_id, assignee, analyst=getattr(current_user, "username", "analyst"))
    if not ok:
        return _json_error("Investigation case not found.", 404)
    return jsonify({"status": "assigned", "case": get_investigation(case_id)})


@stage3_api_bp.route("/investigation/cases/<case_id>/note", methods=["POST"])
@login_required
def api_investigation_note(case_id: str):
    """Add an investigation note (Analyst/Admin only)."""
    auth_err = _require_analyst_or_admin()
    if auth_err:
        return auth_err
    from ..file_security import validate_case_id
    if not validate_case_id(case_id):
        return _json_error("Invalid investigation case ID format.", 400)
    data = request.get_json(silent=True) or {}
    text = str(data.get("note", "")).strip()
    if not text:
        return _json_error("note text is required.", 400)
    from ..investigation_engine import add_note_to_investigation, get_investigation
    ok = add_note_to_investigation(case_id, text, analyst=getattr(current_user, "username", "analyst"))
    if not ok:
        return _json_error("Investigation case not found.", 404)
    return jsonify({"status": "noted", "case": get_investigation(case_id)})


@stage3_api_bp.route("/investigation/cases/<case_id>/evidence", methods=["POST"])
@login_required
def api_investigation_evidence(case_id: str):
    """Attach cryptographically verified evidence to an investigation case (Analyst/Admin only)."""
    auth_err = _require_analyst_or_admin()
    if auth_err:
        return auth_err
    from ..file_security import validate_case_id
    if not validate_case_id(case_id):
        return _json_error("Invalid investigation case ID format.", 400)
    data = request.get_json(silent=True) or {}
    ev_id = str(data.get("evidence_id", "")).strip()
    source_file = str(data.get("source_file", "")).strip()
    note = str(data.get("note", "")).strip()
    from ..investigation_engine import attach_evidence_to_investigation, get_investigation
    try:
        att = attach_evidence_to_investigation(case_id, ev_id, source_file=source_file, note=note, analyst=getattr(current_user, "username", "analyst"))
    except ValueError as exc:
        return _json_error(str(exc), 400)
    if att is None:
        return _json_error("Investigation case not found.", 404)
    return jsonify({"status": "attached", "attachment": att, "case": get_investigation(case_id)})


@stage3_api_bp.route("/investigation/cases/<case_id>/links", methods=["POST"])
@login_required
def api_investigation_links(case_id: str):
    """Link findings and attack path IDs to an investigation case (Analyst/Admin only)."""
    auth_err = _require_analyst_or_admin()
    if auth_err:
        return auth_err
    from ..file_security import validate_case_id
    if not validate_case_id(case_id):
        return _json_error("Invalid investigation case ID format.", 400)
    data = request.get_json(silent=True) or {}
    fids = data.get("finding_ids") if isinstance(data.get("finding_ids"), list) else []
    pids = data.get("path_ids") if isinstance(data.get("path_ids"), list) else []
    from ..investigation_engine import link_findings_and_paths, get_investigation
    if not link_findings_and_paths(case_id, finding_ids=fids, path_ids=pids, analyst=getattr(current_user, "username", "analyst")):
        return _json_error("Investigation case not found.", 404)
    return jsonify({"status": "linked", "case": get_investigation(case_id)})


# --------------------------------------------------------------------------- Module 13: Compliance & Evidence Verification
@stage3_api_bp.route("/compliance/overview", methods=["GET"])
@login_required
def api_compliance_overview():
    """Return compliance rates and status breakdowns across all frameworks."""
    from ..compliance_engine import get_compliance_overview
    return jsonify(get_compliance_overview())


@stage3_api_bp.route("/compliance/snapshot", methods=["POST"])
@login_required
def api_compliance_snapshot():
    """Record persistent compliance assessment history snapshot (Analyst/Admin only)."""
    auth_err = _require_analyst_or_admin()
    if auth_err:
        return auth_err
    from ..compliance_engine import record_compliance_assessment
    snap = record_compliance_assessment(analyst=getattr(current_user, "username", "analyst"))
    return jsonify({"status": "recorded", "snapshot": snap}), 201


@stage3_api_bp.route("/compliance/<path:framework_name>", methods=["GET"])
@login_required
def api_compliance_framework(framework_name: str):
    """Return controls (or exportable evidence package) for a compliance framework."""
    from ..compliance_engine import get_controls_by_framework, export_compliance_evidence, list_frameworks
    if framework_name not in list_frameworks():
        return _json_error(f"Framework '{framework_name}' not found.", 404)
    if request.args.get("export") == "1":
        return jsonify(export_compliance_evidence(framework_name))
    controls = get_controls_by_framework(framework_name)
    return jsonify({"framework": framework_name, "controls": controls})


@stage3_api_bp.route("/evidence/verify", methods=["GET"])
@login_required
def api_evidence_verify():
    """Verify live on-disk SHA-256 digests and presence of evidence source artifacts."""
    from .evidence_service import verify_evidence_integrity
    return jsonify(verify_evidence_integrity())


@stage3_api_bp.route("/evidence/manifest", methods=["POST"])
@login_required
def api_evidence_manifest():
    """Generate and persist tamper-evident SHA-256 evidence manifest (Analyst/Admin only)."""
    auth_err = _require_analyst_or_admin()
    if auth_err:
        return auth_err
    from .findings_engine import generate_findings
    from .validation_store import get_validation_records
    from .evidence_service import build_evidence_records, build_evidence_manifest, save_evidence_manifest
    recs = build_evidence_records(generate_findings(), _get_paths().get("paths", []), get_validation_records())
    manifest = build_evidence_manifest(recs, generated_by=getattr(current_user, "username", "analyst"))
    save_evidence_manifest(manifest)
    return jsonify({"status": "saved", "manifest": manifest}), 201


@stage3_api_bp.route("/evidence/export", methods=["GET"])
@login_required
def api_evidence_export():
    """Export complete evidence lineage and SHA-256 verification package."""
    from .findings_engine import generate_findings
    from .validation_store import get_validation_records
    from .evidence_service import build_evidence_records, export_evidence_package
    recs = build_evidence_records(generate_findings(), _get_paths().get("paths", []), get_validation_records())
    return jsonify(export_evidence_package(recs, actor=getattr(current_user, "username", "analyst")))


