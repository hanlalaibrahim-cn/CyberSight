"""CyberSight V3 — Historical Drift & Point-in-Time Snapshot Engine.

Manages persistent Active Directory assessment snapshots, computes genuine
multi-dimensional configuration drift between stored point-in-time snapshots,
and builds an audit-grounded assessment timeline.

Strict Evidence Policy:
- Zero fabricated baseline snapshots or synthetic drift comparisons.
- When fewer than two real snapshots exist, explicitly reports insufficient
  historical data rather than returning placeholder comparisons.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .file_security import safe_resolve_contained_file, validate_snapshot_id

log = logging.getLogger("cybersight.historical_engine")

_DEFAULT_SNAPSHOT_DIR = Path(__file__).resolve().parent.parent / "data" / "snapshots"
_PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _get_snapshot_dir() -> Path:
    """Resolve snapshot storage directory respecting test/app/env configuration."""
    try:
        from flask import current_app, has_app_context
        if has_app_context():
            cfg = current_app.config.get("SNAPSHOTS_DIR")
            if cfg:
                return Path(cfg).resolve()
    except Exception:
        pass
    env_dir = os.environ.get("CYBERSIGHT_SNAPSHOTS_DIR")
    if env_dir:
        return Path(env_dir).resolve()
    return _DEFAULT_SNAPSHOT_DIR.resolve()


def _ensure_dir() -> Path:
    snap_dir = _get_snapshot_dir()
    snap_dir.mkdir(parents=True, exist_ok=True)
    return snap_dir


def _canonical_hash(payload: Dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def capture_snapshot(name: str = "Active Assessment Snapshot", created_by: str = "system") -> Dict[str, Any]:
    """Capture and persist an authoritative point-in-time AD security snapshot."""
    from .inventory_service import get_ad_inventory
    from .graph_service import get_graph, get_graph_stats
    from .stage3.path_engine import build_stage3_paths
    from .stage3.findings_engine import generate_findings

    snap_dir = _ensure_dir()
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat()
    snap_id = f"SNAP-{now_dt.strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6].upper()}"

    inv = get_ad_inventory()
    summary = inv.get("summary", {})
    users_list = inv.get("users", [])
    computers_list = inv.get("computers", [])
    groups_list = inv.get("groups", [])

    user_names = sorted({str(u.get("username")) for u in users_list if u.get("username")})
    enabled_users = sorted({str(u.get("username")) for u in users_list if u.get("username") and u.get("enabled") is True})
    admin_users = sorted({str(u.get("username")) for u in users_list if u.get("username") and (u.get("admin_count") or 0) > 0})
    computer_names = sorted({str(c.get("computer_name")) for c in computers_list if c.get("computer_name")})
    dc_names = sorted({str(c.get("computer_name")) for c in computers_list if c.get("computer_name") and c.get("is_dc")})
    group_names = sorted({str(g.get("group_name")) for g in groups_list if g.get("group_name")})
    privileged_groups = sorted({str(g.get("group_name")) for g in groups_list if g.get("group_name") and g.get("is_privileged")})

    G = get_graph()
    graph_stats = get_graph_stats()

    priv_group_set = {g.lower() for g in privileged_groups} | {
        "domain admins", "enterprise admins", "administrators",
        "schema admins", "account operators", "backup operators",
        "server operators", "print operators",
    }
    acl_edges: Set[str] = set()
    delegation_edges: Set[str] = set()
    memberships: Set[str] = set()
    privileged_members: Set[str] = set()

    for edge in G.edges:
        cat = str(edge.get("category") or "").lower()
        src_id = str(edge.get("source_id") or "")
        tgt_id = str(edge.get("target_id") or "")
        src_label = str((G.nodes.get(src_id) or {}).get("label") or src_id)
        tgt_label = str((G.nodes.get(tgt_id) or {}).get("label") or tgt_id)
        right = str((edge.get("attributes") or {}).get("right") or edge.get("label") or cat)

        if cat == "acl":
            acl_edges.add(f"{src_label} -> {tgt_label} [{right}]")
        elif "deleg" in cat or "deleg" in right.lower():
            delegation_edges.add(f"{src_label} -> {tgt_label} [{right}]")
        elif cat == "membership":
            memberships.add(f"{src_label} -> {tgt_label}")
            if tgt_label.lower() in priv_group_set:
                privileged_members.add(f"{src_label} -> {tgt_label}")

    paths_data = build_stage3_paths()
    paths = paths_data.get("paths", [])
    path_scores = [
        float((p.get("risk") or {}).get("cybersight_risk_score", (p.get("risk") or {}).get("veytrix_risk_score", 0.0)))
        for p in paths
    ]
    risk_dist: Dict[str, int] = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    paths_index: Dict[str, Dict[str, Any]] = {}
    for p in paths:
        pid = p.get("stable_path_id")
        if not pid:
            continue
        r = p.get("risk") or {}
        cat = r.get("risk_category", "Informational")
        risk_dist[cat] = risk_dist.get(cat, 0) + 1
        paths_index[pid] = {
            "start": (p.get("start_principal") or {}).get("label", ""),
            "target": (p.get("target_asset") or {}).get("label", ""),
            "hops": p.get("hops", 0),
            "risk_score": float(r.get("cybersight_risk_score", r.get("veytrix_risk_score", 0.0))),
            "risk_category": cat,
            "feasibility": p.get("feasibility", "unknown"),
        }

    findings = generate_findings()
    finding_ids = sorted({str(f.get("finding_id")) for f in findings if f.get("finding_id")})
    finding_titles = {str(f.get("finding_id")): str(f.get("title", "")) for f in findings if f.get("finding_id")}

    avg_risk = round(sum(path_scores) / len(path_scores), 2) if path_scores else 0.0
    max_risk = round(max(path_scores), 2) if path_scores else 0.0

    state_payload = {
        "domain": summary.get("domain", "Unknown"),
        "users": user_names,
        "enabled_users": enabled_users,
        "admin_users": admin_users,
        "computers": computer_names,
        "domain_controllers": dc_names,
        "groups": group_names,
        "privileged_groups": privileged_groups,
        "privileged_members": sorted(privileged_members),
        "memberships_count": len(memberships),
        "acl_edges": sorted(acl_edges),
        "delegation_edges": sorted(delegation_edges),
        "graph_nodes_count": graph_stats.get("nodes", len(G.nodes)),
        "graph_edges_count": graph_stats.get("edges", len(G.edges)),
        "path_ids": sorted(paths_index.keys()),
        "paths_index": paths_index,
        "finding_ids": finding_ids,
        "finding_titles": finding_titles,
        "average_risk_score": avg_risk,
        "max_risk_score": max_risk,
        "risk_distribution": risk_dist,
    }

    snapshot: Dict[str, Any] = {
        "id": snap_id,
        "name": (name or "Active Assessment Snapshot").strip()[:120],
        "timestamp": now_iso,
        "created_by": (created_by or "system")[:64],
        "domain": state_payload["domain"],
        "summary": (
            f"{len(user_names)} Users, {len(computer_names)} Computers, {len(group_names)} Groups | "
            f"{graph_stats.get('nodes', len(G.nodes))} Nodes, {graph_stats.get('edges', len(G.edges))} Edges, "
            f"{len(paths_index)} Candidate Paths (Avg Risk {avg_risk}/10.0)"
        ),
        "metrics": {
            "users_count": len(user_names),
            "computers_count": len(computer_names),
            "groups_count": len(group_names),
            "privileged_groups_count": len(privileged_groups),
            "privileged_members_count": len(privileged_members),
            "acl_edges_count": len(acl_edges),
            "delegation_edges_count": len(delegation_edges),
            "memberships_count": len(memberships),
            "graph_nodes": graph_stats.get("nodes", len(G.nodes)),
            "graph_edges": graph_stats.get("edges", len(G.edges)),
            "candidate_paths": len(paths_index),
            "total_findings": len(finding_ids),
            "average_risk_score": avg_risk,
            "max_risk_score": max_risk,
            "risk_distribution": risk_dist,
        },
        "state": state_payload,
        "snapshot_hash": _canonical_hash(state_payload),
    }

    target = safe_resolve_contained_file(snap_dir, f"{snap_id}.json", allowed_extensions=frozenset({".json"}))
    tmp_path = target.with_suffix(".tmp")
    with open(tmp_path, "w", encoding="utf-8") as handle:
        json.dump(snapshot, handle, indent=2)
    os.replace(tmp_path, target)

    log.info("Captured real point-in-time snapshot %s (%s)", snap_id, snapshot["snapshot_hash"][:12])
    return snapshot


def get_snapshot(snapshot_id: str) -> Optional[Dict[str, Any]]:
    """Retrieve a stored snapshot strictly within the snapshots directory."""
    if not validate_snapshot_id(snapshot_id):
        log.warning("Rejected invalid snapshot_id lookup: %r", snapshot_id)
        return None
    snap_dir = _get_snapshot_dir()
    if not snap_dir.is_dir():
        return None
    try:
        path = safe_resolve_contained_file(snap_dir, f"{snapshot_id}.json", allowed_extensions=frozenset({".json"}))
    except ValueError:
        return None
    if not path.is_file():
        return None
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else None
    except Exception as exc:
        log.error("Failed loading snapshot %s: %s", snapshot_id, exc)
        return None


def list_snapshots() -> List[Dict[str, Any]]:
    """List persisted snapshots ordered chronologically (oldest first)."""
    snap_dir = _get_snapshot_dir()
    if not snap_dir.is_dir():
        return []

    snapshots: List[Dict[str, Any]] = []
    for path in sorted(snap_dir.glob("SNAP-*.json")):
        if not validate_snapshot_id(path.stem):
            continue
        try:
            with open(path, encoding="utf-8") as handle:
                rec = json.load(handle)
            if isinstance(rec, dict) and rec.get("id"):
                snapshots.append(rec)
        except Exception as exc:
            log.warning("Skipping corrupt snapshot file %s: %s", path.name, exc)

    snapshots.sort(key=lambda item: str(item.get("timestamp") or ""))
    return snapshots


def compare_snapshots(snap_id_a: str, snap_id_b: str) -> Dict[str, Any]:
    """Compare two real stored point-in-time snapshots across AD, graph, path, and risk state.

    Never synthesizes fake baselines when snapshots are missing or fewer than 2 exist.
    """
    available = list_snapshots()
    if not validate_snapshot_id(snap_id_a) or not validate_snapshot_id(snap_id_b):
        return {
            "status": "invalid_input",
            "error": "Snapshot identifier format is invalid. Identifiers must match SNAP-*.",
            "available_snapshots": len(available),
        }

    if len(available) < 2 and snap_id_a != snap_id_b:
        return {
            "status": "insufficient_data",
            "error": (
                f"Insufficient historical snapshots for drift comparison ({len(available)} saved). "
                "Capture at least two point-in-time snapshots to compare changes over time."
            ),
            "available_snapshots": len(available),
        }

    snap_a = get_snapshot(snap_id_a)
    snap_b = get_snapshot(snap_id_b)
    if not snap_a or not snap_b:
        missing = [sid for sid, obj in ((snap_id_a, snap_a), (snap_id_b, snap_b)) if obj is None]
        return {
            "status": "not_found",
            "error": f"Requested snapshot(s) not found on disk: {', '.join(missing)}.",
            "available_snapshots": len(available),
        }

    state_a = snap_a.get("state", {})
    state_b = snap_b.get("state", {})
    metrics_a = snap_a.get("metrics", {})
    metrics_b = snap_b.get("metrics", {})

    def _set_diff(key: str) -> tuple[List[str], List[str], int]:
        set_a = set(state_a.get(key) or [])
        set_b = set(state_b.get(key) or [])
        added = sorted(set_b - set_a)
        removed = sorted(set_a - set_b)
        return added, removed, len(set_b) - len(set_a)

    users_added, users_removed, users_delta = _set_diff("users")
    comps_added, comps_removed, comps_delta = _set_diff("computers")
    groups_added, groups_removed, groups_delta = _set_diff("groups")
    priv_added, priv_removed, priv_delta = _set_diff("privileged_members")
    acls_added, acls_removed, acls_delta = _set_diff("acl_edges")
    deleg_added, deleg_removed, deleg_delta = _set_diff("delegation_edges")
    findings_added, findings_removed, findings_delta = _set_diff("finding_ids")
    paths_added, paths_removed, net_path_change = _set_diff("path_ids")

    total_identity_changes = (
        len(users_added) + len(users_removed)
        + len(comps_added) + len(comps_removed)
        + len(groups_added) + len(groups_removed)
        + len(priv_added) + len(priv_removed)
    )

    nodes_a = int(metrics_a.get("graph_nodes", state_a.get("graph_nodes_count", 0)))
    nodes_b = int(metrics_b.get("graph_nodes", state_b.get("graph_nodes_count", 0)))
    edges_a = int(metrics_a.get("graph_edges", state_a.get("graph_edges_count", 0)))
    edges_b = int(metrics_b.get("graph_edges", state_b.get("graph_edges_count", 0)))
    memberships_a = int(metrics_a.get("memberships_count", state_a.get("memberships_count", 0)))
    memberships_b = int(metrics_b.get("memberships_count", state_b.get("memberships_count", 0)))

    avg_a = float(metrics_a.get("average_risk_score", state_a.get("average_risk_score", 0.0)))
    avg_b = float(metrics_b.get("average_risk_score", state_b.get("average_risk_score", 0.0)))
    max_a = float(metrics_a.get("max_risk_score", state_a.get("max_risk_score", 0.0)))
    max_b = float(metrics_b.get("max_risk_score", state_b.get("max_risk_score", 0.0)))
    avg_delta = round(avg_b - avg_a, 2)
    max_delta = round(max_b - max_a, 2)

    if avg_delta > 0.0 or net_path_change > 0 or len(acls_added) > len(acls_removed):
        trend = "Increasing Risk Exposure"
    elif avg_delta < 0.0 or net_path_change < 0 or len(acls_removed) > len(acls_added):
        trend = "Improving Risk Posture"
    else:
        trend = "Stable (No Score Delta)"

    id_summary = (
        "No user, computer, group, or privileged membership changes detected."
        if total_identity_changes == 0 and len(acls_added) == 0 and len(acls_removed) == 0
        else (
            f"Users {users_delta:+d}, Computers {comps_delta:+d}, Groups {groups_delta:+d}, "
            f"Privileged Memberships {priv_delta:+d}, ACL Edges {acls_delta:+d}."
        )
    )
    path_summary = (
        f"Baseline had {len(state_a.get('path_ids') or [])} paths; "
        f"evaluation has {len(state_b.get('path_ids') or [])} paths "
        f"({len(paths_added)} new, {len(paths_removed)} eliminated)."
    )

    return {
        "status": "compared",
        "snapshot_a": snap_a,
        "snapshot_b": snap_b,
        "identical_state": snap_a.get("snapshot_hash") == snap_b.get("snapshot_hash"),
        "identity_delta": {
            "total_changes": total_identity_changes,
            "users_added": users_added,
            "users_removed": users_removed,
            "users_delta": users_delta,
            "computers_added": comps_added,
            "computers_removed": comps_removed,
            "computers_delta": comps_delta,
            "groups_added": groups_added,
            "groups_removed": groups_removed,
            "groups_delta": groups_delta,
            "privileged_members_added": priv_added,
            "privileged_members_removed": priv_removed,
            "memberships_delta": memberships_b - memberships_a,
            "acl_edges_added": acls_added,
            "acl_edges_removed": acls_removed,
            "delegation_edges_added": deleg_added,
            "delegation_edges_removed": deleg_removed,
            "summary": id_summary,
        },
        "graph_delta": {
            "nodes_a": nodes_a,
            "nodes_b": nodes_b,
            "nodes_delta": nodes_b - nodes_a,
            "edges_a": edges_a,
            "edges_b": edges_b,
            "edges_delta": edges_b - edges_a,
            "findings_added": findings_added,
            "findings_removed": findings_removed,
            "findings_delta": findings_delta,
        },
        "path_delta": {
            "paths_count_a": len(state_a.get("path_ids") or []),
            "paths_count_b": len(state_b.get("path_ids") or []),
            "new_paths": paths_added,
            "resolved_paths": paths_removed,
            "net_path_change": net_path_change,
            "summary": path_summary,
        },
        "risk_delta": {
            "risk_score_a": avg_a,
            "risk_score_b": avg_b,
            "avg_risk_delta": avg_delta,
            "max_risk_a": max_a,
            "max_risk_b": max_b,
            "max_risk_delta": max_delta,
            "trend": trend,
        },
    }


def get_timeline() -> List[Dict[str, Any]]:
    """Return factual chronological events observed from real snapshots, reports, and dataset metadata."""
    events: List[Dict[str, Any]] = []

    # 1. Authoritative normalized dataset ingestion metadata if available
    meta_candidates = [
        _PROJECT_ROOT / "unified_graph_validation2" / "graph_metadata.json",
        _PROJECT_ROOT / "processed" / "normalized" / "normalization_report.json",
    ]
    for meta_path in meta_candidates:
        if meta_path.is_file():
            try:
                with open(meta_path, encoding="utf-8") as handle:
                    meta = json.load(handle)
                ts = (
                    meta.get("generated_at")
                    or meta.get("normalization_timestamp")
                    or meta.get("timestamp")
                    or meta.get("created_at")
                    or meta.get("generated_utc")
                    or datetime.fromtimestamp(meta_path.stat().st_mtime, tz=timezone.utc).isoformat()
                )
                events.append({
                    "date": str(ts)[:19].replace("T", " ") + " UTC",
                    "sort_key": str(ts),
                    "badge": "DATASET",
                    "event": f"Normalized Evidence & Graph Store Loaded ({meta_path.parent.name})",
                    "scope": str(meta_path.relative_to(_PROJECT_ROOT)).replace("\\", "/"),
                    "impact": "Authoritative read-only GOAD source records verified on disk.",
                })
            except Exception as exc:
                log.debug("Skipping unreadable dataset metadata %s: %s", meta_path, exc)

    # 2. Captured point-in-time snapshots
    for snap in list_snapshots():
        ts = str(snap.get("timestamp") or "")
        events.append({
            "date": ts[:19].replace("T", " ") + (" UTC" if ts else "Unknown"),
            "sort_key": ts,
            "badge": "SNAPSHOT",
            "event": f"{snap.get('name', 'Snapshot')} ({snap.get('id')})",
            "scope": f"Captured by {snap.get('created_by', 'system')} | Hash {str(snap.get('snapshot_hash', ''))[:12]}",
            "impact": snap.get("summary", "Point-in-time assessment state persisted."),
        })

    # 3. Generated assessment reports (JSON + Enterprise PDF archive)
    try:
        from .stage3.report_service import list_reports
        for rpt in list_reports():
            ts = str(rpt.get("generated_at") or "")
            events.append({
                "date": ts[:19].replace("T", " ") + (" UTC" if ts else "Unknown"),
                "sort_key": ts,
                "badge": "REPORT",
                "event": f"JSON Assessment Report Compiled ({rpt.get('report_id')})",
                "scope": f"Generated by {rpt.get('generated_by', 'unknown')} | Domain: {rpt.get('domain', 'Unknown')}",
                "impact": f"Persisted report artifact {rpt.get('filename', '')}.",
            })
    except Exception as exc:
        log.debug("Unable to query JSON reports for timeline: %s", exc)

    try:
        from .reporting import list_pdf_reports
        for pdf in list_pdf_reports():
            ts = str(pdf.get("generated_at") or "")
            events.append({
                "date": ts[:19].replace("T", " ") + (" UTC" if ts else "Unknown"),
                "sort_key": ts,
                "badge": "PDF REPORT",
                "event": f"Enterprise PDF Report Compiled ({pdf.get('report_id')})",
                "scope": f"{pdf.get('profile_id')} | SHA-256 {str(pdf.get('sha256', ''))[:12]}",
                "impact": f"Archived {pdf.get('filename', '')} ({pdf.get('page_count', 0)} pages, QA verified).",
            })
    except Exception as exc:
        log.debug("Unable to query PDF reports for timeline: %s", exc)

    events.sort(key=lambda item: str(item.get("sort_key") or ""), reverse=True)
    return events
