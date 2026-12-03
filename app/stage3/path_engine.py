"""CyberSight V3 Stage 3 — Module 3: Extended Attack Path Generation Engine.

Wraps ag_paths.build_candidates() and extends the output with:
  - Stable path IDs (hash-based for persistence)
  - Risk scores from risk_engine
  - MITRE ATT&CK associations from mapping_engine
  - Findings references from findings_engine
  - Feasibility assessment
  - Validation status (default: not_validated)

IMPORTANT: Generated paths are candidates derived from observed graph
configuration. They are not verified exploitation paths.
Exploitability is NEVER assumed.
"""
from __future__ import annotations

import hashlib
import logging
import threading
from typing import Any, Dict, List, Optional

log = logging.getLogger("cybersight.stage3.path_engine")

_lock = threading.RLock()
_cached_s3_paths: Optional[dict] = None


def _stable_path_id(path: dict) -> str:
    """Generate a stable, hash-based path ID from start+target+step fingerprint."""
    start = path.get("start_principal", {}).get("id", "")
    target = path.get("target_asset", {}).get("id", "")
    steps = "|".join(
        f"{st.get('from', {}).get('id', '')}→{st.get('to', {}).get('id', '')}:{rel.get('edge_type', '')}"
        for st in path.get("steps", [])
        for rel in st.get("relationships", [])
    )
    raw = f"{start}|{target}|{steps}"
    return "SP-" + hashlib.sha1(raw.encode()).hexdigest()[:10]


def _assess_feasibility(path: dict) -> tuple[str, str]:
    """
    Assess feasibility of a path based on its classifications.

    Returns (feasibility_label, explanation).
    Labels: potential | conditional | unsupported
    """
    steps = path.get("steps", [])
    if not steps:
        return "unsupported", "No steps in path"

    all_observed = all(
        "Observed configuration" in st.get("classification", "")
        for st in steps
    )
    any_potential = any(
        "Potential" in st.get("classification", "")
        for st in steps
    )
    any_acl = any(
        rel.get("edge_type", "").startswith("ACL:")
        for st in steps for rel in st.get("relationships", [])
    )

    if all_observed and not any_acl:
        return "potential", (
            "All steps have observed configuration evidence. "
            "Prerequisites (credentials, conditions) must still be verified."
        )
    elif any_potential or any_acl:
        return "conditional", (
            "Path includes ACL or potential relationships. "
            "Exploitability depends on runtime conditions not captured in static graph evidence."
        )
    return "potential", "Mixed evidence confidence — prerequisites apply."


def _link_findings_to_path(path: dict, findings: List[dict]) -> List[str]:
    """Link findings to a path by matching affected host and graph nodes."""
    linked_ids = []
    target_node = path.get("target_asset", {}).get("id", "")
    start_node = path.get("start_principal", {}).get("id", "")
    node_set = {start_node, target_node}
    for st in path.get("steps", []):
        node_set.add(st.get("from", {}).get("id", ""))
        node_set.add(st.get("to", {}).get("id", ""))

    for f in findings:
        fnode = f.get("related_graph_node_id", "")
        ftype = f.get("finding_type", "")
        # Always link domain-level and DC-level findings to paths targeting DC/DA
        if ftype in ("password_policy_weakness", "delegation_weakness", "adcs_weakness"):
            linked_ids.append(f["finding_id"])
        elif fnode and fnode in node_set:
            linked_ids.append(f["finding_id"])
    return linked_ids


def build_stage3_paths(force_rebuild: bool = False) -> dict:
    """
    Build and cache Stage 3 enriched attack paths.

    Returns dict with:
      - paths: List of enriched path dicts
      - summary: Stats
      - limitations: List of known limitations
    """
    global _cached_s3_paths
    with _lock:
        if _cached_s3_paths is not None and not force_rebuild:
            return _cached_s3_paths

    # Import here to avoid circular imports at module load
    import sys
    from pathlib import Path
    _SRC = Path(__file__).resolve().parent.parent.parent / "src"
    if str(_SRC) not in sys.path:
        sys.path.insert(0, str(_SRC))

    try:
        import ag_data
        import ag_paths
        from app.file_security import graph_data_dir
        from app.mapping_engine import enrich_path_with_attack
    except ImportError as exc:
        log.error("Import error building Stage 3 paths: %s", exc)
        return {"paths": [], "summary": {}, "error": str(exc), "limitations": []}

    try:
        from .findings_engine import generate_findings
        from .risk_engine import calculate_risk
    except ImportError as exc:
        log.error("Stage 3 sub-module import error: %s", exc)
        return {"paths": [], "summary": {}, "error": str(exc), "limitations": []}

    # Load graph
    try:
        G = ag_data.load_validated_graph(graph_data_dir())
    except Exception as exc:
        log.error("Failed to load graph: %s", exc)
        return {"paths": [], "summary": {}, "error": str(exc), "limitations": []}

    # Generate base candidates
    base_candidates = ag_paths.build_candidates(G)
    base_paths = base_candidates.get("paths", [])
    base_summary = base_candidates.get("summary", {})

    # Generate findings for linking
    try:
        findings = generate_findings()
    except Exception as exc:
        log.warning("Findings generation failed: %s; continuing without", exc)
        findings = []
    findings_map = {f["finding_id"]: f for f in findings}

    enriched_paths = []
    for bp in base_paths:
        # Stable ID
        stable_id = _stable_path_id(bp)

        # ATT&CK enrichment (from existing Stage 2 mapping engine)
        try:
            attack_enriched = enrich_path_with_attack(bp)
        except Exception as exc:
            log.warning("ATT&CK enrichment failed for path %s: %s", bp.get("path_id"), exc)
            attack_enriched = bp

        # Feasibility
        feasibility, feasibility_explanation = _assess_feasibility(bp)

        # Finding links
        finding_ids = _link_findings_to_path(bp, findings)

        # Build extended path dict
        extended = dict(attack_enriched)
        extended["stable_path_id"] = stable_id
        extended["finding_ids"] = finding_ids
        extended["feasibility"] = feasibility
        extended["feasibility_explanation"] = feasibility_explanation
        extended["validation_status"] = "not_validated"
        extended["validation_records"] = []

        # Risk calculation
        try:
            risk = calculate_risk(extended, findings_map)
        except Exception as exc:
            log.warning("Risk calculation failed for %s: %s", stable_id, exc)
            risk = {
                "cybersight_risk_score": 0.0,
                "veytrix_risk_score": 0.0,
                "risk_category": "Informational",
                "is_provisional": True,
                "error": str(exc),
            }
        extended["risk"] = risk

        enriched_paths.append(extended)

    # Update finding back-references
    for f in findings:
        for ep in enriched_paths:
            if f["finding_id"] in ep.get("finding_ids", []):
                if ep["stable_path_id"] not in f["related_attack_path_ids"]:
                    f["related_attack_path_ids"].append(ep["stable_path_id"])

    result = {
        "paths": enriched_paths,
        "summary": dict(base_summary, stage3_enriched=True,
                        total_findings=len(findings),
                        feasibility_breakdown=_feasibility_breakdown(enriched_paths)),
        "limitations": [
            "Generated paths are derived from observed graph configuration; exploitability is NOT verified.",
            "CVSS, EPSS, and KEV data are not available in the collected dataset.",
            "No CVE identifiers are present — software vulnerability assessment requires a dedicated scanner.",
            "Paths are candidate attack chains; each step requires additional prerequisites to be met.",
            "ADCS paths are not traversed — template exploitability conditions were not fully assessed.",
            "Derived (transitive) membership edges are excluded from path traversal by design.",
            "Graph state reflects collection timestamp (2026-11-01); live configuration may differ.",
        ],
    }

    with _lock:
        _cached_s3_paths = result
    log.info("Stage 3 paths built: %d paths", len(enriched_paths))
    return result


def _feasibility_breakdown(paths: List[dict]) -> dict:
    d: dict[str, int] = {}
    for p in paths:
        f = p.get("feasibility", "unknown")
        d[f] = d.get(f, 0) + 1
    return d


def get_path(stable_path_id: str) -> Optional[dict]:
    """Return a single path by stable ID."""
    result = build_stage3_paths()
    for p in result.get("paths", []):
        if p.get("stable_path_id") == stable_path_id:
            return p
    return None


def invalidate_path_cache() -> None:
    """Clear cached paths (call after graph reload)."""
    global _cached_s3_paths
    with _lock:
        _cached_s3_paths = None
