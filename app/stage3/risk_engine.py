"""VEYTRIX Stage 3 — Module 4: Attack Path Risk Calculation Engine.

Calculates the VEYTRIX attack-path risk score for a candidate path.

IMPORTANT POLICY:
  - VEYTRIX risk score is separate from CVSS, EPSS, and KEV.
  - CVSS is not available in this dataset — never treated as path risk.
  - EPSS is not available — never used.
  - KEV is not available — never used.
  - Risk score is provisional when evidence is incomplete.
  - Scores are fully explainable with component breakdowns.

Formula (configurable weights via intelligence/stage3/risk_config.json):

  VEYTRIX_PATH_RISK = (
      W_severity   × severity_score    [0.25]  — severity of findings on path steps
    + W_privilege  × privilege_score   [0.25]  — privilege level of the target
    + W_target     × target_score      [0.20]  — target criticality classification
    + W_length     × length_score      [0.15]  — shorter paths = higher risk (inverted)
    + W_confidence × confidence_score  [0.10]  — evidence confidence
    + W_access     × access_score      [0.05]  — access requirement (lower = riskier)
  ) × evidence_completeness_factor              [0.5–1.0]

Score range: 0.0 – 10.0
Categories:
  Critical     8.0 – 10.0
  High         6.0 – 8.0
  Medium       4.0 – 6.0
  Low          2.0 – 4.0
  Informational 0.0 – 2.0
"""
from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional

log = logging.getLogger("cybersight.stage3.risk_engine")

# Default weights — can be overridden by risk_config.json
_DEFAULT_WEIGHTS = {
    "severity": 0.25,
    "privilege": 0.25,
    "target_criticality": 0.20,
    "path_length": 0.15,
    "confidence": 0.10,
    "access_requirement": 0.05,
}

_CONFIG_PATH = Path(__file__).resolve().parent.parent.parent / "intelligence" / "stage3" / "risk_config.json"
_weights: Optional[dict] = None


def _load_weights() -> dict:
    global _weights
    if _weights is not None:
        return _weights
    if _CONFIG_PATH.is_file():
        try:
            with open(_CONFIG_PATH, encoding="utf-8") as f:
                cfg = json.load(f)
            w = cfg.get("weights", {})
            # Validate: all must be floats summing to approx 1.0
            loaded = {}
            for key, default in _DEFAULT_WEIGHTS.items():
                loaded[key] = float(w.get(key, default))
            total = sum(loaded.values())
            if abs(total - 1.0) > 0.01:
                log.warning("Risk weights sum to %.3f, not 1.0; using defaults", total)
                loaded = dict(_DEFAULT_WEIGHTS)
            _weights = loaded
            return _weights
        except Exception as exc:
            log.warning("Could not load risk_config.json: %s; using defaults", exc)
    _weights = dict(_DEFAULT_WEIGHTS)
    return _weights


# -------------------------------------------------------------------------
# Component scoring functions (all return 0.0 – 10.0)
# -------------------------------------------------------------------------

def _severity_score(path: dict, findings_map: Dict[str, dict]) -> tuple[float, str]:
    """
    Score based on severity of findings linked to path steps.
    Higher severity on any step raises the score.
    """
    severity_values = {"critical": 10.0, "high": 8.0, "medium": 6.0, "low": 3.0, "informational": 1.0}
    max_sev = 0.0
    explanation = "No linked findings — default minimum severity score."

    # Check all edge types in path steps
    steps = path.get("steps", [])
    edge_types = set()
    for step in steps:
        for rel in step.get("relationships", []):
            edge_types.add(rel.get("edge_type", ""))
        cls = step.get("classification", "")
        if "ACL" in cls or "Potential" in cls:
            max_sev = max(max_sev, 7.0)
            explanation = "Path includes potential ACL attack relationships."
        if "admin" in (step.get("from", {}).get("type", "") + step.get("to", {}).get("type", "")).lower():
            max_sev = max(max_sev, 6.0)

    # Boost for dangerous rights
    dangerous = {"GenericAll", "WriteDacl", "WriteOwner", "ForceChangePassword", "AddKeyCredentialLink"}
    for step in steps:
        for rel in step.get("relationships", []):
            for d in dangerous:
                if d in rel.get("edge_type", ""):
                    max_sev = max(max_sev, 9.0)
                    explanation = f"Path includes dangerous right: {d}"

    for fid in path.get("finding_ids", []):
        f = findings_map.get(fid)
        if f:
            sev = severity_values.get(f.get("severity", "low"), 3.0)
            if sev > max_sev:
                max_sev = sev
                explanation = f"Linked finding '{f.get('title', fid)}' severity: {f.get('severity')}"

    # MemberOf-only paths score lower
    all_steps = path.get("steps", [])
    if all_steps and all(
        rel.get("edge_type") == "MemberOf"
        for st in all_steps for rel in st.get("relationships", [])
    ):
        max_sev = min(max_sev, 4.0)
        explanation = "Path is primarily MemberOf relationships (no ACL/admin edges)."

    return min(max_sev, 10.0), explanation


def _privilege_score(path: dict) -> tuple[float, str]:
    """Score based on privilege level of the target asset."""
    target = path.get("target_asset", {})
    kind = target.get("kind", "")
    tid = (target.get("id") or "").upper()

    if kind == "privileged group" or tid.endswith("-512") or tid.endswith("-519"):
        return 10.0, f"Target is a top-tier privileged group (DA/EA): {target.get('label', tid)}"
    if tid.endswith("S-1-5-32-544"):
        return 9.0, f"Target is the local Administrators group: {target.get('label', tid)}"
    if kind == "domain object":
        return 9.5, f"Target is the domain object: {target.get('label', tid)}"
    if kind == "enterprise CA" or "enterprise_ca" in kind.lower():
        return 8.0, f"Target is an Enterprise CA: {target.get('label', tid)}"
    if "computer" in kind.lower():
        return 6.0, f"Target is a computer: {target.get('label', tid)}"
    return 5.0, f"Target type: {kind}"


def _target_criticality_score(path: dict) -> tuple[float, str]:
    """Score based on target classification."""
    target = path.get("target_asset", {})
    kind = target.get("kind", "")
    tid = (target.get("id") or "").upper()
    label = target.get("label", "")

    if "domain controller" in kind.lower() or "DC" in label.upper():
        return 10.0, f"Target is a Domain Controller: {label}"
    if kind == "domain object":
        return 10.0, f"Target is the domain object (full domain control if reached): {label}"
    if tid.endswith("-512") or tid.endswith("-519"):
        return 10.0, f"Target is DA or EA group: {label}"
    if tid.endswith("S-1-5-32-544"):
        return 8.5, f"Target is local Administrators: {label}"
    if "enterprise_ca" in kind.lower() or "enterprise CA" in kind:
        return 8.0, f"Target is Enterprise CA (certificate infrastructure control): {label}"
    if "computer" in kind.lower():
        return 6.0, f"Target is a domain computer: {label}"
    return 5.0, f"Target classification: {kind}"


def _path_length_score(path: dict) -> tuple[float, str]:
    """
    Score based on path length. Shorter paths are higher risk
    (fewer steps = simpler exploitation chain).
    Max hops from ag_paths is 5. Score inversely proportional to hops.
    """
    hops = path.get("hops", 3)
    if hops <= 1:
        score, explanation = 10.0, f"Direct 1-hop path (very simple attack chain)"
    elif hops == 2:
        score, explanation = 8.5, f"2-hop path (simple attack chain)"
    elif hops == 3:
        score, explanation = 7.0, f"3-hop path (moderate complexity)"
    elif hops == 4:
        score, explanation = 5.0, f"4-hop path (moderate-high complexity)"
    else:
        score, explanation = 3.0, f"{hops}-hop path (complex multi-step chain)"
    return score, explanation


def _confidence_score(path: dict) -> tuple[float, str]:
    """Score based on evidence confidence across path steps."""
    steps = path.get("steps", [])
    if not steps:
        return 3.0, "No steps in path — low confidence"

    observed_count = sum(
        1 for st in steps
        if "Observed configuration" in st.get("classification", "")
        or "Observed" in st.get("classification", "")
    )
    potential_count = len(steps) - observed_count

    if observed_count == len(steps):
        return 9.0, f"All {len(steps)} steps have observed configuration evidence"
    elif observed_count > 0:
        ratio = observed_count / len(steps)
        score = 5.0 + ratio * 4.0
        return round(score, 1), f"{observed_count}/{len(steps)} steps observed; {potential_count} potential"
    else:
        return 4.0, "All steps are potential relationships (unverified)"


def _access_requirement_score(path: dict) -> tuple[float, str]:
    """
    Score based on initial access requirement.
    Paths starting from a domain user (any authenticated session) score higher risk
    than those requiring existing admin access.
    """
    start = path.get("start_principal", {})
    start_type = start.get("type", "user")

    if start_type == "user":
        return 8.0, "Path starts from a domain user account (common attacker position)"
    if start_type == "computer":
        return 7.0, "Path starts from a computer account"
    if start_type == "group":
        return 6.0, "Path starts from a group membership"
    return 5.0, f"Path starts from: {start_type}"


def _evidence_completeness_factor(path: dict) -> tuple[float, str]:
    """
    Factor (0.5–1.0) that penalises paths with missing evidence.
    If all edges have evidence records, factor = 1.0.
    Missing or unresolved references reduce the factor.
    """
    steps = path.get("steps", [])
    total_rels = sum(len(st.get("relationships", [])) for st in steps)
    if total_rels == 0:
        return 0.5, "No relationships in path — severe evidence gap"

    # Count relationships with source_record_id
    evidenced = sum(
        1 for st in steps
        for rel in st.get("relationships", [])
        if rel.get("source_record_id")
    )
    ratio = evidenced / total_rels
    if ratio >= 0.9:
        return 1.0, "Strong evidence coverage — all relationships have source records"
    elif ratio >= 0.7:
        factor = 0.85
        return factor, f"Partial evidence coverage ({evidenced}/{total_rels} relationships evidenced)"
    else:
        factor = 0.65
        return factor, f"Weak evidence coverage ({evidenced}/{total_rels} relationships evidenced)"


# -------------------------------------------------------------------------
# Main scoring function
# -------------------------------------------------------------------------

def calculate_risk(path: dict, findings_map: Optional[Dict[str, dict]] = None) -> dict:
    """
    Calculate VEYTRIX attack-path risk score for a path.

    Args:
        path: Path dict from ag_paths.build_candidates()
        findings_map: Optional dict {finding_id: finding} for linking

    Returns:
        Dict with overall score, category, component breakdown, explanation.
    """
    if findings_map is None:
        findings_map = {}

    weights = _load_weights()

    # Component calculations
    sev_score, sev_expl = _severity_score(path, findings_map)
    priv_score, priv_expl = _privilege_score(path)
    tgt_score, tgt_expl = _target_criticality_score(path)
    len_score, len_expl = _path_length_score(path)
    conf_score, conf_expl = _confidence_score(path)
    access_score, access_expl = _access_requirement_score(path)
    comp_factor, comp_expl = _evidence_completeness_factor(path)

    weighted_sum = (
        weights["severity"] * sev_score
        + weights["privilege"] * priv_score
        + weights["target_criticality"] * tgt_score
        + weights["path_length"] * len_score
        + weights["confidence"] * conf_score
        + weights["access_requirement"] * access_score
    )

    raw_score = weighted_sum * comp_factor
    final_score = round(min(max(raw_score, 0.0), 10.0), 2)

    category = _score_to_category(final_score)
    is_provisional = comp_factor < 1.0

    return {
        "cybersight_risk_score": final_score,
        "veytrix_risk_score": final_score,  # deprecated compatibility alias
        "risk_category": category,
        "is_provisional": is_provisional,
        "evidence_completeness_factor": comp_factor,
        "evidence_completeness_explanation": comp_expl,
        "components": {
            "severity": {
                "raw_score": round(sev_score, 2),
                "weight": weights["severity"],
                "weighted": round(weights["severity"] * sev_score, 3),
                "explanation": sev_expl,
            },
            "privilege": {
                "raw_score": round(priv_score, 2),
                "weight": weights["privilege"],
                "weighted": round(weights["privilege"] * priv_score, 3),
                "explanation": priv_expl,
            },
            "target_criticality": {
                "raw_score": round(tgt_score, 2),
                "weight": weights["target_criticality"],
                "weighted": round(weights["target_criticality"] * tgt_score, 3),
                "explanation": tgt_expl,
            },
            "path_length": {
                "raw_score": round(len_score, 2),
                "weight": weights["path_length"],
                "weighted": round(weights["path_length"] * len_score, 3),
                "explanation": len_expl,
            },
            "evidence_confidence": {
                "raw_score": round(conf_score, 2),
                "weight": weights["confidence"],
                "weighted": round(weights["confidence"] * conf_score, 3),
                "explanation": conf_expl,
            },
            "access_requirement": {
                "raw_score": round(access_score, 2),
                "weight": weights["access_requirement"],
                "weighted": round(weights["access_requirement"] * access_score, 3),
                "explanation": access_expl,
            },
        },
        "formula": (
            "CYBERSIGHT_PATH_RISK = ("
            f"{weights['severity']} × severity[{sev_score:.1f}] "
            f"+ {weights['privilege']} × privilege[{priv_score:.1f}] "
            f"+ {weights['target_criticality']} × target_criticality[{tgt_score:.1f}] "
            f"+ {weights['path_length']} × path_length[{len_score:.1f}] "
            f"+ {weights['confidence']} × evidence_confidence[{conf_score:.1f}] "
            f"+ {weights['access_requirement']} × access_requirement[{access_score:.1f}]"
            f") × evidence_completeness[{comp_factor:.2f}] = {final_score}"
        ),
        "separation_notice": (
            "CyberSight risk score is separate from CVSS, EPSS, and KEV. "
            "CVSS, EPSS, and KEV data are not available in the collected dataset. "
            "This score reflects attack path characteristics, not individual vulnerability severity."
        ),
        "validation_status": path.get("validation_status", "not_validated"),
    }


def _score_to_category(score: float) -> str:
    if score >= 8.0:
        return "Critical"
    elif score >= 6.0:
        return "High"
    elif score >= 4.0:
        return "Medium"
    elif score >= 2.0:
        return "Low"
    return "Informational"


def get_risk_distribution(paths: List[dict]) -> dict:
    """Return count of paths per risk category."""
    dist: dict[str, int] = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    for p in paths:
        cat = (p.get("risk", {}) or {}).get("risk_category", "Informational")
        dist[cat] = dist.get(cat, 0) + 1
    return dist
