"""VEYTRIX Stage 3 — Module 5: Attack Path Prioritization Engine.

Ranks attack paths by VEYTRIX risk score and supporting evidence.
Provides filtering by: risk category, target, starting node,
technique ID, validation status, feasibility, confidence.

Explains why each path is ranked above another.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

log = logging.getLogger("cybersight.stage3.priority_engine")


def _risk_score(p: dict) -> float:
    return (p.get("risk") or {}).get("cybersight_risk_score", (p.get("risk") or {}).get("veytrix_risk_score", 0.0))


def _privilege_weight(p: dict) -> float:
    """Tie-break by privilege impact of target."""
    kind = (p.get("target_asset") or {}).get("kind", "")
    tid = ((p.get("target_asset") or {}).get("id") or "").upper()
    if tid.endswith("-519") or "enterprise" in kind.lower():
        return 1.0
    if tid.endswith("-512") or "domain admin" in kind.lower():
        return 0.95
    if tid.endswith("S-1-5-32-544"):
        return 0.9
    if "domain" in kind.lower():
        return 0.92
    if "enterprise_ca" in kind.lower():
        return 0.8
    if "computer" in kind.lower():
        return 0.6
    return 0.5


def _confidence_weight(p: dict) -> float:
    """Tie-break by evidence confidence."""
    steps = p.get("steps", [])
    if not steps:
        return 0.0
    observed = sum(
        1 for st in steps
        if "Observed" in st.get("classification", "")
    )
    return observed / len(steps)


def prioritize(
    paths: List[dict],
    *,
    risk_category: Optional[str] = None,
    target_id: Optional[str] = None,
    start_id: Optional[str] = None,
    technique_id: Optional[str] = None,
    validation_status: Optional[str] = None,
    feasibility: Optional[str] = None,
    min_score: Optional[float] = None,
    max_hops: Optional[int] = None,
    limit: int = 200,
    offset: int = 0,
) -> dict:
    """
    Filter and rank paths.

    Returns dict with:
      - ranked: List of paths in priority order
      - total: Total count before pagination
      - filters_applied: List of active filters
      - ranking_explanation: How ranking works
    """
    filtered = list(paths)
    filters_applied = []

    if risk_category:
        filtered = [p for p in filtered
                    if (p.get("risk") or {}).get("risk_category", "").lower() == risk_category.lower()]
        filters_applied.append(f"risk_category={risk_category}")

    if target_id:
        filtered = [p for p in filtered
                    if (p.get("target_asset") or {}).get("id", "") == target_id
                    or (p.get("target_asset") or {}).get("label", "").lower() == target_id.lower()]
        filters_applied.append(f"target={target_id}")

    if start_id:
        filtered = [p for p in filtered
                    if (p.get("start_principal") or {}).get("id", "") == start_id
                    or (p.get("start_principal") or {}).get("label", "").lower() == start_id.lower()]
        filters_applied.append(f"start={start_id}")

    if technique_id:
        filtered = [p for p in filtered
                    if any(
                        t.get("technique_id") == technique_id or
                        t.get("parent_id") == technique_id
                        for t in (p.get("attack_techniques") or [])
                    )]
        filters_applied.append(f"technique={technique_id}")

    if validation_status:
        filtered = [p for p in filtered
                    if p.get("validation_status", "not_validated") == validation_status]
        filters_applied.append(f"validation_status={validation_status}")

    if feasibility:
        filtered = [p for p in filtered
                    if p.get("feasibility", "") == feasibility]
        filters_applied.append(f"feasibility={feasibility}")

    if min_score is not None:
        filtered = [p for p in filtered
                    if _risk_score(p) >= min_score]
        filters_applied.append(f"min_score={min_score}")

    if max_hops is not None:
        filtered = [p for p in filtered
                    if p.get("hops", 999) <= max_hops]
        filters_applied.append(f"max_hops={max_hops}")

    # Sort: primary = risk score descending, secondary = privilege weight, tertiary = confidence
    ranked = sorted(
        filtered,
        key=lambda p: (
            -_risk_score(p),
            -_privilege_weight(p),
            -_confidence_weight(p),
            p.get("hops", 999),
        )
    )

    total = len(ranked)
    page = ranked[offset:offset + limit]

    # Add rank position and explanation
    for i, p in enumerate(page):
        rank = offset + i + 1
        p["rank"] = rank
        p["rank_explanation"] = _explain_rank(p, rank, total)

    return {
        "ranked": page,
        "total": total,
        "offset": offset,
        "limit": limit,
        "filters_applied": filters_applied,
        "ranking_explanation": (
            "Paths are ranked by CyberSight risk score (descending). "
            "Ties are broken by: target privilege impact, then evidence confidence, "
            "then path length (shorter = higher priority). "
            "CyberSight risk score is separate from CVSS, EPSS and KEV — "
            "those external scores are not available in this dataset."
        ),
    }


def _explain_rank(path: dict, rank: int, total: int) -> str:
    score = _risk_score(path)
    cat = (path.get("risk") or {}).get("risk_category", "Unknown")
    target = (path.get("target_asset") or {}).get("label", "unknown target")
    start = (path.get("start_principal") or {}).get("label", "unknown start")
    hops = path.get("hops", 0)
    feasibility = path.get("feasibility", "unknown")
    return (
        f"Ranked #{rank} of {total}. "
        f"CyberSight risk score: {score:.2f} ({cat}). "
        f"Path: {start} → {target} ({hops} hop{'s' if hops != 1 else ''}). "
        f"Feasibility: {feasibility}. "
        "Higher scores reflect shorter paths to higher-value targets with stronger evidence."
    )


def get_top_paths(paths: List[dict], n: int = 10) -> List[dict]:
    """Return top N paths by risk score."""
    result = prioritize(paths, limit=n)
    return result.get("ranked", [])


def get_prioritization_summary(paths: List[dict]) -> dict:
    """Return prioritization statistics."""
    if not paths:
        return {"total": 0, "by_category": {}, "by_feasibility": {}, "by_validation": {}}

    by_cat: dict[str, int] = {}
    by_feas: dict[str, int] = {}
    by_val: dict[str, int] = {}

    for p in paths:
        cat = (p.get("risk") or {}).get("risk_category", "Unknown")
        feas = p.get("feasibility", "unknown")
        val = p.get("validation_status", "not_validated")
        by_cat[cat] = by_cat.get(cat, 0) + 1
        by_feas[feas] = by_feas.get(feas, 0) + 1
        by_val[val] = by_val.get(val, 0) + 1

    scores = [_risk_score(p) for p in paths]
    return {
        "total": len(paths),
        "highest_score": round(max(scores), 2) if scores else 0.0,
        "average_score": round(sum(scores) / len(scores), 2) if scores else 0.0,
        "by_category": by_cat,
        "by_feasibility": by_feas,
        "by_validation": by_val,
    }
