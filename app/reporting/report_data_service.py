"""CyberSight V3 — PDF Report Data Assembly Service.

Gathers verified, non-fabricated intelligence across all CyberSight V3 engines so
every chart, table, and diagram inside generated PDF reports matches live platform data.
"""
from __future__ import annotations

import logging
from typing import Any, Dict

log = logging.getLogger("cybersight.reporting.data_service")


def collect_report_dataset() -> Dict[str, Any]:
    """Assemble full structured dataset from authoritative CyberSight V3 services."""
    from ..graph_service import get_graph, get_graph_stats
    from ..inventory_service import get_ad_inventory
    from ..vulnerability_engine import get_vulnerability_overview
    from ..attack_service import get_matrix_data
    from ..mapping_engine import get_all_mappings
    from ..stage3.findings_engine import generate_findings, get_findings_summary
    from ..stage3.path_engine import build_stage3_paths
    from ..stage3.priority_engine import prioritize
    from ..stage3.risk_engine import get_risk_distribution
    from ..stage3.validation_store import get_validation_records, get_validation_summary
    from ..stage3.evidence_service import (
        build_evidence_records,
        get_evidence_summary,
        verify_evidence_integrity,
    )
    from ..remediation_engine import get_ranked_remediations, simulate_remediations
    from ..compliance_engine import get_compliance_overview
    from ..detection_engine import get_detection_summary, list_detections, run_detection_test_suite
    from ..historical_engine import list_snapshots, get_timeline
    from ..investigation_engine import list_investigations
    from ..stage3 import data_service as ds

    graph = get_graph()
    graph_stats = get_graph_stats()
    inventory = get_ad_inventory()
    vuln = get_vulnerability_overview()
    findings = generate_findings()
    findings_summary = get_findings_summary()
    paths_bundle = build_stage3_paths()
    paths = paths_bundle.get("paths", [])
    prioritized = prioritize(paths, limit=50)
    risk_dist = get_risk_distribution(paths)
    validations = get_validation_records()
    val_summary = get_validation_summary()
    evidence = build_evidence_records(findings, paths, validations)
    evidence_summary = get_evidence_summary(evidence)
    evidence_integrity = verify_evidence_integrity(evidence)
    remediations_ranked = get_ranked_remediations()
    sim_all_graph = simulate_remediations(["REM-001", "REM-006", "REM-007"])
    compliance = get_compliance_overview()
    det_summary = get_detection_summary()
    det_rules = list_detections()
    det_suite = run_detection_test_suite()
    snapshots = list_snapshots()
    timeline = get_timeline()
    investigations = list_investigations()
    matrix = get_matrix_data()
    attack_mappings = get_all_mappings()
    quality_notes = ds.get_data_quality_notes()

    return {
        "domain": inventory.get("summary", {}).get("domain", "SEVENKINGDOMS.LOCAL"),
        "graph": graph,
        "graph_stats": graph_stats,
        "inventory": inventory,
        "vulnerability": vuln,
        "findings": findings,
        "findings_summary": findings_summary,
        "paths_bundle": paths_bundle,
        "paths": paths,
        "prioritized_paths": prioritized.get("ranked", []),
        "risk_distribution": risk_dist,
        "validations": validations,
        "validation_summary": val_summary,
        "evidence": evidence,
        "evidence_summary": evidence_summary,
        "evidence_integrity": evidence_integrity,
        "remediations_ranked": remediations_ranked,
        "remediation_combined_sim": sim_all_graph,
        "compliance": compliance,
        "detection_summary": det_summary,
        "detection_rules": det_rules,
        "detection_suite": det_suite,
        "snapshots": snapshots,
        "timeline": timeline,
        "investigations": investigations,
        "attack_matrix": matrix,
        "attack_mappings": attack_mappings,
        "data_quality_notes": quality_notes,
    }
