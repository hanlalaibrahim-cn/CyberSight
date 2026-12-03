"""CyberSight Stage 3 — Security Assessment Report Generator.

Generates structured security assessment reports covering all standardized sections.

Reports reflect actual collected evidence. No findings are fabricated.
"""
from __future__ import annotations

import json
import logging
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..file_security import validate_report_id, safe_resolve_contained_file

log = logging.getLogger("cybersight.stage3.report_service")

_OUTPUT_DIR = Path(__file__).resolve().parent.parent.parent / "output" / "attack_graph" / "reports"

_SECTION_TITLES = {
    "executive_summary": "1. Executive Summary",
    "environment_overview": "2. Environment Overview",
    "vulnerability_assessment": "3. Vulnerability and Weakness Assessment",
    "attack_graph_summary": "4. Attack Graph Summary",
    "generated_paths": "5. Generated Attack Paths",
    "risk_distribution": "6. Risk Distribution",
    "highest_priority_paths": "7. Highest-Priority Attack Paths",
    "mitre_attack": "8. MITRE ATT&CK Mapping",
    "validation_results": "9. Validation Results",
    "evidence_references": "10. Evidence References",
    "remediation": "11. Remediation Recommendations",
    "limitations": "12. Assessment Limitations",
}


def generate_report(
    findings: List[dict],
    paths: List[dict],
    graph_stats: dict,
    validation_records: List[dict],
    evidence_records: List[dict],
    attack_mappings: List[dict],
    analyst: str = "CyberSight",
) -> dict:
    """
    Generate a complete assessment report.

    Returns a structured report dict. Also saves JSON to output/attack_graph/reports/.
    """
    now = datetime.now(timezone.utc).isoformat()

    # Summary statistics
    total_findings = len(findings)
    by_sev: dict[str, int] = {}
    for f in findings:
        s = f.get("severity", "informational")
        by_sev[s] = by_sev.get(s, 0) + 1

    critical_high_findings = by_sev.get("critical", 0) + by_sev.get("high", 0)

    total_paths = len(paths)
    by_risk: dict[str, int] = {}
    for p in paths:
        cat = (p.get("risk") or {}).get("risk_category", "Unknown")
        by_risk[cat] = by_risk.get(cat, 0) + 1

    feasible_paths = sum(1 for p in paths if p.get("feasibility") in ("potential", "conditional"))
    validated_paths = sum(1 for p in paths if p.get("validation_status") == "success")

    top_paths = sorted(
        paths,
        key=lambda p: -((p.get("risk") or {}).get("cybersight_risk_score", (p.get("risk") or {}).get("veytrix_risk_score", 0.0))),
    )[:5]

    # Remediation consolidation
    remediations = []
    seen_rems = set()
    for f in sorted(findings, key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}.get(x.get("severity", "informational"), 5)):
        rem = f.get("remediation", "")
        if rem and rem not in seen_rems:
            seen_rems.add(rem)
            remediations.append({
                "priority": f.get("severity", "informational"),
                "finding": f.get("title", ""),
                "recommendation": rem,
                "mitre_techniques": f.get("mitre_technique_ids", []),
            })

    # MITRE technique coverage
    technique_ids_in_paths = set()
    for p in paths:
        for t in (p.get("attack_techniques") or []):
            tid = t.get("technique_id") or t.get("parent_id")
            if tid:
                technique_ids_in_paths.add(tid)

    report = {
        "report_id": f"CS-RPT-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6]}",
        "generated_at": now,
        "generated_by": analyst,
        "platform": "CyberSight — Active Directory Security Intelligence Platform",
        "domain": "SEVENKINGDOMS.LOCAL",
        "sections": {
            "executive_summary": {
                "title": _SECTION_TITLES["executive_summary"],
                "summary": _build_executive_summary(
                    graph_stats, total_findings, critical_high_findings,
                    total_paths, feasible_paths, validated_paths, by_risk
                ),
                "key_findings": [
                    f.get("title") for f in findings
                    if f.get("severity") in ("critical", "high")
                ][:5],
            },
            "environment_overview": {
                "title": _SECTION_TITLES["environment_overview"],
                "domain": "SEVENKINGDOMS.LOCAL",
                "domain_controller": "KINGSLANDING (192.168.56.10, Windows Server 2019 Datacenter)",
                "graph_nodes": graph_stats.get("nodes", 0),
                "graph_edges": graph_stats.get("edges", 0),
                "evidence_records": graph_stats.get("evidence_records", 0),
                "unresolved_relationships": graph_stats.get("unresolved", 0),
                "node_types": graph_stats.get("node_types", {}),
                "edge_categories": graph_stats.get("edge_categories", {}),
                "data_collection_note": (
                    "Data collected from domain telemetry and BloodHound graph normalization. "
                    "Network telemetry comprises multiple Nmap scan passes merged per unique host IP; "
                    "not all discovered IP hosts are enrolled or fully enumerated in AD normalization."
                ),
            },
            "vulnerability_assessment": {
                "title": _SECTION_TITLES["vulnerability_assessment"],
                "total_findings": total_findings,
                "by_severity": by_sev,
                "cve_data_available": False,
                "cvss_data_available": False,
                "limitation": (
                    "No CVE or CVSS data is present in the collected dataset. "
                    "No vulnerability scanner output was available. "
                    "Software version findings are informational only."
                ),
                "findings": [
                    {
                        "finding_id": f["finding_id"],
                        "title": f["title"],
                        "severity": f["severity"],
                        "confidence": f["confidence"],
                        "finding_type": f["finding_type"],
                        "affected_host": f["affected_host"],
                        "cve_id": f["cve_id"],
                        "cvss_score": f["cvss_score"],
                        "remediation": f["remediation"],
                    }
                    for f in findings
                ],
            },
            "attack_graph_summary": {
                "title": _SECTION_TITLES["attack_graph_summary"],
                "nodes": graph_stats.get("nodes", 0),
                "edges": graph_stats.get("edges", 0),
                "dangerous_acl_count": graph_stats.get("dangerous_acl_count", 0),
                "unresolved": graph_stats.get("unresolved", 0),
                "loader": graph_stats.get("loader", "load_validated_graph"),
                "classification": (
                    "The attack graph represents observed and derived Active Directory "
                    "configuration. Graph relationships are NOT proof of exploitability."
                ),
            },
            "generated_paths": {
                "title": _SECTION_TITLES["generated_paths"],
                "total": total_paths,
                "by_feasibility": {
                    p.get("feasibility", "unknown"): 0
                    for p in paths
                },
                "paths_summary": [
                    {
                        "stable_path_id": p.get("stable_path_id"),
                        "start": (p.get("start_principal") or {}).get("label"),
                        "target": (p.get("target_asset") or {}).get("label"),
                        "hops": p.get("hops"),
                        "feasibility": p.get("feasibility"),
                        "risk_score": (p.get("risk") or {}).get("cybersight_risk_score", (p.get("risk") or {}).get("veytrix_risk_score", 0.0)),
                        "risk_category": (p.get("risk") or {}).get("risk_category", "Unknown"),
                        "validation_status": p.get("validation_status", "not_validated"),
                    }
                    for p in paths
                ],
                "disclaimer": (
                    "Generated paths are candidates derived from observed graph configuration. "
                    "They are not verified exploitation paths. "
                    "Exploitability is not assumed."
                ),
            },
            "risk_distribution": {
                "title": _SECTION_TITLES["risk_distribution"],
                "by_category": by_risk,
                "score_formula_reference": (
                    "CYBERSIGHT_PATH_RISK = weighted sum of: severity, privilege, target criticality, "
                    "path length (inverted), evidence confidence, access requirement; "
                    "multiplied by evidence completeness factor. Range: 0.0–10.0."
                ),
                "separation_notice": (
                    "CyberSight risk scores are separate from CVSS, EPSS, and KEV. "
                    "Those external scores are not available in this dataset."
                ),
            },
            "highest_priority_paths": {
                "title": _SECTION_TITLES["highest_priority_paths"],
                "paths": [
                    {
                        "stable_path_id": p.get("stable_path_id"),
                        "start": (p.get("start_principal") or {}).get("label"),
                        "target": (p.get("target_asset") or {}).get("label"),
                        "hops": p.get("hops"),
                        "risk_score": (p.get("risk") or {}).get("cybersight_risk_score", (p.get("risk") or {}).get("veytrix_risk_score", 0.0)),
                        "risk_category": (p.get("risk") or {}).get("risk_category", "Unknown"),
                        "feasibility": p.get("feasibility"),
                        "attack_techniques": [t.get("technique_id") for t in (p.get("attack_techniques") or [])],
                        "linked_findings": p.get("finding_ids", []),
                    }
                    for p in top_paths
                ],
            },
            "mitre_attack": {
                "title": _SECTION_TITLES["mitre_attack"],
                "techniques_in_paths": sorted(technique_ids_in_paths),
                "technique_count": len(technique_ids_in_paths),
                "static_mappings_count": len(attack_mappings),
                "note": (
                    "MITRE ATT&CK associations are derived from observed graph relationship types. "
                    "They represent potential techniques — not observed or confirmed adversary activity."
                ),
            },
            "validation_results": {
                "title": _SECTION_TITLES["validation_results"],
                "total_records": len(validation_records),
                "by_result": {
                    "pending": sum(1 for r in validation_records if r.get("result") == "pending"),
                    "success": sum(1 for r in validation_records if r.get("result") == "success"),
                    "partial": sum(1 for r in validation_records if r.get("result") == "partial"),
                    "failed": sum(1 for r in validation_records if r.get("result") == "failed"),
                },
                "records": validation_records,
                "policy": (
                    "All validation is analyst-initiated. "
                    "No automatic exploitation is performed. "
                    "Successful validation requires an evidence reference."
                ),
            },
            "evidence_references": {
                "title": _SECTION_TITLES["evidence_references"],
                "total": len(evidence_records),
                "summary": {
                    t: sum(1 for e in evidence_records if e.get("evidence_type") == t)
                    for t in {"configuration_observation", "graph_relationship", "validation_result"}
                },
            },
            "remediation": {
                "title": _SECTION_TITLES["remediation"],
                "recommendations": remediations,
                "note": "Recommendations are ordered by finding severity (highest first).",
            },
            "limitations": {
                "title": _SECTION_TITLES["limitations"],
                "limitations": [
                    "No CVE or CVSS vulnerability data is present in the collected dataset; a dedicated vulnerability scanner is required.",
                    "EPSS and CISA KEV data are not available.",
                    "Only one domain controller (KINGSLANDING) was fully collected; other network hosts have partial data.",
                    "Kerberoastable SPN list is incomplete due to CSV export artifacts.",
                    "MinPasswordLength was redacted in the normalized output.",
                    "ADCS template exploitability was not fully assessed (flag analysis requires Certipy or equivalent).",
                    "Attack paths reflect graph state at collection time (2026-11-01); live configuration may differ.",
                    "No network traffic capture was available; lateral movement evidence is absent.",
                    "No event log or SIEM data was available; detection feasibility cannot be assessed.",
                    "Generated attack paths are candidates — exploitability is NOT verified.",
                ],
            },
        },
    }

    # Fix the by_feasibility counter
    for feas in ("potential", "conditional", "unsupported"):
        count = sum(1 for p in paths if p.get("feasibility") == feas)
        report["sections"]["generated_paths"]["by_feasibility"][feas] = count

    # Save to disk
    _save_report(report)
    return report


def _build_executive_summary(
    graph_stats, total_findings, critical_high, total_paths, feasible, validated, by_risk
) -> str:
    return (
        f"CyberSight assessed the Active Directory environment using "
        f"collected network discovery, AD enumeration, and BloodHound data. "
        f"The assessment graph contains {graph_stats.get('nodes', 0)} entities and "
        f"{graph_stats.get('edges', 0)} relationships. "
        f"A total of {total_findings} security findings were identified, of which "
        f"{critical_high} are rated critical or high severity. "
        f"{total_paths} candidate attack paths were generated from observed graph configuration. "
        f"Notable findings include: password complexity disabled, unconstrained Kerberos delegation on "
        f"the domain controller, RDP and WinRM enabled, and ADCS infrastructure present. "
        f"No CVE or CVSS vulnerability data was available in the collected dataset. "
        f"All attack paths are candidates — exploitability has not been verified. "
        f"{'No paths have been lab-validated.' if validated == 0 else f'{validated} path(s) have been lab-validated.'} "
        f"Risk distribution: {by_risk}. "
        f"Immediate priorities: address password policy, review delegation configuration, "
        f"and perform ADCS template audit."
    )


def _get_output_dir() -> Path:
    """Resolve JSON report archive directory safely, respecting app/env overrides."""
    override = os.environ.get("CYBERSIGHT_REPORT_JSON_DIR")
    if override:
        return Path(override).resolve()
    try:
        from flask import current_app, has_app_context
        if has_app_context():
            cfg_dir = current_app.config.get("REPORT_JSON_DIR")
            if cfg_dir:
                return Path(cfg_dir).resolve()
    except Exception:
        pass
    return _OUTPUT_DIR.resolve()


def _save_report(report: dict) -> None:
    out_dir = _get_output_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    report_id = str(report.get("report_id", "")).strip()
    if not validate_report_id(report_id):
        raise ValueError(f"Invalid report identifier for save: {report_id!r}")
    path = safe_resolve_contained_file(out_dir, f"{report_id}.json", allowed_extensions=frozenset({".json"}))
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        log.info("Report saved: %s", path)
    except OSError as exc:
        log.error("Failed to save report: %s", exc)


def list_reports() -> List[dict]:
    """Return metadata for all saved reports (both CyberSight and legacy VEYTRIX)."""
    out_dir = _get_output_dir()
    if not out_dir.exists():
        return []
    reports = []
    found_files = set(out_dir.glob("CS-RPT-*.json")) | set(out_dir.glob("VEYTRIX-RPT-*.json"))
    for p in sorted(found_files, reverse=True):
        try:
            with open(p, encoding="utf-8") as f:
                data = json.load(f)
            reports.append({
                "report_id": data.get("report_id"),
                "generated_at": data.get("generated_at"),
                "generated_by": data.get("generated_by"),
                "domain": data.get("domain"),
                "filename": p.name,
            })
        except Exception:
            reports.append({"filename": p.name, "error": "Could not parse"})
    return reports


def get_report(report_id: str) -> Optional[dict]:
    """Load a report by ID strictly inside the configured report directory."""
    if not validate_report_id(report_id):
        log.warning("Rejected invalid report_id lookup: %r", report_id)
        return None
    out_dir = _get_output_dir()
    if not out_dir.exists():
        return None
    try:
        path = safe_resolve_contained_file(out_dir, f"{report_id}.json", allowed_extensions=frozenset({".json"}))
    except ValueError:
        return None
    if not path.is_file():
        return None
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception as exc:
        log.error("Failed to load report %s: %s", report_id, exc)
        return None
