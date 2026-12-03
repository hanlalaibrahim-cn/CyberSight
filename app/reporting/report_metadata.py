"""CyberSight V3 — PDF Reporting Metadata & Profile Registry."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Dict, List

REPORT_PROFILES: Dict[str, Dict[str, str]] = {
    "comprehensive_technical": {
        "id": "comprehensive_technical",
        "title": "Comprehensive Technical Security Assessment Report",
        "subtitle": "Full 18-Section Active Directory, Graph, Attack-Path, Exposure, Compliance & Remediation Audit",
        "audience": "Security Architecture, Blue Team & Engineering Leadership",
        "classification": "CONFIDENTIAL — SECURITY ASSESSMENT",
    },
    "executive_summary": {
        "id": "executive_summary",
        "title": "Executive Security Assessment & Risk Posture Brief",
        "subtitle": "Board & CISO-Level Risk Summary, Crown-Jewel Exposure, Compliance & Strategic Priorities",
        "audience": "CISO, Executive Leadership & Risk Committee",
        "classification": "CONFIDENTIAL — EXECUTIVE BRIEF",
    },
    "attack_graph_paths": {
        "id": "attack_graph_paths",
        "title": "Active Directory Attack Graph & Candidate Path Analysis",
        "subtitle": "Complete Topology Breakdown, Multi-Hop Escalation Chains, Visualization Diagrams & Remediation ROI",
        "audience": "Red/Blue Teams, AD Tier-0 Administrators",
        "classification": "CONFIDENTIAL — TECHNICAL ATTACK SURFACE",
    },
    "vulnerability_exposure": {
        "id": "vulnerability_exposure",
        "title": "Vulnerability, Weakness & Network Surface Correlation Report",
        "subtitle": "Normalized Nmap Host/Port Telemetry & Evidence-Derived Weakness Findings",
        "audience": "Vulnerability Management & Infrastructure Ops",
        "classification": "CONFIDENTIAL — EXPOSURE INTELLIGENCE",
    },
    "compliance_posture": {
        "id": "compliance_posture",
        "title": "Evidence-Driven Security Compliance Assessment Report",
        "subtitle": "CIS Windows Server v2.0, NIST CSF v2.0, NIST SP 800-53 Rev.5 & ISO/IEC 27001:2022 Evaluation",
        "audience": "GRC, Internal Audit & Compliance Teams",
        "classification": "CONFIDENTIAL — COMPLIANCE AUDIT",
    },
    "remediation_roadmap": {
        "id": "remediation_roadmap",
        "title": "Prioritized Remediation & Isolated What-If Simulation Report",
        "subtitle": "Non-Destructive Graph Hardening Simulations & ROI-Ranked Implementation Roadmap",
        "audience": "Identity Engineering & AD Operations",
        "classification": "CONFIDENTIAL — REMEDIATION PLAN",
    },
    "historical_drift": {
        "id": "historical_drift",
        "title": "Historical Snapshot Drift & Posture Evolution Report",
        "subtitle": "Point-in-Time Inventory, Privilege, Path & Risk Trend Verification",
        "audience": "Security Operations & Change Governance",
        "classification": "CONFIDENTIAL — DRIFT ANALYSIS",
    },
    "detection_engineering": {
        "id": "detection_engineering",
        "title": "Detection Engineering & SOC Telemetry Validation Report",
        "subtitle": "PyYAML-Validated Sigma Rules, SIEM Queries & Fixture Precision Evaluation",
        "audience": "SOC Detection Engineering & Threat Hunting",
        "classification": "CONFIDENTIAL — DETECTION ENGINEERING",
    },
    "audit_evidence": {
        "id": "audit_evidence",
        "title": "Evidence Chain Provenance & Verification Audit Report",
        "subtitle": "SHA-256 Artifact Integrity Manifests, Case Investigation Lifecycles & Validation Records",
        "audience": "External Auditors & Forensic Leads",
        "classification": "CONFIDENTIAL — EVIDENCE PROVENANCE",
    },
}


def list_report_profiles() -> List[Dict[str, str]]:
    return [dict(v) for v in REPORT_PROFILES.values()]


def build_report_metadata(
    profile_id: str,
    analyst: str,
    domain: str = "SEVENKINGDOMS.LOCAL",
    custom_title: str = "",
) -> Dict[str, str]:
    profile = REPORT_PROFILES.get(profile_id, REPORT_PROFILES["comprehensive_technical"])
    now = datetime.now(timezone.utc)
    report_id = f"CS-RPT-{now.strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6]}"
    return {
        "report_id": report_id,
        "profile_id": profile["id"],
        "title": custom_title.strip() or profile["title"],
        "subtitle": profile["subtitle"],
        "audience": profile["audience"],
        "classification": profile["classification"],
        "generated_at": now.isoformat(),
        "generated_by": analyst or "system",
        "domain": domain,
        "platform": "CyberSight — Active Directory Security Intelligence Platform (V3)",
        "engine_version": "CyberSight V3.0 Enterprise Reporting Engine (ReportLab)",
    }
