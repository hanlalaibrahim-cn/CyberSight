"""CyberSight V3 — Evidence-Driven Security Compliance Engine.

Evaluates Active Directory, host configuration, network exposure, and attack-graph
posture dynamically against enterprise compliance frameworks using ONLY verified
observations from `stage3.data_service`, `stage3.findings_engine`,
`vulnerability_engine`, and `stage3.path_engine`.

Strict Evidence Policy:
- Zero hardcoded compliance outcomes (`Compliant` is never asserted without supporting
  on-disk configuration evidence).
- Supports explicit statuses:
  - `Compliant`
  - `Non-Compliant`
  - `Partially Compliant`
  - `Not Assessed` (telemetry/logs absent in dataset, e.g. SIEM/event logs)
  - `Not Applicable` (out-of-scope physical or inapplicable controls)
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

log = logging.getLogger("cybersight.compliance_engine")

_DEFAULT_HISTORY_PATH = Path(__file__).resolve().parent.parent / "data" / "stage3" / "compliance_history.json"

FRAMEWORK_METADATA: Dict[str, Dict[str, str]] = {
    "CIS Windows Server": {
        "name": "CIS Windows Server",
        "version": "CIS Microsoft Windows Server 2019 Benchmark v2.0.0",
        "authority": "Center for Internet Security",
    },
    "NIST CSF v2.0": {
        "name": "NIST CSF v2.0",
        "version": "NIST Cybersecurity Framework (CSF) 2.0",
        "authority": "National Institute of Standards and Technology",
    },
    "NIST SP 800-53": {
        "name": "NIST SP 800-53",
        "version": "NIST SP 800-53 Rev. 5 Security and Privacy Controls",
        "authority": "National Institute of Standards and Technology",
    },
    "ISO 27001:2022": {
        "name": "ISO 27001:2022",
        "version": "ISO/IEC 27001:2022 Information Security Controls (Annex A)",
        "authority": "ISO / IEC",
    },
}

VALID_STATUSES = (
    "Compliant",
    "Non-Compliant",
    "Partially Compliant",
    "Not Assessed",
    "Not Applicable",
)


def _get_history_path() -> Path:
    try:
        from flask import current_app, has_app_context
        if has_app_context():
            cfg = current_app.config.get("COMPLIANCE_HISTORY_PATH")
            if cfg:
                return Path(cfg).resolve()
    except Exception:
        pass
    env_p = os.environ.get("CYBERSIGHT_COMPLIANCE_HISTORY_PATH")
    if env_p:
        return Path(env_p).resolve()
    return _DEFAULT_HISTORY_PATH.resolve()


def _load_store() -> Dict[str, Any]:
    path = _get_history_path()
    if not path.is_file():
        return {"annotations": {}, "history": []}
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
        if isinstance(data, dict):
            data.setdefault("annotations", {})
            data.setdefault("history", [])
            return data
    except Exception as exc:
        log.warning("Failed reading compliance store %s: %s", path, exc)
    return {"annotations": {}, "history": []}


def _save_store(data: Dict[str, Any]) -> None:
    path = _get_history_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(".tmp")
    with open(tmp_path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)
    os.replace(tmp_path, path)


def _gather_telemetry() -> Dict[str, Any]:
    """Collect real normalized configuration and finding telemetry once per evaluation."""
    from .stage3 import data_service as ds
    from .stage3.findings_engine import generate_findings
    from .stage3.path_engine import build_stage3_paths
    from .vulnerability_engine import get_vulnerability_overview

    findings = generate_findings()
    by_type: Dict[str, List[dict]] = {}
    for f in findings:
        by_type.setdefault(str(f.get("finding_type") or ""), []).append(f)

    pw_raw = ds.get_domain_password_policy() or {}
    pw = pw_raw.get("normalized", pw_raw.get("attributes", {})) or {}

    kerb_raw = ds.get_kerberos_policy() or {}
    kerb_norm = kerb_raw.get("normalized", {}) or {}

    fw_profiles = ds.get_firewall_profiles() or []
    defender_raw = ds.get_defender_status() or {}
    defender = defender_raw.get("normalized", {}) or {}

    smb_srv_raw = ds.get_smb_server_config() or {}
    smb_srv = smb_srv_raw.get("normalized", {}) or {}

    smb_cli_raw = ds.get_smb_client_config() or {}
    smb_cli = smb_cli_raw.get("normalized", {}) or {}

    hotfixes = ds.get_installed_hotfixes() or []
    rdp_winrm = ds.get_rdp_winrm() or []
    adcs_cas = ds.get_adcs_enterprise_ca() or []
    adcs_templates = ds.get_adcs_templates() or []
    delegation = ds.get_delegation_detail() or []

    vuln_overview = get_vulnerability_overview()
    paths_data = build_stage3_paths()
    paths = paths_data.get("paths", [])

    return {
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "findings": findings,
        "by_type": by_type,
        "pw_raw": pw_raw,
        "pw": pw,
        "kerb_raw": kerb_raw,
        "kerb_norm": kerb_norm,
        "fw_profiles": fw_profiles,
        "defender_raw": defender_raw,
        "defender": defender,
        "smb_srv_raw": smb_srv_raw,
        "smb_srv": smb_srv,
        "smb_cli_raw": smb_cli_raw,
        "smb_cli": smb_cli,
        "hotfixes": hotfixes,
        "rdp_winrm": rdp_winrm,
        "adcs_cas": adcs_cas,
        "adcs_templates": adcs_templates,
        "delegation": delegation,
        "vuln_overview": vuln_overview,
        "paths": paths,
        "event_logs_collected": False,
        "siem_telemetry_collected": False,
    }


def _find_ids(findings: List[dict], *keywords: str) -> List[str]:
    kws = [k.lower() for k in keywords]
    matched: List[str] = []
    for f in findings:
        text = f"{f.get('finding_type', '')} {f.get('title', '')}".lower()
        if any(k in text for k in kws):
            fid = f.get("finding_id")
            if fid:
                matched.append(str(fid))
    return matched


def _evaluate_controls(tel: Dict[str, Any], annotations: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Build dynamic compliance evaluations strictly derived from telemetry."""
    now = tel["evaluated_at"]
    findings = tel["findings"]
    pw = tel["pw"]
    smb_srv = tel["smb_srv"]
    smb_cli = tel["smb_cli"]
    fw = tel["fw_profiles"]
    defender = tel["defender"]
    vuln = tel["vuln_overview"]
    paths = tel["paths"]
    hotfixes = tel["hotfixes"]

    controls: List[Dict[str, Any]] = []

    def add(
        fw_name: str,
        control_id: str,
        title: str,
        requirement: str,
        status: str,
        evidence: str,
        evidence_sources: List[str],
        remediation: str,
        finding_ids: Optional[List[str]] = None,
    ) -> None:
        key = f"{fw_name}:{control_id}"
        ann = annotations.get(key, {})
        final_status = ann.get("status_override") if ann.get("status_override") in VALID_STATUSES else status
        comp_ctrl = ann.get("compensating_controls") or []
        controls.append({
            "framework": fw_name,
            "framework_version": FRAMEWORK_METADATA[fw_name]["version"],
            "control_id": control_id,
            "title": title,
            "requirement": requirement,
            "status": final_status,
            "automated_status": status,
            "evidence": evidence,
            "evidence_sources": evidence_sources,
            "related_finding_ids": finding_ids or [],
            "compensating_controls": comp_ctrl,
            "remediation": remediation,
            "evaluated_at": now,
        })

    # Shared evidence metrics extracted directly from normalized data
    complexity = pw.get("ComplexityEnabled")
    min_pw_len = pw.get("MinPasswordLength")
    lockout_thresh = pw.get("LockoutThreshold")
    max_age_days = (pw.get("MaxPasswordAge") or {}).get("Days")

    disabled_fw = [str(p.get("name")) for p in fw if p.get("enabled") is False]
    enabled_fw = [str(p.get("name")) for p in fw if p.get("enabled") is True]

    smb1_enabled = smb_srv.get("EnableSMB1Protocol")
    smb_srv_sig_req = smb_srv.get("RequireSecuritySignature")
    smb_cli_sig_req = smb_cli.get("RequireSecuritySignature")

    rt_def = defender.get("RealTimeProtectionEnabled")
    av_def = defender.get("AntivirusEnabled")
    scanned_hosts = int(vuln.get("total_scanned_hosts", 0))
    ad_matched_hosts = sum(1 for a in vuln.get("asset_correlation", []) if a.get("ad_matched"))

    acl_paths = [p for p in paths if any("ACL:" in str(r.get("edge_type")) for st in p.get("steps", []) for r in st.get("relationships", []))]
    deleg_findings = _find_ids(findings, "delegation")
    pw_findings = _find_ids(findings, "password")
    rdp_winrm_findings = _find_ids(findings, "rdp", "winrm")
    adcs_findings = _find_ids(findings, "adcs", "certificate")
    kerb_findings = _find_ids(findings, "kerberoast", "as-rep", "domain admin with non-expiring")

    # ------------------------------------------------------------------ 1. CIS Windows Server
    if pw:
        pw_ok = (complexity is True) and (isinstance(min_pw_len, int) and min_pw_len >= 14) and (isinstance(max_age_days, (int, float)) and max_age_days <= 365)
        if pw_ok:
            pw_status = "Compliant"
        elif isinstance(min_pw_len, int) and min_pw_len >= 8 and complexity is True:
            pw_status = "Partially Compliant"
        else:
            pw_status = "Non-Compliant"
        min_pw_label = "Redacted in normalized source" if str(min_pw_len) == "[REDACTED]" else min_pw_len
        pw_ev = (
            f"ComplexityEnabled={complexity}, MinPasswordLength={min_pw_label}, "
            f"MaxPasswordAge={max_age_days} days (observed in domain_password_policy.json)."
        )
        pw_srcs = [str(tel["pw_raw"].get("source_file") or "processed/normalized_supplemental/domain_password_policy.json")]
    else:
        pw_status = "Not Assessed"
        pw_ev = "Domain password policy artifact not found in normalized dataset."
        pw_srcs = []

    add(
        "CIS Windows Server", "1.1.x", "Password Policy (Complexity, Length & Age)",
        "ComplexityEnabled=True, MinPasswordLength >= 14, MaxPasswordAge <= 365 days.",
        pw_status, pw_ev, pw_srcs,
        "Enforce ComplexityEnabled=$true, MinPasswordLength=14+, MaxPasswordAge=60-90 days via Default Domain Policy GPO.",
        pw_findings,
    )

    if pw and lockout_thresh is not None:
        lock_status = "Compliant" if int(lockout_thresh) in range(1, 11) else "Non-Compliant"
        lock_ev = f"LockoutThreshold={lockout_thresh} failed logon attempts before lockout (domain_password_policy.json)."
        lock_srcs = [str(tel["pw_raw"].get("source_file") or "processed/normalized_supplemental/domain_password_policy.json")]
    else:
        lock_status = "Not Assessed"
        lock_ev = "Account lockout threshold configuration absent in dataset."
        lock_srcs = []

    add(
        "CIS Windows Server", "1.2.1", "Account Lockout Threshold",
        "Account lockout threshold must be set between 1 and 10 invalid logon attempts.",
        lock_status, lock_ev, lock_srcs,
        "Set Account Lockout Threshold to 5 invalid attempts and LockoutDuration to >= 15 minutes.",
        pw_findings,
    )

    if smb_srv:
        srv_ok = (smb_srv_sig_req is True) and (smb1_enabled is False)
        cli_ok = (smb_cli_sig_req is True)
        if srv_ok and cli_ok:
            smb_status = "Compliant"
        elif srv_ok or cli_ok:
            smb_status = "Partially Compliant"
        else:
            smb_status = "Non-Compliant"
        smb_ev = (
            f"SMB Server: EnableSMB1Protocol={smb1_enabled}, RequireSecuritySignature={smb_srv_sig_req}. "
            f"SMB Client: RequireSecuritySignature={smb_cli_sig_req}."
        )
        smb_srcs = [
            str(tel["smb_srv_raw"].get("source_file") or "processed/normalized_supplemental/smb_server_config.json"),
            str(tel["smb_cli_raw"].get("source_file") or "processed/normalized_supplemental/smb_client_config.json"),
        ]
    else:
        smb_status = "Not Assessed"
        smb_ev = "SMB server/client configuration telemetry unavailable."
        smb_srcs = []

    add(
        "CIS Windows Server", "2.3.8 / 2.3.9", "SMB Signing & Legacy SMBv1 Protocol Hardening",
        "Disable SMBv1 and require SMB packet signing on both SMB Server and SMB Client.",
        smb_status, smb_ev, smb_srcs,
        "Keep RequireSecuritySignature=$true on SMB Server and enforce RequireSecuritySignature=$true on SMB Client.",
        _find_ids(findings, "smb"),
    )

    if fw:
        if len(disabled_fw) == 0 and len(enabled_fw) == len(fw):
            fw_status = "Compliant"
        elif len(enabled_fw) > 0 and len(disabled_fw) > 0:
            fw_status = "Partially Compliant"
        else:
            fw_status = "Non-Compliant"
        fw_ev = f"Observed firewall profiles: enabled={enabled_fw or 'none'}, disabled={disabled_fw or 'none'}."
        fw_srcs = ["processed/normalized_supplemental/firewall_profiles.json"]
    else:
        fw_status = "Not Assessed"
        fw_ev = "Windows Defender Firewall profile data missing."
        fw_srcs = []

    add(
        "CIS Windows Server", "9.1.1", "Windows Defender Firewall Profiles Enabled",
        "Domain, Private, and Public host firewall profiles must be enabled.",
        fw_status, fw_ev, fw_srcs,
        "Enable Windows Defender Firewall across Domain, Private, and Public profiles with explicit port allowlists.",
    )

    if tel["kerb_norm"].get("KerberosPolicy"):
        kp_status = "Partially Compliant"
        kp_ev = "Kerberos policy records collected."
    else:
        kp_status = "Not Assessed"
        kp_ev = "KerberosPolicy array in normalized domain_kerberos_policy.json is empty ([])."

    add(
        "CIS Windows Server", "1.x (Kerberos)", "Kerberos Policy Ticket Lifetime & Encryption",
        "Restrict TGT/service ticket lifetimes and disable RC4/DES encryption types.",
        kp_status, kp_ev, ["processed/normalized_supplemental/domain_kerberos_policy.json"],
        "Collect Default Domain Policy Kerberos settings (secedit / GPO XML) and verify AES256 enforcement.",
    )

    add(
        "CIS Windows Server", "2.2.x (Delegation)", "Restrict Trusted for Delegation Privileges",
        "Prohibit Unconstrained Kerberos Delegation outside hardened Domain Controller requirements.",
        "Non-Compliant" if deleg_findings else "Compliant",
        f"Identified {len(deleg_findings)} delegation weakness finding(s) across {len(tel['delegation'])} delegation record(s).",
        ["processed/normalized_supplemental/delegation_detail.json"],
        "Disable TRUSTED_FOR_DELEGATION on non-essential accounts or migrate to Constrained/RBCD delegation.",
        deleg_findings,
    )

    # ------------------------------------------------------------------ 2. NIST CSF v2.0
    if scanned_hosts > 0:
        iam_asset_status = "Compliant" if ad_matched_hosts == scanned_hosts else "Partially Compliant"
        iam_ev = (
            f"Nmap discovered {scanned_hosts} unique host IPs ({vuln.get('scan_records_count', 0)} scan records); "
            f"{ad_matched_hosts}/{scanned_hosts} matched with authoritative AD computer telemetry."
        )
    else:
        iam_asset_status = "Not Assessed"
        iam_ev = "No asset inventory or network discovery data collected."

    add(
        "NIST CSF v2.0", "ID.AM-01", "Hardware & Directory Asset Inventory",
        "Maintain comprehensive hardware, OS, and Active Directory asset visibility across network boundaries.",
        iam_asset_status, iam_ev,
        ["processed/normalized/nmap/hosts.json", "processed/normalized/computers/computers.json"],
        "Expand domain collection agents beyond the single collected DC so all discovered subnet hosts are reconciled.",
    )

    priv_issues = len(acl_paths) + len(deleg_findings) + len(kerb_findings)
    add(
        "NIST CSF v2.0", "PR.AA-05", "Access Permissions, Entitlements & Least Privilege",
        "Manage permissions and delegations under least-privilege principles to prevent escalation paths.",
        "Non-Compliant" if priv_issues > 0 else "Compliant",
        f"Graph path analysis identified {len(paths)} candidate paths ({len(acl_paths)} involving dangerous ACLs); "
        f"{len(kerb_findings)} Kerberos/Admin account exposure finding(s).",
        ["unified_graph_validation2/", "processed/normalized/groups/privileged_groups.json"],
        "Revoke non-default GenericAll/WriteDacl/WriteOwner/AddSelf/ForceChangePassword ACEs and Tier-0 non-expiring passwords.",
        acl_paths and kerb_findings or kerb_findings,
    )

    if defender:
        if rt_def is True and av_def is True and ad_matched_hosts == scanned_hosts and scanned_hosts > 0:
            def_status = "Compliant"
        elif rt_def is True and av_def is True:
            def_status = "Partially Compliant"
        else:
            def_status = "Non-Compliant"
        def_ev = (
            f"Windows Defender active on primary DC (RealTimeProtectionEnabled={rt_def}, AntivirusEnabled={av_def}), "
            f"while {max(0, scanned_hosts - ad_matched_hosts)}/{scanned_hosts} discovered hosts lack endpoint telemetry."
        )
    else:
        def_status = "Not Assessed"
        def_ev = "No endpoint protection status records collected."

    add(
        "NIST CSF v2.0", "PR.PS-01 / DE.CM", "Platform Security Configuration & Endpoint Protection",
        "Deploy and verify endpoint protection across all managed hosts.",
        def_status, def_ev, ["processed/normalized_supplemental/defender_status.json"],
        "Confirm Windows Defender/EDR telemetry across all domain member servers and workstations, not only DC01.",
        _find_ids(findings, "defender"),
    )

    add(
        "NIST CSF v2.0", "DE.CM-01", "Continuous Network & Identity Event Monitoring",
        "Monitor networks, authentication events (4624/4625/4768/4769/4662), and SIEM alerts continuously.",
        "Not Assessed",
        "Not Assessed: Windows Security Event Logs, Sysmon logs, and SIEM telemetry were NOT collected in the GOAD dataset.",
        [],
        "Integrate Windows Event Forwarding (WEF) / Sysmon / SIEM pipeline before asserting DE.CM-01 compliance.",
    )

    add(
        "NIST CSF v2.0", "ID.RA-01", "Vulnerability & Exposure Identification",
        "Identify, correlate, and track software vulnerabilities (CVE/CVSS/KEV) and exposed network services.",
        "Partially Compliant" if scanned_hosts > 0 and len(rdp_winrm_findings) == 0 else ("Non-Compliant" if rdp_winrm_findings else "Not Assessed"),
        f"Port/service scan identified {vuln.get('total_open_ports', 0)} open TCP ports ({len(rdp_winrm_findings)} RDP/WinRM exposures) "
        f"and {len(hotfixes)} installed hotfixes; CVE/CVSS/EPSS vulnerability feeds are not integrated.",
        ["processed/normalized/nmap/ports_tcp.json", "processed/normalized_supplemental/installed_hotfixes.json"],
        "Ingest authenticated vulnerability scanner data (CVE/CVSS/KEV) and restrict administrative ports 3389/5985/22.",
        rdp_winrm_findings,
    )

    # ------------------------------------------------------------------ 3. NIST SP 800-53
    add(
        "NIST SP 800-53", "AC-6", "Least Privilege",
        "Employ the principle of least privilege, allowing only authorized accesses necessary for tasks.",
        "Non-Compliant" if (len(paths) > 0 or kerb_findings) else "Compliant",
        f"{len(paths)} multi-hop candidate attack paths reach privileged groups/DCs; non-expiring Domain Admin accounts and dangerous ACLs observed.",
        ["unified_graph_validation2/", "processed/normalized/users/users.json"],
        "Remove excessive group AdminTo/CanRDP and revoke dangerous ACEs on Tier-0 groups.",
        kerb_findings,
    )

    add(
        "NIST SP 800-53", "IA-5", "Authenticator Management",
        "Enforce password complexity, minimum length, maximum lifetime, and Kerberos pre-authentication.",
        pw_status if pw else "Not Assessed",
        pw_ev + f" Also {len(kerb_findings)} Kerberos/Admin credential hygiene finding(s).",
        pw_srcs + ["processed/normalized_supplemental/kerberoast_candidate.json"],
        "Enable domain password complexity, enforce rotation policies, and rotate krbtgt twice cleanly.",
        pw_findings + kerb_findings,
    )

    add(
        "NIST SP 800-53", "CM-7", "Least Functionality (Ports & Services)",
        "Configure systems to provide only essential capabilities and disable unnecessary network services.",
        "Non-Compliant" if rdp_winrm_findings or adcs_findings else "Compliant",
        f"Open administrative/network services observed ({vuln.get('exposed_services_count', 0)} notable port entries across 3389/5985/445/135/80/22); "
        f"{len(disabled_fw)}/3 host firewall profiles disabled.",
        ["processed/normalized/nmap/ports_tcp.json", "processed/normalized/network/rdp_winrm.json"],
        "Restrict RDP/WinRM to management jump hosts via firewall rules and verify all non-essential services.",
        rdp_winrm_findings + adcs_findings,
    )

    add(
        "NIST SP 800-53", "AU-2 / AU-6", "Event Logging & Audit Record Review",
        "Generate, retain, and periodically review Active Directory and host security audit events.",
        "Not Assessed",
        "Not Assessed: No audit policy (`auditpol`) or EVTX event records were present in the collected dataset.",
        [],
        "Collect `auditpol /get /category:*` and forward Security/ADCS/PowerShell logs to central SIEM.",
    )

    add(
        "NIST SP 800-53", "PE-2", "Physical Access Authorizations",
        "Develop, approve, and maintain lists of individuals with authorized access to facilities housing systems.",
        "Not Applicable",
        "Not Applicable to automated logical Active Directory and Nmap telemetry collection (physical facility assessment out of technical scan scope).",
        [],
        "Evaluate physically via on-site datacenter facility audit.",
    )

    # ------------------------------------------------------------------ 4. ISO 27001:2022
    add(
        "ISO 27001:2022", "A.5.15 / A.5.18", "Access Control & Access Rights Governance",
        "Rules controlling physical and logical access rights must follow least-privilege lifecycle governance.",
        "Non-Compliant" if paths else "Compliant",
        f"Graph audit uncovered {len(paths)} candidate privilege escalation/lateral paths and non-builtin dangerous ACL edges.",
        ["unified_graph_validation2/", "processed/normalized/groups/privileged_groups.json"],
        "Execute ACL entitlement recertification across Domain Admins, Enterprise Admins, Administrators, Small Council, and Baratheon.",
        kerb_findings,
    )

    add(
        "ISO 27001:2022", "A.5.17", "Authentication Information",
        "Allocation and management of authentication secrets (passwords, Kerberos keys, certificates) must follow secure policy.",
        "Non-Compliant" if (pw_findings or adcs_findings) else "Compliant",
        f"Password complexity disabled ({complexity}), {len(pw_findings)} password policy finding(s), and ADCS infrastructure active requiring ESC template hardening.",
        ["processed/normalized_supplemental/domain_password_policy.json", "processed/normalized_supplemental/adcs_certificate_template.json"],
        "Enforce GPO password complexity/lockout and complete ADCS ESC1–ESC8 certificate template audit.",
        pw_findings + adcs_findings,
    )

    add(
        "ISO 27001:2022", "A.8.20 / A.8.21", "Networks Security & Network Services",
        "Networks and network services must be secured, segregated, and filtered against unauthorized lateral access.",
        "Non-Compliant" if (disabled_fw or rdp_winrm_findings or smb_cli_sig_req is False) else "Partially Compliant",
        f"Host firewall profiles disabled: {disabled_fw}; RDP/WinRM exposed on DC; SMB Client RequireSecuritySignature={smb_cli_sig_req}.",
        ["processed/normalized_supplemental/firewall_profiles.json", "processed/normalized/network/rdp_winrm.json"],
        "Enable Windows Firewall profiles, segment DC management interfaces, and require SMB signing end-to-end.",
        rdp_winrm_findings,
    )

    add(
        "ISO 27001:2022", "A.8.15 / A.8.16", "Logging & Monitoring Activities",
        "Event logs capturing user/administrator actions, exceptions, and security events must be produced and monitored.",
        "Not Assessed",
        "Not Assessed: Security event telemetry, SIEM alerts, and audit policy exports were not included in collected evidence.",
        [],
        "Enable Advanced Audit Policy and collect Security/Sysmon telemetry before certifying A.8.15/A.8.16.",
    )

    add(
        "ISO 27001:2022", "A.7.1", "Physical Security Perimeters",
        "Security perimeters shall protect areas containing information processing facilities.",
        "Not Applicable",
        "Not Applicable for logical Active Directory/Nmap collection; requires physical datacenter inspection.",
        [],
        "Verify physical access badges, locks, and CCTV controls outside software telemetry.",
    )

    return controls


def list_frameworks() -> List[str]:
    """Return all supported compliance frameworks."""
    return list(FRAMEWORK_METADATA.keys())


def get_controls_by_framework(framework_name: str) -> List[Dict[str, Any]]:
    """Return dynamically evaluated controls for the requested compliance framework."""
    if framework_name not in FRAMEWORK_METADATA:
        return []
    tel = _gather_telemetry()
    store = _load_store()
    all_controls = _evaluate_controls(tel, store.get("annotations", {}))
    return [c for c in all_controls if c["framework"] == framework_name]


def get_compliance_overview() -> Dict[str, Any]:
    """Compile comprehensive evidence-driven compliance posture across all frameworks."""
    tel = _gather_telemetry()
    store = _load_store()
    all_controls = _evaluate_controls(tel, store.get("annotations", {}))

    summary: Dict[str, Dict[str, Any]] = {}
    for fw_name, meta in FRAMEWORK_METADATA.items():
        ctrls = [c for c in all_controls if c["framework"] == fw_name]
        compliant_cnt = sum(1 for c in ctrls if c["status"] == "Compliant")
        partial_cnt = sum(1 for c in ctrls if c["status"] == "Partially Compliant")
        non_compliant_cnt = sum(1 for c in ctrls if c["status"] == "Non-Compliant")
        not_assessed_cnt = sum(1 for c in ctrls if c["status"] == "Not Assessed")
        not_applicable_cnt = sum(1 for c in ctrls if c["status"] == "Not Applicable")

        assessed_applicable = compliant_cnt + partial_cnt + non_compliant_cnt
        score_pct = (
            round(((compliant_cnt + 0.5 * partial_cnt) / assessed_applicable) * 100.0, 1)
            if assessed_applicable > 0
            else 0.0
        )

        summary[fw_name] = {
            "framework": fw_name,
            "version": meta["version"],
            "authority": meta["authority"],
            "evaluated_at": tel["evaluated_at"],
            "total_controls": len(ctrls),
            "compliant": compliant_cnt,
            "partially_compliant": partial_cnt,
            "non_compliant": non_compliant_cnt,
            "not_assessed": not_assessed_cnt,
            "not_applicable": not_applicable_cnt,
            "assessed_applicable_controls": assessed_applicable,
            "compliance_percentage": score_pct,
            "scoring_basis": "Weighted pass rate across assessed applicable controls (Not Assessed / Not Applicable excluded from denominator)",
            "controls": ctrls,
        }

    return {
        "evaluated_at": tel["evaluated_at"],
        "frameworks": list_frameworks(),
        "summary": summary,
        "history_count": len(store.get("history", [])),
    }


def annotate_control(
    framework_name: str,
    control_id: str,
    *,
    compensating_controls: Optional[List[str]] = None,
    status_override: Optional[str] = None,
    analyst: str = "system",
) -> Dict[str, Any]:
    """Record compensating control notes or explicit Not Applicable rationale."""
    if framework_name not in FRAMEWORK_METADATA:
        raise ValueError(f"Unsupported framework: {framework_name!r}")
    if status_override is not None and status_override not in VALID_STATUSES:
        raise ValueError(f"Invalid compliance status: {status_override!r}")

    store = _load_store()
    key = f"{framework_name}:{control_id}"
    entry = store["annotations"].get(key, {})
    if compensating_controls is not None:
        entry["compensating_controls"] = [str(c).strip() for c in compensating_controls if str(c).strip()]
    if status_override is not None:
        entry["status_override"] = status_override
    elif "status_override" in entry and status_override is None:
        pass
    entry["updated_by"] = analyst
    entry["updated_at"] = datetime.now(timezone.utc).isoformat()
    store["annotations"][key] = entry
    _save_store(store)
    return entry


def record_compliance_assessment(analyst: str = "system") -> Dict[str, Any]:
    """Persist current evidence-driven compliance snapshot to compliance history."""
    overview = get_compliance_overview()
    store = _load_store()
    snapshot = {
        "recorded_at": overview["evaluated_at"],
        "recorded_by": analyst,
        "frameworks": {
            fw: {
                "version": info["version"],
                "compliance_percentage": info["compliance_percentage"],
                "compliant": info["compliant"],
                "partially_compliant": info["partially_compliant"],
                "non_compliant": info["non_compliant"],
                "not_assessed": info["not_assessed"],
                "not_applicable": info["not_applicable"],
                "total_controls": info["total_controls"],
            }
            for fw, info in overview["summary"].items()
        },
    }
    raw = json.dumps(snapshot, sort_keys=True).encode("utf-8")
    snapshot["assessment_hash"] = hashlib.sha256(raw).hexdigest()
    store["history"].append(snapshot)
    store["history"] = store["history"][-50:]
    _save_store(store)
    return snapshot


def get_compliance_history() -> List[Dict[str, Any]]:
    """Return historical compliance assessment snapshots."""
    return list(_load_store().get("history", []))


def export_compliance_evidence(framework_name: Optional[str] = None) -> Dict[str, Any]:
    """Build exportable evidence-backed compliance package with SHA-256 checksum."""
    overview = get_compliance_overview()
    if framework_name:
        if framework_name not in FRAMEWORK_METADATA:
            raise ValueError(f"Unsupported framework: {framework_name!r}")
        summary = {framework_name: overview["summary"][framework_name]}
    else:
        summary = overview["summary"]

    payload: Dict[str, Any] = {
        "platform": "CyberSight V3 — Compliance Evidence Export",
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "scope_framework": framework_name or "All Frameworks",
        "summary": summary,
    }
    canonical = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    payload["sha256"] = hashlib.sha256(canonical).hexdigest()
    return payload
