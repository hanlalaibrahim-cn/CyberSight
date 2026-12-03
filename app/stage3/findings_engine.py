"""VEYTRIX Stage 3 — Module 1: Vulnerability and Weakness Assessment Engine.

Analyses normalized dataset evidence to identify security weaknesses.

IMPORTANT POLICY:
  - No CVE identifiers are fabricated. CVE data is not present in the dataset.
  - No CVSS scores are fabricated. CVSS data is not present.
  - No EPSS/KEV data is used (not available).
  - Findings are classified as: confirmed | potential | unverified | informational.
  - Configuration weaknesses are kept separate from software vulnerability placeholders.
  - Exploitability is NEVER assumed from configuration evidence alone.

Each Finding records:
  - finding_id          Deterministic SHA-1 hash
  - finding_type        Category of weakness
  - title
  - description
  - severity            critical | high | medium | low | informational
  - confidence          confirmed | potential | unverified | informational
  - affected_host
  - affected_asset_node_id   Graph node ID if resolvable
  - evidence_source     List of source file references
  - required_access
  - exploitation_prerequisites
  - potential_impact
  - potential_privilege_gained
  - cve_id              Always null (not available)
  - cvss_score          Always null (not available)
  - cvss_version        Always null (not available)
  - remediation
  - related_graph_node_id
  - related_attack_path_ids   Populated after path generation
  - mitre_technique_ids       Populated after ATT&CK association
"""
from __future__ import annotations

import hashlib
import logging
import threading
from typing import Any, Dict, List, Optional

from . import data_service as ds


def _primary_domain_name() -> str:
    """Resolve authoritative domain FQDN from normalized data without hardcoded fallback."""
    try:
        info = ds.get_domain_info() or {}
        norm = info.get("normalized", info.get("attributes", {})) or {}
        name = norm.get("dns_root") or norm.get("name") or info.get("entity_id")
        if name:
            return str(name)
    except Exception:
        pass
    return "Unknown"


def _primary_dc_fqdn() -> str:
    """Resolve primary Domain Controller FQDN from normalized data without hardcoded fallback."""
    try:
        dcs = ds.get_domain_controllers() or []
        for dc in dcs:
            dns_name = dc.get("dns_hostname") or (dc.get("normalized") or {}).get("dns_hostname")
            if dns_name:
                return str(dns_name)
            dc_name = dc.get("name") or dc.get("entity_id")
            if dc_name:
                dom = _primary_domain_name()
                return f"{dc_name}.{dom.lower()}" if dom != "Unknown" and "." not in str(dc_name) else str(dc_name)
    except Exception:
        pass
    return "Unknown"


def _primary_dc_label() -> str:
    """Resolve primary Domain Controller short hostname from normalized data."""
    fqdn = _primary_dc_fqdn()
    if fqdn == "Unknown":
        return "Unknown"
    return fqdn.split(".")[0].upper()

log = logging.getLogger("cybersight.stage3.findings_engine")

_lock = threading.RLock()
_cached_findings: Optional[List[dict]] = None


def _fid(*parts: Any) -> str:
    """Deterministic finding ID from input components."""
    raw = "|".join(str(p) for p in parts)
    return "F-" + hashlib.sha1(raw.encode()).hexdigest()[:12]


def _finding(
    *,
    fid: str,
    finding_type: str,
    title: str,
    description: str,
    severity: str,
    confidence: str,
    affected_host: str = "",
    affected_asset_node_id: Optional[str] = None,
    evidence_source: List[dict] = None,
    required_access: str = "",
    exploitation_prerequisites: List[str] = None,
    potential_impact: str = "",
    potential_privilege_gained: str = "",
    remediation: str = "",
    related_graph_node_id: Optional[str] = None,
    mitre_technique_ids: List[str] = None,
) -> dict:
    return {
        "finding_id": fid,
        "finding_type": finding_type,
        "title": title,
        "description": description,
        "severity": severity,
        "confidence": confidence,
        "affected_host": affected_host,
        "affected_asset_node_id": affected_asset_node_id,
        "evidence_source": evidence_source or [],
        "required_access": required_access,
        "exploitation_prerequisites": exploitation_prerequisites or [],
        "potential_impact": potential_impact,
        "potential_privilege_gained": potential_privilege_gained,
        # CVE/CVSS are explicitly null — not available in dataset
        "cve_id": None,
        "cvss_score": None,
        "cvss_version": None,
        "remediation": remediation,
        "related_graph_node_id": related_graph_node_id,
        "related_attack_path_ids": [],
        "mitre_technique_ids": mitre_technique_ids or [],
    }


def _assess_password_policy() -> List[dict]:
    findings = []
    policy = ds.get_domain_password_policy()
    if not policy:
        return findings
    normalized = policy.get("normalized", {})
    source = [{"source_file": "processed/normalized_supplemental/domain_password_policy.json",
                "source_record_id": policy.get("record_id", ""),
                "relationship_state": "observed_configuration"}]

    complexity = normalized.get("ComplexityEnabled")
    if complexity is False:
        findings.append(_finding(
            fid=_fid("password_policy", "complexity_disabled"),
            finding_type="password_policy_weakness",
            title="Domain Password Complexity Disabled",
            description=(
                "The Active Directory domain password policy has ComplexityEnabled=false. "
                "Passwords are not required to meet complexity rules (uppercase, lowercase, "
                "digits, symbols). This weakens resistance to password guessing and spraying. "
                "MinPasswordLength is redacted in the collected data; the exact minimum is unknown."
            ),
            severity="high",
            confidence="confirmed",
            affected_host=_primary_dc_fqdn(),
            evidence_source=source,
            required_access="None — domain-wide policy",
            exploitation_prerequisites=[
                "Attacker can attempt password authentication against domain accounts.",
                "Accounts without lockout protection are particularly exposed.",
            ],
            potential_impact=(
                "Increased success probability for password spray attacks against domain accounts. "
                "Combined with observed accounts, this raises the feasibility of initial access."
            ),
            potential_privilege_gained="Domain user access if password guessing succeeds",
            remediation=(
                "Enable password complexity (ComplexityEnabled=True). "
                "Set MinPasswordLength to at least 12 characters. "
                "Consider a fine-grained password policy for privileged accounts."
            ),
            mitre_technique_ids=["T1110"],
        ))

    lockout_threshold = normalized.get("LockoutThreshold")
    if lockout_threshold is not None and lockout_threshold == 0:
        findings.append(_finding(
            fid=_fid("password_policy", "no_lockout"),
            finding_type="password_policy_weakness",
            title="Account Lockout Not Configured",
            description=(
                "LockoutThreshold=0 means accounts are never locked after failed authentication "
                "attempts. This permits unlimited brute-force or spray attempts without lockout."
            ),
            severity="high",
            confidence="confirmed",
            affected_host=_primary_dc_fqdn(),
            evidence_source=source,
            required_access="None",
            exploitation_prerequisites=["Network access to authentication services (LDAP/Kerberos/SMB)."],
            potential_impact="Unrestricted password guessing against all domain accounts.",
            potential_privilege_gained="Domain user or privileged access",
            remediation="Set LockoutThreshold to 5–10 failed attempts. Set observation window and lockout duration.",
            mitre_technique_ids=["T1110.003"],
        ))

    max_age_days = (normalized.get("MaxPasswordAge") or {}).get("Days")
    if isinstance(max_age_days, (int, float)) and max_age_days > 365:
        findings.append(_finding(
            fid=_fid("password_policy", "max_password_age"),
            finding_type="password_policy_weakness",
            title="Excessive Maximum Password Age",
            description=(
                f"MaxPasswordAge is set to {max_age_days} days (approximately {max_age_days//365} years). "
                "Passwords are effectively never required to change. Long-lived passwords increase "
                "the window of opportunity if a credential is compromised."
            ),
            severity="medium",
            confidence="confirmed",
            affected_host=_primary_dc_fqdn(),
            evidence_source=source,
            required_access="None",
            exploitation_prerequisites=["Attacker obtains a valid credential; it remains valid indefinitely."],
            potential_impact="Compromised credentials remain usable for extended periods.",
            potential_privilege_gained="Depends on account compromised",
            remediation="Set MaxPasswordAge to 60–90 days for standard accounts; enforce stricter policy for privileged accounts via FGPP.",
        ))

    return findings


def _assess_delegation() -> List[dict]:
    findings = []
    details = ds.get_delegation_detail()
    for detail in details:
        norm = detail.get("normalized", detail)
        computer = norm.get("computer") or norm.get("Computer", "unknown")
        trusted = norm.get("trusted_for_delegation") or norm.get("TrustedForDelegation", False)
        if trusted:
            findings.append(_finding(
                fid=_fid("delegation", "unconstrained", computer),
                finding_type="delegation_weakness",
                title=f"Unconstrained Kerberos Delegation on {computer}",
                description=(
                    f"{computer} has the msDS-TrustedForDelegation flag set (TrustedForDelegation=true). "
                    "With unconstrained delegation, any service running on this host can request "
                    "Kerberos service tickets on behalf of any authenticating user, including Domain Admins. "
                    "If an attacker compromises this machine or can coerce a privileged user to authenticate "
                    "to it (e.g., via printer spooler abuse), they may obtain delegatable TGTs. "
                    "Exploitability depends on attacker access level and ability to coerce authentication."
                ),
                severity="high",
                confidence="confirmed",
                affected_host=f"{computer}.{_primary_domain_name().lower()}" if "." not in str(computer) and _primary_domain_name() != "Unknown" else str(computer),
                evidence_source=[{
                    "source_file": "processed/normalized_supplemental/delegation_detail.json",
                    "source_record_id": detail.get("record_id", ""),
                    "relationship_state": "observed_configuration"
                }],
                required_access="Local administrator on the delegating machine, or ability to coerce authentication",
                exploitation_prerequisites=[
                    "Attacker compromises the delegating machine, OR",
                    "Attacker can coerce a privileged account to authenticate to the machine (e.g., printer spooler, PetitPotam).",
                    "Domain user running a service on the machine must exist.",
                ],
                potential_impact=(
                    "If exploited, attacker may obtain Kerberos TGTs for any authenticating user, "
                    "potentially enabling privilege escalation to Domain Admin."
                ),
                potential_privilege_gained="Domain Admin (if privileged account TGT obtained)",
                remediation=(
                    "Remove unconstrained delegation; use constrained delegation (T2A4D) or resource-based "
                    "constrained delegation (RBCD) with only the required SPNs. "
                    "Move DC to Protected Users group (removes delegation rights). "
                    "Block coercion vectors: disable Print Spooler service if not required."
                ),
                mitre_technique_ids=["T1558"],
            ))
    return findings


def _assess_rdp_winrm() -> List[dict]:
    findings = []
    rdp_winrm = ds.get_rdp_winrm()
    for record in rdp_winrm:
        host = record.get("collected_on_host_hint", "unknown")
        attrs = record.get("attributes", {})
        src = [{"source_file": "processed/normalized/network/rdp_winrm.json",
                "source_record_id": record.get("source_object_id", ""),
                "relationship_state": "observed_configuration"}]

        deny_ts = attrs.get("fDenyTSConnections")
        if deny_ts == 0:
            findings.append(_finding(
                fid=_fid("rdp", "enabled", host),
                finding_type="service_exposure",
                title=f"Remote Desktop Protocol (RDP) Enabled on {host}",
                description=(
                    "fDenyTSConnections=0 indicates RDP is enabled. "
                    "RDP (TCP/3389) provides remote interactive access. "
                    "If accessible from attacker-controlled hosts and credentials are available, "
                    "RDP enables lateral movement and interactive session establishment. "
                    "Note: network accessibility and credential possession are prerequisites."
                ),
                severity="medium",
                confidence="confirmed",
                affected_host=host,
                evidence_source=src,
                required_access="Valid domain credentials for an account with RDP logon rights",
                exploitation_prerequisites=[
                    "TCP/3389 accessible from attacker position.",
                    "Valid credentials for an account in Remote Desktop Users or Administrators.",
                ],
                potential_impact="Remote interactive session on the target host.",
                potential_privilege_gained="Access as the authenticated user",
                remediation=(
                    "Restrict RDP access to jump hosts or VPN. "
                    "Enforce Network Level Authentication (NLA). "
                    "Limit Remote Desktop Users group membership. "
                    "Monitor RDP logon events (Event ID 4624 type 10)."
                ),
                mitre_technique_ids=["T1021.001"],
            ))

        winrm_status = attrs.get("WinRMStatus")
        if winrm_status == 4:
            findings.append(_finding(
                fid=_fid("winrm", "enabled", host),
                finding_type="service_exposure",
                title=f"WinRM Service Running on {host}",
                description=(
                    "WinRMStatus=4 indicates the WinRM service is running. "
                    "WinRM (typically TCP/5985 HTTP, TCP/5986 HTTPS) provides remote management. "
                    "PowerShell Remoting uses WinRM. With valid credentials, WinRM enables "
                    "remote command execution. Exploitability depends on network access and credentials."
                ),
                severity="medium",
                confidence="confirmed",
                affected_host=host,
                evidence_source=src,
                required_access="Valid credentials with WinRM/PSRemoting access rights",
                exploitation_prerequisites=[
                    "TCP/5985 or TCP/5986 accessible from attacker position.",
                    "Valid credentials for an account in Remote Management Users or Administrators.",
                ],
                potential_impact="Remote command execution via PowerShell Remoting.",
                potential_privilege_gained="Access as authenticated user; SYSTEM if local admin",
                remediation=(
                    "Restrict WinRM access via firewall rules. "
                    "Limit Remote Management Users group membership. "
                    "Use HTTPS (TCP/5986) with certificate authentication. "
                    "Monitor Event ID 4624 and PowerShell script block logging."
                ),
                mitre_technique_ids=["T1021.006"],
            ))
    return findings


def _assess_smb_shares() -> List[dict]:
    findings = []
    shares = ds.get_smb_shares()
    admin_shares = [s for s in shares if s.get("name", "").upper() in ("ADMIN$", "C$", "D$")]
    if admin_shares:
        share_names = ", ".join(s["name"] for s in admin_shares)
        host = (admin_shares[0].get("collected_on_host_hint") or "unknown")
        findings.append(_finding(
            fid=_fid("smb", "admin_shares", host),
            finding_type="service_exposure",
            title=f"Administrative SMB Shares Present on {host}",
            description=(
                f"Administrative shares ({share_names}) are present. "
                "These are default Windows administrative shares. "
                "They can be used by local administrators for remote file system access. "
                "Note: host hint is derived from single-computer collection; exact host not independently verified."
            ),
            severity="low",
            confidence="potential",
            affected_host=host,
            evidence_source=[{"source_file": "processed/normalized/network/smb_shares.json",
                               "relationship_state": "observed_configuration"}],
            required_access="Local administrator credentials",
            exploitation_prerequisites=[
                "TCP/445 accessible from attacker position.",
                "Local administrator account credentials on the target host.",
            ],
            potential_impact="Remote file system access to the root of the C: drive.",
            potential_privilege_gained="Local administrator access",
            remediation=(
                "Consider disabling default administrative shares if not required via "
                "AutoShareServer=0 registry setting. "
                "Enforce SMB signing. Monitor access via Event ID 5140."
            ),
            mitre_technique_ids=["T1021.002"],
        ))

    # Check SMB signing
    smb_config = ds.get_smb_server_config()
    if smb_config:
        norm = smb_config.get("normalized", smb_config.get("attributes", {}))
        require_signing = norm.get("RequireSecuritySignature") or norm.get("requireSecuritySignature")
        enable_signing = norm.get("EnableSecuritySignature") or norm.get("enableSecuritySignature")
        if require_signing is False or (enable_signing is False and require_signing is False):
            host = smb_config.get("entity_id") or _primary_dc_label()
            findings.append(_finding(
                fid=_fid("smb", "signing_not_required", host),
                finding_type="configuration_weakness",
                title="SMB Signing Not Required",
                description=(
                    "SMB signing is not required on the server. "
                    "Without mandatory signing, SMB sessions can potentially be subject to "
                    "relay attacks (e.g., NTLM relay via Responder/ntlmrelayx) "
                    "if NTLM authentication is used. "
                    "Note: SMB signing enforcement on domain controllers is often set by GPO."
                ),
                severity="medium",
                confidence="potential",
                affected_host=host,
                evidence_source=[{"source_file": "processed/normalized_supplemental/smb_server_configuration.json",
                                   "relationship_state": "observed_configuration"}],
                required_access="Network position to intercept/relay SMB authentication",
                exploitation_prerequisites=[
                    "NTLM authentication in use (not Kerberos only).",
                    "Attacker can intercept or coerce NTLM authentication to a controlled server.",
                    "Target service accepts NTLM relay.",
                ],
                potential_impact="Relay NTLM credentials to authenticate to other services as the victim.",
                potential_privilege_gained="Access as relayed user account",
                remediation=(
                    "Require SMB signing on all domain-joined hosts. "
                    "Set RequireSecuritySignature=1 in the SMB server configuration. "
                    "Enforce via GPO: Microsoft network server: Digitally sign communications (always)."
                ),
                mitre_technique_ids=["T1557.001"],
            ))

    return findings


def _assess_adcs() -> List[dict]:
    findings = []
    templates = ds.get_adcs_templates()
    ca_list = ds.get_adcs_enterprise_ca()
    published = ds.get_adcs_published_templates()
    template_perms = ds.get_adcs_template_permissions()

    if not templates and not ca_list:
        return findings

    published_names = {p.get("normalized", {}).get("TemplateName") or p.get("attributes", {}).get("TemplateName")
                       for p in published}
    ca_names = [c.get("normalized", {}).get("Name") or c.get("attributes", {}).get("Name", "Unknown CA")
                for c in ca_list]

    findings.append(_finding(
        fid=_fid("adcs", "presence"),
        finding_type="adcs_weakness",
        title=f"Active Directory Certificate Services (ADCS) Deployed",
        description=(
            f"An Enterprise Certificate Authority is present ({', '.join(ca_names)}). "
            f"{len(templates)} certificate templates are defined; {len(published_names)} template names "
            "are published to the CA. "
            "ADCS misconfigurations (ESC1–ESC13) can enable certificate-based privilege escalation. "
            "IMPORTANT: Template exploitability conditions (EKU, enrollment flags, manager approval, "
            "signature requirements) have NOT been fully assessed — this finding is potential, not confirmed. "
            "A dedicated ADCS audit tool (e.g., Certipy) is required for accurate ESC assessment."
        ),
        severity="medium",
        confidence="potential",
        affected_host=_primary_dc_fqdn(),
        evidence_source=[
            {"source_file": "processed/normalized_supplemental/adcs_enterprise_ca.json",
             "relationship_state": "observed_configuration"},
            {"source_file": "processed/normalized_supplemental/adcs_certificate_template.json",
             "relationship_state": "observed_configuration"},
        ],
        required_access="Domain user with enrollment rights on a vulnerable template",
        exploitation_prerequisites=[
            "Template must be published and enabled.",
            "Template must have vulnerable flag combination (e.g., enrollee supplies subject, no manager approval).",
            "CA must be reachable and operational.",
            "Attacker must hold enrollment rights on the template.",
        ],
        potential_impact=(
            "If a vulnerable template exists, attacker may enroll a certificate to impersonate "
            "another user, obtain NTLM authentication material, or achieve privilege escalation."
        ),
        potential_privilege_gained="Domain Admin (if ESC1/ESC3/ESC8 etc. present and conditions met)",
        remediation=(
            "Audit certificate templates with Certipy or equivalent tool. "
            "Remove unnecessary templates. Restrict enrollment rights. "
            "Require manager approval and CA certificate manager approval on sensitive templates. "
            "Enable CA audit logging."
        ),
        mitre_technique_ids=["T1649"],
    ))

    # Check for non-default principals with template permissions
    priv_sids = {"-500", "-512", "-519", "-518", "S-1-5-18", "S-1-5-9"}
    for perm in template_perms:
        norm = perm.get("normalized", perm.get("attributes", {}))
        trustee = norm.get("Trustee") or norm.get("trustee", "")
        rights = norm.get("Rights") or norm.get("rights", "")
        template = norm.get("TemplateName") or norm.get("template_name", "")
        if trustee and not any(trustee.upper().endswith(s) for s in priv_sids):
            findings.append(_finding(
                fid=_fid("adcs", "template_perm", trustee, template),
                finding_type="adcs_weakness",
                title=f"Non-Default Principal Has Certificate Template Permission",
                description=(
                    f"Principal '{trustee}' has rights '{rights}' on certificate template '{template}'. "
                    "Non-default enrollment or write rights on certificate templates may enable "
                    "certificate enrollment abuse if the template has vulnerable flags. "
                    "Exploitability depends on template configuration — NOT assessed in this evidence."
                ),
                severity="medium",
                confidence="potential",
                affected_host=_primary_dc_fqdn(),
                evidence_source=[{"source_file": "processed/normalized_supplemental/adcs_template_permission.json",
                                   "relationship_state": "observed_configuration"}],
                required_access="Authentication as the identified principal",
                exploitation_prerequisites=[
                    "Template must be published with vulnerable flags.",
                    "CA must be reachable.",
                ],
                potential_impact="Certificate enrollment abuse leading to authentication or escalation.",
                potential_privilege_gained="Depends on template target and flags",
                remediation="Audit and restrict certificate template permissions to minimum required.",
                mitre_technique_ids=["T1649"],
            ))
            break  # one representative finding per assessment pass

    return findings


def _assess_kerberoasting() -> List[dict]:
    findings = []
    candidates = ds.get_kerberoast_candidates()
    for cand in candidates:
        norm = cand.get("normalized", {})
        sam = norm.get("SamAccountName", "unknown")
        sid = norm.get("SID", "")
        enabled = norm.get("Enabled", True)
        spn_raw = norm.get("servicePrincipalName", "")
        spn_available = (spn_raw and
                         "ADPropertyValueCollection" not in str(spn_raw) and
                         str(spn_raw).strip() not in ("", "[]"))

        description = (
            f"Account '{sam}' (SID: {sid}) appears in the kerberoast candidates dataset. "
        )
        if not enabled:
            description += (
                "This account is DISABLED — standard Kerberoasting against a disabled account "
                "is not possible as the KDC will not issue service tickets. Risk is LOW. "
            )
        if not spn_available:
            description += (
                "The SPN list was lost during data export (CSV serialization artifact — "
                "ADPropertyValueCollection type name was recorded instead of actual values). "
                "Actual SPNs cannot be confirmed from collected data. "
                "A fresh 'GetUserSPNs' query would be needed to assess this finding."
            )
        description += (
            "Kerberoasting allows offline cracking of service account password hashes "
            "retrieved via Kerberos TGS-REQ. Success depends on password strength."
        )

        confidence = "unverified" if not enabled or not spn_available else "potential"
        severity = "low" if not enabled else ("high" if spn_available else "medium")

        findings.append(_finding(
            fid=_fid("kerberoast", sid),
            finding_type="ad_weakness",
            title=f"Kerberoastable Account Candidate: {sam}",
            description=description,
            severity=severity,
            confidence=confidence,
            affected_host=_primary_dc_fqdn(),
            evidence_source=[{"source_file": "processed/normalized_supplemental/kerberoast_candidate.json",
                               "source_record_id": cand.get("record_id", ""),
                               "relationship_state": "observed_configuration"}],
            required_access="Any authenticated domain user",
            exploitation_prerequisites=[
                "Account must be enabled.",
                "Account must have one or more SPNs registered.",
                "Attacker requests TGS for the SPN and cracks hash offline.",
            ],
            potential_impact="Service account password disclosure via offline hash cracking.",
            potential_privilege_gained=f"Access as {sam}",
            remediation=(
                "Use Managed Service Accounts (MSA/gMSA) which have automatically rotated, "
                "complex passwords. If SPNs are required, use long random passwords (>25 chars). "
                "Monitor for TGS requests for service accounts."
            ),
            mitre_technique_ids=["T1558.003"],
        ))
    return findings


def _assess_as_rep_roasting() -> List[dict]:
    findings = []
    users = ds.get_users()
    for user in users:
        if user.get("does_not_require_preauth") is True:
            sam = user.get("sam_account_name", "unknown")
            sid = user.get("sid", "")
            enabled = user.get("enabled", True)
            findings.append(_finding(
                fid=_fid("asrep", sid),
                finding_type="ad_weakness",
                title=f"AS-REP Roastable Account: {sam}",
                description=(
                    f"Account '{sam}' has DONT_REQUIRE_PREAUTH flag set. "
                    "Kerberos pre-authentication is not required; an unauthenticated attacker "
                    "can request an AS-REP for this account and attempt to crack the response "
                    "offline to recover the account's password. "
                    f"Account enabled: {enabled}."
                ),
                severity="high" if enabled else "medium",
                confidence="confirmed",
                affected_host=_primary_dc_fqdn(),
                evidence_source=[{"source_file": "processed/normalized/users/users.json",
                                   "source_record_id": user.get("source_object_id", ""),
                                   "relationship_state": "observed_configuration"}],
                required_access="No authentication required (unauthenticated)",
                exploitation_prerequisites=[
                    "Network access to Kerberos (TCP/88) on the domain controller.",
                    "Account must be enabled.",
                ],
                potential_impact="Account password disclosure via offline AS-REP hash cracking.",
                potential_privilege_gained=f"Access as {sam}",
                remediation=(
                    "Enable Kerberos pre-authentication on all accounts unless strictly required. "
                    "Use strong passwords for accounts where pre-auth cannot be enabled. "
                    "Monitor Kerberos event 4768 for pre-auth not required responses."
                ),
                mitre_technique_ids=["T1558.004"],
            ))
    return findings


def _assess_privileged_accounts() -> List[dict]:
    findings = []
    users = ds.get_users()
    priv_groups = ds.get_privileged_groups()
    da_members = set()
    ea_members = set()

    for grp in priv_groups:
        gname = grp.get("group_name", "")
        mids = grp.get("member_ids", [])
        if "Domain Admins" in gname:
            da_members.update(mids)
        elif "Enterprise Admins" in gname:
            ea_members.update(mids)

    for user in users:
        sid = user.get("sid", "")
        sam = user.get("sam_account_name", "unknown")
        admin_count = user.get("admin_count")
        pwd_never = user.get("password_never_expires")
        enabled = user.get("enabled", True)

        if sid in da_members and sam not in ("Administrator", "vagrant"):
            if pwd_never is True:
                findings.append(_finding(
                    fid=_fid("priv_account", "da_pwd_never_expires", sid),
                    finding_type="ad_weakness",
                    title=f"Domain Admin with Non-Expiring Password: {sam}",
                    description=(
                        f"'{sam}' is a member of Domain Admins and has password_never_expires=True. "
                        "Non-expiring passwords on privileged accounts mean that if the credential "
                        "is compromised, it remains usable indefinitely without forced rotation."
                    ),
                    severity="medium",
                    confidence="confirmed",
                    affected_host=_primary_domain_name(),
                    evidence_source=[
                        {"source_file": "processed/normalized/users/users.json",
                         "relationship_state": "observed_configuration"},
                        {"source_file": "processed/normalized/groups/privileged_groups.json",
                         "relationship_state": "observed_configuration"},
                    ],
                    required_access="Depends on how credential is obtained",
                    exploitation_prerequisites=["Attacker must first obtain the credential through another vector."],
                    potential_impact="Compromised Domain Admin credential remains valid indefinitely.",
                    potential_privilege_gained="Domain Admin",
                    remediation=(
                        "Enable password expiration for privileged accounts. "
                        "Use tiered administration model. Consider Privileged Access Workstations (PAW)."
                    ),
                    mitre_technique_ids=["T1078.002"],
                ))

    return findings


def _assess_network_services() -> List[dict]:
    findings = []
    ports = ds.get_nmap_tcp_ports()

    # Group by host
    hosts: dict[str, list] = {}
    for p in ports:
        ip = p.get("host_ip", "unknown")
        hosts.setdefault(ip, []).append(p)

    for ip, host_ports in hosts.items():
        open_ports = [p for p in host_ports if p.get("is_open")]
        port_nums = [p.get("port") for p in open_ports]

        # SSH on Windows
        ssh_ports = [p for p in open_ports if p.get("service_name") == "ssh"]
        for sp in ssh_ports:
            product = sp.get("service_product", "")
            version = sp.get("service_version", "")
            cpes = sp.get("cpe", [])
            version_str = f"{product} {version}".strip()
            findings.append(_finding(
                fid=_fid("service", "ssh", ip, sp.get("port")),
                finding_type="service_exposure",
                title=f"SSH Service Identified on {ip}:{sp.get('port')}",
                description=(
                    f"SSH service detected: {version_str}. "
                    "CPE: " + ", ".join(cpes) + ". "
                    "No vulnerability scanner was run against this service. "
                    "Software version identification does not confirm vulnerability. "
                    "A dedicated vulnerability scan is required for CVE assessment."
                ),
                severity="informational",
                confidence="informational",
                affected_host=ip,
                evidence_source=[{"source_file": "processed/normalized/nmap/ports_tcp.json",
                                   "source_record_id": sp.get("port_id", ""),
                                   "relationship_state": "observed_configuration"}],
                required_access="Network access to TCP/22",
                exploitation_prerequisites=["Valid SSH credentials or exploitable SSH vulnerability (not confirmed)."],
                potential_impact="Remote shell access if exploitable vulnerability exists.",
                potential_privilege_gained="Depends on authentication type",
                remediation="Run vulnerability scanner to assess SSH version. Apply patches. Disable if not required.",
            ))

        # IIS
        iis_ports = [p for p in open_ports if "iis" in (p.get("service_product") or "").lower()]
        for ip_port in iis_ports:
            version_str = f"{ip_port.get('service_product', '')} {ip_port.get('service_version', '')}".strip()
            cpes = ip_port.get("cpe", [])
            # Check for HTTP TRACE (from nmap script)
            scripts = ip_port.get("scripts", [])
            trace_found = any("TRACE" in (s.get("output") or "") for s in scripts)

            desc = (
                f"IIS web server detected: {version_str}. "
                "CPE: " + ", ".join(cpes) + ". "
                "No vulnerability scan was performed. Software version does not confirm vulnerability. "
            )
            if trace_found:
                desc += "HTTP TRACE method is potentially enabled (identified by nmap script). "

            findings.append(_finding(
                fid=_fid("service", "iis", ip, ip_port.get("port")),
                finding_type="service_exposure",
                title=f"IIS Web Server Identified on {ip}:{ip_port.get('port')}",
                description=desc,
                severity="informational",
                confidence="informational",
                affected_host=ip,
                evidence_source=[{"source_file": "processed/normalized/nmap/ports_tcp.json",
                                   "source_record_id": ip_port.get("port_id", ""),
                                   "relationship_state": "observed_configuration"}],
                required_access="Network access to TCP/80 or TCP/443",
                exploitation_prerequisites=["Exploitable web vulnerability (not confirmed); requires vulnerability scan."],
                potential_impact="Web application compromise if exploitable vulnerability exists.",
                potential_privilege_gained="Depends on IIS configuration and vulnerability",
                remediation="Run web vulnerability scanner. Apply IIS patches. Disable TRACE if enabled.",
            ))

    return findings


def _assess_defender() -> List[dict]:
    findings = []
    defender = ds.get_defender_status()
    if not defender:
        return findings
    norm = defender.get("normalized", {})
    rtp = norm.get("RealTimeProtectionEnabled", None)
    av = norm.get("AntivirusEnabled", None)
    if rtp is True and av is True:
        findings.append(_finding(
            fid=_fid("defender", "active"),
            finding_type="configuration_weakness",
            title="Windows Defender Active with Real-Time Protection (Informational)",
            description=(
                f"Windows Defender is active with real-time protection enabled on {_primary_dc_label()} at collection time. "
                "This is a positive security control. "
                "Anti-virus presence increases difficulty for unmodified public tools/payloads. "
                "AV evasion techniques may still apply — this is noted for validation planning."
            ),
            severity="informational",
            confidence="informational",
            affected_host=_primary_dc_fqdn(),
            evidence_source=[{"source_file": "processed/normalized_supplemental/defender_status.json",
                               "relationship_state": "observed_configuration"}],
            required_access="N/A",
            exploitation_prerequisites=["Validation activities must account for AV presence."],
            potential_impact="N/A — positive control",
            potential_privilege_gained="N/A",
            remediation="Maintain and update AV signatures. Consider EDR for enhanced detection.",
        ))
    return findings


def generate_findings() -> List[dict]:
    """Generate all evidence-based findings. Results are cached after first call."""
    global _cached_findings
    with _lock:
        if _cached_findings is not None:
            return _cached_findings

    all_findings: List[dict] = []
    assessors = [
        ("password_policy", _assess_password_policy),
        ("delegation", _assess_delegation),
        ("rdp_winrm", _assess_rdp_winrm),
        ("smb", _assess_smb_shares),
        ("adcs", _assess_adcs),
        ("kerberoasting", _assess_kerberoasting),
        ("as_rep", _assess_as_rep_roasting),
        ("privileged_accounts", _assess_privileged_accounts),
        ("network_services", _assess_network_services),
        ("defender", _assess_defender),
    ]

    for name, fn in assessors:
        try:
            results = fn()
            all_findings.extend(results)
            log.info("Assessor '%s': %d findings", name, len(results))
        except Exception as exc:
            log.error("Assessor '%s' failed: %s", name, exc, exc_info=True)

    with _lock:
        _cached_findings = all_findings
    log.info("Total findings: %d", len(all_findings))
    return all_findings


def invalidate_findings_cache() -> None:
    """Clear cached findings (useful after graph reload)."""
    global _cached_findings
    with _lock:
        _cached_findings = None


def get_finding(finding_id: str) -> Optional[dict]:
    findings = generate_findings()
    for f in findings:
        if f["finding_id"] == finding_id:
            return f
    return None


def get_findings_summary() -> dict:
    findings = generate_findings()
    by_severity: dict[str, int] = {}
    by_type: dict[str, int] = {}
    by_confidence: dict[str, int] = {}
    for f in findings:
        by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1
        by_type[f["finding_type"]] = by_type.get(f["finding_type"], 0) + 1
        by_confidence[f["confidence"]] = by_confidence.get(f["confidence"], 0) + 1
    return {
        "total": len(findings),
        "by_severity": by_severity,
        "by_type": by_type,
        "by_confidence": by_confidence,
        "cve_data_available": False,
        "cvss_data_available": False,
        "limitation": (
            "No CVE or CVSS data is present in the collected dataset. "
            "Software version exposure findings are informational only. "
            "A dedicated vulnerability scanner is required for CVE assessment."
        ),
    }
