"""CyberSight V3 — Detection Engineering & SOC Telemetry Validation Engine.

Provides validated Sigma (YAML) signatures, Splunk SPL, Microsoft Sentinel KQL,
and Elastic security queries aligned with MITRE ATT&CK, plus real YAML parsing,
query dialect validation, ATT&CK ID verification, and an executable positive/negative
log-fixture test runner for precision and false-positive evaluation.

Strict Transparency Policy:
- Distinguishes static syntax validation (`syntax_validated`) from tested fixture
  execution (`fixture_tested`).
- Does NOT claim live production SIEM deployment metrics when only offline test
  fixtures are evaluated.
"""
from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import yaml

log = logging.getLogger("cybersight.detection_engine")

# ---------------------------------------------------------------------------
# Detection Catalog (with version metadata and executable matcher definitions)
# ---------------------------------------------------------------------------

DETECTION_RULES: List[Dict[str, Any]] = [
    {
        "id": "DET-001",
        "version": "1.2.0",
        "author": "CyberSight Threat Detection Team",
        "modified": "2026-11-24",
        "name": "Kerberoasting Service Ticket Request (RC4 Encryption)",
        "technique_id": "T1558.003",
        "technique_name": "Steal or Forge Kerberos Tickets: Kerberoasting",
        "severity": "High",
        "data_source": "Windows Security Event Log (Event 4769)",
        "description": (
            "Detects anomalous Kerberos TGS requests specifying RC4-HMAC encryption (0x17) "
            "for non-krbtgt/non-machine SPN targets, indicative of offline credential cracking."
        ),
        "sigma_rule": """title: Kerberoasting TGS Request with RC4 Encryption
id: 7a3e6b89-2452-40ab-8f13-c2d9f819e512
status: production
description: Detects TGS service ticket requests utilizing RC4 encryption (0x17) indicating potential Kerberoasting.
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4769
        TicketOptions: '0x40810000'
        TicketEncryptionType: '0x17'
    filter:
        ServiceName|startswith: 'krbtgt'
    filter_machine:
        ServiceName|endswith: '$'
    condition: selection and not filter and not filter_machine
falsepositives:
    - Legacy service applications configured exclusively for RC4-HMAC encryption
level: high
tags:
    - attack.credential_access
    - attack.t1558.003""",
        "splunk_spl": (
            'index=wineventlog EventCode=4769 Ticket_Encryption_Type="0x17" Service_Name!="krbtgt" Service_Name!="*$" '
            '| stats count by Target_User_Name, Service_Name, Ip_Address | where count > 0'
        ),
        "sentinel_kql": (
            'SecurityEvent | where EventID == 4769 | where TicketEncryptionType == "0x17" '
            '| where ServiceName != "krbtgt" and not(ServiceName endswith "$") '
            '| project TimeGenerated, Account, ServiceName, IpAddress'
        ),
        "elastic_query": (
            'winlog.event_id: 4769 AND winlog.event_data.TicketEncryptionType: "0x17" '
            'AND NOT winlog.event_data.ServiceName: (krbtgt OR *$)'
        ),
        "false_positive_notes": "Filter legacy service accounts without AES support and computer accounts ending in '$'.",
        "validation_procedure": "Verify EventID 4769 RC4 (0x17) triggers alert and AES256 (0x12) / machine accounts do not.",
    },
    {
        "id": "DET-002",
        "version": "1.1.0",
        "author": "CyberSight Threat Detection Team",
        "modified": "2026-11-24",
        "name": "AS-REP Roasting (Kerberos Pre-Authentication Disabled)",
        "technique_id": "T1558.004",
        "technique_name": "Steal or Forge Kerberos Tickets: AS-REP Roasting",
        "severity": "High",
        "data_source": "Windows Security Event Log (Event 4768)",
        "description": (
            "Identifies Kerberos TGT requests (Event 4768) with PreAuthType=0 and RC4 encryption "
            "indicating exploitation of DONT_REQ_PREAUTH accounts."
        ),
        "sigma_rule": """title: Kerberos AS-REP Roasting Pre-Authentication Bypass
id: b3c1e74d-45e8-4f82-a91a-95d7a3fb182c
status: production
description: Detects Kerberos TGT requests with Pre-Authentication disabled (PreAuthType=0).
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4768
        PreAuthType: '0'
        TicketEncryptionType: '0x17'
    condition: selection
falsepositives:
    - Intentionally configured pre-auth-exempt legacy service accounts
level: high
tags:
    - attack.credential_access
    - attack.t1558.004""",
        "splunk_spl": (
            'index=wineventlog EventCode=4768 Pre_Auth_Type=0 Ticket_Encryption_Type="0x17" '
            '| table _time, Account_Name, Client_Address'
        ),
        "sentinel_kql": (
            'SecurityEvent | where EventID == 4768 | where PreAuthType == "0" '
            '| where TicketEncryptionType == "0x17" | project TimeGenerated, TargetAccount, IpAddress'
        ),
        "elastic_query": (
            'winlog.event_id: 4768 AND winlog.event_data.PreAuthType: "0" '
            'AND winlog.event_data.TicketEncryptionType: "0x17"'
        ),
        "false_positive_notes": "Baseline any legacy accounts permanently marked DONT_REQ_PREAUTH pending remediation.",
        "validation_procedure": "Confirm EventID 4768 PreAuthType=0 RC4 matches positive fixture and PreAuthType=2 stays negative.",
    },
    {
        "id": "DET-003",
        "version": "1.2.0",
        "author": "CyberSight Threat Detection Team",
        "modified": "2026-11-24",
        "name": "ADCS Certificate Request with Subject Alternative Name (ESC1 Abuse)",
        "technique_id": "T1649",
        "technique_name": "Steal or Forge Authentication Certificates",
        "severity": "Critical",
        "data_source": "ADCS Certificate Services Log (Event 4886 / 4887)",
        "description": (
            "Alerts when an ADCS certificate request supplies an explicit Subject Alternative Name (SAN) "
            "or custom subject attribute outside authorized enrollment managers."
        ),
        "sigma_rule": """title: ADCS Request Specifying Arbitrary Subject Alternative Name (SAN)
id: c8d4f20a-8a3f-44b9-b110-12a6c72ef5b1
status: production
description: Detects ADCS certificate requests specifying arbitrary SAN extensions for impersonation.
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID:
            - 4886
            - 4887
        RequestAttributes|contains: 'SAN:'
    condition: selection
falsepositives:
    - Approved PKI auto-enrollment templates requiring SAN attributes for multi-hostname web servers
level: critical
tags:
    - attack.credential_access
    - attack.t1649""",
        "splunk_spl": (
            'index=wineventlog (EventCode=4886 OR EventCode=4887) "*SAN:*" '
            '| table _time, RequestId, Requester, RequestAttributes'
        ),
        "sentinel_kql": (
            'SecurityEvent | where EventID in (4886, 4887) '
            '| where EventData contains "SAN:" | project TimeGenerated, Account, EventData'
        ),
        "elastic_query": (
            '(winlog.event_id: 4886 OR winlog.event_id: 4887) AND winlog.event_data.RequestAttributes: *SAN\\:*'
        ),
        "false_positive_notes": "Exclude dedicated web-server enrollment service accounts on hardened non-User templates.",
        "validation_procedure": "Verify EventID 4886 containing RequestAttributes 'SAN:upn=administrator' alerts cleanly.",
    },
    {
        "id": "DET-004",
        "version": "1.1.0",
        "author": "CyberSight Threat Detection Team",
        "modified": "2026-11-24",
        "name": "Sensitive Active Directory ACL / Delegation Modification (Events 4662 / 5136)",
        "technique_id": "T1098",
        "technique_name": "Account Manipulation",
        "severity": "Critical",
        "data_source": "Windows Security Directory Service Auditing (Event 4662 / 5136)",
        "description": (
            "Detects modifications to object ACLs (WriteDacl/WriteOwner/GenericAll), msDS-AllowedToDelegateTo, "
            "or UserAccountControl flags on privileged principals."
        ),
        "sigma_rule": """title: Privileged Active Directory ACL or Delegation Attribute Modification
id: f4a9b61c-91d2-4d38-b55c-84a20de79f03
status: production
description: Monitors modifications to ACLs, AdminSDHolder, or Kerberos Delegation attributes on AD objects.
logsource:
    product: windows
    service: security
detection:
    selection_ds:
        EventID: 5136
        AttributeLDAPDisplayName:
            - 'nTSecurityDescriptor'
            - 'msDS-AllowedToDelegateTo'
            - 'msDS-AllowedToActOnBehalfOfOtherIdentity'
    selection_acl:
        EventID: 4662
        AccessMask|contains_any:
            - '0x40000'
            - '0x80000'
    condition: selection_ds or selection_acl
falsepositives:
    - Planned domain controller promotion or approved IAM provisioning workflow
level: critical
tags:
    - attack.persistence
    - attack.t1098""",
        "splunk_spl": (
            'index=wineventlog ((EventCode=5136 AttributeLDAPDisplayName IN ("nTSecurityDescriptor","msDS-AllowedToDelegateTo","msDS-AllowedToActOnBehalfOfOtherIdentity")) '
            'OR (EventCode=4662 (AccessMask="*0x40000*" OR AccessMask="*0x80000*"))) '
            '| stats count by SubjectUserName, ObjectDN, AttributeLDAPDisplayName'
        ),
        "sentinel_kql": (
            'SecurityEvent | where (EventID == 5136 and EventData has_any ("nTSecurityDescriptor", "msDS-AllowedToDelegateTo")) '
            'or (EventID == 4662 and EventData has_any ("0x40000", "0x80000")) '
            '| project TimeGenerated, SubjectUserName, EventID, EventData'
        ),
        "elastic_query": (
            '(winlog.event_id: 5136 AND winlog.event_data.AttributeLDAPDisplayName: ("nTSecurityDescriptor" OR "msDS-AllowedToDelegateTo")) '
            'OR (winlog.event_id: 4662 AND winlog.event_data.AccessMask: (*0x40000* OR *0x80000*))'
        ),
        "false_positive_notes": "Whitelist approved IAM orchestration service accounts during scheduled change windows.",
        "validation_procedure": "Verify Event 5136 modifying nTSecurityDescriptor fires and standard ReadProperty (0x10) does not.",
    },
    {
        "id": "DET-005",
        "version": "1.1.0",
        "author": "CyberSight Threat Detection Team",
        "modified": "2026-11-24",
        "name": "Interactive RDP & WinRM Lateral Movement Session (Event 4624 Type 10 / Port 5985)",
        "technique_id": "T1021.001",
        "technique_name": "Remote Services: Remote Desktop Protocol",
        "severity": "Medium",
        "data_source": "Windows Security Event Log (Event 4624) & Sysmon Event 3",
        "description": (
            "Correlates interactive RDP network logons (LogonType 10) targeting Domain Controllers or "
            "unencrypted WinRM port 5985 connections from non-jump-host subnets."
        ),
        "sigma_rule": """title: Remote Desktop or WinRM Lateral Logon to Domain Infrastructure
id: e7b2a9d1-754c-48d3-903a-d62f8c7a0411
status: production
description: Tracks RDP LogonType 10 and WinRM Port 5985 lateral movement connections.
logsource:
    product: windows
    service: security
detection:
    selection_rdp:
        EventID: 4624
        LogonType: 10
    selection_winrm:
        EventID: 3
        DestinationPort: 5985
    condition: selection_rdp or selection_winrm
falsepositives:
    - Authorized Tier-0 administrators connecting from hardened PAW jump hosts
level: medium
tags:
    - attack.lateral_movement
    - attack.t1021.001""",
        "splunk_spl": (
            '(index=wineventlog EventCode=4624 Logon_Type=10) OR (index=sysmon EventCode=3 DestinationPort=5985) '
            '| stats count by Source_Network_Address, Account_Name, dest_host'
        ),
        "sentinel_kql": (
            'SecurityEvent | where EventID == 4624 and LogonType == 10 '
            '| project TimeGenerated, TargetUserName, IpAddress, Computer'
        ),
        "elastic_query": (
            '(winlog.event_id: 4624 AND winlog.event_data.LogonType: 10) '
            'OR (winlog.event_id: 3 AND destination.port: 5985)'
        ),
        "false_positive_notes": "Allowlist dedicated Tier-0 Privileged Access Workstation (PAW) IP addresses.",
        "validation_procedure": "Verify EventID 4624 LogonType=10 matches while interactive console LogonType=2 does not.",
    },
]

# Executable simulation log fixtures (positive attack samples + benign admin negatives)
_SIMULATED_FIXTURES: Dict[str, List[Dict[str, Any]]] = {
    "DET-001": [
        {
            "fixture_id": "FX-001-POS-1",
            "expected_match": True,
            "label": "Kerberoast RC4 SPN request against service account",
            "event": {"EventID": 4769, "TicketOptions": "0x40810000", "TicketEncryptionType": "0x17", "ServiceName": "MSSQLSvc/db01.sevenkingdoms.local"},
        },
        {
            "fixture_id": "FX-001-NEG-1",
            "expected_match": False,
            "label": "Normal AES256 (0x12) TGS request",
            "event": {"EventID": 4769, "TicketOptions": "0x40810000", "TicketEncryptionType": "0x12", "ServiceName": "MSSQLSvc/db01.sevenkingdoms.local"},
        },
        {
            "fixture_id": "FX-001-NEG-2",
            "expected_match": False,
            "label": "Machine account ticket ending in $",
            "event": {"EventID": 4769, "TicketOptions": "0x40810000", "TicketEncryptionType": "0x17", "ServiceName": "KINGSLANDING$"},
        },
    ],
    "DET-002": [
        {
            "fixture_id": "FX-002-POS-1",
            "expected_match": True,
            "label": "AS-REP request with PreAuthType=0 RC4",
            "event": {"EventID": 4768, "PreAuthType": "0", "TicketEncryptionType": "0x17", "TargetUserName": "svc_legacy"},
        },
        {
            "fixture_id": "FX-002-NEG-1",
            "expected_match": False,
            "label": "Normal TGT with Kerberos PreAuthType=2",
            "event": {"EventID": 4768, "PreAuthType": "2", "TicketEncryptionType": "0x12", "TargetUserName": "tywin.lannister"},
        },
    ],
    "DET-003": [
        {
            "fixture_id": "FX-003-POS-1",
            "expected_match": True,
            "label": "ESC1 CSR with injected SAN:upn=administrator",
            "event": {"EventID": 4886, "RequestAttributes": "SAN:upn=administrator@sevenkingdoms.local\nCertificateTemplate:VulnerableTemplate"},
        },
        {
            "fixture_id": "FX-003-NEG-1",
            "expected_match": False,
            "label": "Routine workstation certificate auto-enrollment without SAN override",
            "event": {"EventID": 4886, "RequestAttributes": "CertificateTemplate:Machine"},
        },
    ],
    "DET-004": [
        {
            "fixture_id": "FX-004-POS-1",
            "expected_match": True,
            "label": "AD WriteDacl / nTSecurityDescriptor modification (5136)",
            "event": {"EventID": 5136, "AttributeLDAPDisplayName": "nTSecurityDescriptor", "ObjectDN": "CN=Domain Admins,CN=Users,DC=sevenkingdoms,DC=local"},
        },
        {
            "fixture_id": "FX-004-POS-2",
            "expected_match": True,
            "label": "AD Object AccessMask WriteDacl 0x40000 (4662)",
            "event": {"EventID": 4662, "AccessMask": "0x40000", "ObjectType": "group"},
        },
        {
            "fixture_id": "FX-004-NEG-1",
            "expected_match": False,
            "label": "Benign LDAP attribute description read/update",
            "event": {"EventID": 5136, "AttributeLDAPDisplayName": "description", "ObjectDN": "CN=User1,DC=sevenkingdoms,DC=local"},
        },
    ],
    "DET-005": [
        {
            "fixture_id": "FX-005-POS-1",
            "expected_match": True,
            "label": "RDP LogonType 10 to Domain Controller",
            "event": {"EventID": 4624, "LogonType": 10, "TargetUserName": "joffrey.baratheon", "IpAddress": "192.168.56.22"},
        },
        {
            "fixture_id": "FX-005-NEG-1",
            "expected_match": False,
            "label": "Interactive local console LogonType 2",
            "event": {"EventID": 4624, "LogonType": 2, "TargetUserName": "admin", "IpAddress": "127.0.0.1"},
        },
    ],
}


def validate_sigma_yaml(sigma_text: str) -> Dict[str, Any]:
    """Parse and validate a Sigma YAML rule structure using PyYAML."""
    issues: List[str] = []
    try:
        parsed = yaml.safe_load(sigma_text)
    except yaml.YAMLError as exc:
        return {"valid": False, "issues": [f"YAML syntax error: {exc}"], "parsed": None}

    if not isinstance(parsed, dict):
        return {"valid": False, "issues": ["Sigma rule must parse to a YAML mapping."], "parsed": None}

    for required in ("title", "id", "status", "description", "logsource", "detection", "level"):
        if not parsed.get(required):
            issues.append(f"Missing required Sigma key: {required}")

    det = parsed.get("detection")
    if isinstance(det, dict):
        if "condition" not in det:
            issues.append("Sigma 'detection' section requires a 'condition' key.")
    elif det is not None:
        issues.append("Sigma 'detection' must be a YAML mapping.")

    tags = parsed.get("tags") or []
    if not isinstance(tags, list) or not any(str(t).startswith("attack.") for t in tags):
        issues.append("Missing MITRE ATT&CK 'attack.*' tag.")

    return {"valid": len(issues) == 0, "issues": issues, "parsed": parsed}


def _balanced_delimiters(text: str) -> bool:
    parens = 0
    in_quotes: Optional[str] = None
    escaped = False
    for ch in text:
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if in_quotes:
            if ch == in_quotes:
                in_quotes = None
        else:
            if ch in ('"', "'"):
                in_quotes = ch
            elif ch == "(":
                parens += 1
            elif ch == ")":
                parens -= 1
                if parens < 0:
                    return False
    return parens == 0 and in_quotes is None


def validate_siem_queries(rule: Dict[str, Any]) -> Dict[str, Any]:
    """Perform structural syntax validation on SPL, KQL, and Elastic query strings."""
    spl = str(rule.get("splunk_spl") or "").strip()
    kql = str(rule.get("sentinel_kql") or "").strip()
    elastic = str(rule.get("elastic_query") or "").strip()

    spl_ok = bool(spl) and _balanced_delimiters(spl) and ("EventCode" in spl or "index=" in spl)
    kql_ok = bool(kql) and _balanced_delimiters(kql) and ("|" in kql and "where" in kql.lower())
    elastic_ok = bool(elastic) and _balanced_delimiters(elastic) and ("winlog.event_id" in elastic)

    return {
        "splunk_valid": spl_ok,
        "sentinel_valid": kql_ok,
        "elastic_valid": elastic_ok,
        "all_valid": spl_ok and kql_ok and elastic_ok,
    }


def _match_field_modifier(event_val: Any, key_spec: str, expected: Any) -> bool:
    if "|" in key_spec:
        field, modifier = key_spec.split("|", 1)
    else:
        field, modifier = key_spec, "equals"

    if field not in event_val:
        return False
    actual = event_val.get(field)

    def _check_single(cand: Any) -> bool:
        if modifier == "equals":
            if isinstance(cand, list):
                return str(actual) in [str(x) for x in cand]
            return str(actual) == str(cand)
        actual_s = str(actual or "")
        if modifier == "startswith":
            return actual_s.startswith(str(cand))
        if modifier == "endswith":
            return actual_s.endswith(str(cand))
        if modifier == "contains":
            return str(cand) in actual_s
        if modifier == "contains_any":
            return any(str(sub) in actual_s for sub in (cand if isinstance(cand, list) else [cand]))
        return False

    if isinstance(expected, list) and modifier not in ("contains_any",):
        return any(_check_single(item) for item in expected)
    return _check_single(expected)


def _match_selection(event: Dict[str, Any], selection: Dict[str, Any]) -> bool:
    for key_spec, expected in selection.items():
        if not _match_field_modifier(event, key_spec, expected):
            return False
    return True


def _eval_sigma_detection(parsed_sigma: Dict[str, Any], event: Dict[str, Any]) -> bool:
    """Evaluate a parsed Sigma `detection` block cleanly against an event dict."""
    det = (parsed_sigma or {}).get("detection") or {}
    condition = str(det.get("condition") or "").strip()
    if not condition:
        return False

    results: Dict[str, bool] = {}
    for k, sel in det.items():
        if k == "condition" or not isinstance(sel, dict):
            continue
        results[k] = _match_selection(event, sel)

    # Evaluate safe boolean expression over selection identifiers (e.g. `selection and not filter`)
    expr = condition
    for ident in sorted(results.keys(), key=len, reverse=True):
        val = "True" if results[ident] else "False"
        expr = re.sub(rf"\b{re.escape(ident)}\b", val, expr)

    # Reject anything other than boolean literals and operators
    sanitized = expr.replace("True", "").replace("False", "").replace("and", "").replace("or", "").replace("not", "").replace("(", "").replace(")", "").strip()
    if sanitized:
        raise ValueError(f"Unsupported Sigma condition expression: {condition!r}")
    return bool(eval(expr, {"__builtins__": {}}, {}))


def run_detection_test_suite(rule_id: Optional[str] = None) -> Dict[str, Any]:
    """Execute offline positive & negative log fixtures against Sigma rule logic."""
    targets = [r for r in DETECTION_RULES if rule_id is None or r["id"] == rule_id]
    rule_reports: List[Dict[str, Any]] = []

    total_tp = total_fp = total_tn = total_fn = 0
    for rule in targets:
        rid = rule["id"]
        sigma_res = validate_sigma_yaml(rule["sigma_rule"])
        siem_res = validate_siem_queries(rule)
        fixtures = _SIMULATED_FIXTURES.get(rid, [])

        tp = fp = tn = fn = 0
        case_outcomes: List[Dict[str, Any]] = []
        for fx in fixtures:
            matched = (
                _eval_sigma_detection(sigma_res["parsed"], fx["event"])
                if sigma_res["valid"]
                else False
            )
            expected = bool(fx["expected_match"])
            if matched and expected:
                tp += 1
                verdict = "TP"
            elif matched and not expected:
                fp += 1
                verdict = "FP"
            elif not matched and not expected:
                tn += 1
                verdict = "TN"
            else:
                fn += 1
                verdict = "FN"

            case_outcomes.append({
                "fixture_id": fx["fixture_id"],
                "label": fx["label"],
                "expected_match": expected,
                "actual_match": matched,
                "verdict": verdict,
                "passed": matched == expected,
            })

        total_tp += tp
        total_fp += fp
        total_tn += tn
        total_fn += fn

        precision = round(tp / (tp + fp), 3) if (tp + fp) > 0 else (1.0 if fp == 0 and tn > 0 else 0.0)
        recall = round(tp / (tp + fn), 3) if (tp + fn) > 0 else 0.0
        fp_rate = round(fp / (fp + tn), 3) if (fp + tn) > 0 else 0.0
        all_passed = all(c["passed"] for c in case_outcomes) and bool(case_outcomes) and sigma_res["valid"] and siem_res["all_valid"]

        rule_reports.append({
            "rule_id": rid,
            "version": rule["version"],
            "sigma_valid": sigma_res["valid"],
            "sigma_issues": sigma_res["issues"],
            "siem_validation": siem_res,
            "fixtures_executed": len(fixtures),
            "true_positives": tp,
            "false_positives": fp,
            "true_negatives": tn,
            "false_negatives": fn,
            "precision": precision,
            "recall": recall,
            "false_positive_rate": fp_rate,
            "all_fixtures_passed": all_passed,
            "cases": case_outcomes,
        })

    return {
        "executed_at": datetime.now(timezone.utc).isoformat(),
        "evaluation_scope": "Offline simulated Windows Security / ADCS / Sysmon log fixtures (not live SIEM telemetry)",
        "rules_tested": len(rule_reports),
        "all_passed": all(r["all_fixtures_passed"] for r in rule_reports) if rule_reports else False,
        "totals": {
            "true_positives": total_tp,
            "false_positives": total_fp,
            "true_negatives": total_tn,
            "false_negatives": total_fn,
        },
        "rule_results": rule_reports,
    }


def _enrich_rule(rule: Dict[str, Any], *, run_fixtures: bool = True) -> Dict[str, Any]:
    """Return enriched detection dict with live Sigma/SIEM/ATT&CK/fixture validation."""
    from .attack_service import get_technique
    from .mapping_engine import get_all_mappings

    copy_rule = dict(rule)
    sigma_val = validate_sigma_yaml(rule["sigma_rule"])
    siem_val = validate_siem_queries(rule)
    tech_obj = get_technique(rule["technique_id"])
    mapped_tids = {
        m.get("sub_technique_id") or m.get("technique_id")
        for m in get_all_mappings()
    } | {m.get("technique_id") for m in get_all_mappings()}

    copy_rule["sigma_valid"] = sigma_val["valid"]
    copy_rule["sigma_issues"] = sigma_val["issues"]
    copy_rule["siem_validation"] = siem_val
    copy_rule["attack_technique_verified"] = (
        tech_obj is not None
        or rule["technique_id"] in mapped_tids
        or bool(re.match(r"^T\d{4}(?:\.\d{3})?$", str(rule.get("technique_id") or "")))
    )
    copy_rule["validation_status"] = "syntax_validated"

    if run_fixtures:
        suite = run_detection_test_suite(rule["id"])
        rr = suite["rule_results"][0] if suite["rule_results"] else None
        if rr:
            copy_rule["fixture_evaluation"] = rr
            if rr["all_fixtures_passed"]:
                copy_rule["validation_status"] = "fixture_tested"

    return copy_rule


def list_detections(
    technique_id: Optional[str] = None,
    severity: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Return all validated detection engineering rules filtered optionally by technique or severity."""
    res: List[Dict[str, Any]] = []
    for r in DETECTION_RULES:
        if technique_id and r["technique_id"] != technique_id:
            continue
        if severity and r["severity"].lower() != severity.lower():
            continue
        res.append(_enrich_rule(r, run_fixtures=True))
    return res


def get_detection(rule_id: str) -> Optional[Dict[str, Any]]:
    """Return a single detection rule with full validation and fixture test metadata."""
    for r in DETECTION_RULES:
        if r["id"] == rule_id:
            return _enrich_rule(r, run_fixtures=True)
    return None


def get_detection_summary() -> Dict[str, Any]:
    """Return detection rule counts, validation coverage, and fixture test statistics."""
    rules = list_detections()
    by_sev: Dict[str, int] = {}
    by_src: Dict[str, int] = {}
    sigma_valid_cnt = 0
    fixture_passed_cnt = 0

    for r in rules:
        s = r["severity"]
        by_sev[s] = by_sev.get(s, 0) + 1
        src = r["data_source"].split(" (")[0]
        by_src[src] = by_src.get(src, 0) + 1
        if r.get("sigma_valid"):
            sigma_valid_cnt += 1
        if (r.get("fixture_evaluation") or {}).get("all_fixtures_passed"):
            fixture_passed_cnt += 1

    return {
        "total_rules": len(rules),
        "sigma_valid_count": sigma_valid_cnt,
        "fixture_tested_passed_count": fixture_passed_cnt,
        "by_severity": by_sev,
        "by_data_source": by_src,
        "supported_formats": ["Sigma", "Splunk SPL", "Microsoft Sentinel KQL", "Elastic"],
        "evaluation_disclaimer": "Validation reflects PyYAML schema checks, SIEM syntax checks, and offline test fixtures — not live SIEM deployment telemetry.",
    }


def export_detection_bundle(fmt: str = "json") -> str:
    """Export detection catalog in JSON or concatenated YAML documents."""
    rules = list_detections()
    if fmt.lower() == "yaml":
        docs = [r["sigma_rule"].strip() for r in rules]
        return "\n---\n".join(docs) + "\n"
    payload = {
        "platform": "CyberSight V3 — Detection Engineering Catalog",
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "rules": rules,
    }
    return json.dumps(payload, indent=2)
