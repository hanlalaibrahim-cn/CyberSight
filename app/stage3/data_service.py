"""CyberSight V3 Stage 3 — Normalized data service.

Loads and caches selected normalized dataset files from processed/.
All access is through file_security to prevent path traversal.
Returns raw Python structures; callers decide interpretation.

No CVE, CVSS or external risk data is fabricated.
Where data is unavailable, explicit None / empty list is returned.
"""
from __future__ import annotations

import json
import logging
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

log = logging.getLogger("cybersight.stage3.data_service")

_lock = threading.RLock()
_cache: Dict[str, Any] = {}

# Project root is three levels up: app/stage3/__init__.py -> app/ -> cybersight_v3/
_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
_PROCESSED = _PROJECT_ROOT / "processed"


def _load(relative: str) -> Any:
    """Load a JSON file from processed/. Returns None if file missing."""
    if relative in _cache:
        return _cache[relative]
    path = (_PROCESSED / relative).resolve()
    # Security: must remain inside _PROCESSED
    try:
        path.relative_to(_PROCESSED.resolve())
    except ValueError:
        log.error("Path traversal blocked: %s", relative)
        return None
    if not path.is_file():
        log.warning("Data file not found: %s", path)
        return None
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        with _lock:
            _cache[relative] = data
        return data
    except (json.JSONDecodeError, OSError) as exc:
        log.error("Failed to load %s: %s", path, exc)
        return None


def _value_list(relative: str) -> List[dict]:
    """Load a supplemental file that wraps records in {"value": [...]}."""
    data = _load(relative)
    if not data:
        return []
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        return data.get("value", data.get("records", []))
    return []


def invalidate_cache() -> None:
    """Clear all cached data (for testing or reload)."""
    with _lock:
        _cache.clear()


# -------------------------------------------------------------------------
# Public loaders
# -------------------------------------------------------------------------

def get_users() -> List[dict]:
    return _load("normalized/users/users.json") or []


def get_computers() -> List[dict]:
    return _load("normalized/computers/computers.json") or []


def get_bloodhound_computers() -> List[dict]:
    return _load("normalized/bloodhound/computers.json") or []


def get_groups() -> List[dict]:
    return _load("normalized/groups/groups.json") or []


def get_privileged_groups() -> List[dict]:
    return _load("normalized/groups/privileged_groups.json") or []


def get_direct_memberships() -> List[dict]:
    return _load("normalized/groups/memberships_direct.json") or []


def get_indirect_memberships() -> List[dict]:
    return _load("normalized/groups/memberships_indirect_derived.json") or []


def get_acl_aces() -> List[dict]:
    return _load("normalized/acl/acl_aces.json") or []


def get_highvalue_acls() -> List[dict]:
    return _load("normalized/acl/highvalue_acls.json") or []


def get_nmap_hosts() -> List[dict]:
    return _load("normalized/nmap/hosts.json") or []


def get_nmap_tcp_ports() -> List[dict]:
    return _load("normalized/nmap/ports_tcp.json") or []


def get_nmap_udp_ports() -> List[dict]:
    return _load("normalized/nmap/ports_udp.json") or []


def get_smb_shares() -> List[dict]:
    return _load("normalized/network/smb_shares.json") or []


def get_rdp_winrm() -> List[dict]:
    data = _load("normalized/network/rdp_winrm.json")
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        return [data]
    return []


def get_firewall_profiles() -> List[dict]:
    return _load("normalized/network/firewall_profiles.json") or []


def get_network_services() -> List[dict]:
    return _load("normalized/network/services.json") or []


def get_domain_controllers() -> List[dict]:
    return _load("normalized/domain/domain_controllers.json") or []


def get_domain_info() -> Optional[dict]:
    data = _load("normalized/domain/domain_info.json")
    if isinstance(data, list):
        return data[0] if data else None
    return data


def get_delegation_records() -> List[dict]:
    return _load("normalized/delegation/delegation_records.json") or []


def get_bloodhound_relationships() -> List[dict]:
    return _load("normalized/bloodhound/relationships.json") or []


def get_sessions() -> List[dict]:
    return _load("normalized/sessions/quser_sessions.json") or []


# ---- Supplemental

def get_adcs_templates() -> List[dict]:
    return _value_list("normalized_supplemental/adcs_certificate_template.json")


def get_adcs_enterprise_ca() -> List[dict]:
    return _value_list("normalized_supplemental/adcs_enterprise_ca.json")


def get_adcs_ca_config() -> List[dict]:
    return _value_list("normalized_supplemental/adcs_ca_configuration.json")


def get_adcs_ca_permissions() -> List[dict]:
    return _value_list("normalized_supplemental/adcs_ca_permission.json")


def get_adcs_published_templates() -> List[dict]:
    return _value_list("normalized_supplemental/adcs_published_template.json")


def get_adcs_template_permissions() -> List[dict]:
    return _value_list("normalized_supplemental/adcs_template_permission.json")


def get_kerberoast_candidates() -> List[dict]:
    return _value_list("normalized_supplemental/kerberoast_candidate.json")


def get_domain_password_policy() -> Optional[dict]:
    records = _value_list("normalized_supplemental/domain_password_policy.json")
    return records[0] if records else None


def get_defender_status() -> Optional[dict]:
    records = _value_list("normalized_supplemental/defender_status.json")
    return records[0] if records else None


def get_delegation_detail() -> List[dict]:
    data = _load("normalized_supplemental/delegation_detail.json")
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        return [data]
    return []


def get_host_services() -> List[dict]:
    return _value_list("normalized_supplemental/host_service.json")


def get_installed_hotfixes() -> List[dict]:
    return _value_list("normalized_supplemental/installed_hotfix.json")


def get_local_group_members() -> List[dict]:
    return _value_list("normalized_supplemental/local_group_member.json")


def get_service_account_details() -> List[dict]:
    return _value_list("normalized_supplemental/service_account_detail.json")


def get_smb_server_config() -> Optional[dict]:
    records = _value_list("normalized_supplemental/smb_server_configuration.json")
    return records[0] if records else None


def get_data_quality_notes() -> List[dict]:
    data = _load("normalized_supplemental/data_quality_notes.json")
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        return data.get("value", [])
    return []


def get_interactive_sessions() -> List[dict]:
    return _value_list("normalized_supplemental/interactive_session.json")


def get_kerberos_policy() -> Optional[dict]:
    records = _value_list("normalized_supplemental/kerberos_policy_json.json")
    return records[0] if records else None


def get_host_os_details() -> List[dict]:
    return _value_list("normalized_supplemental/host_os_details.json")


def get_domain_security_policy() -> Optional[dict]:
    records = _value_list("normalized_supplemental/domain_security_policy.json")
    return records[0] if records else None


def get_host_security_policy() -> List[dict]:
    return _value_list("normalized_supplemental/host_security_policy.json")


def get_gpo_report() -> List[dict]:
    return _value_list("normalized_supplemental/gpo_report.json")


def get_smb_client_config() -> Optional[dict]:
    records = _value_list("normalized_supplemental/smb_client_configuration.json")
    return records[0] if records else None


def get_dataset_summary() -> dict:
    """Return a summary of available dataset files and record counts."""
    summary = {}
    checks = [
        ("users", get_users),
        ("computers", get_computers),
        ("groups", get_groups),
        ("privileged_groups", get_privileged_groups),
        ("direct_memberships", get_direct_memberships),
        ("acl_aces", get_acl_aces),
        ("highvalue_acls", get_highvalue_acls),
        ("nmap_hosts", get_nmap_hosts),
        ("nmap_tcp_ports", get_nmap_tcp_ports),
        ("smb_shares", get_smb_shares),
        ("rdp_winrm", get_rdp_winrm),
        ("domain_controllers", get_domain_controllers),
        ("bloodhound_relationships", get_bloodhound_relationships),
        ("adcs_templates", get_adcs_templates),
        ("kerberoast_candidates", get_kerberoast_candidates),
        ("data_quality_notes", get_data_quality_notes),
        ("delegation_records", get_delegation_records),
        ("local_group_members", get_local_group_members),
        ("host_services", get_host_services),
        ("installed_hotfixes", get_installed_hotfixes),
    ]
    for name, fn in checks:
        try:
            result = fn()
            summary[name] = len(result) if isinstance(result, list) else (1 if result else 0)
        except Exception as exc:
            summary[name] = f"error: {exc}"
    return summary
