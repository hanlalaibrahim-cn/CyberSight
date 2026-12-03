"""CyberSight V3 — Isolated Graph Remediation & What-If Simulation Engine.

Performs non-destructive what-if remediation analysis by deep-cloning the validated
Active Directory Graph (`ag_data.Graph`), removing or hardening affected edges and
node security attributes strictly on the isolated copy, recalculating candidate attack
paths (`ag_paths.build_candidates`), and recomputing residual CyberSight risk scores
(`stage3.risk_engine.calculate_risk`).

Strict Isolation Guarantee:
- Never mutates the cached authoritative Graph in `graph_service`.
- Distinguishes structural graph-edge remediations (which sever topology paths)
  from configuration/policy remediations (which resolve findings and recalculate
  risk scores without falsely claiming edge removals).
"""
from __future__ import annotations

import copy
import logging
from typing import Any, Dict, List, Optional, Set, Tuple

log = logging.getLogger("cybersight.remediation_engine")

# Built-in Tier-0 principals preserved during non-builtin ACL / logon cleanup
_BUILTIN_TIER0_SUFFIXES = (
    "-512",         # Domain Admins
    "-519",         # Enterprise Admins
    "-516",         # Enterprise Domain Controllers
    "-498",         # Enterprise Read-Only Domain Controllers
    "S-1-5-32-544", # BUILTIN\\Administrators
    "S-1-5-18",     # LOCAL SYSTEM
)

REMEDIATION_CATALOG: List[Dict[str, Any]] = [
    {
        "id": "REM-001",
        "title": "Revoke Dangerous ACLs on Privileged Objects & Groups",
        "category": "Access Control Hardening",
        "action_type": "graph_acl",
        "acl_rights": ["GenericAll", "WriteDacl", "WriteOwner", "ForceChangePassword", "AllExtendedRights", "Owns"],
        "finding_types": ["acl_abuse", "dangerous_acl"],
        "finding_title_keywords": ["privileged", "acl", "genericall", "writedacl"],
        "target_findings": ["F-"],
        "powershell_command": "Get-ADObject -Filter * | ForEach-Object { # Remove non-default GenericAll/WriteDacl/WriteOwner/ForceChangePassword ACEs }",
        "effort": "Medium (Requires Delegation Audit)",
        "effort_weight": 2.0,
        "description": (
            "Eliminates non-builtin GenericAll, WriteDacl, WriteOwner, ForceChangePassword, "
            "AllExtendedRights, and Owns ACEs across AD identities, computers, and Tier-0 groups."
        ),
        "simulated_removals": ["GenericAll", "WriteDacl", "WriteOwner", "ForceChangePassword", "AllExtendedRights", "Owns"],
    },
    {
        "id": "REM-006",
        "title": "Restrict Non-Tier-0 Remote Desktop (CanRDP) & Local Admin (AdminTo) on DCs",
        "category": "Remote Access & Lateral Movement",
        "action_type": "graph_remote",
        "edge_categories": ["rdp", "admin"],
        "finding_types": ["service_exposure"],
        "finding_title_keywords": ["rdp", "winrm", "smb", "remote"],
        "target_findings": ["F-"],
        "powershell_command": "Set-GPRegistryValue -Name 'DC Hardening' -Key 'HKLM\\System\\CurrentControlSet\\Control\\Terminal Server' -ValueName 'fDenyTSConnections' -Value 1",
        "effort": "Low-Medium (GPO User Rights Assignment)",
        "effort_weight": 1.5,
        "description": (
            "Revokes non-Tier-0 CanRDP and AdminTo rights targeting Domain Controllers and servers "
            "(e.g., Baratheon, Small Council, DragonRider lateral logon permissions)."
        ),
        "simulated_removals": ["CanRDP", "AdminTo"],
    },
    {
        "id": "REM-007",
        "title": "Revoke Non-Default AddSelf, AddMember & GenericWrite ACLs",
        "category": "Group Membership & Write Protection",
        "action_type": "graph_acl",
        "acl_rights": ["AddSelf", "AddMember", "GenericWrite", "AddKeyCredentialLink"],
        "finding_types": ["acl_abuse", "group_membership_abuse"],
        "finding_title_keywords": ["addself", "genericwrite", "privileged"],
        "target_findings": ["F-"],
        "powershell_command": "dsacls 'CN=Small Council,DC=sevenkingdoms,DC=local' /R <Principal>",
        "effort": "Low (Targeted ACE Cleanup)",
        "effort_weight": 1.2,
        "description": (
            "Removes unprivileged AddSelf, AddMember, GenericWrite, and AddKeyCredentialLink ACEs "
            "that enable unauthorized group self-enrollment or target account takeover."
        ),
        "simulated_removals": ["AddSelf", "AddMember", "GenericWrite", "AddKeyCredentialLink"],
    },
    {
        "id": "REM-002",
        "title": "Enforce Kerberos Preauthentication (Disable AS-REP Roasting)",
        "category": "Authentication Hardening",
        "action_type": "config_asrep",
        "acl_rights": [],
        "finding_types": ["as_rep_roasting", "kerberoasting"],
        "finding_title_keywords": ["as-rep", "preauth", "kerberoast", "spn"],
        "target_findings": ["F-"],
        "powershell_command": "Set-ADAccountControl -Identity <Account> -DoesNotRequirePreAuth $false",
        "effort": "Low (Single Attribute Toggle)",
        "effort_weight": 1.0,
        "description": (
            "Requires Kerberos pre-authentication for all accounts and mitigates offline TGT/TGS cracking "
            "by clearing DONT_REQ_PREAUTH on vulnerable principals."
        ),
        "simulated_removals": ["DontReqPreauth", "AS-REP"],
    },
    {
        "id": "REM-003",
        "title": "Disable Unconstrained Kerberos Delegation on Computers",
        "category": "Kerberos Delegation Control",
        "action_type": "config_delegation",
        "acl_rights": [],
        "finding_types": ["delegation_weakness", "unconstrained_delegation", "kerberos_delegation"],
        "finding_title_keywords": ["delegation"],
        "target_findings": ["F-"],
        "powershell_command": "Set-ADComputer -Identity <Host> -TrustedForDelegation $false",
        "effort": "Medium (Verify App Requirements)",
        "effort_weight": 2.0,
        "description": (
            "Removes TrustedForDelegation (TRUSTED_FOR_DELEGATION) flags to prevent TGT harvesting "
            "and unconstrained impersonation on exposed systems."
        ),
        "simulated_removals": ["UnconstrainedDelegation", "AllowedToDelegate"],
    },
    {
        "id": "REM-004",
        "title": "Enforce Strong Domain Password Policy & Account Lockout",
        "category": "Identity Policy Hardening",
        "action_type": "config_password_policy",
        "acl_rights": [],
        "finding_types": ["password_policy_weakness"],
        "target_findings": ["F-"],
        "powershell_command": "Set-ADDefaultDomainPasswordPolicy -Identity (Get-ADDomain).DNSRoot -MinPasswordLength 14 -ComplexityEnabled $true -LockoutThreshold 5",
        "effort": "Low (Default Domain Policy GPO)",
        "effort_weight": 1.0,
        "description": (
            "Mandates 14+ character passwords, complexity enforcement, bounded maximum password age, "
            "and account lockout thresholds against password spraying."
        ),
        "simulated_removals": ["WeakPasswordPolicy"],
    },
    {
        "id": "REM-005",
        "title": "Harden ADCS Certificate Templates (Disable ESC1 Subject Supply)",
        "category": "ADCS PKI Hardening",
        "action_type": "config_adcs",
        "acl_rights": [],
        "finding_types": ["adcs_weakness", "adcs_misconfiguration", "adcs_exposure"],
        "finding_title_keywords": ["adcs", "certificate", "esc1"],
        "target_findings": ["F-"],
        "powershell_command": "certutil -dsTemplate <TemplateName> msPKI-Certificate-Name-Flag -1",
        "effort": "High (PKI Change Control)",
        "effort_weight": 3.0,
        "description": (
            "Disables CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT on enrollable certificate templates "
            "and restricts enrollment ACLs to prevent ESC1 identity impersonation."
        ),
        "simulated_removals": ["CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT", "ESC1"],
    },
]


def _is_builtin_tier0(node_id: str) -> bool:
    u = str(node_id or "").upper()
    return u.endswith(_BUILTIN_TIER0_SUFFIXES)


def _action_map() -> Dict[str, Dict[str, Any]]:
    return {a["id"]: a for a in REMEDIATION_CATALOG}


def list_remediation_actions() -> List[Dict[str, Any]]:
    """Return all supported remediation catalog actions."""
    return [dict(a) for a in REMEDIATION_CATALOG]


def get_remediation_action(action_id: str) -> Optional[Dict[str, Any]]:
    """Return a single remediation action by ID."""
    for a in REMEDIATION_CATALOG:
        if a["id"] == action_id:
            return dict(a)
    return None


def _score_simulated_paths(raw_paths: List[dict], findings_sim: List[dict]) -> List[dict]:
    """Enrich raw `ag_paths.build_candidates` paths with stable IDs and CyberSight risk scores."""
    from .stage3.path_engine import _stable_path_id, _assess_feasibility, _link_findings_to_path
    from .stage3.risk_engine import calculate_risk

    findings_map = {f["finding_id"]: f for f in findings_sim if f.get("finding_id")}
    enriched: List[dict] = []
    for p in raw_paths:
        spid = _stable_path_id(p)
        feas, feas_reason = _assess_feasibility(p)
        linked = _link_findings_to_path(p, findings_sim)
        p_copy = dict(p)
        p_copy["stable_path_id"] = spid
        p_copy["feasibility"] = feas
        p_copy["feasibility_reason"] = feas_reason
        p_copy["finding_ids"] = linked
        p_copy["validation_status"] = "not_validated"
        p_copy["risk"] = calculate_risk(p_copy, findings_map)
        enriched.append(p_copy)
    return enriched


def _path_score(p: dict) -> float:
    r = p.get("risk") or {}
    return float(r.get("cybersight_risk_score", r.get("veytrix_risk_score", 0.0)))


def _apply_actions_to_clone(
    G_sim: Any,
    findings_sim: List[dict],
    selected_actions: List[Dict[str, Any]],
) -> Tuple[List[dict], List[dict], List[str], Set[str]]:
    """Mutate ONLY G_sim and return (filtered_findings, removed_edges, modified_nodes, resolved_finding_types)."""
    rights_to_remove: Set[str] = set()
    categories_to_remove: Set[str] = set()
    finding_types_resolved: Set[str] = set()
    finding_keywords: Set[str] = set()
    modified_nodes: List[str] = []

    for act in selected_actions:
        for right in act.get("acl_rights", []):
            rights_to_remove.add(right)
        for cat in act.get("edge_categories", []):
            categories_to_remove.add(cat)
        for ft in act.get("finding_types", []):
            finding_types_resolved.add(ft)
        for kw in act.get("finding_title_keywords", []):
            finding_keywords.add(kw.lower())

    kept_edges: List[dict] = []
    removed_edges: List[dict] = []

    for edge in G_sim.edges:
        cat = str(edge.get("category") or "").lower()
        src = str(edge.get("source_id") or "")
        right = str((edge.get("attributes") or {}).get("right") or "")

        remove_edge = False
        if cat == "acl" and right in rights_to_remove and not _is_builtin_tier0(src):
            remove_edge = True
        elif cat in categories_to_remove and not _is_builtin_tier0(src):
            remove_edge = True

        if remove_edge:
            removed_edges.append({
                "edge_id": edge.get("edge_id"),
                "source_id": src,
                "target_id": edge.get("target_id"),
                "category": cat,
                "edge_type": edge.get("edge_type"),
                "right": right or cat.upper(),
            })
        else:
            kept_edges.append(edge)

    G_sim.edges = kept_edges

    # Apply node attribute hardening on isolated copy for configuration controls
    action_ids = {a["id"] for a in selected_actions}
    for nid, node in G_sim.nodes.items():
        attrs = node.get("attributes") if isinstance(node.get("attributes"), dict) else None
        if "REM-002" in action_ids:
            if node.get("dont_req_preauth") or (attrs and attrs.get("dont_req_preauth")):
                node["dont_req_preauth"] = False
                if attrs is not None:
                    attrs["dont_req_preauth"] = False
                modified_nodes.append(str(node.get("label") or nid))
        if "REM-003" in action_ids:
            if node.get("unconstrained_delegation") or (attrs and attrs.get("unconstrained_delegation")):
                node["unconstrained_delegation"] = False
                if attrs is not None:
                    attrs["unconstrained_delegation"] = False
                modified_nodes.append(str(node.get("label") or nid))

    def _is_finding_resolved(finding: dict) -> bool:
        ft = str(finding.get("finding_type") or "")
        if ft in finding_types_resolved:
            return True
        title = str(finding.get("title") or "").lower()
        return any(kw in title for kw in finding_keywords)

    filtered_findings = [f for f in findings_sim if not _is_finding_resolved(f)]
    actually_resolved_types = {str(f.get("finding_type") or "") for f in findings_sim if _is_finding_resolved(f)}
    return filtered_findings, removed_edges, sorted(set(modified_nodes)), actually_resolved_types


def simulate_remediations(selected_action_ids: List[str]) -> Dict[str, Any]:
    """Run isolated graph copy what-if remediation simulation.

    Clones the authoritative Graph, applies targeted structural edge removals and
    attribute hardening on the clone, recomputes attack paths via `ag_paths.build_candidates()`,
    recalculates risk scores via `stage3.risk_engine.calculate_risk()`, and reports exact
    before/after deltas.
    """
    import ag_paths
    from .graph_service import get_graph
    from .stage3.path_engine import build_stage3_paths
    from .stage3.findings_engine import generate_findings

    catalog = _action_map()
    clean_ids = [aid for aid in (selected_action_ids or []) if aid in catalog]
    selected_actions = [catalog[aid] for aid in clean_ids]

    G_auth = get_graph()
    auth_nodes_before = len(G_auth.nodes)
    auth_edges_before = len(G_auth.edges)

    baseline_paths_data = build_stage3_paths()
    baseline_paths = baseline_paths_data.get("paths", [])
    baseline_findings = generate_findings()

    before_by_id = {p["stable_path_id"]: p for p in baseline_paths if p.get("stable_path_id")}
    scores_before = [_path_score(p) for p in baseline_paths]
    cum_risk_before = round(sum(scores_before), 2)
    avg_risk_before = round(cum_risk_before / len(scores_before), 2) if scores_before else 0.0
    targets_before = {
        str((p.get("target_asset") or {}).get("label") or "")
        for p in baseline_paths
        if (p.get("target_asset") or {}).get("label")
    }

    if not selected_actions:
        return {
            "simulation_mode": "Isolated Graph Copy + ag_paths Recomputation",
            "authoritative_graph_preserved": True,
            "selected_actions": [],
            "paths_before": len(baseline_paths),
            "paths_after": len(baseline_paths),
            "paths_eliminated": 0,
            "risk_reduction_pct": 0.0,
            "avg_risk_before": avg_risk_before,
            "avg_risk_after": avg_risk_before,
            "cumulative_risk_before": cum_risk_before,
            "cumulative_risk_after": cum_risk_before,
            "edges_removed_count": 0,
            "removed_edges_sample": [],
            "modified_nodes": [],
            "findings_before": len(baseline_findings),
            "findings_after": len(baseline_findings),
            "findings_resolved_count": 0,
            "newly_unreachable_targets": [],
            "severed_paths": [],
            "remaining_paths": [
                {
                    "path_id": p.get("stable_path_id"),
                    "start": (p.get("start_principal") or {}).get("label"),
                    "target": (p.get("target_asset") or {}).get("label"),
                    "risk_score": _path_score(p),
                }
                for p in baseline_paths[:20]
            ],
        }

    # Deep clone authoritative graph cleanly — original graph stays untouched
    G_sim = copy.deepcopy(G_auth)
    filtered_findings, removed_edges, modified_nodes, resolved_ftypes = _apply_actions_to_clone(
        G_sim, baseline_findings, selected_actions
    )

    # Recompute candidate paths strictly from mutated isolated graph copy
    recomputed = ag_paths.build_candidates(G_sim)
    after_paths = _score_simulated_paths(recomputed.get("paths", []), filtered_findings)

    # Safety assertion that authoritative graph was never altered
    assert len(G_auth.nodes) == auth_nodes_before and len(G_auth.edges) == auth_edges_before

    after_by_id = {p["stable_path_id"]: p for p in after_paths if p.get("stable_path_id")}
    severed_ids = sorted(set(before_by_id.keys()) - set(after_by_id.keys()))
    newly_surfaced_ids = sorted(set(after_by_id.keys()) - set(before_by_id.keys()))

    severed_paths = [
        {
            "path_id": sid,
            "start": (before_by_id[sid].get("start_principal") or {}).get("label"),
            "target": (before_by_id[sid].get("target_asset") or {}).get("label"),
            "risk_score": _path_score(before_by_id[sid]),
        }
        for sid in severed_ids
    ]
    severed_paths.sort(key=lambda item: -item["risk_score"])

    remaining_paths = [
        {
            "path_id": p.get("stable_path_id"),
            "start": (p.get("start_principal") or {}).get("label"),
            "target": (p.get("target_asset") or {}).get("label"),
            "risk_score": _path_score(p),
        }
        for p in sorted(after_paths, key=lambda item: -_path_score(item))
    ]

    scores_after = [_path_score(p) for p in after_paths]
    cum_risk_after = round(sum(scores_after), 2)
    avg_risk_after = round(cum_risk_after / len(scores_after), 2) if scores_after else 0.0

    risk_reduction_pct = (
        round(max(0.0, min(100.0, ((cum_risk_before - cum_risk_after) / cum_risk_before) * 100.0)), 1)
        if cum_risk_before > 0
        else 0.0
    )

    targets_after = {
        str((p.get("target_asset") or {}).get("label") or "")
        for p in after_paths
        if (p.get("target_asset") or {}).get("label")
    }
    newly_unreachable = sorted(targets_before - targets_after)

    findings_resolved_count = max(0, len(baseline_findings) - len(filtered_findings))

    return {
        "simulation_mode": "Isolated Graph Copy + ag_paths Recomputation",
        "authoritative_graph_preserved": True,
        "selected_actions": [dict(a) for a in selected_actions],
        "paths_before": len(baseline_paths),
        "paths_after": len(after_paths),
        "paths_eliminated": len(severed_ids),
        "newly_surfaced_alt_paths": len(newly_surfaced_ids),
        "risk_reduction_pct": risk_reduction_pct,
        "avg_risk_before": avg_risk_before,
        "avg_risk_after": avg_risk_after,
        "cumulative_risk_before": cum_risk_before,
        "cumulative_risk_after": cum_risk_after,
        "edges_removed_count": len(removed_edges),
        "removed_edges_sample": removed_edges[:25],
        "modified_nodes": modified_nodes,
        "findings_before": len(baseline_findings),
        "findings_after": len(filtered_findings),
        "findings_resolved_count": findings_resolved_count,
        "resolved_finding_types": sorted(resolved_ftypes),
        "newly_unreachable_targets": newly_unreachable,
        "severed_paths": severed_paths,
        "remaining_paths": remaining_paths[:25],
        "topology_unchanged_note": (
            "No topological ACL/Admin/RDP graph edges were removed by the selected configuration "
            "controls; risk reduction reflects resolved configuration findings."
            if len(removed_edges) == 0 and findings_resolved_count > 0
            else ""
        ),
    }


def get_ranked_remediations() -> List[Dict[str, Any]]:
    """Rank remediation actions by real isolated-simulation impact and ROI."""
    ranked: List[Dict[str, Any]] = []
    for act in REMEDIATION_CATALOG:
        sim = simulate_remediations([act["id"]])
        effort_w = float(act.get("effort_weight", 2.0))
        impact_score = (
            sim["paths_eliminated"] * 10.0
            + sim["risk_reduction_pct"] * 1.5
            + sim["findings_resolved_count"] * 2.5
        )
        roi = round(impact_score / max(effort_w, 0.5), 1)
        priority = (
            "1 - Critical Priority"
            if (sim["paths_eliminated"] >= 3 or sim["risk_reduction_pct"] >= 15.0 or sim["findings_resolved_count"] >= 4)
            else "2 - High Priority"
        )
        ranked.append({
            "action": dict(act),
            "priority": priority,
            "paths_blocked": sim["paths_eliminated"],
            "edges_removed": sim["edges_removed_count"],
            "findings_resolved": sim["findings_resolved_count"],
            "risk_reduction_pct": sim["risk_reduction_pct"],
            "roi_score": roi,
        })

    ranked.sort(key=lambda item: (-item["roi_score"], -item["paths_blocked"], item["action"]["id"]))
    return ranked
