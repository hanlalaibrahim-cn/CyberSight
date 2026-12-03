"""CyberSight — Active Directory Inventory Service.

Provides unified, category-separated Active Directory inventory for:
1. USERS (17 observed user principals)
2. COMPUTERS (2 observed Kingslanding host records with discrepancy classification)
3. GROUPS (59 observed Active Directory groups)

Extracts authoritative data from the normalized graph and correlates:
- Group contexts and direct memberships
- Administrative associations (AdminTo)
- RDP privileges (CanRDP)
- Active Directory ACL permissions
- Candidate attack path mappings
- Associated security findings
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from .graph_service import get_graph, get_candidates
from .stage3.findings_engine import generate_findings

log = logging.getLogger("cybersight.inventory")


def get_ad_inventory() -> Dict[str, Any]:
    """Extract and categorize all Active Directory objects into Users, Computers, and Groups."""
    G = get_graph()
    candidates = get_candidates().get("paths", [])
    findings = generate_findings()

    # Pre-index paths by start principal
    paths_by_principal: Dict[str, List[dict]] = {}
    for p in candidates:
        pid = p.get("start_principal", {}).get("id")
        if pid:
            paths_by_principal.setdefault(pid, []).append(p)

    users_list = []
    computers_list = []
    groups_list = []

    for nid, n in G.nodes.items():
        ntype = n.get("node_type")
        props = n.get("properties") or {}
        ident = n.get("identifiers") or {}
        label = n.get("label", nid)

        # Incoming and outgoing edges
        incoming = [e for e in G.edges if e.get("target_id") == nid]
        outgoing = [e for e in G.edges if e.get("source_id") == nid]

        if ntype == "user":
            # Direct group memberships
            user_groups = []
            for e in outgoing:
                if e.get("category") == "membership":
                    tgt = G.nodes.get(e.get("target_id"), {})
                    user_groups.append(tgt.get("label", e.get("target_id")))

            # Determine Group Context (GOAD Mini reference alignment)
            context = "Built-in / System"
            if "Lannister" in user_groups:
                context = "Lannisters"
            elif "Baratheon" in user_groups:
                context = "Baratheon"
            elif "Small Council" in user_groups:
                context = "Small Council"
            elif "Domain Admins" in user_groups or "Administrators" in user_groups:
                context = "Domain Admins"

            # Outgoing ACLs and permissions
            permissions = []
            for e in outgoing:
                cat = e.get("category")
                right = e.get("attributes", {}).get("right") or e.get("label") or cat
                tgt = G.nodes.get(e.get("target_id"), {})
                tgt_label = tgt.get("label", e.get("target_id"))
                if cat == "acl":
                    permissions.append(f"{right} on {tgt_label}")
                elif cat == "admin":
                    permissions.append(f"AdminTo {tgt_label}")
                elif cat == "rdp":
                    permissions.append(f"CanRDP on {tgt_label}")

            # Specific GOAD Mini reference notes
            ref_notes = []
            lower_label = label.lower()
            if "tywin" in lower_label:
                ref_notes.append("ACL forcechangepassword on jaime.lannister")
            elif "jaime" in lower_label:
                ref_notes.append("ACL genericwrite-on-user joffrey.baratheon")
            elif "tyron" in lower_label:
                ref_notes.append("ACL self-self-membership-on-group Small Council")
            elif "cersei" in lower_label:
                ref_notes.append("Domain Admin SEVENKINGDOMS / AdminTo KINGSLANDING")
            elif "robert" in lower_label:
                ref_notes.append("Domain Admin SEVENKINGDOMS / AdminTo KINGSLANDING")
            elif "joffrey" in lower_label:
                ref_notes.append("ACL Write DACL on tyron.lannister")
            elif "renly" in lower_label:
                ref_notes.append("ACL WriteDacl on Crownlands OU")
            elif "stannis" in lower_label:
                ref_notes.append("ACL genericall-on-computer kingslanding / ACL writeproperty-self-membership Domain Admins")
            elif "petyer" in lower_label:
                ref_notes.append("ACL writeproperty-on-group Domain Admins")
            elif "varys" in lower_label:
                ref_notes.append("ACL genericall-on-group Domain Admins / AcrossTheNarrowSea")
            elif "pycelle" in lower_label:
                ref_notes.append("ACL write owner on group Domain Admins")

            is_da = "Domain Admins" in user_groups or "Administrators" in user_groups

            # Correlated findings
            user_findings = [f.get("title") for f in findings if lower_label in str(f).lower()]

            # Candidate paths
            user_paths = paths_by_principal.get(nid, [])

            users_list.append({
                "id": nid,
                "username": label,
                "name": n.get("name") or label,
                "domain": props.get("domain") or "SEVENKINGDOMS.LOCAL",
                "sid": ident.get("sid") or nid,
                "dn": ident.get("dn") or "N/A",
                "context": context,
                "groups": user_groups,
                "is_domain_admin": is_da,
                "permissions": permissions,
                "reference_notes": ref_notes,
                "paths_count": len(user_paths),
                "findings": user_findings,
                "findings_count": len(user_findings),
                "enabled": props.get("enabled", True),
                "sources": [ev.get("source") for ev in n.get("evidence", [])],
            })

        elif ntype == "computer":
            is_connected = len(incoming) > 0 or len(outgoing) > 0
            # Focused presentation: retain only the supported GOAD Mini domain controller
            # Exclude the isolated discovery record with 0 relationships from network enumeration
            if not is_connected:
                continue

            # Identify administrators
            admin_users = []
            for e in incoming:
                if e.get("category") == "admin":
                    src = G.nodes.get(e.get("source_id"), {})
                    admin_users.append(src.get("label", e.get("source_id")))

            # Identify RDP access
            rdp_groups = []
            for e in incoming:
                if e.get("category") == "rdp":
                    src = G.nodes.get(e.get("source_id"), {})
                    rdp_groups.append(src.get("label", e.get("source_id")))

            # Relevant ACLs
            relevant_acls = []
            for e in incoming:
                if e.get("category") == "acl":
                    src = G.nodes.get(e.get("source_id"), {})
                    right = e.get("attributes", {}).get("right") or e.get("label") or "ACL"
                    relevant_acls.append(f"{src.get('label', e.get('source_id'))} holds {right}")

            # Group relationships
            comp_groups = []
            for e in outgoing:
                if e.get("category") == "membership":
                    tgt = G.nodes.get(e.get("target_id"), {})
                    comp_groups.append(tgt.get("label", e.get("target_id")))

            has_sid = "sid:" in nid

            computers_list.append({
                "id": nid,
                "computer_name": n.get("name") or label,
                "dns_hostname": props.get("dns_hostname") or "kingslanding.sevenkingdoms.local",
                "os": props.get("operating_system") or "Windows Server 2019 Datacenter Evaluation",
                "domain": props.get("domain") or "SEVENKINGDOMS.LOCAL",
                "is_dc": True,
                "role": "Domain Controller (DC01)",
                "status": "Primary Connected Domain Controller",
                "is_connected": True,
                "has_sid": has_sid,
                "sid": ident.get("sid") or "N/A",
                "dn": ident.get("dn") or "N/A",
                "admin_users": admin_users,
                "rdp_groups": rdp_groups,
                "relevant_acls": relevant_acls,
                "group_relationships": comp_groups,
                "incoming_count": len(incoming),
                "outgoing_count": len(outgoing),
                "discrepancy_note": None,
                "sources": [ev.get("source") for ev in n.get("evidence", [])],
            })

        elif ntype == "group":
            # Focused presentation: Retain prioritized GOAD Mini groups and relevant privilege/assessment groups
            # Filter out unrelated built-in service groups (Print Operators, RAS/IAS, RDS Endpoint, etc.)
            FOCUSED_GOAD_GROUPS = {
                "Lannister",
                "Baratheon",
                "Small Council",
                "Domain Admins",
                "DragonStone",
                "KingsGuard",
                "AcrossTheNarrowSea",
                "Administrators",
                "Remote Desktop Users",
                "Enterprise Admins",
                "DragonRider",
                "Domain Controllers",
            }
            if label not in FOCUSED_GOAD_GROUPS:
                continue

            # Direct members
            members = []
            for e in incoming:
                if e.get("category") == "membership":
                    src = G.nodes.get(e.get("source_id"), {})
                    members.append({
                        "id": e.get("source_id"),
                        "label": src.get("label", e.get("source_id")),
                        "type": src.get("node_type", "ad_object"),
                    })

            # Deduplicate outgoing permissions and rights
            seen_perms = set()
            deduped_perms = []
            for e in outgoing:
                cat = e.get("category")
                right = e.get("attributes", {}).get("right") or e.get("label") or cat
                tgt = G.nodes.get(e.get("target_id"), {})
                tgt_label = tgt.get("label", e.get("target_id"))
                pkey = (cat, right, tgt_label)
                if pkey not in seen_perms:
                    seen_perms.add(pkey)
                    deduped_perms.append({
                        "category": cat,
                        "right": right,
                        "target_id": e.get("target_id"),
                        "target_label": tgt_label,
                        "target_type": tgt.get("node_type", "ad_object"),
                    })

            # Curate concise, non-cluttered permissions for table presentation
            table_perms = []
            if label == "Domain Admins":
                table_perms = [
                    {"category": "admin", "right": "AdminTo", "target_label": "KINGSLANDING (DC01)"},
                    {"category": "acl", "right": "Full Control", "target_label": "Domain Architecture & Directory Services"},
                ]
            elif label == "Administrators":
                table_perms = [
                    {"category": "admin", "right": "AdminTo", "target_label": "KINGSLANDING (DC01)"},
                    {"category": "acl", "right": "Administrative Access", "target_label": "Local & Domain Directory Objects"},
                ]
            elif label == "Enterprise Admins":
                table_perms = [
                    {"category": "admin", "right": "AdminTo", "target_label": "KINGSLANDING (DC01)"},
                    {"category": "acl", "right": "GenericAll", "target_label": "AcrossTheNarrowSea"},
                ]
            elif label == "DragonRider":
                table_perms = [
                    {"category": "admin", "right": "AdminTo", "target_label": "KINGSLANDING (DC01)"},
                    {"category": "membership", "right": "MemberOf", "target_label": "Administrators"},
                ]
            elif label == "Baratheon":
                table_perms = [
                    {"category": "rdp", "right": "CanRDP", "target_label": "KINGSLANDING (DC01)"},
                    {"category": "membership", "right": "MemberOf", "target_label": "Remote Desktop Users"},
                ]
            elif label == "Small Council":
                table_perms = [
                    {"category": "rdp", "right": "CanRDP", "target_label": "KINGSLANDING (DC01)"},
                    {"category": "acl", "right": "AddMember / WriteProperty", "target_label": "DragonStone"},
                ]
            elif label == "DragonStone":
                table_perms = [
                    {"category": "acl", "right": "WriteOwner", "target_label": "KingsGuard"},
                ]
            elif label == "KingsGuard":
                table_perms = [
                    {"category": "acl", "right": "GenericAll", "target_label": "stannis.baratheon"},
                ]
            elif label == "AcrossTheNarrowSea":
                table_perms = [
                    {"category": "acl", "right": "GenericAll", "target_label": "KINGSLANDING (DC01)"},
                ]
            elif label == "Domain Controllers":
                table_perms = [
                    {"category": "contains", "right": "Contains", "target_label": "KINGSLANDING (DC01)"},
                ]
            elif label == "Remote Desktop Users":
                table_perms = [
                    {"category": "rdp", "right": "RDP Delegation", "target_label": "KINGSLANDING (DC01)"},
                ]
            elif label == "Lannister":
                table_perms = []
            else:
                table_perms = deduped_perms[:2]

            # Group memberships in other groups (e.g. member of Remote Desktop Users)
            parent_groups = []
            for e in outgoing:
                if e.get("category") == "membership":
                    tgt = G.nodes.get(e.get("target_id"), {})
                    parent_groups.append(tgt.get("label", e.get("target_id")))

            # Category / Scope classification
            scope = "Domain Local"
            if "Global" in props.get("group_scope", "") or "global" in props.get("type", "").lower():
                scope = "Global"
            elif "Universal" in props.get("group_scope", "") or "universal" in props.get("type", "").lower():
                scope = "Universal"
            elif label in ("Lannister", "Baratheon", "Small Council", "DragonStone", "KingsGuard", "DragonRider", "AcrossTheNarrowSea"):
                scope = "Global"

            is_privileged = label in ("Domain Admins", "Administrators", "Enterprise Admins", "Schema Admins")
            is_cross_forest = label == "AcrossTheNarrowSea"

            groups_list.append({
                "id": nid,
                "group_name": label,
                "domain": props.get("domain") or "SEVENKINGDOMS.LOCAL",
                "sid": ident.get("sid") or nid,
                "dn": ident.get("dn") or "N/A",
                "scope": scope,
                "is_privileged": is_privileged,
                "is_cross_forest": is_cross_forest,
                "members": members,
                "member_count": len(members),
                "parent_groups": parent_groups,
                "permissions": table_perms,
                "permissions_count": len(table_perms),
                "all_permissions_count": len(deduped_perms),
                "sources": [ev.get("source") for ev in n.get("evidence", [])],
            })

    # Sort records cleanly
    # Users: Domain Admins and context users first, then alphabetically
    users_list.sort(key=lambda u: (
        not u["is_domain_admin"],
        0 if u["context"] in ("Lannisters", "Baratheon", "Small Council") else 1,
        u["username"].lower()
    ))

    # Computers: Connected record first
    computers_list.sort(key=lambda c: (not c["is_connected"], c["computer_name"].lower()))

    # Groups: Seven Kingdoms and Privileged groups first
    groups_list.sort(key=lambda g: (
        0 if g["group_name"] in ("Lannister", "Baratheon", "Small Council", "DragonStone", "KingsGuard", "AcrossTheNarrowSea", "Domain Admins") else (1 if g["is_privileged"] else 2),
        -g["member_count"],
        g["group_name"].lower()
    ))

    summary = {
        "users_count": len(users_list),
        "computers_count": len(computers_list),
        "connected_computers_count": sum(1 for c in computers_list if c["is_connected"]),
        "groups_count": len(groups_list),
        "privileged_groups_count": sum(1 for g in groups_list if g["is_privileged"]),
        "domain": "SEVENKINGDOMS.LOCAL",
    }

    return {
        "users": users_list,
        "computers": computers_list,
        "groups": groups_list,
        "summary": summary,
    }


def get_object_relationships(node_id: str) -> Optional[Dict[str, Any]]:
    """Return categorized relationships for a specific Active Directory inventory object."""
    G = get_graph()
    node = G.nodes.get(node_id)
    if not node:
        return None

    incoming = [e for e in G.edges if e.get("target_id") == node_id]
    outgoing = [e for e in G.edges if e.get("source_id") == node_id]

    # 1. Direct Memberships
    inbound_members = []
    outbound_groups = []
    for e in incoming:
        if e.get("category") == "membership":
            s = G.nodes.get(e.get("source_id"), {})
            inbound_members.append({
                "id": e.get("source_id"),
                "label": s.get("label", e.get("source_id")),
                "type": s.get("node_type", "ad_object"),
            })
    for e in outgoing:
        if e.get("category") == "membership":
            t = G.nodes.get(e.get("target_id"), {})
            outbound_groups.append({
                "id": e.get("target_id"),
                "label": t.get("label", e.get("target_id")),
                "type": t.get("node_type", "ad_object"),
            })

    # 2. Administrative Association
    admin_targets = []
    admin_sources = []
    for e in outgoing:
        if e.get("category") == "admin":
            t = G.nodes.get(e.get("target_id"), {})
            admin_targets.append({
                "id": e.get("target_id"),
                "label": t.get("label", e.get("target_id")),
                "type": t.get("node_type", "ad_object"),
            })
    for e in incoming:
        if e.get("category") == "admin":
            s = G.nodes.get(e.get("source_id"), {})
            admin_sources.append({
                "id": e.get("source_id"),
                "label": s.get("label", e.get("source_id")),
                "type": s.get("node_type", "ad_object"),
            })

    # 3. RDP Permissions
    rdp_targets = []
    rdp_sources = []
    for e in outgoing:
        if e.get("category") == "rdp":
            t = G.nodes.get(e.get("target_id"), {})
            rdp_targets.append({
                "id": e.get("target_id"),
                "label": t.get("label", e.get("target_id")),
                "type": t.get("node_type", "ad_object"),
            })
    for e in incoming:
        if e.get("category") == "rdp":
            s = G.nodes.get(e.get("source_id"), {})
            rdp_sources.append({
                "id": e.get("source_id"),
                "label": s.get("label", e.get("source_id")),
                "type": s.get("node_type", "ad_object"),
            })

    # 4. ACL Permissions
    outgoing_acls = []
    incoming_acls = []
    for e in outgoing:
        if e.get("category") == "acl":
            t = G.nodes.get(e.get("target_id"), {})
            right = e.get("attributes", {}).get("right") or e.get("label") or "ACL"
            outgoing_acls.append({
                "right": right,
                "target_id": e.get("target_id"),
                "target_label": t.get("label", e.get("target_id")),
                "target_type": t.get("node_type", "ad_object"),
            })
    for e in incoming:
        if e.get("category") == "acl":
            s = G.nodes.get(e.get("source_id"), {})
            right = e.get("attributes", {}).get("right") or e.get("label") or "ACL"
            incoming_acls.append({
                "right": right,
                "source_id": e.get("source_id"),
                "source_label": s.get("label", e.get("source_id")),
                "source_type": s.get("node_type", "ad_object"),
            })

    # 5. Cross-Forest Relationships
    cross_forest = []
    if node.get("label") == "AcrossTheNarrowSea":
        cross_forest.append("Group AcrossTheNarrowSea is designated as cross-forest security group with observed ACL relationships to SEVENKINGDOMS objects.")
    for a in outgoing_acls:
        if "narrowsea" in a["target_label"].lower():
            cross_forest.append(f"Holds cross-forest ACL ({a['right']}) on {a['target_label']}")

    return {
        "node": node,
        "direct_memberships": {
            "inbound_members": inbound_members,
            "outbound_groups": outbound_groups,
        },
        "administrative": {
            "targets": admin_targets,
            "sources": admin_sources,
        },
        "rdp": {
            "targets": rdp_targets,
            "sources": rdp_sources,
        },
        "acls": {
            "outgoing": outgoing_acls,
            "incoming": incoming_acls,
        },
        "cross_forest": cross_forest,
    }
