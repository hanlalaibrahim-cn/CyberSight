"""CyberSight – ATT&CK mapping engine.

Produces conservative, explainable mappings from observed Active Directory
graph relationships to MITRE ATT&CK Enterprise techniques.
"""
from __future__ import annotations

import logging
from typing import Any

log = logging.getLogger("cybersight.mapping_engine")

# --------------------------------------------------------------------------- mapping catalogue
# Each entry maps one or more AD relationship patterns to an ATT&CK technique.
# Confidence levels: LOW | MEDIUM
# Classification: always "Potential Technique" (no live telemetry)

_STATIC_MAPPINGS: list[dict] = [
    {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "sub_technique_id": "T1078.002",
        "sub_technique_name": "Valid Accounts: Domain Accounts",
        "rationale": (
            "Attack-path candidates are rooted at domain user accounts. An attacker "
            "who compromises a domain account can use it as a starting point for "
            "lateral movement and privilege escalation. The existence of a valid "
            "account with attack-path potential maps conservatively to T1078.002."
        ),
        "confidence": "MEDIUM",
        "classification": "Potential Technique",
        "evidence_reference": "attack_path_candidates; start_principal node_type=user",
        "applicable_relationships": ["MemberOf", "AdminTo", "CanRDP"],
        "prerequisites": [
            "Attacker must have compromised credentials or an authenticated session.",
            "Account must be active and not locked out.",
        ],
        "limitations": [
            "Observed configuration only — credential compromise is not confirmed.",
            "Account could be disabled or locked after collection.",
        ],
        "mapping_classification": "graph-derived potential",
    },
    {
        "technique_id": "T1069",
        "technique_name": "Permission Groups Discovery",
        "sub_technique_id": "T1069.002",
        "sub_technique_name": "Permission Groups Discovery: Domain Groups",
        "rationale": (
            "The graph exposes group membership relationships (MemberOf). An attacker "
            "with domain access would perform group enumeration to identify high-value "
            "targets such as Domain Admins. The presence of MemberOf edges from "
            "non-privileged users to privileged groups supports this mapping."
        ),
        "confidence": "MEDIUM",
        "classification": "Potential Technique",
        "evidence_reference": "edges.json; edge_type=MemberOf; target=privileged group",
        "applicable_relationships": ["MemberOf", "MemberOfIndirectDerived"],
        "prerequisites": [
            "Attacker must have authenticated domain access to enumerate groups.",
        ],
        "limitations": [
            "Enumeration is not confirmed — only membership configuration is observed.",
        ],
        "mapping_classification": "graph-derived potential",
    },
    {
        "technique_id": "T1484",
        "technique_name": "Domain Policy Modification",
        "sub_technique_id": "T1484.001",
        "sub_technique_name": "Domain Policy Modification: Group Policy Modification",
        "rationale": (
            "HasGpoPermission edges indicate principals that hold non-default rights "
            "over Group Policy Objects. GenericAll or WriteDacl on a GPO could enable "
            "an attacker to modify domain-wide policy for persistence or privilege "
            "escalation. This maps conservatively to T1484.001."
        ),
        "confidence": "LOW",
        "classification": "Potential Technique",
        "evidence_reference": "edges.json; category=gpo_perm",
        "applicable_relationships": ["HasGpoPermission", "ACL:GenericAll:Allow",
                                      "ACL:WriteDacl:Allow", "ACL:WriteOwner:Allow"],
        "prerequisites": [
            "Attacker controls the principal holding the GPO permission.",
            "GPO modification requires appropriate domain trust configuration.",
        ],
        "limitations": [
            "GPO permission does not confirm successful modification — only the "
            "access right is observed.",
            "Domain controller enforcement must be validated independently.",
        ],
        "mapping_classification": "graph-derived potential",
    },
    {
        "technique_id": "T1222",
        "technique_name": "File and Directory Permissions Modification",
        "rationale": (
            "WriteDacl ACEs observed in the graph allow the holding principal to "
            "modify the target's DACL. This capability maps to permission modification "
            "techniques even though the target is an AD object, not a file. "
            "WriteDacl on a user or group is a common ACL abuse vector."
        ),
        "confidence": "LOW",
        "classification": "Potential Technique",
        "evidence_reference": "edges.json; category=acl; right=WriteDacl",
        "applicable_relationships": ["ACL:WriteDacl:Allow"],
        "prerequisites": [
            "Attacker controls the principal holding WriteDacl.",
            "Target object must be modifiable at the time of abuse.",
        ],
        "limitations": [
            "ACL abuse is not confirmed — only the observed ACE is mapped.",
            "Deny ACEs and AdminSDHolder protection could block abuse.",
        ],
        "mapping_classification": "graph-derived potential",
    },
    {
        "technique_id": "T1098",
        "technique_name": "Account Manipulation",
        "rationale": (
            "GenericAll, GenericWrite, AddMember, AddSelf and ForceChangePassword ACEs "
            "can allow account manipulation including password reset, shadow credential "
            "injection (AddKeyCredentialLink) and group membership manipulation. "
            "These are observed ACL configurations, not confirmed abuse."
        ),
        "confidence": "LOW",
        "classification": "Potential Technique",
        "evidence_reference": (
            "edges.json; category=acl; right IN {GenericAll, GenericWrite, AddMember, "
            "AddSelf, ForceChangePassword, AddKeyCredentialLink, AllExtendedRights}"
        ),
        "applicable_relationships": [
            "ACL:GenericAll:Allow", "ACL:GenericWrite:Allow", "ACL:AddMember:Allow",
            "ACL:AddSelf:Allow", "ACL:ForceChangePassword:Allow",
            "ACL:AddKeyCredentialLink:Allow", "ACL:AllExtendedRights:Allow",
        ],
        "prerequisites": [
            "Attacker controls the ACE-holding principal.",
            "Target must not be protected by AdminSDHolder or a blocking Deny ACE.",
        ],
        "limitations": [
            "ACL abuse conditions vary by target object class.",
            "AllExtendedRights encompasses multiple rights — specific exploitability "
            "depends on the target object class and extended right GUID.",
        ],
        "mapping_classification": "graph-derived potential",
    },
    {
        "technique_id": "T1021",
        "technique_name": "Remote Services",
        "sub_technique_id": "T1021.001",
        "sub_technique_name": "Remote Services: Remote Desktop Protocol",
        "rationale": (
            "CanRDP edges indicate that the source principal holds the Remote Desktop "
            "Users right on the target computer. RDP is an observed capability, not "
            "confirmation of exploitation. T1021.001 is an appropriate potential mapping."
        ),
        "confidence": "MEDIUM",
        "classification": "Potential Technique",
        "evidence_reference": "edges.json; category=rdp; edge_type=CanRDP",
        "applicable_relationships": ["CanRDP"],
        "prerequisites": [
            "Attacker controls the source principal.",
            "RDP must be enabled on the target computer.",
            "Network access to the target computer must be available.",
        ],
        "limitations": [
            "CanRDP is a logon right, not administrative access.",
            "CanRDP does not imply the attacker can perform privileged actions "
            "without additional local privilege escalation.",
        ],
        "mapping_classification": "graph-derived potential",
    },
    {
        "technique_id": "T1136",
        "technique_name": "Create Account",
        "rationale": (
            "AdminTo edges grant local administrator rights. A local administrator "
            "can create local accounts on the target computer, which maps to T1136. "
            "This is a potential technique derivation from the observed AdminTo "
            "configuration."
        ),
        "confidence": "LOW",
        "classification": "Potential Technique",
        "evidence_reference": "edges.json; category=admin; edge_type=AdminTo",
        "applicable_relationships": ["AdminTo"],
        "prerequisites": [
            "Attacker must have compromised the source principal and authenticated "
            "to the target computer.",
        ],
        "limitations": [
            "AdminTo is an observed collector relationship — confirmation of "
            "local admin group membership requires live verification.",
        ],
        "mapping_classification": "graph-derived potential",
    },
    {
        "technique_id": "T1649",
        "technique_name": "Steal or Forge Authentication Certificates",
        "rationale": (
            "ADCS certificate template and CA permission edges identify principals "
            "holding non-baseline rights on the certificate infrastructure. "
            "ADCS misconfiguration can enable certificate-based authentication abuse. "
            "Confidence is LOW because template exploitability conditions (EKU, "
            "enrollment flags) are not fully assessed."
        ),
        "confidence": "LOW",
        "classification": "Potential Technique",
        "evidence_reference": "edges.json; category IN {adcs_template_perm, adcs_ca_perm}",
        "applicable_relationships": [
            "HasCertificateTemplatePermission", "HasCertificateAuthorityPermission",
            "PublishesCertificateTemplate",
        ],
        "prerequisites": [
            "Attacker controls a principal with enrollment rights.",
            "Template must be published, enabled, and have vulnerable flags.",
            "CA must be operational and reachable.",
        ],
        "limitations": [
            "Enrollment GUIDs were not resolved in the normalized data.",
            "Template exploitability requires full flag analysis (EKU, enrollee-supplies-subject, "
            "manager approval, signature requirements) — not assessed.",
        ],
        "mapping_classification": "graph-derived potential",
    },
]


def get_all_mappings() -> list[dict]:
    """Return all static ATT&CK mappings."""
    return list(_STATIC_MAPPINGS)


def get_mappings_for_edge_type(edge_type: str) -> list[dict]:
    """Return mappings applicable to a specific AD edge type."""
    results = []
    for m in _STATIC_MAPPINGS:
        if edge_type in m.get("applicable_relationships", []):
            results.append(m)
    return results


def enrich_path_with_attack(path: dict) -> dict:
    """Attach relevant ATT&CK mappings to an attack-path candidate.

    Only adds potential-technique mappings — never claims observed exploitation.
    """
    enriched = dict(path)
    technique_ids: set[str] = set()
    techniques: list[dict] = []

    for step in path.get("steps", []):
        for rel in step.get("relationships", []):
            edge_type = rel.get("edge_type", "")
            for mapping in get_mappings_for_edge_type(edge_type):
                tid = mapping.get("sub_technique_id") or mapping.get("technique_id")
                if tid and tid not in technique_ids:
                    technique_ids.add(tid)
                    techniques.append({
                        "technique_id": mapping.get("sub_technique_id") or mapping.get("technique_id"),
                        "technique_name": mapping.get("sub_technique_name") or mapping.get("technique_name"),
                        "parent_id": mapping.get("technique_id"),
                        "parent_name": mapping.get("technique_name"),
                        "confidence": mapping.get("confidence", "LOW"),
                        "classification": mapping.get("classification", "Potential Technique"),
                        "rationale": mapping.get("rationale", ""),
                        "applicable_to": edge_type,
                    })
        # Also check category-based matches
        classification = step.get("classification", "")
        if "ACL" in classification or "admin" in classification.lower():
            for rel in step.get("relationships", []):
                for et_variant in [
                    f"ACL:{(rel.get('edge_type') or '').replace('ACL:', '').split(':')[0]}:Allow",
                    rel.get("edge_type", ""),
                ]:
                    for mapping in get_mappings_for_edge_type(et_variant):
                        tid = mapping.get("sub_technique_id") or mapping.get("technique_id")
                        if tid and tid not in technique_ids:
                            technique_ids.add(tid)
                            techniques.append({
                                "technique_id": tid,
                                "technique_name": mapping.get("sub_technique_name") or mapping.get("technique_name"),
                                "confidence": mapping.get("confidence", "LOW"),
                                "classification": "Potential Technique",
                                "rationale": mapping.get("rationale", ""),
                            })

    enriched["attack_techniques"] = techniques
    return enriched


def enrich_candidates(candidates: dict) -> dict:
    """Enrich all attack-path candidates with ATT&CK technique mappings."""
    enriched_paths = [enrich_path_with_attack(p) for p in candidates.get("paths", [])]
    return dict(candidates, paths=enriched_paths)
