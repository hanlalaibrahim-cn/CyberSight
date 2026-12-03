"""Attack-path CANDIDATES from correctly directed, observed edges. Nothing here is verified exploitation."""
import itertools
import networkx as nx
from ag_views import DANGEROUS, is_default_priv

CAPABILITY = {
    "GenericAll": "Full control of the target object; concrete abuse depends on object class (group: change members; user: reset password / write key credential; computer: attribute write).",
    "GenericWrite": "Write access to most target attributes; abuse depends on object class and attribute-level ACEs.",
    "WriteDacl": "May modify the target's DACL, which could allow granting additional rights to itself.",
    "WriteOwner": "May take ownership of the target, which would then allow DACL modification.",
    "Owns": "Owner of the target; owners can modify the DACL implicitly.",
    "AddMember": "May add members to the target group.",
    "AddSelf": "May add itself to the target group.",
    "ForceChangePassword": "May reset the target user's password without knowing the current one.",
    "AddKeyCredentialLink": "May write msDS-KeyCredentialLink on the target (shadow-credential style abuse needs PKINIT support).",
    "AllExtendedRights": "All extended rights on the target (includes password reset on users).",
}


def target_set(G):
    t = {}
    for nid, n in G.nodes.items():
        u = nid.upper()
        if n["node_type"] == "group" and u.endswith(("-512", "-519", "S-1-5-32-544")):
            t[nid] = "privileged group"
        elif n["node_type"] == "domain":
            t[nid] = "domain object"
        elif n["node_type"] == "computer":
            t[nid] = "computer (domain controller if in Domain Controllers OU)"
        elif n["node_type"] == "enterprise_ca":
            t[nid] = "enterprise CA"
    return t


def step_note(e):
    if e["edge_type"] == "MemberOf":
        return "Observed direct membership: the member inherits rights granted to the group (membership itself grants no permission)."
    if e["category"] == "admin":
        return "Observed AdminTo from the collector (local administrator rights on the computer)."
    if e["category"] == "rdp":
        return "Observed CanRDP from the collector (remote desktop logon right)."
    r = e["attributes"].get("right")
    return CAPABILITY.get(r, "")


def build_candidates(G, max_hops=5, alt=3):
    D = nx.DiGraph()
    for e in G.edges:
        # Never traverse derived memberships, Deny ACEs, or non-dangerous ACLs.
        if e.get("derived") and e["edge_type"] != "MemberOf":
            # Only observed direct MemberOf is traversable; derived membership is excluded by design.
            pass
        right = (e.get("attributes") or {}).get("right")
        access = str((e.get("attributes") or {}).get("access_type") or "").lower()
        is_deny = access == "deny" or (e["edge_type"] or "").endswith(":Deny")
        usable = (
            (e["edge_type"] == "MemberOf" and not e.get("derived"))
            or e["category"] in ("admin", "rdp")
            or (e["category"] == "acl" and right in DANGEROUS and not is_deny)
        )
        if not usable:
            continue
        u, v = e["source_id"], e["target_id"]
        if D.has_edge(u, v):
            D[u][v]["edges"].append(e)
        else:
            D.add_edge(u, v, edges=[e])
    targets = target_set(G)
    prot = {n for n in G.nodes if G.nodes[n]["node_type"] == "group" and n.upper().endswith(("-512", "-519", "S-1-5-32-544"))}
    # users already privileged by membership (direct or derived) are listed, not analysed
    priv_members = {e["source_id"] for e in G.edges if e["category"] == "membership" and e["target_id"] in prot}
    starts = [n for n, d in G.nodes.items() if d["node_type"] == "user"]
    paths, membership_only, skipped = [], [], []
    for s in sorted(starts):
        if s in priv_members:
            skipped.append({"principal": G.nodes[s]["label"], "reason": "already a (direct or derived) member of a privileged group"})
            continue
        for t in sorted(targets):
            if t == s or s not in D or t not in D:
                continue
            try:
                gen = nx.all_shortest_paths(D, s, t)
                cand = list(itertools.islice(gen, alt))
            except nx.NetworkXNoPath:
                continue
            for nodes in cand:
                if len(nodes) - 1 > max_hops:
                    continue
                steps = []
                for a, b in zip(nodes, nodes[1:]):
                    es = D[a][b]["edges"]
                    steps.append({"from": {"id": a, "label": G.nodes[a]["label"], "type": G.nodes[a]["node_type"]},
                                  "to": {"id": b, "label": G.nodes[b]["label"], "type": G.nodes[b]["node_type"]},
                                  "relationships": [{"edge_id": x["edge_id"], "edge_type": x["edge_type"],
                                                     "relationship_state": x["relationship_state"],
                                                     "source_record_id": x["source_record_id"],
                                                     "is_inherited": x["attributes"].get("is_inherited")} for x in es],
                                  "classification": ("Observed configuration" if es[0]["edge_type"] == "MemberOf" or es[0]["category"] in ("admin", "rdp")
                                                     else "Potential attack relationship (observed ACL; unverified)"),
                                  "note": step_note(es[0])})
                if all(x["relationships"][0]["edge_type"] == "MemberOf" for x in steps):
                    membership_only.append({"start": G.nodes[s]["label"], "target": G.nodes[t]["label"]})
                    continue
                paths.append({
                    "path_id": f"P{len(paths)+1:03d}",
                    "start_principal": {"id": s, "label": G.nodes[s]["label"]},
                    "target_asset": {"id": t, "label": G.nodes[t]["label"], "kind": targets[t]},
                    "hops": len(steps), "intermediate_nodes": [G.nodes[n]["label"] for n in nodes[1:-1]],
                    "steps": steps,
                    "supporting_evidence_edge_ids": [r["edge_id"] for st in steps for r in st["relationships"]],
                    "prerequisites": [
                        "Attacker controls credentials or an authenticated session of the start principal.",
                        "Each ACL right is effective on the live object at attack time (collected state may have changed).",
                        "Per-step abuse conditions for the right and target object class are met."],
                    "unverified_assumptions": [
                        "No Deny ACE, AdminSDHolder/protected-object override, or other control blocks the right (not reconciled).",
                        "The LDAP ACL dump (7,042 ACEs) is not merged into these edges; additional rights may exist.",
                        "Group-membership effects assume current tokens/logon state; no session data was verified."],
                    "status": "potential path; derived from observed configuration; exploitability NOT verified"})
    return {"summary": {"candidate_paths": len(paths), "membership_only_excluded": len(membership_only),
                        "starts_skipped_already_privileged": skipped, "max_hops": max_hops,
                        "traversed_edge_kinds": ["MemberOf (observed direct only)", "ACL dangerous rights", "AdminTo", "CanRDP"],
                        "not_traversed": ["derived memberships", "ADCS permissions (conditions not assessable)",
                                          "GPO permissions", "Contains/GPLink", "unresolved relationships"],
                        "rule": "Observed configuration is not proof of exploitability."},
            "paths": paths}
