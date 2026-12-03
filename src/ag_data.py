"""Data loading for the GOAD attack-graph platform.

Primary path: load the authoritative validated graph from unified_graph_validation2/
(nodes.json, edges.json, entity_crosswalk.json, graph_metadata.json,
 unresolved_relationships.json).

Secondary path (debug only): reconstruct from processed/normalized* when the
validated graph is unavailable.

The in-memory Graph object is the contract used by ag_views, ag_paths, ag_render
and visualize_attack_graph. Field names and semantics are preserved.
"""
from __future__ import annotations

import json
import re
import hashlib
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

DOMAIN = "SEVENKINGDOMS.LOCAL"
BH_FILES = ["domains", "ous", "containers", "gpos", "groups", "users", "computers"]

log = logging.getLogger("ag_data")


def jl(p: Union[str, Path]) -> Any:
    """Load a JSON file with UTF-8 encoding."""
    path = Path(p)
    if not path.is_file():
        raise FileNotFoundError(f"Required JSON file not found: {path}")
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def short_name(name: Optional[str], ntype: str) -> str:
    """Produce a short display label from a full name."""
    n = name or ""
    if ntype in ("user", "group", "ou", "gpo", "container") and "@" in n:
        return n.split("@")[0]
    if ntype == "computer" and n.upper().endswith("." + DOMAIN):
        return n[: -(len(DOMAIN) + 1)]
    return n


def h(*parts: Any) -> str:
    return hashlib.sha1("|".join(map(str, parts)).encode()).hexdigest()[:12]


# ---------------------------------------------------------------------------
# Graph container (unchanged contract)
# ---------------------------------------------------------------------------

class Graph:
    def __init__(self) -> None:
        self.nodes: Dict[str, dict] = {}
        self.edges: List[dict] = []
        self.unresolved: List[dict] = []
        self.lookup: Dict[str, str] = {}
        self.stats: Dict[str, Any] = {}
        self.metadata: Dict[str, Any] = {}
        self.crosswalk: List[dict] = []

    def register(self, key: Any, nid: str) -> None:
        if key:
            self.lookup.setdefault(str(key).lower(), nid)

    def resolve(self, ref: Any) -> Optional[str]:
        if not ref:
            return None
        r = str(ref).lower()
        if r in self.lookup:
            return self.lookup[r]
        r2 = f"{DOMAIN.lower()}-{r}"
        return self.lookup.get(r2)

    def add_node(self, n: dict) -> None:
        """Register a node and all of its stable identifiers for lookup."""
        self.nodes[n["node_id"]] = n
        ident = n.get("identifiers") or {}
        for k in ("object_id", "sid", "dn", "guid"):
            self.register(ident.get(k), n["node_id"])
        self.register(n["node_id"], n["node_id"])
        dn = ident.get("dn") or ""
        m = re.search(r"\{([0-9A-Fa-f-]{36})\}", dn)
        if m:
            self.register(m.group(1), n["node_id"])
        sid = ident.get("sid")
        if sid and str(sid).startswith("S-1-5-32"):
            self.register(sid, n["node_id"])

    def add_edge(
        self,
        src: Any,
        tgt: Any,
        etype: str,
        state: str,
        cat: str,
        rec: Any,
        files: Optional[List] = None,
        rid: Any = None,
        eid: Optional[str] = None,
        attrs: Optional[dict] = None,
        derived: bool = False,
        reason_ctx: str = "",
    ) -> Optional[dict]:
        s, t = self.resolve(src), self.resolve(tgt)
        if not s or not t:
            self.unresolved.append(
                {
                    "edge_type": etype,
                    "source_ref": src,
                    "target_ref": tgt,
                    "reason": "endpoint not found in node set",
                    "context": reason_ctx,
                    "source_record_id": rid,
                }
            )
            return None
        e = {
            "edge_id": eid or f"E-{h(s, t, etype, rid)}",
            "source_id": s,
            "target_id": t,
            "edge_type": etype,
            "relationship_state": state,
            "exploitability_assessed": bool(
                (rec or {}).get("exploitability_assessed", False)
                if isinstance(rec, dict)
                else False
            ),
            "category": cat,
            "derived": derived,
            "source_files": files or [],
            "source_record_id": rid,
            "evidence": rec,
            "attributes": attrs or {},
        }
        self.edges.append(e)
        return e


# ---------------------------------------------------------------------------
# Category / right derivation (compatibility with views & path analysis)
# ---------------------------------------------------------------------------

def _derive_category(edge_type: str) -> str:
    """Map validated edge_type onto the category vocabulary used by views/paths."""
    et = edge_type or ""
    if et == "MemberOf" or et == "MemberOfIndirectDerived":
        return "membership"
    if et == "AdminTo":
        return "admin"
    if et == "CanRDP":
        return "rdp"
    if et == "Contains":
        return "contains"
    if et in ("GPLink", "LinkedToOU"):
        return "gplink"
    if et.startswith("HasCertificateTemplatePermission") or et == "HasCertificateTemplatePermission":
        return "adcs_template_perm"
    if et == "PublishesCertificateTemplate":
        return "adcs_publish"
    if et.startswith("HasCertificateAuthorityPermission") or et.startswith("ADCS_Permission"):
        return "adcs_ca_perm"
    if et == "HasGpoPermission":
        return "gpo_perm"
    if et in ("MemberOfLocalGroup", "LocalGroupMember"):
        return "local_group"
    if et.startswith("ACL:") or et.startswith("Owns"):
        return "acl"
    return "other"


def _extract_right(edge_type: str, attributes: dict) -> Optional[str]:
    """Pull a canonical right name for dangerous-ACL checks."""
    if isinstance(attributes, dict):
        if "right" in attributes and attributes["right"]:
            return attributes["right"]
        for v in attributes.values():
            if isinstance(v, dict) and v.get("rights"):
                return v["rights"]
            if isinstance(v, dict) and v.get("right"):
                return v["right"]
    et = edge_type or ""
    if et.startswith("ACL:"):
        body = et[4:]
        if body.endswith(":Allow") or body.endswith(":Deny"):
            body = body.rsplit(":", 1)[0]
        return body.split(",")[0].strip() or body
    if et == "Owns":
        return "Owns"
    return None


def _normalize_attributes(raw_attrs: Any, edge_type: str) -> dict:
    """Flatten nested source-keyed attributes into a usable top-level dict."""
    attrs: dict = {}
    if not isinstance(raw_attrs, dict):
        return attrs
    attrs.update(raw_attrs)
    for v in raw_attrs.values():
        if not isinstance(v, dict):
            continue
        for k in (
            "rights", "right", "access_type", "is_inherited", "inherited",
            "inheritance_type", "object_type_guid", "permission_raw",
            "host", "group_name", "enabled", "enforced", "source_resolution",
            "membership_type", "member_ref", "group_ref",
        ):
            if k in v and k not in attrs:
                attrs[k] = v[k]
    right = _extract_right(edge_type, raw_attrs)
    if right:
        attrs["right"] = right
    if "is_inherited" not in attrs and "inherited" in attrs:
        attrs["is_inherited"] = attrs["inherited"]
    return attrs


def _source_record_id(edge: dict) -> Any:
    """Best-effort source_record_id from evidence list."""
    for ev in edge.get("evidence") or []:
        if isinstance(ev, dict):
            rid = ev.get("source_record_id") or ev.get("source_record")
            if rid is not None:
                return rid
    return edge.get("edge_id")


# ---------------------------------------------------------------------------
# Authoritative validated-graph loader (primary)
# ---------------------------------------------------------------------------

def load_validated_graph(graph_dir: Union[str, Path]) -> Graph:
    """Load the authoritative graph from unified_graph_validation2/.

    Preserves every node_id, edge_id, evidence record, relationship_state,
    derived flag, attributes and unresolved entry. Adds only the compatibility
    fields (label, category, derived, right) required by downstream modules.
    """
    root = Path(graph_dir)
    if not root.is_dir():
        raise FileNotFoundError(f"Validated graph directory not found: {root}")

    nodes_path = root / "nodes.json"
    edges_path = root / "edges.json"
    if not nodes_path.is_file() or not edges_path.is_file():
        raise FileNotFoundError(f"nodes.json / edges.json missing under {root}")

    G = Graph()

    meta_path = root / "graph_metadata.json"
    if meta_path.is_file():
        G.metadata = jl(meta_path)

    xw_path = root / "entity_crosswalk.json"
    if xw_path.is_file():
        G.crosswalk = jl(xw_path)

    raw_nodes = jl(nodes_path)
    for n in raw_nodes:
        node = dict(n)
        ntype = node.get("node_type") or "ad_object"
        name = node.get("name") or node.get("node_id")
        if "label" not in node or not node["label"]:
            node["label"] = short_name(name, ntype)
        if "flags" not in node:
            node["flags"] = {}
        if "properties" not in node:
            node["properties"] = {}
        if "identifiers" not in node:
            node["identifiers"] = {}
        if "evidence" not in node:
            node["evidence"] = []
        G.add_node(node)

    raw_edges = jl(edges_path)
    for e in raw_edges:
        edge = dict(e)
        etype = edge.get("edge_type") or "unknown"
        state = edge.get("relationship_state") or "observed_configuration"
        cat = _derive_category(etype)
        derived = (
            state == "derived"
            or "IndirectDerived" in etype
            or bool(edge.get("derived", False))
        )
        attrs = _normalize_attributes(edge.get("attributes") or {}, etype)
        files = []
        for ev in edge.get("evidence") or []:
            if isinstance(ev, dict) and ev.get("source_file"):
                files.append(ev["source_file"])
        rid = _source_record_id(edge)

        src = edge["source_id"]
        tgt = edge["target_id"]
        if src not in G.nodes or tgt not in G.nodes:
            G.unresolved.append(
                {
                    "edge_type": etype,
                    "source_ref": src,
                    "target_ref": tgt,
                    "reason": "endpoint not found in node set",
                    "context": "validated_graph",
                    "source_record_id": rid,
                }
            )
            continue

        final = {
            "edge_id": edge.get("edge_id") or f"E-{h(src, tgt, etype, rid)}",
            "source_id": src,
            "target_id": tgt,
            "edge_type": etype,
            "relationship_state": state,
            "exploitability_assessed": bool(edge.get("exploitability_assessed", False)),
            "category": cat,
            "derived": derived,
            "source_files": sorted(set(files)),
            "source_record_id": rid,
            "evidence": edge.get("evidence") or [],
            "attributes": attrs,
        }
        G.edges.append(final)

    unr_path = root / "unresolved_relationships.json"
    if unr_path.is_file():
        for u in jl(unr_path):
            G.unresolved.append(u)

    total_ev = sum(len(e.get("evidence") or []) for e in G.edges)
    G.stats = {
        "nodes": len(G.nodes),
        "edges": len(G.edges),
        "edge_evidence_records": total_ev,
        "unresolved_relationships": len(G.unresolved),
        "source": "unified_graph_validation2",
        "loader": "load_validated_graph",
    }
    log.info(
        "Validated graph loaded: %d nodes, %d edges, %d evidence records, %d unresolved",
        G.stats["nodes"],
        G.stats["edges"],
        G.stats["edge_evidence_records"],
        G.stats["unresolved_relationships"],
    )
    return G


# ---------------------------------------------------------------------------
# Legacy reconstruction loader (debug / fallback only)
# ---------------------------------------------------------------------------

def _bh_node(o: dict) -> dict:
    t = o["object_type"]
    sid = o["object_id"] if str(o["object_id"]).startswith("S-1-") else o.get("domain_sid")
    if not str(o["object_id"]).startswith("S-1-"):
        sid = None
    elif "-S-1-" in str(o["object_id"]):
        sid = str(o["object_id"]).split("-", 1)[1]
    return {
        "node_id": o["object_id"],
        "node_type": t,
        "name": o["name"],
        "label": short_name(o["name"], t),
        "identifiers": {
            "object_id": o["object_id"],
            "sid": sid,
            "dn": o.get("distinguished_name"),
            "sam": o.get("sam_account_name"),
            "upn": o.get("user_principal_name"),
            "dns": o.get("dns_hostname"),
        },
        "properties": o.get("properties", {}),
        "flags": {},
        "evidence": [
            {
                k: v
                for k, v in o.items()
                if k.startswith("source") or k in ("collections", "normalization_timestamp")
            }
        ],
    }


def load_graph_from_processed(processed: Union[str, Path]) -> Graph:
    """Legacy reconstruction from processed/normalized*. Debug use only."""
    P = Path(processed)
    nb, ns = P / "normalized", P / "normalized_supplemental"
    G = Graph()

    for f in BH_FILES:
        for o in jl(nb / "bloodhound" / f"{f}.json"):
            G.add_node(_bh_node(o))

    for o in jl(ns / "graph_nodes.json"):
        t = o["node_type"]
        nid = o["node_id"]
        G.add_node(
            {
                "node_id": nid,
                "node_type": t,
                "name": o["name"],
                "label": o["name"],
                "identifiers": {
                    "object_id": nid,
                    "sid": nid if nid.startswith("S-1-") else None,
                    "dn": nid[3:] if nid.startswith("dn:") else None,
                },
                "properties": {},
                "flags": {},
                "evidence": [
                    {
                        "source_file": "processed/normalized_supplemental/graph_nodes.json",
                        "source_record_id": o.get("source_record_id"),
                        "relationship_state": o.get("relationship_state"),
                    }
                ],
            }
        )

    for o in jl(nb / "acl" / "ad_objects.json"):
        sid, dn = o.get("sid") or o.get("object_id"), o.get("distinguished_name")
        if G.resolve(sid if str(sid).startswith("S-1-") else None) or G.resolve(dn):
            continue
        nid = sid if str(sid).startswith("S-1-") else f"dn:{(dn or o['object_id']).lower()}"
        if nid in G.nodes:
            continue
        G.add_node(
            {
                "node_id": nid,
                "node_type": "ad_object",
                "name": o.get("name") or dn or nid,
                "label": o.get("name") or (dn or nid).split(",")[0],
                "identifiers": {
                    "object_id": o["object_id"],
                    "sid": sid if str(sid).startswith("S-1-") else None,
                    "dn": dn,
                    "guid": o.get("guid"),
                },
                "properties": {
                    "object_class": o.get("object_class"),
                    "description": o.get("description"),
                },
                "flags": {},
                "evidence": [
                    {
                        "source_file": o.get("source_file"),
                        "source_row": o.get("source_row"),
                        "source_category": o.get("source_category"),
                    }
                ],
            }
        )

    for a in jl(nb / "bloodhound" / "aces.json"):
        r = a["right_name"]
        et = "ACL:Owns:Owner" if r == "Owns" else f"ACL:{r}:Allow"
        G.add_edge(
            a["principal_id"],
            a["target_id"],
            et,
            a["relationship_state"],
            "acl",
            a,
            files=a.get("source_files", []),
            rid=a["ace_id"],
            eid=a["ace_id"],
            attrs={"right": r, "is_inherited": a["is_inherited"], "access_type": "Allow"},
        )

    cat = {"AdminTo": "admin", "CanRDP": "rdp", "GPLink": "gplink", "Contains": "contains"}
    for r in jl(nb / "bloodhound" / "relationships.json"):
        G.add_edge(
            r["source_id"],
            r["target_id"],
            r["edge_type"],
            r["relationship_state"],
            cat.get(r["edge_type"], "other"),
            r,
            files=r.get("source_files", []),
            rid=r["edge_id"],
            eid=r["edge_id"],
            attrs=r.get("attributes", {}),
        )

    pair: dict = {}

    def mem(src, tgt, ev_key, rec, files):
        s, t = G.resolve(src), G.resolve(tgt)
        if not s or not t:
            G.unresolved.append(
                {
                    "edge_type": "MemberOf",
                    "source_ref": src,
                    "target_ref": tgt,
                    "reason": "endpoint not found",
                    "context": ev_key,
                }
            )
            return
        if (s, t) in pair:
            e = pair[(s, t)]
            e["evidence"][ev_key] = rec
            e["source_files"] = sorted(set(e["source_files"]) | set(files))
            return
        e = G.add_edge(
            s,
            t,
            "MemberOf",
            "observed_configuration",
            "membership",
            {ev_key: rec},
            files=files,
            rid=rec.get("edge_id") or h(s, t),
            eid=rec.get("edge_id") or f"MEM-{h(s, t)}",
        )
        if e:
            e["evidence"]["exploitability_assessed"] = False
            pair[(s, t)] = e

    for r in jl(nb / "groups" / "memberships_direct.json"):
        mem(
            r["member_id"],
            r["group_id"],
            "normalized_groups",
            r,
            [x.get("source_file") for x in r.get("evidence", []) if x.get("source_file")],
        )
    for r in jl(nb / "bloodhound" / "memberships.json"):
        mem(r["source_id"], r["target_id"], "bloodhound", r, r.get("source_files", []))

    for r in jl(nb / "groups" / "memberships_indirect_derived.json"):
        G.add_edge(
            r["member_id"],
            r["group_id"],
            "MemberOfIndirectDerived",
            "derived",
            "membership",
            r,
            rid=h(r["member_id"], r["group_id"]),
            derived=True,
            attrs={"derivation": r["derivation"], "hops": r["hops"], "path": r["path"]},
        )

    scat = {
        "HasCertificateTemplatePermission": "adcs_template_perm",
        "PublishesCertificateTemplate": "adcs_publish",
        "HasCertificateAuthorityPermission": "adcs_ca_perm",
        "HasGpoPermission": "gpo_perm",
        "MemberOfLocalGroup": "local_group",
        "LinkedToOU": "gplink",
    }
    for r in jl(ns / "graph_edges.json"):
        G.add_edge(
            r["source_id"],
            r["target_id"],
            r["edge_type"],
            r["relationship_state"],
            scat.get(r["edge_type"], "other"),
            r,
            files=["processed/normalized_supplemental/graph_edges.json"],
            rid=r.get("source_record_id"),
            eid=r["edge_id"],
            attrs={
                k: v
                for k, v in r.items()
                if k
                in (
                    "rights",
                    "access_type",
                    "is_inherited",
                    "inherited",
                    "permission_raw",
                    "host",
                    "group_name",
                    "enabled",
                    "enforced",
                    "source_resolution",
                )
            },
        )

    for d in jl(nb / "delegation" / "delegation_records.json"):
        nid = G.resolve(d["subject_id"])
        if nid:
            G.nodes[nid]["flags"]["unconstrained_delegation"] = {
                "observed_field": d["evidence_field"],
                "targets_in_evidence": d["targets"],
                "source_file": d["source_file"],
                "exploitability_assessed": False,
            }
        if not d.get("targets"):
            G.unresolved.append(
                {
                    "edge_type": f"Delegation:{d['delegation_type']}",
                    "source_ref": d["subject_id"],
                    "target_ref": None,
                    "reason": "no delegation target present in source evidence",
                    "context": d["source_file"],
                }
            )

    seen, dups, out = set(), 0, []
    for e in G.edges:
        if e["edge_id"] in seen:
            dups += 1
            continue
        seen.add(e["edge_id"])
        out.append(e)
    G.edges = out
    G.stats = {
        "duplicate_edge_ids_dropped": dups,
        "source": "processed/normalized",
        "loader": "load_graph_from_processed",
    }
    return G


# ---------------------------------------------------------------------------
# Public entry points
# ---------------------------------------------------------------------------

def load_graph(
    project_or_graph: Union[str, Path],
    *,
    prefer_validated: bool = True,
    force_processed: bool = False,
) -> Graph:
    """Load the graph used by the rest of the application.

    Resolution order (when prefer_validated=True, the default):
      1. <root>/unified_graph_validation2/   (authoritative)
      2. <root>/processed/                   (legacy reconstruction)

    Set force_processed=True to force the legacy path for debugging.
    """
    root = Path(project_or_graph)

    # Allow calling with the validated directory itself
    if (root / "nodes.json").is_file() and (root / "edges.json").is_file():
        return load_validated_graph(root)

    validated = root / "unified_graph_validation2"
    processed = root / "processed"

    if force_processed:
        if not processed.is_dir():
            raise FileNotFoundError(f"force_processed set but {processed} missing")
        log.warning("Loading legacy reconstructed graph from %s", processed)
        return load_graph_from_processed(processed)

    if prefer_validated and validated.is_dir() and (validated / "nodes.json").is_file():
        return load_validated_graph(validated)

    if processed.is_dir():
        log.warning(
            "Validated graph not found at %s; falling back to processed reconstruction",
            validated,
        )
        return load_graph_from_processed(processed)

    raise FileNotFoundError(
        f"Neither validated graph ({validated}) nor processed/ ({processed}) found under {root}"
    )
