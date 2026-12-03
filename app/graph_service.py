"""CyberSight – Graph service layer.

Loads and caches the authoritative GOAD graph.  Provides clean interfaces
for the dashboard and API layers.  All file access goes through file_security.
"""
from __future__ import annotations

import json
import logging
import sys
import threading
from pathlib import Path
from typing import Any, Optional

log = logging.getLogger("cybersight.graph_service")

# Add src/ to path so the Milestone 1 modules are importable
_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

import ag_data
import ag_paths
import ag_views as V

from .file_security import graph_data_dir

_lock = threading.RLock()
_cached_graph: Optional[ag_data.Graph] = None
_cached_candidates: Optional[dict] = None
_cached_views: Optional[dict] = None


def get_graph() -> ag_data.Graph:
    """Return the cached authoritative graph, loading it if necessary."""
    global _cached_graph
    with _lock:
        if _cached_graph is None:
            _cached_graph = _load_graph()
        return _cached_graph


def reload_graph() -> ag_data.Graph:
    """Force a graph reload (for admin use)."""
    global _cached_graph, _cached_candidates, _cached_views
    with _lock:
        _cached_graph = _load_graph()
        _cached_candidates = None
        _cached_views = None
        return _cached_graph


def get_candidates() -> dict:
    """Return the cached attack-path candidates."""
    global _cached_candidates
    with _lock:
        if _cached_candidates is None:
            G = get_graph()
            _cached_candidates = ag_paths.build_candidates(G)
        return _cached_candidates


def get_graph_stats() -> dict:
    """Return graph statistics for the dashboard overview."""
    G = get_graph()
    import collections
    node_types = collections.Counter(n["node_type"] for n in G.nodes.values())
    edge_types = collections.Counter(e["category"] for e in G.edges)
    dangerous_acls = sum(1 for e in G.edges
                         if e["category"] == "acl"
                         and e["attributes"].get("right") in V.DANGEROUS)
    return {
        "nodes": len(G.nodes),
        "edges": len(G.edges),
        "evidence_records": G.stats.get("edge_evidence_records", 0),
        "unresolved": len(G.unresolved),
        "loader": G.stats.get("loader", "load_validated_graph"),
        "node_types": dict(node_types),
        "edge_categories": dict(edge_types),
        "dangerous_acl_count": dangerous_acls,
        "candidate_paths": len(get_candidates().get("paths", [])),
    }


def get_node(node_id: str) -> Optional[dict]:
    """Return a node by its ID."""
    G = get_graph()
    return G.nodes.get(node_id)


def get_node_edges(node_id: str) -> dict:
    """Return edges where this node is source or target."""
    G = get_graph()
    incoming = [e for e in G.edges if e["target_id"] == node_id]
    outgoing = [e for e in G.edges if e["source_id"] == node_id]
    return {
        "node": G.nodes.get(node_id),
        "incoming": incoming,
        "outgoing": outgoing,
    }


def search_nodes(query: str, max_results: int = 20) -> list[dict]:
    """Search nodes by name, label, SID, DN, or sAMAccountName."""
    if not query or len(query) < 2:
        return []
    q = query.lower().strip()[:64]  # limit query length for safety
    G = get_graph()
    results = []
    for nid, n in G.nodes.items():
        ident = n.get("identifiers") or {}
        search_text = " ".join(str(v) for v in [
            n.get("name", ""), n.get("label", ""), nid,
            ident.get("sid", ""), ident.get("dn", ""),
            ident.get("sam", ""), ident.get("upn", ""),
        ] if v).lower()
        if q in search_text:
            results.append({
                "node_id": nid,
                "label": n.get("label", nid),
                "name": n.get("name", ""),
                "node_type": n.get("node_type", "ad_object"),
            })
        if len(results) >= max_results:
            break
    return results


def get_path_graph_data(path_id: str) -> Optional[dict]:
    """Return Cytoscape-compatible graph data for a specific attack path."""
    candidates = get_candidates()
    paths = candidates.get("paths", [])
    target_path = None
    for p in paths:
        if p["path_id"] == path_id:
            target_path = p
            break
    if not target_path:
        return None

    G = get_graph()
    nodes_seen: dict[str, dict] = {}
    edges_out: list[dict] = []

    for step in target_path["steps"]:
        for node_key in ("from", "to"):
            ndata = step[node_key]
            nid = ndata["id"]
            if nid not in nodes_seen:
                full_node = G.nodes.get(nid, {})
                nodes_seen[nid] = {
                    "id": nid,
                    "label": ndata["label"],
                    "type": ndata["type"],
                    "is_source": (nid == target_path["start_principal"]["id"]),
                    "is_target": (nid == target_path["target_asset"]["id"]),
                    "properties": full_node.get("properties", {}),
                }
        for rel in step["relationships"]:
            edges_out.append({
                "id": rel["edge_id"],
                "source": step["from"]["id"],
                "target": step["to"]["id"],
                "label": rel["edge_type"],
                "edge_type": rel["edge_type"],
                "relationship_state": rel["relationship_state"],
                "classification": step["classification"],
                "note": step["note"],
            })

    return {
        "path_id": path_id,
        "nodes": list(nodes_seen.values()),
        "edges": edges_out,
        "meta": {
            "hops": target_path["hops"],
            "status": target_path["status"],
            "start_principal": target_path["start_principal"],
            "target_asset": target_path["target_asset"],
        },
    }


def get_principal_investigation_data(node_id: str) -> Optional[dict]:
    """Return structured investigation data for a principal."""
    G = get_graph()
    node = G.nodes.get(node_id)
    if not node:
        return None

    incoming_edges = [e for e in G.edges if e["target_id"] == node_id]
    outgoing_edges = [e for e in G.edges if e["source_id"] == node_id]

    # Categorise findings
    findings = {
        "direct_da_membership": [],
        "permissions_on_da": [],
        "indirect_membership": [],
        "admin_access": [],
        "potential_privilege_escalation": [],
    }

    priv_sids = {"-512", "-519", "S-1-5-32-544"}

    for e in outgoing_edges:
        tgt = G.nodes.get(e["target_id"], {})
        tgt_id = e["target_id"].upper()
        is_priv_target = any(tgt_id.endswith(s) for s in priv_sids)

        if e["edge_type"] == "MemberOf" and not e.get("derived") and is_priv_target:
            findings["direct_da_membership"].append(_edge_summary(G, e))
        elif e["edge_type"] == "MemberOfIndirectDerived" and is_priv_target:
            findings["indirect_membership"].append(_edge_summary(G, e))
        elif e["category"] == "acl" and is_priv_target:
            findings["permissions_on_da"].append(_edge_summary(G, e))
        elif e["category"] == "admin":
            findings["admin_access"].append(_edge_summary(G, e))
        elif (e["category"] == "acl"
              and e["attributes"].get("right") in V.DANGEROUS
              and not e.get("derived")):
            findings["potential_privilege_escalation"].append(_edge_summary(G, e))

    # Build cytoscape graph data for investigation view
    cyto_nodes: dict[str, dict] = {node_id: {
        "id": node_id,
        "label": node.get("label", node_id),
        "type": node.get("node_type", "ad_object"),
        "is_center": True,
    }}

    cyto_edges: list[dict] = []
    for e in incoming_edges + outgoing_edges:
        for endpoint_id in (e["source_id"], e["target_id"]):
            if endpoint_id not in cyto_nodes:
                n = G.nodes.get(endpoint_id, {})
                cyto_nodes[endpoint_id] = {
                    "id": endpoint_id,
                    "label": n.get("label", endpoint_id),
                    "type": n.get("node_type", "ad_object"),
                    "is_center": False,
                }
        cyto_edges.append({
            "id": e["edge_id"],
            "source": e["source_id"],
            "target": e["target_id"],
            "label": e["edge_type"],
            "category": e["category"],
            "derived": e.get("derived", False),
            "right": (e.get("attributes") or {}).get("right", ""),
        })

    return {
        "node": _node_profile(node),
        "findings": findings,
        "graph": {
            "nodes": list(cyto_nodes.values()),
            "edges": cyto_edges,
        },
        "incoming_count": len(incoming_edges),
        "outgoing_count": len(outgoing_edges),
    }


# --------------------------------------------------------------------------- internals

def _load_graph() -> ag_data.Graph:
    """Load graph through the authoritative path, security-validated."""
    gdir = graph_data_dir()
    log.info("Loading graph from %s", gdir)
    G = ag_data.load_validated_graph(gdir)
    log.info("Graph loaded: %d nodes, %d edges", len(G.nodes), len(G.edges))
    return G


def _edge_summary(G: ag_data.Graph, e: dict) -> dict:
    src = G.nodes.get(e["source_id"], {})
    tgt = G.nodes.get(e["target_id"], {})
    return {
        "edge_id": e["edge_id"],
        "edge_type": e["edge_type"],
        "category": e["category"],
        "derived": e.get("derived", False),
        "relationship_state": e.get("relationship_state", ""),
        "source": {"id": e["source_id"], "label": src.get("label", e["source_id"]),
                   "type": src.get("node_type", "ad_object")},
        "target": {"id": e["target_id"], "label": tgt.get("label", e["target_id"]),
                   "type": tgt.get("node_type", "ad_object")},
        "right": (e.get("attributes") or {}).get("right"),
        "classification": (
            "Derived relationship" if e.get("derived") else
            "Potential attack relationship (observed ACL; exploitability unverified)"
            if e["category"] == "acl" and (e.get("attributes") or {}).get("right") in V.DANGEROUS
            else "Observed configuration"
        ),
    }


def _node_profile(node: dict) -> dict:
    ident = node.get("identifiers") or {}
    return {
        "node_id": node["node_id"],
        "label": node.get("label", ""),
        "name": node.get("name", ""),
        "node_type": node.get("node_type", "ad_object"),
        "sid": ident.get("sid"),
        "dn": ident.get("dn"),
        "sam": ident.get("sam"),
        "flags": node.get("flags", {}),
        "properties": node.get("properties", {}),
    }
