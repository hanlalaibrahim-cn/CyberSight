"""Unit tests for the authoritative validated-graph loader (Milestone 1)."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import ag_data
import ag_paths


VALIDATED = ROOT / "unified_graph_validation2"
EXPECTED_NODES = 296
EXPECTED_EDGES = 5347
EXPECTED_EVIDENCE = 8548
EXPECTED_UNRESOLVED = 1


class TestValidatedLoader(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.G = ag_data.load_graph(ROOT)

    def test_loader_name(self):
        self.assertEqual(self.G.stats.get("loader"), "load_validated_graph")

    def test_node_count(self):
        self.assertEqual(len(self.G.nodes), EXPECTED_NODES)

    def test_edge_count(self):
        self.assertEqual(len(self.G.edges), EXPECTED_EDGES)

    def test_evidence_count(self):
        self.assertEqual(self.G.stats.get("edge_evidence_records"), EXPECTED_EVIDENCE)

    def test_unresolved_count(self):
        # one from unresolved_relationships.json (delegation with null target)
        self.assertEqual(len(self.G.unresolved), EXPECTED_UNRESOLVED)

    def test_every_node_has_label(self):
        for nid, n in self.G.nodes.items():
            self.assertIn("label", n, msg=f"node {nid} missing label")
            self.assertTrue(n["label"], msg=f"node {nid} empty label")

    def test_every_edge_has_category(self):
        for e in self.G.edges:
            self.assertIn(e["category"], {
                "membership", "admin", "rdp", "acl", "contains", "gplink",
                "adcs_template_perm", "adcs_publish", "adcs_ca_perm",
                "gpo_perm", "local_group", "other",
            }, msg=f"unexpected category on {e['edge_id']}")

    def test_derived_flag(self):
        derived = [e for e in self.G.edges if e["derived"]]
        self.assertTrue(len(derived) >= 26)  # MemberOfIndirectDerived
        for e in derived:
            self.assertTrue(
                e["relationship_state"] == "derived" or "IndirectDerived" in e["edge_type"]
            )

    def test_node_ids_preserved(self):
        with open(VALIDATED / "nodes.json", encoding="utf-8") as f:
            src = {n["node_id"] for n in json.load(f)}
        self.assertEqual(set(self.G.nodes.keys()), src)

    def test_edge_ids_preserved(self):
        with open(VALIDATED / "edges.json", encoding="utf-8") as f:
            src = {e["edge_id"] for e in json.load(f)}
        self.assertEqual({e["edge_id"] for e in self.G.edges}, src)

    def test_evidence_preserved(self):
        with open(VALIDATED / "edges.json", encoding="utf-8") as f:
            src = {e["edge_id"]: len(e.get("evidence") or []) for e in json.load(f)}
        for e in self.G.edges:
            self.assertEqual(len(e.get("evidence") or []), src[e["edge_id"]],
                             msg=f"evidence count mismatch on {e['edge_id']}")

    def test_admin_and_rdp_present(self):
        cats = {e["category"] for e in self.G.edges}
        self.assertIn("admin", cats)
        self.assertIn("rdp", cats)

    def test_dangerous_right_extracted(self):
        rights = {
            (e.get("attributes") or {}).get("right")
            for e in self.G.edges
            if e["category"] == "acl"
        }
        self.assertTrue(rights & {"GenericAll", "WriteDacl", "WriteOwner", "Owns", "GenericWrite"})

    def test_path_candidates_run(self):
        res = ag_paths.build_candidates(self.G)
        self.assertIn("summary", res)
        self.assertGreaterEqual(res["summary"]["candidate_paths"], 0)
        for p in res["paths"]:
            self.assertIn("NOT verified", p["status"])
            self.assertTrue(p["supporting_evidence_edge_ids"])


if __name__ == "__main__":
    unittest.main()
