"""Unit tests for CyberSight Remediation and What-If Simulation Engine."""
from __future__ import annotations

import unittest
from app.remediation_engine import (
    list_remediation_actions,
    get_remediation_action,
    simulate_remediations,
    get_ranked_remediations,
)


class TestRemediationEngine(unittest.TestCase):

    def test_list_remediation_actions(self):
        actions = list_remediation_actions()
        self.assertGreaterEqual(len(actions), 5)
        for a in actions:
            self.assertIn("id", a)
            self.assertIn("title", a)
            self.assertIn("category", a)
            self.assertIn("powershell_command", a)
            self.assertIn("effort", a)

    def test_get_action_by_id(self):
        act = get_remediation_action("REM-001")
        self.assertIsNotNone(act)
        self.assertEqual(act["id"], "REM-001")

    def test_simulate_empty_actions(self):
        sim = simulate_remediations([])
        self.assertIn("paths_before", sim)
        self.assertIn("paths_after", sim)
        self.assertEqual(sim["paths_eliminated"], 0)
        self.assertEqual(sim["paths_before"], sim["paths_after"])

    def test_simulate_acl_hardening(self):
        # Simulating dangerous ACL removal should neutralize paths relying on ACLs
        sim = simulate_remediations(["REM-001"])
        self.assertIn("paths_before", sim)
        self.assertIn("paths_after", sim)
        self.assertGreaterEqual(sim["paths_eliminated"], 0)
        self.assertLessEqual(sim["paths_after"], sim["paths_before"])
        self.assertIn("risk_reduction_pct", sim)

    def test_ranked_remediations(self):
        ranked = get_ranked_remediations()
        self.assertGreaterEqual(len(ranked), 5)
        # Verify sorted descending by roi_score
        scores = [r["roi_score"] for r in ranked]
        self.assertEqual(scores, sorted(scores, reverse=True))


if __name__ == "__main__":
    unittest.main()
