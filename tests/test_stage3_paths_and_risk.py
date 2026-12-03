"""Tests for Stage 3 Attack Path Generation & Risk Engine (Modules 3, 4, 5)."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from app.stage3.path_engine import build_stage3_paths, get_path
from app.stage3.risk_engine import calculate_risk
from app.stage3.priority_engine import prioritize


class TestStage3PathsAndRisk(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = build_stage3_paths()
        cls.paths = cls.data.get("paths", [])

    def test_paths_generated(self):
        self.assertGreater(len(self.paths), 0, "Candidate attack paths should be generated")

    def test_stable_path_ids(self):
        for p in self.paths:
            self.assertTrue(p["stable_path_id"].startswith("SP-"), "Stable path ID must start with SP-")
            self.assertIn(p["feasibility"], {"potential", "conditional", "unsupported"})
            self.assertEqual(p["validation_status"], "not_validated")

    def test_risk_score_boundaries(self):
        """All risk scores must be strictly between 0.0 and 10.0."""
        for p in self.paths:
            risk = p.get("risk", {})
            score = risk.get("veytrix_risk_score")
            self.assertIsNotNone(score)
            self.assertGreaterEqual(score, 0.0)
            self.assertLessEqual(score, 10.0)
            self.assertIn(risk.get("risk_category"), {"Critical", "High", "Medium", "Low", "Informational"})

    def test_score_components_explainability(self):
        """Every path must have an explicit component breakdown and formula."""
        for p in self.paths:
            risk = p.get("risk", {})
            self.assertIn("components", risk)
            comps = risk["components"]
            for comp_name in ["severity", "privilege", "target_criticality", "path_length", "evidence_confidence", "access_requirement"]:
                self.assertIn(comp_name, comps)
                self.assertIn("explanation", comps[comp_name])
            self.assertTrue(risk.get("formula"))

    def test_prioritization_ranking(self):
        """Higher risk score paths must be ranked before lower risk score paths."""
        ranked_res = prioritize(self.paths, limit=20)
        ranked = ranked_res["ranked"]
        for i in range(len(ranked) - 1):
            s1 = ranked[i]["risk"]["veytrix_risk_score"]
            s2 = ranked[i + 1]["risk"]["veytrix_risk_score"]
            self.assertGreaterEqual(s1, s2, f"Path at rank {i+1} ({s1}) must be >= rank {i+2} ({s2})")

    def test_prioritization_filters(self):
        """Filtering by category must only return paths in that category."""
        high_paths = prioritize(self.paths, risk_category="High")["ranked"]
        for p in high_paths:
            self.assertEqual(p["risk"]["risk_category"], "High")


if __name__ == "__main__":
    unittest.main()
