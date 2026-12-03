"""Tests for Stage 3 Findings Engine (Module 1)."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from app.stage3.findings_engine import generate_findings, get_finding, get_findings_summary


class TestStage3Findings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.findings = generate_findings()

    def test_findings_exist(self):
        self.assertGreater(len(self.findings), 0, "Findings should be generated from normalized data")

    def test_no_fabricated_cve(self):
        """Mandatory policy: No CVE identifiers should be fabricated."""
        for f in self.findings:
            self.assertIsNone(f["cve_id"], f"Finding {f['finding_id']} must have null cve_id")
            self.assertIsNone(f["cvss_score"], f"Finding {f['finding_id']} must have null cvss_score")

    def test_finding_schema(self):
        for f in self.findings:
            self.assertTrue(f["finding_id"].startswith("F-"), "Finding ID should have F- prefix")
            self.assertIn(f["severity"], {"critical", "high", "medium", "low", "informational"})
            self.assertIn(f["confidence"], {"confirmed", "potential", "unverified", "informational"})
            self.assertTrue(f["title"], "Finding must have a title")
            self.assertTrue(f["remediation"], "Finding must have remediation guidance")
            self.assertIsInstance(f["evidence_source"], list)

    def test_password_policy_finding(self):
        """Verify the confirmed password policy finding is detected."""
        pwd_findings = [f for f in self.findings if "complexity" in f["title"].lower()]
        self.assertGreaterEqual(len(pwd_findings), 1)
        self.assertEqual(pwd_findings[0]["confidence"], "confirmed")

    def test_delegation_finding(self):
        """Verify unconstrained delegation finding is detected on KINGSLANDING."""
        del_findings = [f for f in self.findings if "delegation" in f["title"].lower()]
        self.assertGreaterEqual(len(del_findings), 1)
        self.assertEqual(del_findings[0]["confidence"], "confirmed")

    def test_summary_structure(self):
        summary = get_findings_summary()
        self.assertEqual(summary["cve_data_available"], False)
        self.assertEqual(summary["cvss_data_available"], False)
        self.assertIn("by_severity", summary)


if __name__ == "__main__":
    unittest.main()
