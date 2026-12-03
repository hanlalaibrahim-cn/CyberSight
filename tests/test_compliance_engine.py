"""Unit tests for CyberSight Compliance Baselines Engine."""
from __future__ import annotations

import unittest
from app.compliance_engine import (
    list_frameworks,
    get_controls_by_framework,
    get_compliance_overview,
)


class TestComplianceEngine(unittest.TestCase):

    def test_list_frameworks(self):
        fws = list_frameworks()
        self.assertIn("CIS Windows Server", fws)
        self.assertIn("NIST CSF v2.0", fws)
        self.assertIn("NIST SP 800-53", fws)
        self.assertIn("ISO 27001:2022", fws)

    def test_get_controls_cis(self):
        controls = get_controls_by_framework("CIS Windows Server")
        self.assertGreaterEqual(len(controls), 3)
        for c in controls:
            self.assertEqual(c["framework"], "CIS Windows Server")
            self.assertIn("control_id", c)
            self.assertIn("title", c)
            self.assertIn("status", c)
            self.assertIn("evidence", c)
            self.assertIn("remediation", c)

    def test_compliance_overview_metrics(self):
        overview = get_compliance_overview()
        self.assertIn("frameworks", overview)
        self.assertIn("summary", overview)

        cis_summary = overview["summary"].get("CIS Windows Server")
        self.assertIsNotNone(cis_summary)
        self.assertIn("compliance_percentage", cis_summary)
        self.assertIn("total_controls", cis_summary)
        self.assertIn("non_compliant", cis_summary)


if __name__ == "__main__":
    unittest.main()
