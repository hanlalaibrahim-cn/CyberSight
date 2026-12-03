"""Unit tests for CyberSight Detection Engineering Engine."""
from __future__ import annotations

import unittest
from app.detection_engine import (
    list_detections,
    get_detection,
    get_detection_summary,
)


class TestDetectionEngine(unittest.TestCase):

    def test_list_detections_all(self):
        rules = list_detections()
        self.assertGreaterEqual(len(rules), 5)
        for r in rules:
            self.assertIn("id", r)
            self.assertIn("name", r)
            self.assertIn("technique_id", r)
            self.assertIn("sigma_rule", r)
            self.assertIn("splunk_spl", r)
            self.assertIn("sentinel_kql", r)
            self.assertIn("elastic_query", r)

    def test_filter_by_technique(self):
        rules = list_detections(technique_id="T1558.003")
        self.assertGreaterEqual(len(rules), 1)
        self.assertEqual(rules[0]["technique_id"], "T1558.003")

    def test_filter_by_severity(self):
        critical_rules = list_detections(severity="Critical")
        self.assertGreaterEqual(len(critical_rules), 1)
        for r in critical_rules:
            self.assertEqual(r["severity"].lower(), "critical")

    def test_get_detection_by_id(self):
        det = get_detection("DET-001")
        self.assertIsNotNone(det)
        self.assertEqual(det["id"], "DET-001")
        self.assertIn("EventID: 4769", det["sigma_rule"])

    def test_get_detection_nonexistent(self):
        det = get_detection("DET-999")
        self.assertIsNone(det)

    def test_detection_summary(self):
        summary = get_detection_summary()
        self.assertIn("total_rules", summary)
        self.assertIn("by_severity", summary)
        self.assertIn("supported_formats", summary)
        self.assertIn("Sigma", summary["supported_formats"])


if __name__ == "__main__":
    unittest.main()
