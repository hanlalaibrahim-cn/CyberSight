"""Unit tests for CyberSight V3 Evidence-Backed Historical Analysis Engine."""
from __future__ import annotations

import os
import shutil
import tempfile
import unittest

from app.historical_engine import (
    capture_snapshot,
    compare_snapshots,
    get_snapshot,
    get_timeline,
    list_snapshots,
)


class TestHistoricalEngine(unittest.TestCase):

    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp()
        self._prev_env = os.environ.get("CYBERSIGHT_SNAPSHOTS_DIR")
        os.environ["CYBERSIGHT_SNAPSHOTS_DIR"] = self.tmp_dir

    def tearDown(self):
        if self._prev_env is None:
            os.environ.pop("CYBERSIGHT_SNAPSHOTS_DIR", None)
        else:
            os.environ["CYBERSIGHT_SNAPSHOTS_DIR"] = self._prev_env
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_no_synthetic_snapshots_when_empty(self):
        self.assertEqual(list_snapshots(), [])
        comp = compare_snapshots("SNAP-20261101-BASELINE", "SNAP-CURRENT-ACTIVE")
        self.assertIn(comp.get("status"), ("insufficient_data", "not_found"))
        self.assertIn("error", comp)

    def test_capture_and_compare_two_real_snapshots(self):
        s1 = capture_snapshot(name="Initial Baseline T1", created_by="analyst1")
        s2 = capture_snapshot(name="Follow-up Check T2", created_by="analyst2")
        self.assertTrue(s1["id"].startswith("SNAP-"))
        self.assertNotEqual(s1["id"], s2["id"])

        listed = list_snapshots()
        self.assertEqual(len(listed), 2)
        self.assertIsNotNone(get_snapshot(s1["id"]))

        comparison = compare_snapshots(s1["id"], s2["id"])
        self.assertEqual(comparison["status"], "compared")
        self.assertTrue(comparison["identical_state"])
        self.assertEqual(comparison["identity_delta"]["total_changes"], 0)
        self.assertEqual(comparison["path_delta"]["net_path_change"], 0)
        self.assertEqual(comparison["risk_delta"]["avg_risk_delta"], 0.0)

    def test_traversal_rejected_on_snapshot_lookup(self):
        self.assertIsNone(get_snapshot("..\\..\\users"))
        res = compare_snapshots("../bad", "SNAP-OK")
        self.assertEqual(res.get("status"), "invalid_input")

    def test_get_timeline_factual(self):
        capture_snapshot(name="Timeline Test Snapshot", created_by="tester")
        timeline = get_timeline()
        self.assertIsInstance(timeline, list)
        self.assertGreaterEqual(len(timeline), 1)
        for evt in timeline:
            self.assertIn("date", evt)
            self.assertIn("event", evt)
            self.assertIn("impact", evt)


if __name__ == "__main__":
    unittest.main()
