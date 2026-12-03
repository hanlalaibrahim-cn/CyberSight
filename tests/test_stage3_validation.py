"""Tests for Controlled Lab Validation Store (Module 6) with clean isolation."""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from app.stage3.validation_store import (
    create_validation_record,
    update_validation_record,
)


class TestStage3Validation(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp()
        self._prev = os.environ.get("CYBERSIGHT_VALIDATION_PATH")
        os.environ["CYBERSIGHT_VALIDATION_PATH"] = str(Path(self.tmp_dir) / "validation_records.json")

    def tearDown(self):
        if self._prev is None:
            os.environ.pop("CYBERSIGHT_VALIDATION_PATH", None)
        else:
            os.environ["CYBERSIGHT_VALIDATION_PATH"] = self._prev
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_out_of_scope_target_rejected(self):
        rec, err = create_validation_record(
            path_id="SP-test001",
            target_host="10.0.0.1",
            analyst="tester",
            test_performed="Ping sweep",
        )
        self.assertIsNone(rec)
        self.assertIn("not within the authorized lab scope", err)

    def test_create_valid_record(self):
        rec, err = create_validation_record(
            path_id="SP-test002",
            target_host="192.168.56.10",
            analyst="analyst_test",
            test_performed="Manual Kerberoast test against lab DC",
            notes="Authorized lab scope test",
        )
        self.assertIsNone(err)
        self.assertIsNotNone(rec)
        self.assertEqual(rec["result"], "pending")
        self.assertEqual(rec["target_host"], "192.168.56.10")

    def test_success_without_evidence_rejected(self):
        rec, _ = create_validation_record(
            path_id="SP-test003",
            target_host="192.168.56.10",
            analyst="analyst_test",
            test_performed="RDP handshake",
        )
        updated, err = update_validation_record(
            rec["validation_id"],
            result="success",
            evidence_reference="",
        )
        self.assertIsNone(updated)
        self.assertIn("cannot be marked 'success' without an evidence_reference", err)

    def test_success_with_evidence_accepted(self):
        rec, _ = create_validation_record(
            path_id="SP-test004",
            target_host="192.168.56.10",
            analyst="analyst_test",
            test_performed="RDP login test",
        )
        updated, err = update_validation_record(
            rec["validation_id"],
            result="success",
            evidence_reference="log/rdp_session_success.log",
            obtained_access="Interactive Remote Desktop session",
        )
        self.assertIsNone(err)
        self.assertIsNotNone(updated)
        self.assertEqual(updated["result"], "success")
        self.assertEqual(updated["evidence_reference"], "log/rdp_session_success.log")


if __name__ == "__main__":
    unittest.main()
