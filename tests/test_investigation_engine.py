"""Unit tests for CyberSight V3 Investigation Center Engine."""
from __future__ import annotations

import os
import shutil
import tempfile
import unittest

from app.investigation_engine import (
    add_note_to_investigation,
    assign_investigation,
    attach_evidence_to_investigation,
    create_investigation,
    get_investigation,
    link_findings_and_paths,
    list_investigations,
    reopen_investigation,
    update_investigation_status,
)


class TestInvestigationEngine(unittest.TestCase):

    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp()
        self._prev_env = os.environ.get("CYBERSIGHT_INVESTIGATIONS_DIR")
        os.environ["CYBERSIGHT_INVESTIGATIONS_DIR"] = self.tmp_dir

    def tearDown(self):
        if self._prev_env is None:
            os.environ.pop("CYBERSIGHT_INVESTIGATIONS_DIR", None)
        else:
            os.environ["CYBERSIGHT_INVESTIGATIONS_DIR"] = self._prev_env
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_empty_directory_has_no_fabricated_seed_cases(self):
        self.assertEqual(list_investigations(), [])

    def test_full_investigation_lifecycle_and_verified_evidence(self):
        case = create_investigation(
            title="Automated V3 Test Investigation",
            subject_type="Identity",
            subject_id="lord.varys",
            priority="Critical",
            analyst="analyst1",
            initial_note="Initial triage note",
            finding_ids=["F-52226921efd4"],
            path_ids=["SP-c3a1a18bed"],
        )
        cid = case["id"]
        self.assertTrue(cid.startswith("INV-"))
        self.assertEqual(case["status"], "Open")

        self.assertTrue(assign_investigation(cid, "lead_analyst", analyst="admin"))
        self.assertTrue(add_note_to_investigation(cid, "Verified GenericAll edge on Tier-0", analyst="lead_analyst"))
        self.assertTrue(update_investigation_status(cid, "Closed", analyst="lead_analyst", reason="Hardened in lab"))
        self.assertTrue(reopen_investigation(cid, reason="Follow-up audit required", analyst="admin"))
        self.assertTrue(link_findings_and_paths(cid, finding_ids=["F-e6ee163d6095"], path_ids=["SP-f191dd31d7"], analyst="admin"))

        att = attach_evidence_to_investigation(
            cid,
            "EV-POLICY-01",
            source_file="processed/normalized_supplemental/domain_password_policy.json",
            note="Normalized policy file",
            analyst="lead_analyst",
        )
        self.assertIsNotNone(att)
        self.assertTrue(att["verified"])
        self.assertTrue(len(att["sha256"]) == 64)

        retrieved = get_investigation(cid)
        self.assertIsNotNone(retrieved)
        self.assertEqual(retrieved["assigned_analyst"], "lead_analyst")
        self.assertEqual(retrieved["status"], "Open")
        self.assertEqual(retrieved["reopened_count"], 1)
        self.assertEqual(len(retrieved["finding_ids"]), 2)
        self.assertEqual(len(retrieved["path_ids"]), 2)
        self.assertGreaterEqual(len(retrieved["notes"]), 2)
        self.assertGreaterEqual(len(retrieved["audit_log"]), 6)

    def test_traversal_and_unsafe_evidence_rejected(self):
        self.assertIsNone(get_investigation("..\\..\\users"))
        self.assertIsNone(get_investigation("../secret"))
        case = create_investigation(title="Traversal Check", subject_type="Asset", subject_id="KINGSLANDING")
        with self.assertRaises(ValueError):
            attach_evidence_to_investigation(case["id"], "EV-BAD", source_file="../../etc/passwd")


if __name__ == "__main__":
    unittest.main()
