"""Unit tests verifying CyberSight V3 Rebranding, Collision-Resistant IDs, and Report Compatibility."""
from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from app import create_app
from app.stage3.report_service import generate_report, get_report, list_reports


class TestCyberSightRebranding(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.test_users = Path(self.test_dir) / "users.json"
        self.test_reports_json = Path(self.test_dir) / "reports_json"
        self.test_reports_json.mkdir(parents=True, exist_ok=True)
        self.app = create_app({
            "TESTING": True,
            "WTF_CSRF_ENABLED": False,
            "USERS_PATH": str(self.test_users),
            "REPORT_JSON_DIR": str(self.test_reports_json),
        })

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_login_message_rebranded(self):
        with self.app.test_request_context():
            from app import login_manager
            self.assertIn("CyberSight", login_manager.login_message)
            self.assertNotIn("VEYTRIX", login_manager.login_message)

    def test_report_service_prefix_and_uniqueness(self):
        with self.app.app_context():
            r1 = generate_report(
                findings=[], paths=[], graph_stats={"nodes": 10, "edges": 20},
                validation_records=[], evidence_records=[], attack_mappings=[],
                analyst="CyberSight Tester",
            )
            r2 = generate_report(
                findings=[], paths=[], graph_stats={"nodes": 10, "edges": 20},
                validation_records=[], evidence_records=[], attack_mappings=[],
                analyst="CyberSight Tester",
            )
            self.assertTrue(r1["report_id"].startswith("CS-RPT-"))
            self.assertNotEqual(r1["report_id"], r2["report_id"])
            self.assertIn("CyberSight", r1["platform"])

    def test_list_reports_includes_both_new_and_legacy(self):
        legacy_id = "VEYTRIX-RPT-20261101120000"
        (self.test_reports_json / f"{legacy_id}.json").write_text(
            json.dumps({
                "report_id": legacy_id,
                "generated_at": "2026-11-01T12:00:00+00:00",
                "generated_by": "legacy_admin",
                "domain": "SEVENKINGDOMS.LOCAL",
            }),
            encoding="utf-8",
        )
        with self.app.app_context():
            new_rpt = generate_report(
                findings=[], paths=[], graph_stats={"nodes": 5, "edges": 4},
                validation_records=[], evidence_records=[], attack_mappings=[],
                analyst="v3_admin",
            )
            reports = list_reports()
            ids = {r["report_id"] for r in reports}
            self.assertIn(new_rpt["report_id"], ids)
            self.assertIn(legacy_id, ids)
            self.assertIsNotNone(get_report(new_rpt["report_id"]))
            self.assertIsNotNone(get_report(legacy_id))


if __name__ == "__main__":
    unittest.main()
