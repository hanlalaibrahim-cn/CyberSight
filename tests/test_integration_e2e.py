"""End-to-end integration and verification script for VEYTRIX Stage 3."""
from __future__ import annotations

import re
import sys
import tempfile
import shutil
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from app import create_app
from app.models import ensure_default_admin, change_password, authenticate


class TestIntegrationE2E(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.test_users_path = Path(self.test_dir) / "users.json"
        self.app = create_app({
            "TESTING": True,
            "USERS_PATH": str(self.test_users_path),
            "VALIDATION_PATH": str(Path(self.test_dir) / "validation_records.json"),
            "REPORT_JSON_DIR": str(Path(self.test_dir) / "reports_json"),
            "REPORTS_DIR": str(Path(self.test_dir) / "reports_pdf"),
            "SNAPSHOTS_DIR": str(Path(self.test_dir) / "snapshots"),
            "INVESTIGATIONS_DIR": str(Path(self.test_dir) / "investigations"),
            "EVIDENCE_DIR": str(Path(self.test_dir) / "evidence"),
            "COMPLIANCE_HISTORY_PATH": str(Path(self.test_dir) / "compliance_history.json"),
        })
        self.client = self.app.test_client()

        with self.app.app_context():
            ensure_default_admin()
            user = authenticate("admin", "admin")
            if user and user.must_change_password:
                change_password(user.get_id(), "admin", "VeytrixSecurePass2026!")

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_complete_site_navigation(self):
        # 1. Login flow
        res = self.client.get("/login")
        self.assertEqual(res.status_code, 200)

        match = re.search(r'name="csrf_token" value="([a-f0-9]+)"', res.data.decode("utf-8"))
        self.assertIsNotNone(match)
        tok = match.group(1)

        login_res = self.client.post("/login", data={
            "username": "admin",
            "password": "VeytrixSecurePass2026!",
            "csrf_token": tok
        }, follow_redirects=True)
        self.assertEqual(login_res.status_code, 200)

        # 2. Test all Stage 3 and Stage 2 Dashboard Views
        views = [
            "/dashboard/stage3/overview",
            "/dashboard/stage3/inventory",
            "/dashboard/inventory",
            "/dashboard/stage3/vulnerabilities",
            "/dashboard/stage3/graph",
            "/dashboard/stage3/paths",
            "/dashboard/stage3/prioritization",
            "/dashboard/stage3/validation",
            "/dashboard/stage3/evidence",
            "/dashboard/stage3/reports",
            "/dashboard",
            "/dashboard/attack-paths",
            "/dashboard/investigate",
            "/dashboard/attack-matrix",
            "/dashboard/profile",
            "/dashboard/settings",
            "/dashboard/admin/users",
        ]

        for v in views:
            page_res = self.client.get(v)
            self.assertEqual(page_res.status_code, 200, f"Failed rendering view {v}: status={page_res.status_code}")
            self.assertGreater(len(page_res.data), 100, f"Empty response for {v}")

        # 3. Test API endpoints
        api_endpoints = [
            "/api/stage3/inventory",
            "/api/stage3/inventory/object/sid:S-1-5-21-3271125828-2500186544-3151638917-1001",
            "/api/stage3/findings",
            "/api/stage3/paths",
            "/api/stage3/priority",
            "/api/stage3/validation",
            "/api/stage3/evidence",
            "/api/stage3/report/summary",
            "/api/stage3/stats",
            "/api/stage3/graph/complete",
            "/api/stage3/graph/paths",
            "/api/graph/stats",
            "/api/attack/matrix",
        ]

        for ep in api_endpoints:
            api_res = self.client.get(ep)
            self.assertEqual(api_res.status_code, 200, f"API {ep} failed: status={api_res.status_code}")
            self.assertTrue(api_res.is_json, f"API {ep} must return JSON")


if __name__ == "__main__":
    unittest.main()
