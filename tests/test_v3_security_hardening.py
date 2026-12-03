"""CyberSight V3 Security, Report API, RBAC, Traversal & Secret Hygiene Test Suite."""
from __future__ import annotations

import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path

from app import create_app
from app.file_security import (
    resolve_project_evidence_file,
    safe_resolve_contained_file,
    validate_case_id,
    validate_report_id,
    validate_snapshot_id,
)


class TestV3SecurityHardening(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.reports_json = Path(self.test_dir) / "reports_json"
        self.reports_pdf = Path(self.test_dir) / "reports_pdf"
        self.snapshots_dir = Path(self.test_dir) / "snapshots"
        self.investigations_dir = Path(self.test_dir) / "investigations"
        self.evidence_dir = Path(self.test_dir) / "evidence"
        self.compliance_hist = Path(self.test_dir) / "compliance_history.json"
        self.validation_path = Path(self.test_dir) / "validation_records.json"
        self.users_path = Path(self.test_dir) / "users.json"

        self.app = create_app({
            "TESTING": True,
            "USERS_PATH": str(self.users_path),
            "REPORT_JSON_DIR": str(self.reports_json),
            "REPORTS_DIR": str(self.reports_pdf),
            "SNAPSHOTS_DIR": str(self.snapshots_dir),
            "INVESTIGATIONS_DIR": str(self.investigations_dir),
            "EVIDENCE_DIR": str(self.evidence_dir),
            "COMPLIANCE_HISTORY_PATH": str(self.compliance_hist),
            "VALIDATION_PATH": str(self.validation_path),
        })
        self.client = self.app.test_client()

        from app.models import admin_set_password, create_user, _load_raw, _save_raw
        with self.app.app_context():
            data = _load_raw()
            for uid, rec in data.get("users", {}).items():
                if rec.get("username") == "admin":
                    admin_set_password(uid, "CyberSightAdminPass2026!")
                    raw = _load_raw()
                    raw["users"][uid]["must_change_password"] = False
                    _save_raw(raw)
                    break
            create_user("auditor_v3", "CyberSightAuditorPass2026!", role="auditor", display_name="V3 Auditor")
            create_user("analyst_v3", "CyberSightAnalystPass2026!", role="analyst", display_name="V3 Analyst")

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def _login(self, client, username, password):
        res = client.get("/login")
        tok = re.search(r'name="csrf_token" value="([a-f0-9]+)"', res.data.decode("utf-8")).group(1)
        login_res = client.post(
            "/login",
            data={"username": username, "password": password, "csrf_token": tok},
            follow_redirects=True,
        )
        self.assertEqual(login_res.status_code, 200)
        with client.session_transaction() as sess:
            return sess.get("_csrf_token")

    def test_report_detail_accepts_cs_rpt_and_blocks_traversal(self):
        tok = self._login(self.client, "admin", "CyberSightAdminPass2026!")
        gen = self.client.post("/api/stage3/report/generate", headers={"X-CSRF-Token": tok})
        self.assertEqual(gen.status_code, 201)
        rid = gen.get_json()["report_id"]
        self.assertTrue(rid.startswith("CS-RPT-"))

        detail = self.client.get(f"/api/stage3/report/{rid}")
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(detail.get_json()["report_id"], rid)

        # Backslash, relative dot-dot, URL-encoded traversals rejected with 400
        for bad in ("..\\..\\users", "../users", "%2e%2e%2fusers", "CS-RPT-bad"):
            bad_res = self.client.get(f"/api/stage3/report/{bad}")
            self.assertIn(bad_res.status_code, (400, 404))

    def test_windows_backslash_and_symlink_containment(self):
        self.assertFalse(validate_report_id("..\\..\\secret"))
        self.assertFalse(validate_case_id("..\\..\\users"))
        self.assertFalse(validate_snapshot_id("SNAP-..\\\\escape"))
        self.assertIsNone(resolve_project_evidence_file("..\\..\\Windows\\win.ini"))
        self.assertIsNone(resolve_project_evidence_file("processed/../../data/users.json"))

        with self.assertRaises(ValueError):
            safe_resolve_contained_file(self.reports_pdf, "..\\escape.pdf")
        with self.assertRaises(ValueError):
            safe_resolve_contained_file(self.reports_pdf, "bad.exe")

        # Test symlink containment if platform permits creating symlinks
        outside = Path(self.test_dir) / "outside.json"
        outside.write_text("{}", encoding="utf-8")
        sym = self.reports_json / "CS-RPT-20261124120000-aaaaaa.json"
        try:
            os.symlink(outside, sym)
        except OSError:
            return  # Unprivileged Windows may disallow symlink creation without Developer Mode
        with self.assertRaises(ValueError):
            safe_resolve_contained_file(self.reports_json, sym.name, allowed_extensions=frozenset({".json"}))

    def test_rbac_enforcement_for_auditor_and_analyst(self):
        ro_client = self.app.test_client()
        ro_tok = self._login(ro_client, "auditor_v3", "CyberSightAuditorPass2026!")

        # Readonly/Auditor blocked from ALL mutating UI & API endpoints
        self.assertEqual(
            ro_client.post("/dashboard/stage3/investigation", data={
                "action": "create", "title": "Unauthorized", "subject_id": "X", "csrf_token": ro_tok
            }).status_code,
            403,
        )
        self.assertEqual(
            ro_client.post("/api/stage3/investigation/cases/create", json={
                "title": "Unauthorized API", "subject_id": "X"
            }, headers={"X-CSRF-Token": ro_tok}).status_code,
            403,
        )
        self.assertEqual(
            ro_client.post("/api/stage3/historical/capture", json={"name": "RO Snap"}, headers={"X-CSRF-Token": ro_tok}).status_code,
            403,
        )
        self.assertEqual(
            ro_client.post("/api/stage3/compliance/snapshot", json={}, headers={"X-CSRF-Token": ro_tok}).status_code,
            403,
        )
        self.assertEqual(
            ro_client.post("/api/stage3/evidence/manifest", json={}, headers={"X-CSRF-Token": ro_tok}).status_code,
            403,
        )
        self.assertEqual(
            ro_client.post("/api/stage3/report/pdf/generate", json={"profile_id": "executive_summary"}, headers={"X-CSRF-Token": ro_tok}).status_code,
            403,
        )

        # Analyst permitted on investigation & historical capture, still blocked from PDF generation (Admin only)
        an_client = self.app.test_client()
        an_tok = self._login(an_client, "analyst_v3", "CyberSightAnalystPass2026!")
        created = an_client.post("/api/stage3/investigation/cases/create", json={
            "title": "Analyst Valid Case", "subject_id": "lord.varys", "priority": "High"
        }, headers={"X-CSRF-Token": an_tok})
        self.assertEqual(created.status_code, 201)
        cid = created.get_json()["case"]["id"]

        snap_res = an_client.post("/api/stage3/historical/capture", json={"name": "Analyst Snap"}, headers={"X-CSRF-Token": an_tok})
        self.assertEqual(snap_res.status_code, 201)

        # Auditor blocked from updating analyst's case
        self.assertEqual(
            ro_client.post(f"/api/stage3/investigation/cases/{cid}/status", json={"status": "Closed"}, headers={"X-CSRF-Token": ro_tok}).status_code,
            403,
        )
        # Analyst blocked from admin-only PDF generation
        self.assertEqual(
            an_client.post("/api/stage3/report/pdf/generate", json={"profile_id": "executive_summary"}, headers={"X-CSRF-Token": an_tok}).status_code,
            403,
        )

    def test_open_redirect_and_api_json_404_hardening(self):
        # Open redirect via /\evil.com must NOT leave origin
        res = self.client.get("/login")
        tok = re.search(r'name="csrf_token" value="([a-f0-9]+)"', res.data.decode("utf-8")).group(1)
        post_res = self.client.post(
            "/login?next=/\\evil.example.com",
            data={"username": "admin", "password": "CyberSightAdminPass2026!", "csrf_token": tok},
            follow_redirects=False,
        )
        self.assertEqual(post_res.status_code, 302)
        self.assertNotIn("evil.example.com", post_res.headers.get("Location", ""))

        # API 404 returns structured JSON
        missing_api = self.client.get("/api/stage3/nonexistent_endpoint_xyz")
        self.assertEqual(missing_api.status_code, 404)
        self.assertTrue(missing_api.is_json)


if __name__ == "__main__":
    unittest.main()
