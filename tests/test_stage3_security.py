"""Tests for Application Security Controls & Hardening."""
from __future__ import annotations

import sys
import tempfile
import shutil
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from app import create_app


class TestStage3Security(unittest.TestCase):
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

        from app.models import ensure_default_admin, admin_set_password, _load_raw, _save_raw, create_user
        with self.app.app_context():
            ensure_default_admin()
            data = _load_raw()
            admin_uid = None
            for uid, rec in data.get("users", {}).items():
                if rec.get("username") == "admin":
                    admin_uid = uid
                    break
            if admin_uid:
                admin_set_password(admin_uid, "VeytrixSecurePass2026!")
                data = _load_raw()
                data["users"][admin_uid]["must_change_password"] = False
                _save_raw(data)

            auditor_uid = None
            for uid, rec in data.get("users", {}).items():
                if rec.get("username") == "auditor_test":
                    auditor_uid = uid
                    break
            if auditor_uid:
                admin_set_password(auditor_uid, "VeytrixAuditorPass2026!")
                data = _load_raw()
                data["users"][auditor_uid]["must_change_password"] = False
                data["users"][auditor_uid]["role"] = "readonly"
                _save_raw(data)
            else:
                create_user("auditor_test", "VeytrixAuditorPass2026!", role="readonly", display_name="Auditor")

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def _login_with_client(self, client, username, password):
        import re
        res = client.get("/login")
        match = re.search(r'name="csrf_token" value="([a-f0-9]+)"', res.data.decode("utf-8"))
        tok = match.group(1) if match else ""
        login_res = client.post("/login", data={
            "username": username,
            "password": password,
            "csrf_token": tok
        }, follow_redirects=True)
        self.assertEqual(login_res.status_code, 200)
        with client.session_transaction() as sess:
            csrf_tok = sess.get("_csrf_token")
        return csrf_tok

    def _login(self, username, password):
        return self._login_with_client(self.client, username, password)

    def test_security_headers_present(self):
        """All responses must include standard hardened HTTP headers."""
        response = self.client.get("/login")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers.get("X-Frame-Options"), "SAMEORIGIN")
        self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(response.headers.get("Referrer-Policy"), "strict-origin-when-cross-origin")
        self.assertIn("default-src 'self'", response.headers.get("Content-Security-Policy", ""))

    def test_csrf_blocks_unauthorized_post(self):
        """POST request without CSRF token must be rejected with 403 Forbidden."""
        response = self.client.post("/login", data={"username": "admin", "password": "wrongpassword"})
        self.assertEqual(response.status_code, 403)

    def test_csrf_allows_valid_token(self):
        """POST request with valid session CSRF token is processed."""
        with self.client:
            # GET /login creates session & CSRF token
            get_res = self.client.get("/login")
            self.assertEqual(get_res.status_code, 200)

            from flask import session
            csrf_tok = session.get("_csrf_token")
            self.assertIsNotNone(csrf_tok)

            # POST with token passes CSRF check
            post_res = self.client.post("/login", data={
                "username": "nonexistent_user",
                "password": "wrongpassword",
                "csrf_token": csrf_tok
            })
            # CSRF passed, application handles authentication failure (200 with error message)
            self.assertEqual(post_res.status_code, 200)
            self.assertIn(b"Invalid username or password", post_res.data)

    def test_protected_routes_require_auth(self):
        """Unauthenticated requests to dashboard routes must redirect to login."""
        endpoints = [
            "/dashboard",
            "/dashboard/stage3/overview",
            "/dashboard/stage3/vulnerabilities",
            "/dashboard/stage3/graph",
            "/dashboard/stage3/paths",
            "/dashboard/stage3/prioritization",
            "/dashboard/stage3/validation",
            "/dashboard/stage3/reports",
        ]
        for ep in endpoints:
            res = self.client.get(ep, follow_redirects=False)
            self.assertIn(res.status_code, (302, 401), f"Endpoint {ep} must require authentication")
            if res.status_code == 302:
                self.assertIn("/login", res.headers.get("Location", ""))

    def test_api_unauthenticated_returns_401(self):
        """Unauthenticated requests to /api/ endpoints must return JSON 401."""
        api_endpoints = [
            "/api/stage3/validation",
            "/api/stage3/report/generate",
            "/api/stage3/graph/complete",
            "/api/stage3/graph/paths",
        ]
        for ep in api_endpoints:
            res = self.client.get(ep)
            self.assertEqual(res.status_code, 401, f"Expected 401 for unauthenticated {ep}")
            self.assertTrue(res.is_json)

    def test_validation_authorization_role_enforcement(self):
        """Read-only users must be rejected with 403 on validation POST/PUT."""
        csrf_tok = self._login("auditor_test", "VeytrixAuditorPass2026!")

        # POST /api/stage3/validation should return 403 Forbidden for read-only user
        res = self.client.post(
            "/api/stage3/validation",
            json={
                "path_id": "SP-001",
                "target_host": "KINGSLANDING.sevenkingdoms.local",
                "test_performed": "Unauthorized audit test",
            },
            headers={"X-CSRF-Token": csrf_tok}
        )
        self.assertEqual(res.status_code, 403, "Read-only users must not create validation records")

        # Report generate should also be forbidden for read-only user
        rep_res = self.client.post("/api/stage3/report/generate", headers={"X-CSRF-Token": csrf_tok})
        self.assertEqual(rep_res.status_code, 403, "Non-admin must not generate reports")

    def test_report_generation_admin_only(self):
        """Only administrators are authorized to trigger report generation."""
        csrf_tok = self._login("admin", "VeytrixSecurePass2026!")

        res = self.client.post("/api/stage3/report/generate", headers={"X-CSRF-Token": csrf_tok})
        self.assertEqual(res.status_code, 201, "Admin user must be allowed to generate reports")
        data = res.get_json()
        self.assertIn("report_id", data)

    def test_graph_complete_and_paths_api(self):
        """Authenticated users can retrieve complete graph and candidate paths."""
        self._login("admin", "VeytrixSecurePass2026!")

        # 1. Complete graph API
        res_comp = self.client.get("/api/stage3/graph/complete")
        self.assertEqual(res_comp.status_code, 200)
        comp_data = res_comp.get_json()
        self.assertIn("elements", comp_data)
        self.assertGreater(len(comp_data["elements"]["nodes"]), 0)
        self.assertGreater(len(comp_data["elements"]["edges"]), 0)

        # 2. Candidate paths graph API
        res_paths = self.client.get("/api/stage3/graph/paths")
        self.assertEqual(res_paths.status_code, 200)
        paths_data = res_paths.get_json()
        self.assertIn("elements", paths_data)
        self.assertGreater(len(paths_data["elements"]["nodes"]), 0)

    def test_overview_no_fabricated_metrics(self):
        """Dashboard overview must not contain fabricated hardcoded MITRE chart values."""
        self._login("admin", "VeytrixSecurePass2026!")

        res = self.client.get("/dashboard/stage3/overview")
        self.assertEqual(res.status_code, 200)
        html = res.data.decode("utf-8")

        # Must NOT contain the old fabricated hardcoded values
        self.assertNotIn("{ label: 'T1078 Valid Accounts', value: 12", html)
        self.assertNotIn("{ label: 'T1021 Remote Svc', value: 8", html)
        self.assertNotIn("{ label: 'T1558 Steal Ticket', value: 6", html)
        self.assertNotIn("{ label: 'T1649 Cert Abuse', value: 4", html)

        # Must contain dynamically mapped techniques (e.g. T1098, T1078.002, T1021.001)
        self.assertTrue("T1098" in html or "T1078.002" in html)
        # Must reflect real path lengths (e.g. 2 Hops value: 12, 1 Hop value: 4)
        self.assertIn("2 Hops", html)

    def test_dashboard_validation_authorization(self):
        """Dashboard /validation POST route must reject read-only users with 403 and allow analysts/admins."""
        # 1. Unauthenticated request redirects to login
        unauth_res = self.client.get("/dashboard/stage3/validation", follow_redirects=False)
        self.assertEqual(unauth_res.status_code, 302)
        self.assertIn("/login", unauth_res.headers.get("Location", ""))

        # 2. Read-only user can view page but sees Read-Only Mode
        ro_client = self.app.test_client()
        auditor_tok = self._login_with_client(ro_client, "auditor_test", "VeytrixAuditorPass2026!")
        view_res = ro_client.get("/dashboard/stage3/validation")
        self.assertEqual(view_res.status_code, 200)
        self.assertIn(b"Read-Only Mode", view_res.data)

        # 3. Read-only user attempting POST must be blocked with 403 Forbidden
        post_ro_res = ro_client.post("/dashboard/stage3/validation", data={
            "action": "create",
            "path_id": "SP-001",
            "target_host": "KINGSLANDING.sevenkingdoms.local",
            "test_performed": "Audit unauthorized probe",
            "csrf_token": auditor_tok,
        })
        self.assertEqual(post_ro_res.status_code, 403, "Read-only users must receive 403 on POST /validation")

        # 4. Administrator attempting POST succeeds
        admin_client = self.app.test_client()
        admin_tok = self._login_with_client(admin_client, "admin", "VeytrixSecurePass2026!")
        post_admin_res = admin_client.post("/dashboard/stage3/validation", data={
            "action": "create",
            "path_id": "SP-001",
            "target_host": "KINGSLANDING.sevenkingdoms.local",
            "test_performed": "Admin authorized probe",
            "csrf_token": admin_tok,
        })
        self.assertEqual(post_admin_res.status_code, 200)
        self.assertIn(b"Validation attempt successfully initiated", post_admin_res.data)

    def test_overview_dynamic_weakness_cards(self):
        """Dashboard overview renders dynamic findings cards from findings engine."""
        self._login("admin", "VeytrixSecurePass2026!")
        res = self.client.get("/dashboard/stage3/overview")
        self.assertEqual(res.status_code, 200)
        html = res.data.decode("utf-8")

        # Must render real finding IDs from findings engine
        self.assertTrue("F-" in html, "Overview must display real finding IDs")
        self.assertIn("Key Environment Weaknesses (Evidence-Derived)", html)
        self.assertIn("Domain Password Complexity Disabled", html)
        self.assertIn("Unconstrained Kerberos Delegation", html)

    def test_admin_recovery_and_mandatory_password_change(self):
        """Part C: init_or_recover_admin creates/recovers admin/admin with must_change_password=True."""
        from app.models import init_or_recover_admin, authenticate
        with self.app.app_context():
            ok, msg = init_or_recover_admin(force=True)
            self.assertTrue(ok)
            self.assertIn("re-established", msg.lower())

            admin_u = authenticate("admin", "admin")
            self.assertIsNotNone(admin_u)
            self.assertEqual(admin_u.role, "administrator")
            self.assertTrue(admin_u.is_active)
            self.assertTrue(admin_u.must_change_password)

            # Check that auditor_test was preserved
            auditor_u = authenticate("auditor_test", "VeytrixAuditorPass2026!")
            self.assertIsNotNone(auditor_u)

        # Now test login with default admin credentials
        import re
        c = self.app.test_client()
        login_page = c.get("/login")
        match = re.search(r'name="csrf_token" value="([a-f0-9]+)"', login_page.data.decode("utf-8"))
        tok = match.group(1) if match else ""

        post_res = c.post("/login", data={
            "username": "admin",
            "password": "admin",
            "csrf_token": tok,
        }, follow_redirects=False)

        # Must redirect to change-password because must_change_password is True
        self.assertEqual(post_res.status_code, 302)
        self.assertIn("/change-password", post_res.headers.get("Location", ""))

        # Accessing dashboard while must_change_password is True redirects to change-password
        dash_res = c.get("/dashboard/stage3/overview", follow_redirects=False)
        self.assertEqual(dash_res.status_code, 302)
        self.assertIn("/change-password", dash_res.headers.get("Location", ""))

        # Now perform password change
        cp_page = c.get("/change-password")
        match_cp = re.search(r'name="csrf_token" value="([a-f0-9]+)"', cp_page.data.decode("utf-8"))
        tok_cp = match_cp.group(1) if match_cp else ""

        new_pass = "VeytrixNewAdminPass2026!"
        cp_post = c.post("/change-password", data={
            "current_password": "admin",
            "new_password": new_pass,
            "confirm_password": new_pass,
            "csrf_token": tok_cp,
        }, follow_redirects=True)
        self.assertEqual(cp_post.status_code, 200)

        # Now accessing dashboard succeeds without redirection to change-password
        dash_ok = c.get("/dashboard/stage3/overview")
        self.assertEqual(dash_ok.status_code, 200)

        # Reset admin password back to lab default state
        init_or_recover_admin(force=True)

    def test_deactivated_account_blocked(self):
        """Deactivated accounts are blocked at login with explicit message."""
        from app.models import create_user, deactivate_user, list_users
        with self.app.app_context():
            create_user("deactivated_user", "SomeSecretPass123!", role="analyst")
            users = {u["username"]: u for u in list_users()}
            deact_u = users.get("deactivated_user")
            self.assertIsNotNone(deact_u)
            deactivate_user(deact_u["id"])

        import re
        c = self.app.test_client()
        login_page = c.get("/login")
        tok = re.search(r'name="csrf_token" value="([a-f0-9]+)"', login_page.data.decode("utf-8")).group(1)

        res = c.post("/login", data={
            "username": "deactivated_user",
            "password": "SomeSecretPass123!",
            "csrf_token": tok,
        }, follow_redirects=True)

        self.assertIn(b"Account is deactivated", res.data)


if __name__ == "__main__":
    unittest.main()
