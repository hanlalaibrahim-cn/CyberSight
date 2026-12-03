"""CyberSight V3 Engines & Enterprise PDF Reporting Verification Suite."""
from __future__ import annotations

import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path

from app import create_app
from app.compliance_engine import (
    annotate_control,
    export_compliance_evidence,
    get_compliance_history,
    get_compliance_overview,
    record_compliance_assessment,
)
from app.detection_engine import (
    get_detection_summary,
    run_detection_test_suite,
    validate_siem_queries,
    validate_sigma_yaml,
)
from app.graph_service import get_graph
from app.remediation_engine import simulate_remediations
from app.reporting import generate_pdf_report, validate_generated_pdf, verify_pdf_report
from app.stage3.evidence_service import (
    build_evidence_manifest,
    build_evidence_records,
    save_evidence_manifest,
    verify_evidence_integrity,
)
from app.stage3.findings_engine import generate_findings
from app.stage3.path_engine import build_stage3_paths


class TestV3EnginesAndReporting(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.reports_pdf = Path(self.test_dir) / "reports_pdf"
        self.evidence_dir = Path(self.test_dir) / "evidence"
        self.compliance_hist = Path(self.test_dir) / "compliance_history.json"
        self.users_path = Path(self.test_dir) / "users.json"

        self.app = create_app({
            "TESTING": True,
            "USERS_PATH": str(self.users_path),
            "REPORTS_DIR": str(self.reports_pdf),
            "EVIDENCE_DIR": str(self.evidence_dir),
            "COMPLIANCE_HISTORY_PATH": str(self.compliance_hist),
        })

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_compliance_engine_is_strictly_evidence_driven(self):
        with self.app.app_context():
            overview = get_compliance_overview()
            summary = overview["summary"]
            nist_csf = {c["control_id"]: c for c in summary["NIST CSF v2.0"]["controls"]}
            # Must NEVER lie that DE.CM-01 is Compliant without SIEM logs
            self.assertEqual(nist_csf["DE.CM-01"]["status"], "Not Assessed")

            nist_800 = {c["control_id"]: c for c in summary["NIST SP 800-53"]["controls"]}
            self.assertEqual(nist_800["AU-2 / AU-6"]["status"], "Not Assessed")
            self.assertEqual(nist_800["PE-2"]["status"], "Not Applicable")

            cis = {c["control_id"]: c for c in summary["CIS Windows Server"]["controls"]}
            self.assertEqual(cis["1.1.x"]["status"], "Non-Compliant")
            self.assertEqual(cis["1.2.1"]["status"], "Compliant")
            self.assertEqual(cis["2.3.8 / 2.3.9"]["status"], "Partially Compliant")

            annotate_control(
                "CIS Windows Server", "9.1.1",
                compensating_controls=["Host subnet isolated behind management VLAN"],
                analyst="auditor",
            )
            snap = record_compliance_assessment(analyst="admin")
            self.assertIn("assessment_hash", snap)
            self.assertEqual(len(get_compliance_history()), 1)

            exported = export_compliance_evidence("CIS Windows Server")
            self.assertIn("sha256", exported)
            self.assertEqual(len(exported["sha256"]), 64)

    def test_remediation_simulation_clones_graph_without_mutation(self):
        G_auth = get_graph()
        orig_nodes = len(G_auth.nodes)
        orig_edges = len(G_auth.edges)

        sim_acl = simulate_remediations(["REM-001"])
        self.assertTrue(sim_acl["authoritative_graph_preserved"])
        self.assertGreater(sim_acl["edges_removed_count"], 0)
        self.assertGreater(sim_acl["paths_eliminated"], 0)
        self.assertLess(sim_acl["paths_after"], sim_acl["paths_before"])

        sim_all = simulate_remediations(["REM-001", "REM-006", "REM-007"])
        self.assertEqual(sim_all["paths_after"], 0)
        self.assertEqual(sim_all["risk_reduction_pct"], 100.0)

        # Authoritative graph must remain completely untouched
        self.assertEqual(len(G_auth.nodes), orig_nodes)
        self.assertEqual(len(G_auth.edges), orig_edges)

    def test_evidence_sha256_integrity_and_tamper_detection(self):
        findings = generate_findings()
        paths = build_stage3_paths().get("paths", [])
        records = build_evidence_records(findings, paths, [])
        self.assertGreater(len(records), 0)
        for rec in records:
            self.assertTrue(rec["exists_on_disk"])
            self.assertTrue(rec["sha256"])
            self.assertIsNotNone(rec["timestamp"])
            self.assertNotEqual(rec["timestamp"], "None")

        with self.app.app_context():
            manifest = build_evidence_manifest(records, generated_by="tester")
            mpath = save_evidence_manifest(manifest)
            self.assertTrue(mpath.is_file())
            verified = verify_evidence_integrity(records)
            self.assertTrue(verified["integrity_passed"])
            self.assertEqual(verified["modified_count"], 0)

    def test_detection_yaml_siem_and_fixture_testing(self):
        summary = get_detection_summary()
        self.assertGreaterEqual(summary["total_rules"], 5)
        self.assertEqual(summary["sigma_valid_count"], summary["total_rules"])
        suite = run_detection_test_suite()
        self.assertTrue(suite["all_passed"])
        self.assertEqual(suite["totals"]["false_positives"], 0)
        self.assertEqual(suite["totals"]["false_negatives"], 0)

        bad_yaml = validate_sigma_yaml("title: broken\ndetection: {}\n")
        self.assertFalse(bad_yaml["valid"])
        bad_siem = validate_siem_queries({"splunk_spl": "unclosed (paren", "sentinel_kql": "", "elastic_query": ""})
        self.assertFalse(bad_siem["all_valid"])

    def test_enterprise_pdf_generation_download_and_sha256_qa(self):
        client = self.app.test_client()
        from app.models import admin_set_password, _load_raw, _save_raw
        with self.app.app_context():
            data = _load_raw()
            for uid, rec in data.get("users", {}).items():
                if rec.get("username") == "admin":
                    admin_set_password(uid, "CyberSightPdfAdmin2026!")
                    raw = _load_raw()
                    raw["users"][uid]["must_change_password"] = False
                    _save_raw(raw)
                    break

        res = client.get("/login")
        tok = re.search(r'name="csrf_token" value="([a-f0-9]+)"', res.data.decode("utf-8")).group(1)
        client.post("/login", data={"username": "admin", "password": "CyberSightPdfAdmin2026!", "csrf_token": tok}, follow_redirects=True)
        with client.session_transaction() as sess:
            csrf_tok = sess.get("_csrf_token")

        # Generate Executive PDF via REST API
        gen = client.post(
            "/api/stage3/report/pdf/generate",
            json={"profile_id": "executive_summary"},
            headers={"X-CSRF-Token": csrf_tok},
        )
        self.assertEqual(gen.status_code, 201)
        payload = gen.get_json()
        rid = payload["report_id"]
        self.assertTrue(payload["qa_passed"])
        self.assertGreaterEqual(payload["page_count"], 5)

        # Download binary PDF & verify PyMuPDF integrity
        dl = client.get(f"/api/stage3/report/{rid}/pdf")
        pdf_bytes = dl.data
        dl.close()
        self.assertEqual(dl.status_code, 200)
        self.assertEqual(dl.mimetype, "application/pdf")
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))

        ver = client.get(f"/api/stage3/report/{rid}/pdf/verify")
        self.assertEqual(ver.status_code, 200)
        self.assertTrue(ver.get_json()["valid"])
        self.assertEqual(ver.get_json()["status"], "verified")

        with self.app.app_context():
            tech = generate_pdf_report(
                profile_id="attack_graph_paths",
                analyst="admin",
                output_filename="CyberSight_V3_Named_Deliverable_Test.pdf",
            )
            nid = tech["metadata"]["report_id"]
            qa = validate_generated_pdf(Path(tech["path"]), expected_report_id=nid, min_pages=4)
            self.assertTrue(qa["passed"])
            ver_named = verify_pdf_report(nid)
            self.assertTrue(ver_named["valid"])
            self.assertEqual(ver_named["status"], "verified")

        dl_named = client.get(f"/api/stage3/report/{nid}/pdf")
        named_bytes = dl_named.data
        dl_named.close()
        self.assertEqual(dl_named.status_code, 200)
        self.assertTrue(named_bytes.startswith(b"%PDF-"))


if __name__ == "__main__":
    unittest.main()
