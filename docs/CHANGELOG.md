# CyberSight V3 Changelog (`V3_CHANGELOG.md`)

All changes strictly isolated inside `CyberSight_V3`. Reference project `CyberSight` (V2) and golden archive `veytrix_stage3_completed.zip` remain untouched.

## [3.0.0] - 2026-11-24

### Added
- **Environment & Isolation Infrastructure:** `.gitignore`, `.env.example`, `config/__init__.py`, `config/settings.py`, `requirements-lock.txt`, dedicated runtime dirs (`reports/`, `logs/`, `data/snapshots/`, `data/investigations/`, `data/evidence/`, `data/audit/`).
- **Enterprise PDF Reporting Suite (`app/reporting/`):**
  - `report_engine.py`, `report_builder.py`, `report_data_service.py`, `report_metadata.py`, `report_permissions.py`, `report_charts.py`, `report_graphs.py`, `report_tables.py`, `report_integrity.py`, `report_validation.py`.
  - REST & Dashboard integration: `/api/stage3/report/profiles`, `/api/stage3/report/pdf/generate`, `/api/stage3/report/pdf/list`, `/api/stage3/report/<id>/pdf`, `/api/stage3/report/<id>/pdf/verify`, and updated `reports.html` PDF Studio UI.
- **V3 Test Suites:** `tests/test_v3_security_hardening.py`, `tests/test_v3_engines_and_reporting.py`.
- **V3 Governance Documentation (`docs/`):** `SOURCE_CODE_AUDIT.md`, `SECURITY_AUDIT.md`, `DATA_INTEGRITY_AUDIT.md`, `FUNCTIONAL_COMPLETION_REPORT.md`, `TEST_EXECUTION_REPORT.md`, `REMAINING_ISSUES.md`, `IMPLEMENTATION_ROADMAP.md`, `V3_CHANGELOG.md`.

### Security & Hardening
- Fixed arbitrary path traversal in `report_service.py` and `investigation_engine.py` via strict ID allowlists and canonical containment (`app/file_security.py`).
- Fixed Report Detail API rejection of `CS-RPT-*` IDs (`app/stage3/api.py`) and added hex suffixes to eliminate 1-second timestamp collisions.
- Enforced RBAC (`403`) on `/dashboard/stage3/investigation`, `/dashboard/stage3/reports`, `/api/stage3/investigation/*`, `/api/stage3/historical/capture`, `/api/stage3/compliance/snapshot`, `/api/stage3/evidence/manifest`, and PDF generation.
- Fixed login rate-limiter exception swallowing, session fixation rotation, open-redirect backslash handling (`app/auth.py`), env secret key support, HSTS/CSP directives, and API JSON error handlers (`app/__init__.py`).

### Changed / Upgraded
- **Historical Engine (`app/historical_engine.py`):** Removed all synthetic snapshots/baselines; implemented real inventory/graph/path/risk snapshot persistence and multi-dimensional delta comparisons.
- **Remediation Engine (`app/remediation_engine.py`):** Replaced keyword filtering with isolated `ag_data.Graph` cloning and real `ag_paths.build_candidates()` + `calculate_risk()` recalculation (`REM-001`..`REM-007`).
- **Compliance Engine (`app/compliance_engine.py`):** Replaced hardcoded statuses with dynamic evidence evaluators across CIS Windows Server, NIST CSF v2.0, NIST SP 800-53, and ISO/IEC 27001:2022 (`Compliant`, `Non-Compliant`, `Partially Compliant`, `Not Assessed`, `Not Applicable`), compensating controls, history, and export.
- **Evidence Service (`app/stage3/evidence_service.py`):** Added live SHA-256 hashing, disk verification, real dataset timestamps, and tamper-evident manifests.
- **Investigation Engine (`app/investigation_engine.py`):** Removed fake seed cases; added assign/note/status/reopen/verified-evidence/finding-path link lifecycle.
- **Detection Engine (`app/detection_engine.py`):** Added PyYAML Sigma schema checks, SIEM dialect validators, ATT&CK ID checks, and positive/negative fixture execution.
- **Settings & Branding:** Changed default UI theme to `light`, updated version to `3.0.0`, replaced `VEYTRIX` prose with `CyberSight`, and added `cybersight_risk_score` as primary score field alongside compatibility alias.
