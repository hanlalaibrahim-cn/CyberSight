# CyberSight V3 REST API Documentation

All API endpoints return structured JSON (or binary `application/pdf` for PDF download routes), enforce authentication (`401`), CSRF tokens on state-changing requests (`403`), and backend RBAC (`403` for unauthorized roles).

---

## 1. Core Graph & ATT&CK Endpoints (`/api`)

- `GET /api/me`: Current authenticated user profile (`username`, `role`, `is_admin`, `is_analyst`, `is_readonly`).
- `GET /api/graph/stats`: High-level graph topology metrics.
- `GET /api/graph/search?q=<query>`: Search entities by name, sAMAccountName, SID, or DN.
- `GET /api/graph/paths`: Candidate attack paths enriched with ATT&CK mappings.
- `GET /api/graph/paths/<path_id>`: Cytoscape-formatted graph slice for a path.
- `GET /api/graph/node/<node_id>/investigate`: Entity profile, neighbors, and findings.
- `POST /api/graph/reload`: Administrator-only graph reload.
- `GET /api/attack/matrix`: ATT&CK Enterprise matrix columns and mapped techniques.
- `GET /api/attack/technique/<id>`: Technique metadata (`T1078`, etc.).

---

## 2. Stage 3 Intelligence & Enterprise Reporting (`/api/stage3`)

- `GET /api/stage3/inventory`: Categorized Users, Computers, and Groups.
- `GET /api/stage3/inventory/object/<node_id>`: Categorized entity relationships.
- `GET /api/stage3/findings` & `/api/stage3/findings/<finding_id>`: Evidence-derived findings.
- `GET /api/stage3/paths` & `/api/stage3/paths/<path_id>`: Stable-ID attack paths and `cybersight_risk_score`.
- `GET /api/stage3/priority`: Prioritized candidate attack paths.
- `GET /api/stage3/validation` & `POST /api/stage3/validation`: Analyst/Admin lab validation records.
- `GET /api/stage3/evidence`: Linked provenance records with SHA-256 digests and on-disk checks.
- `GET /api/stage3/evidence/verify`: Live SHA-256 artifact integrity verification against manifest.
- `POST /api/stage3/evidence/manifest`: Generate and save tamper-evident `evidence_manifest.json` *(Analyst/Admin)*.
- `GET /api/stage3/evidence/export`: Export full evidence provenance JSON bundle.
- `GET /api/stage3/report/list` & `POST /api/stage3/report/generate`: List/generate JSON reports (`CS-RPT-*`) *(Admin generates)*.
- `GET /api/stage3/report/<report_id>`: Retrieve JSON report (`CS-RPT-*` or legacy `VEYTRIX-RPT-*`).
- `GET /api/stage3/report/profiles`: List 9 Enterprise PDF report profiles.
- `POST /api/stage3/report/pdf/generate`: Compile A4 ReportLab PDF, run PyMuPDF QA, record SHA-256 *(Admin only)*.
- `GET /api/stage3/report/pdf/list`: List generated PDF deliverables.
- `GET /api/stage3/report/<report_id>/pdf`: Securely download contained PDF report.
- `GET /api/stage3/report/<report_id>/pdf/verify`: Verify live SHA-256 hash of PDF deliverable.

---

## 3. Analytical, Operational & Governance Endpoints (`/api/stage3/...`)

- `GET /api/stage3/vulnerability/overview`: Normalized Nmap host/port/service & AD correlation.
- `GET /api/stage3/detections` & `/api/stage3/detections/<id>`: Validated Sigma, SPL, KQL, Elastic detections.
- `GET|POST /api/stage3/detections/test`: Run offline positive/negative fixture evaluation suite.
- `GET /api/stage3/detections/export?format=json|yaml`: Export validated detection rule catalog.
- `GET /api/stage3/remediation/recommendations` & `/remediation/optimize`: ROI-ranked interventions.
- `POST /api/stage3/remediation/simulate`: Isolated cloned-graph What-If simulation (`{"action_ids": [...]}`).
- `GET /api/stage3/historical/snapshots` & `/historical/timeline`: Real saved snapshots & factual timeline.
- `POST /api/stage3/historical/capture`: Capture point-in-time snapshot (`SNAP-*`) *(Analyst/Admin)*.
- `POST /api/stage3/historical/compare`: Compute verified two-snapshot drift (`{"snapshot_a": "...", "snapshot_b": "..."}`).
- `GET /api/stage3/investigation/cases` & `/investigation/cases/<case_id>`: Case inventory & inspection.
- `POST /api/stage3/investigation/cases/create`: Create investigation case *(Analyst/Admin)*.
- `POST /api/stage3/investigation/cases/<case_id>/{assign,status,reopen,note,evidence,links}`: Case lifecycle *(Analyst/Admin)*.
- `GET /api/stage3/compliance/overview` & `/compliance/<framework>?export=1`: Evidence-driven compliance posture & export.
- `POST /api/stage3/compliance/snapshot`: Record compliance assessment snapshot *(Analyst/Admin)*.
