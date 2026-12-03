# CyberSight V3 — GitHub Publication and Security Audit

**Audit date:** 2026-12-03  
**Input:** `CyberSight_V3(1).zip`  
**Method:** Static archive inspection, source/configuration review, targeted pattern checks, and inspection of selected data records.  
**Important limitation:** This is not a penetration test, dynamic application test, dependency vulnerability scan, or review of Git commit history. No tests were executed during this cleanup.

## Executive decision

**Status: NOT READY for an unrestricted public release or production deployment.**

A cleaned source archive has been prepared. It removes local environments, generated artifacts, cryptographic material, user account data, and collected Active Directory lab data. However, critical issues remain in the application source and must be fixed before treating the project as a secure public release.

## Archive findings and cleanup performed

The supplied archive contained 5,223 ZIP entries, including 4,704 files and approximately 216.3 MiB of uncompressed file data.

The cleaned archive excludes:

- `.venv/` and other local virtual environments (the original archive had 4,368 entries under `.venv/`)
- `processed/` normalized Active Directory data
- `unified_graph_validation2/` graph nodes, edges, and crosswalk data
- `data/secret.key` and `data/users.json`
- generated `reports/` PDFs and manifests
- `output/`, `logs/`, and `intelligence/` runtime/generated directories
- Python bytecode and `__pycache__/`
- `app/static/img/goad_mini_structure.png`, an unused image containing lab account, domain, host, and IP details
- other local cache/build/database artifacts

The cleaned archive retains application source, tests, documentation, templates, static application assets, and dependency files. The `.gitignore` was expanded to prevent the major data/runtime directories and secret formats from being re-added accidentally. The dependency lock file was normalized to UTF-8.

**The original ZIP was not modified.**

## Critical findings — must fix before public release

### C-01 — Default administrator credential is embedded in source

**Evidence**
- `app/models.py` defines `_DEFAULT_ADMIN_PASSWORD = "admin"`.
- `ensure_default_admin()` creates an administrator account with username `admin` and that password.
- `app/__init__.py` calls `ensure_default_admin()` during application creation.
- `README.md` in the original archive documented `admin` / `admin`.
- `init_admin.py` and `run.py` expose an administrator initialization/recovery path that resets credentials to the same default.

**Risk**
Anyone who knows the source can predict the initial administrator credential. Automatic provisioning makes the issue especially serious if the app is reachable before the first password change.

**Required remediation**
1. Remove the static password from source.
2. Do not auto-create an administrator with a known password.
3. Require a strong bootstrap password from a secure one-time environment/secret input or interactive local setup.
4. Make bootstrap one-time, auditable, and disabled after successful initialization.
5. Ensure recovery requires an explicit local administrative action and does not restore a public default.
6. Add tests proving a fresh app does not create a predictable administrator account.

### C-02 — Application signing key was included in the archive

**Evidence**
- `data/secret.key` existed in the supplied ZIP and contained a 96-character key.
- The existing `.gitignore` mentioned the key, but the file was still present in the archive.

**Risk**
If this key was ever used by a deployed instance, treat it as compromised. Depending on the deployment and session configuration, exposure may allow forged Flask session cookies.

**Required remediation**
1. Keep the key out of source control and all release archives.
2. Generate a new key for every deployment/environment.
3. Rotate the key if the exposed one was ever used outside a disposable local test.
4. Invalidate existing sessions after rotation.
5. Confirm that `.env`, backup copies, logs, and Git history do not contain the old key.

### C-03 — Administrator account store was included

**Evidence**
- `data/users.json` contained an administrator username, an Argon2id password hash, account metadata, timestamps, and administrator recovery audit events.

**Risk**
Password hashes are sensitive authentication material. They can be attacked offline if weak credentials were used. Account metadata also reveals operational history.

**Required remediation**
Never publish live account stores. Use an empty runtime store and create accounts during local initialization. If the hash belonged to a real account, change that account's password.

## High findings — remediate before calling the project public-ready

### H-01 — Collected Active Directory assessment data was bundled

**Evidence**
The archive contained normalized AD/BloodHound records, ACL data, SIDs, user/group relationships, domain configuration, network addresses, and graph relationships. The data included the `sevenkingdoms.local` lab domain and the `KINGSLANDING` domain-controller identity.

**Risk**
Directory data can reveal identity structure, privilege relationships, domain-controller details, and attack paths. The same collection process could contain sensitive real-client data in another deployment.

**Action taken**
The collected `processed/` and graph export directories were removed from the cleaned archive.

**Required remediation**
Keep all collected assessment data outside the public source repository. If demo data is needed, create a small synthetic dataset with fabricated identities, SIDs, hostnames, and relationships, and label it clearly as synthetic.

### H-02 — Generated security assessment reports were bundled

**Evidence**
Four generated PDF assessment reports and a PDF manifest were present under `reports/`.

**Risk**
Reports can contain the same sensitive identity, host, network, vulnerability, and attack-path details as the source datasets.

**Action taken**
Generated reports and manifests were removed.

### H-03 — GOAD-specific environment details remain hardcoded in application source

**Evidence**
Source files and templates contain hardcoded references to the GOAD domain, domain-controller name, private lab IP, and authorized validation scope. Examples occur in inventory/reporting defaults, Stage 3 validation logic, and dashboard templates.

**Risk**
This makes the application environment-specific and can cause incorrect results or unsafe assumptions when reused against another environment. It also exposes the lab topology in source.

**Required remediation**
Move environment identity and validation scope into explicit configuration. Remove hardcoded host/domain/IP fallbacks. Make authorized target scope explicit, reviewable, and deny-by-default. Keep demo values in synthetic fixtures only.

### H-04 — Development server is used by the startup script

**Evidence**
`run.py` starts the application using `app.run(...)`.

**Risk**
Flask's development server is not an appropriate production server.

**Required remediation**
Document and configure a production WSGI server for the intended deployment platform. Keep the development server restricted to local development.

### H-05 — Secure cookie behavior is opt-in

**Evidence**
`app/__init__.py` sets `SESSION_COOKIE_SECURE` from `CYBERSIGHT_HTTPS`; the example environment sets `CYBERSIGHT_HTTPS=false`. HSTS is only added when HTTPS is enabled.

**Risk**
If deployed behind HTTPS without setting the environment flag correctly, session cookies may not receive the Secure attribute and HSTS may be absent.

**Required remediation**
For production, require HTTPS, set secure cookies, enable HSTS only when TLS is correctly terminated, and fail closed when production security configuration is incomplete. Validate behavior behind the actual reverse proxy.

## Medium findings — harden before release

### M-01 — Content Security Policy permits inline scripts and styles

**Evidence**
`app/__init__.py` includes `'unsafe-inline'` in `script-src` and `style-src`.

**Risk**
This weakens the CSP protection against script injection and makes XSS impact harder to contain.

**Required remediation**
Move inline scripts/styles to static files or use per-response nonces/hashes. Remove `'unsafe-inline'` after compatibility testing.

### M-02 — Rate-limit storage is process-local memory

**Evidence**
The Flask-Limiter configuration uses `storage_uri="memory://"`.

**Risk**
Counters are not shared between workers/instances and reset when a process restarts. Limits may be bypassed by distributing requests across workers.

**Required remediation**
Use a shared production storage backend such as Redis and configure explicit login-specific limits. Keep a documented local-development fallback.

### M-03 — `eval()` is used to evaluate Sigma condition expressions

**Evidence**
`app/detection_engine.py` evaluates a sanitized boolean expression with `eval()` and disabled builtins.

**Risk**
The current sanitization appears intended to restrict expressions, but dynamic evaluation is unnecessary for a small boolean grammar and creates avoidable parser risk.

**Required remediation**
Replace `eval()` with a small explicit parser for supported Sigma condition operators and add adversarial tests for malformed and unexpected expressions.

### M-04 — Dependency constraints need release-time verification

**Evidence**
`requirements.txt` uses broad lower-bound constraints (`>=`). The archive also contains a captured dependency lock file.

**Risk**
Fresh installs can resolve different dependency versions over time. This audit did not run a CVE/dependency scanner against the resolved environment.

**Required remediation**
Use a reproducible, supported lock workflow. Run `pip-audit` (or an equivalent trusted scanner) against the exact release environment, resolve or document advisories, and test the final dependency set. Keep the lock file UTF-8.

## Low / publication hygiene findings

### L-01 — No root `LICENSE` file was present

Choose a license deliberately (for example, MIT or Apache-2.0) and add the complete license text before public release. Do not assume that absence of a license grants reuse rights.

### L-02 — Third-party JavaScript attribution needs a complete review

Bundled Cytoscape assets contain license headers. Verify that every vendored library, including Dagre and the Cytoscape-Dagre extension, has its required copyright/license notice and add a consolidated third-party notices file if needed.

### L-03 — Git history was not available in the ZIP

This audit cannot determine whether secrets or datasets were committed in earlier Git revisions. Removing a file from the current working tree does not remove it from Git history.

Before public release:
- inspect all branches and tags for secrets/data
- rotate any key or credential that was ever committed
- if sensitive material exists in history, rewrite history or publish a clean repository history
- enable secret scanning and push protection where available

## Positive controls observed in source

The codebase includes several useful security measures that should be preserved and tested:

- Argon2id password hashing
- CSRF token validation for state-changing methods
- Flask-Login authentication gates on API routes
- role checks on selected privileged operations
- session clearing and CSRF token rotation during login
- filesystem path containment and symlink checks in `app/file_security.py`
- request content-length limits
- several security response headers
- JSON error handling for API routes

These are positive static observations, not proof that the controls are complete or bypass-resistant.

## Required pre-publication verification checklist

- [ ] Replace default administrator bootstrap credentials and remove automatic predictable admin creation.
- [ ] Rotate the exposed signing key if it was used anywhere.
- [ ] Confirm no live `users.json`, `.env`, key, database, report, log, or dataset remains in the release tree.
- [ ] Move GOAD environment values into explicit configuration and remove unsafe hardcoded fallbacks.
- [ ] Add a synthetic demo dataset if screenshots/demo behavior is required.
- [ ] Configure production WSGI hosting, HTTPS, secure cookies, HSTS, and shared rate-limit storage.
- [ ] Replace dynamic `eval()` with an explicit Sigma condition parser.
- [ ] Harden CSP and test all templates.
- [ ] Run the full test suite from a clean environment.
- [ ] Run dependency vulnerability scanning and resolve findings.
- [ ] Review third-party licenses and add a root `LICENSE`.
- [ ] Scan all Git branches/tags/history for secrets and collected data.
- [ ] Perform a final diff and verify the exact files being pushed.

## Final assessment

The cleaned archive is suitable for continued code review and remediation. **It is not a security-certified release and should not be described as production-ready.** Resolve all Critical and High findings, run the tests and dependency scan, inspect Git history, and then create a final release archive.
