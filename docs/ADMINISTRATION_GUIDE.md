# CyberSight Administration Guide

## 1. User Management & RBAC Roles

CyberSight enforces four Role-Based Access Control (RBAC) tiers:

1. **Administrator (`administrator`)**:
   - Full access to system configuration and user management (`/dashboard/admin/users`).
   - Create user accounts, trigger password resets, deactivate accounts.
   - Force reload of authoritative graph memory (`POST /api/graph/reload`).

2. **Analyst (`analyst`)**:
   - Perform security investigations, record lab validation entries.
   - Run What-If remediation simulations and create investigation cases.
   - Export assessment reports and detection rules.

3. **User (`user`)**:
   - Standard analytical read access across all dashboards, graph explorers, and matrices.

4. **Read-Only / Auditor (`readonly`)**:
   - Non-mutating read access. Prohibited from submitting validation records or updating investigation states.

---

## 2. Administrator Password Recovery

If administrative credentials are forgotten, execute the controlled initialization script:
```powershell
cd "C:\cybersight v2\CyberSight"
.\venv\Scripts\python.exe run.py --recover-admin
```
This re-establishes the default administrator account (`admin` / `admin`) with `must_change_password=True`. Existing analyst accounts and investigation cases are preserved.

---

## 3. Session & Security Configuration

Managed via `app/settings_service.py` and environment overrides:
- **Session Lifetime**: Default 3600 seconds (1 hour). Configurable via console UI between 5 and 480 minutes.
- **Rate Limiting**: Configured in `app/__init__.py` using `Flask-Limiter` (200 requests/hour, 50 requests/minute default).
- **Secret Key**: Persisted at `data/secret.key`. Generated automatically using `secrets.token_hex(48)` if absent. Never hardcoded.
- **Log Files**: Application logs output to stderr/stdout with levels controlled by Python standard logging.
