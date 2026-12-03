# CyberSight V3

**CyberSight V3** is a Python/Flask application for Active Directory security assessment, identity and asset inventory, attack-path analysis, evidence management, detection engineering, risk prioritization, and security reporting.

The repository contains application source, templates, static assets, tests, and technical documentation. Collected Active Directory data, graph exports, runtime account stores, cryptographic keys, generated reports, and local Python environments are intentionally excluded.

## Important security notice

**This source snapshot is not approved for production deployment.** The current application code still contains a default administrator bootstrap credential (`admin` / `admin`) and automatically provisions the default administrator when the application starts. This must be replaced with an explicit, one-time bootstrap flow that accepts a securely supplied password before exposing the application to untrusted users.

Do not deploy this application to a public network until the critical findings in `PUBLICATION_AUDIT.md` have been remediated and independently tested.

## Repository contents

- `app/` — Flask application, APIs, authentication, analysis engines, templates, and static assets
- `src/` — graph and data-processing modules
- `config/` — application configuration
- `tests/` — automated tests
- `docs/` — architecture, installation, security, and implementation documentation
- `requirements.txt` — Python dependencies
- `requirements-lock.txt` — captured dependency versions (UTF-8 normalized in this archive)

## Requirements

- Python 3.11
- Windows, Linux, or macOS (platform-specific collection workflows may require Windows)
- Dependencies from `requirements.txt`

## Local setup

Create and activate a virtual environment, then install dependencies:

### Windows PowerShell

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### Linux / macOS

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Copy `.env.example` to `.env` and review every setting. Do not commit `.env` or any real key.

The collected dataset and graph directories are not included in this public-source candidate. To run data-dependent functionality, provide an authorized dataset using the documented ingestion/normalization workflow. Do not use production or third-party directory data without explicit authorization.

## Run tests

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

The test suite has **not** been executed as part of this archive-cleanup operation. Review `PUBLICATION_AUDIT.md` for the audit scope and outstanding checks.

## Start locally

```bash
python run.py
```

The bundled Flask development server is for local development only. Use a production WSGI server and TLS-terminating reverse proxy for deployment, configure secure cookies, and keep debug mode disabled.

## Documentation

Start with:

- `docs/ARCHITECTURE.md`
- `docs/INSTALLATION_GUIDE.md`
- `docs/SECURITY.md`
- `docs/SECURITY_AUDIT.md`
- `docs/REMAINING_ISSUES.md`
- `docs/TEST_EXECUTION_REPORT.md`

## Before public release

Read `PUBLICATION_AUDIT.md` and resolve every Critical and High finding. Also choose and add an explicit open-source `LICENSE` file before publishing.
