# CyberSight Architecture Audit Report

**Date**: 2026-11-24  
**Project**: CyberSight (Upgraded from VEYTRIX Stage 3)  
**Permitted Working Root**: `C:\cybersight v2\CyberSight`  
**Auditor**: Principal Cybersecurity Software Architect (Gravitas Runtime)

---

## 1. Executive Summary

A comprehensive architectural inspection was performed on the supplied completed Stage 3 baseline. The application is built as a modular Flask platform backed by NetworkX graph algorithms, Argon2id authentication, structured JSON file persistence, and Cytoscape.js frontend graph visualization.

Baseline functional status:
- Total source files: ~40 Python modules, 15+ Jinja2 templates, extensive normalized datasets.
- Test suite: 51 tests executed and passed (`tests/test_*.py`).
- Security architecture: Strict CSRF protection (`app/csrf.py`), session controls, Argon2id credential hashing (`app/models.py`), path traversal mitigation (`app/file_security.py`).
- Data integrity: Read-only authoritative graph datasets in `unified_graph_validation2/` and `processed/normalized/`.

---

## 2. Component-by-Component Architectural Review

### 2.1 Core Application Lifecycle
- `run.py`: Startup entrypoint. Configures port, host, debug flag, and admin bootstrap handler (`--init-admin`, `--recover-admin`).
- `app/__init__.py`: Application factory (`create_app`). Registers blueprints (`auth_bp`, `dashboard_bp`, `api_bp`, `stage3_api_bp`, `stage3_dashboard_bp`), initializes `Flask-Limiter` (in-memory rate limiting), sets strict security response headers (CSP, X-Frame-Options, HSTS/Referrer-Policy), and registers custom 403, 404, 500 error handlers.
- `app/auth.py`: Session management and authentication controllers. Integrates lockout tracking, rate limiting, and forced password changes on initial administrator bootstrap.
- `app/models.py`: User model and atomic JSON persistence (`data/users.json`). Implements Argon2id password hashing with timing attack mitigation (dummy hash verification).
- `app/file_security.py`: Canonicalized directory validation and path containment enforcement, preventing arbitrary file write/read vulnerabilities.

### 2.2 Graph Engine
- `src/ag_data.py`: NetworkX graph representation. Ingests normalized entities (`nodes.json`, `edges.json`), validates relationships, indexes crosswalks, and computes domain topology statistics.
- `src/ag_paths.py`: Candidate attack path generator. Implements deterministic graph traversals from unprivileged identity nodes towards tier-0 high-value targets (e.g., Domain Admins, Domain Controllers).
- `src/ag_views.py`: Edge classifications, dangerous ACL rights mapping (GenericAll, WriteDacl, WriteOwner, ForceChangePassword, etc.), and node typing filters.
- `src/ag_render.py`: Cytoscape JSON serialization and layout coordination for frontend visualization.
- `app/graph_service.py`: Thread-safe caching wrapper around the core graph engine, providing query interfaces, node search, and principal investigation graph data.

### 2.3 Stage 3 Analytical Engine
- `app/stage3/findings_engine.py`: Evidence-driven vulnerability and configuration weakness assessment engine. Generates deterministic finding identifiers (`F-<sha1>`), maps impacted hosts, documents exploitation prerequisites, and references normalized evidence files.
- `app/stage3/path_engine.py`: Attack path enrichment layer. Decorates base candidate paths with stable IDs (`SP-<sha1>`), feasibility labels (`potential`, `conditional`, `unsupported`), linked findings, and risk scores.
- `app/stage3/risk_engine.py`: Multi-factor risk calculation engine. Implements configurable weightings (severity, privilege, target criticality, path length, confidence, access requirements) normalized to a 0.0–10.0 scale.
- `app/stage3/priority_engine.py`: High-priority attack path filtering and executive impact ranking.
- `app/stage3/evidence_service.py`: Cryptographic hash tracing, evidence provenance correlation, and data quality tracking.
- `app/stage3/validation_store.py`: Controlled validation records tracking analyst verification results and hypotheses.
- `app/stage3/report_service.py`: Automated structured security assessment report generator across 12 standardized sections.

---

## 3. Findings & Identified Bottlenecks

1. **Rebranding Completeness**: Numerous template headers, page titles, styles, scripts, and loggers refer to "VEYTRIX".
2. **Missing Core Security Modules**:
   - Detection Engineering (Sigma rules, Splunk SPL, Sentinel KQL, Elastic queries) was referenced but lacked a dedicated engine.
   - Remediation & What-If Simulation was absent; administrators could not simulate ACL/membership removal or quantify post-remediation risk reduction.
   - Historical Analysis / Snapshot Comparison was absent; cannot track drift between AD collections.
   - Formal Compliance Framework Mapping (CIS, NIST CSF, NIST 800-53, ISO 27001) was not implemented.
   - Standalone Vulnerability Management and Nmap correlation module needed dedicated service abstraction.
   - Unified Investigation Center required stateful session management.
3. **Graph Analysis Extension**: While path candidates existed, offline simulation of edge pruning (remediation) was not available in memory without reloading the full graph.
