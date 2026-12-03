# CyberSight Platform Architecture

## 1. System Overview

CyberSight is structured as a decoupled, multi-tier Active Directory security intelligence platform designed for on-premise air-gapped security operations.

```
                           +----------------------------------------+
                           |     CyberSight Browser Client UI       |
                           | (Cytoscape.js, Jinja2, Responsive CSS) |
                           +----------------------------------------+
                                               |
                                               v
+------------------------------------------------------------------------------------+
|                             CyberSight Application Tier                            |
|                                                                                    |
|  +--------------------+  +----------------------+  +----------------------------+  |
|  | Authentication &   |  | REST API Controllers |  | Dashboard Controllers      |  |
|  | RBAC / Argon2id    |  | (/api/..., /api/s3)  |  | (/dashboard, /stage3/...)  |  |
|  +--------------------+  +----------------------+  +----------------------------+  |
|                                      |                                             |
|  +-------------------------------------------------------------------------------+ |
|  |                             Service Layer & Engines                           | |
|  |                                                                               | |
|  | - Inventory Engine        - Attack Path Engine         - Findings Engine      | |
|  | - Risk Prioritization     - Graph Intelligence         - MITRE ATT&CK Engine  | |
|  | - Detection Engineering   - What-If Remediation        - Vulnerability Engine | |
|  | - Historical Drift Engine - Investigation Workflows    - Compliance Engine    | |
|  +-------------------------------------------------------------------------------+ |
+------------------------------------------------------------------------------------+
                                       |
                                       v
+------------------------------------------------------------------------------------+
|                               Data & Analytics Tier                                |
|                                                                                    |
|  - NetworkX Authoritative Graph (nodes.json, edges.json, entity_crosswalk.json)    |
|  - Normalized AD Datasets (BloodHound, ACLs, Computers, GPOs, Sessions, Network)   |
|  - Atomic JSON Storage (data/users.json, data/snapshots/, data/investigations/)    |
|  - Cryptographic Assessment Reports (output/attack_graph/reports/CS-RPT-*.json)    |
+------------------------------------------------------------------------------------+
```

## 2. Directory Structure

```
C:\cybersight v2\
├── veytrix_stage3_completed.zip     # Immutable source archive backup
├── WORKSPACE_RULES.md               # Strict workspace & security conventions
├── IMPLEMENTATION_LOG.md            # Progress tracking and decisions
└── CyberSight\
    ├── app\
    │   ├── __init__.py              # Application factory & security headers
    │   ├── auth.py                  # Authentication endpoints & session management
    │   ├── api.py                   # Stage 2 JSON REST API
    │   ├── dashboard.py             # Core dashboard controllers
    │   ├── models.py                # User model & Argon2id persistence
    │   ├── csrf.py                  # Custom CSRF token validator
    │   ├── file_security.py         # Path traversal protection
    │   ├── graph_service.py         # Graph caching & Cytoscape data layer
    │   ├── inventory_service.py     # AD identity & asset categorizer
    │   ├── mapping_engine.py        # MITRE ATT&CK conservative mapper
    │   ├── attack_service.py        # ATT&CK Enterprise dataset service
    │   ├── settings_service.py      # User preferences and themes
    │   ├── vulnerability_engine.py  # Module 8: Vulnerability & Exposure
    │   ├── detection_engine.py      # Module 9: Detection Engineering
    │   ├── remediation_engine.py    # Module 10: Remediation & What-If
    │   ├── historical_engine.py     # Module 11: Historical Drift Analysis
    │   ├── investigation_engine.py  # Module 12: Investigation Case Mgmt
    │   ├── compliance_engine.py     # Module 13: Compliance Baselines
    │   ├── stage3\
    │   │   ├── api.py               # Extended Stage 3 REST API
    │   │   ├── dashboard.py         # Stage 3 Dashboard controllers
    │   │   ├── findings_engine.py   # Posture & weakness assessment
    │   │   ├── path_engine.py       # Candidate attack path builder
    │   │   ├── risk_engine.py       # Multi-factor risk calculator
    │   │   ├── priority_engine.py   # High-priority ranking
    │   │   ├── report_service.py    # Standardized security reporting
    │   │   ├── evidence_service.py  # Cryptographic hash evidence tracer
    │   │   └── validation_store.py  # Controlled lab validation store
    │   ├── static\                  # Styling (cybersight.css), scripts (cybersight.js)
    │   └── templates\               # Jinja2 HTML templates
    ├── src\                         # Authoritative graph builder & data pipeline
    ├── tests\                       # Pytest/Unittest suite (80 unit tests)
    ├── docs\                        # Full engineering documentation
    ├── data\                        # Persistent JSON databases (users, investigations, snapshots)
    ├── output\                      # Generated assessment reports (CS-RPT-*.json)
    ├── processed\                   # Authoritative normalized AD data
    └── unified_graph_validation2\   # Authoritative NetworkX topology
```
