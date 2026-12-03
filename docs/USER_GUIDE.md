# CyberSight User Guide

## 1. Authentication & Onboarding
1. Open your browser and navigate to `http://127.0.0.1:5000`.
2. Login with credentials `admin` / `admin`.
3. If this is the initial login, CyberSight automatically forces a mandatory password change. Enter a strong password of at least 8 characters.

---

## 2. Navigation Overview

### 2.1 Investigation & Graph
- **Stage 3 Overview**: Executive dashboard displaying domain statistics, critical findings count, high-risk attack paths, and feasibility breakdowns.
- **Network Intelligence**: Host and subnet summary, exposed ports, and network interfaces.
- **Active Directory Inventory**: Unified categorized views of Users, Computers, and Security Groups. Click any object to inspect direct memberships, administrative associations, and incoming/outgoing ACLs.
- **Attack Graph**: Full interactive Cytoscape.js topological visualization. Filter by node type, relationship category, or dangerous ACL permissions.
- **Attack Path Analysis**: Multi-hop candidate attack paths. Inspect hop-by-hop relationships, preconditions, and ATT&CK associations.
- **Principal Lookup**: Rapid search for users, computers, SIDs, or distinguished names.

### 2.2 Assessment & Intelligence
- **Security Posture Assessment**: Automated findings categorized into Identity, Authentication, Authorization, Delegation, ADCS, and GPOs.
- **Vulnerability Management (NEW)**: Correlates Nmap port scans with AD computer objects. Identifies exposed management interfaces (RDP 3389, WinRM 5985, SMB 445, LDAP 389).
- **Risk Prioritization**: Ranks paths and assets on a 0.0–10.0 scale with transparent scoring factor breakdowns.
- **MITRE ATT&CK Matrix**: Dynamic matrix highlighting technique coverage across domain attack paths.
- **Detection Engineering (NEW)**: Provides ready-to-deploy Sigma rules, Splunk SPL queries, Sentinel KQL, and Elastic queries tied to Windows Security Event IDs.
- **Remediation What-If Simulation (NEW)**: Select proposed mitigations (e.g. revoke dangerous ACLs, disable unconstrained delegation) to simulate in-memory path severing and risk reduction.

### 2.3 Governance & Audit
- **Historical Drift (NEW)**: Compare Active Directory snapshots over time to detect unauthorized privilege escalation, new accounts, or attack path changes.
- **Investigation Center (NEW)**: Create, assign, and track investigation cases on suspicious identities, hosts, or attack paths with immutable audit logs.
- **Compliance Baselines (NEW)**: Objective mapping against CIS Windows Server Benchmarks, NIST CSF v2.0, NIST SP 800-53 Rev. 5, and ISO 27001:2022.
- **Validation & Evidence**: Record lab reproduction results against candidate paths to distinguish verified exploits from static configurations.
- **Security Assessment Reports**: Generate and download structured JSON/CSV security assessment reports across 12 standardized sections.
