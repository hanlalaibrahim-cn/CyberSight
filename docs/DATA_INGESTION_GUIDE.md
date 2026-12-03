# CyberSight Data Ingestion & Normalization Guide

## 1. Supported Data Ingestion Sources

CyberSight accepts Active Directory security telemetry from multiple collection vectors:

1. **SharpHound / BloodHound Collections**:
   - Ingests `users.json`, `computers.json`, `groups.json`, `domains.json`, `ous.json`, `gpos.json`, and `containers.json`.
   - Normalizes relationship types: `MemberOf`, `AdminTo`, `HasSession`, `CanRDP`, `CanPSRemote`, `ExecuteDCOM`, `GenericAll`, `GenericWrite`, `WriteDacl`, `WriteOwner`, `ForceChangePassword`, `AddMember`, `AddKeyCredentialLink`, `Owns`, `AllowedToDelegate`, `AllowedToAct`.

2. **Active Directory ACL Dumps**:
   - Structured CSV/JSON Discretionary Access Control Entries (DACEs).
   - Resolves target GUIDs and security principal SIDs.

3. **Active Directory Certificate Services (ADCS)**:
   - Certificate Authority configurations, published templates, and enrollment permissions.

4. **Network Exposure (Nmap)**:
   - XML and normalized JSON port scan datasets covering TCP/UDP listening services.

---

## 2. Ingestion & Normalization Pipeline (`src/`)

```
Raw Telemetry (BloodHound / LDAP / Nmap / ACLs)
                     |
                     v
   goad_data_pipeline.py / supplemental normalizer
                     |
                     v
Authoritative Entities (`processed/normalized/`)
                     |
                     v
  build_unified_graph.py (Entity Crosswalk & Dedup)
                     |
                     v
Authoritative Graph (`unified_graph_validation2/`)
- nodes.json
- edges.json
- entity_crosswalk.json
- graph_metadata.json
```

---

## 3. Data Integrity & Provenance Guarantee

- **No Data Overwrite**: Original source collections are treated as read-only.
- **Entity Crosswalk**: Objects discovered across multiple collectors (e.g. BloodHound user vs LDAP samAccountName) are deduplicated using immutable Active Directory SIDs and Distinguished Names.
- **Provenance Tracing**: Every graph edge records its source file, collection timestamp, and validation status.
