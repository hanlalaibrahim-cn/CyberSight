# CyberSight MITRE ATT&CK Mapping Methodology

## 1. Conservative Mapping Contract

CyberSight connects Active Directory graph relationships and posture weaknesses directly to MITRE ATT&CK Enterprise techniques with strict evidentiary honesty:

- **No False Claims of Attacker Execution**: A graph relationship indicates an attack opportunity or structural weakness, NOT active adversary execution.
- **Classification Categories**:
  1. `Observed Configuration`: Confirmed directory objects or permissions.
  2. `Potential Technique`: Plausible attack mechanism supported by structural graph relationships.
  3. `Inferred Mapping`: Derived or multi-hop path association.
  4. `Unsupported`: Lacks technical evidence; excluded from output matrices.

---

## 2. Technique Mapping Catalogue

| MITRE ATT&CK ID | Technique Name | Mapped AD Relationship / Finding | Confidence |
|---|---|---|---|
| **T1078.002** | Valid Accounts: Domain Accounts | Candidate path origin with `user` node | MEDIUM |
| **T1069.002** | Permission Groups Discovery: Domain Groups | `MemberOf` relationships & group enumeration | MEDIUM |
| **T1484.001** | Domain Policy Modification: Group Policy Modification | `HasGpoPermission`, GPO Write DACLs | MEDIUM |
| **T1021.001** | Remote Services: Remote Desktop Protocol | `CanRDP` edge, port 3389 listening | MEDIUM |
| **T1021.006** | Remote Services: Windows Remote Management | `CanPSRemote` edge, port 5985/5986 listening | MEDIUM |
| **T1098** | Account Manipulation | `GenericAll`, `WriteDacl` on users or groups | MEDIUM |
| **T1558.003** | Steal or Forge Kerberos Tickets: Kerberoasting | User account with populated `servicePrincipalName` | MEDIUM |
| **T1558.004** | Steal or Forge Kerberos Tickets: AS-REP Roasting | User account with `DONT_REQ_PREAUTH` enabled | MEDIUM |
| **T1649** | Steal or Forge Authentication Certificates | Vulnerable ADCS template permissions | MEDIUM |
