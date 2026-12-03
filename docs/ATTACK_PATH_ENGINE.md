# CyberSight Attack Path Generation Engine

## 1. Algorithmic Overview

The CyberSight Attack Path Generation Engine (`src/ag_paths.py` and `app/stage3/path_engine.py`) models Active Directory domain objects as a directed multi-graph:
- **Vertices ($V$)**: Users, Computers, Security Groups, OUs, GPOs, and Certificate Templates.
- **Edges ($E$)**: Permissions, memberships, and network access relationships.

### Path Traversal Logic
1. **Source Identification**: Normal unprivileged identity accounts (e.g., standard domain users).
2. **Target Identification**: Tier-0 assets (e.g., `Domain Admins`, `Enterprise Admins`, Domain Controllers).
3. **Graph Search**: Breadth-First Search (BFS) and Dijkstra shortest-path traversals computing feasible escalation chains.
4. **Pruning & Anti-Explosion**: Configurable traversal depth limits (default 6 hops) and suppression of redundant circular transitive loops.

---

## 2. Relationship Semantics & Dangerous Edge Mapping

| Edge Type | Category | Semantic Meaning | Exploitation Mechanism |
|---|---|---|---|
| `MemberOf` | Membership | Direct group membership | Inherits rights of parent group |
| `AdminTo` | Administrative | Local Administrator privileges | Full control over target host |
| `CanRDP` | Network | Remote Desktop Users group | Interactive GUI session access |
| `CanPSRemote` | Network | Remote Management Users | PowerShell Remoting (WinRM) |
| `GenericAll` | Dangerous ACL | Full discretionary access control | Reset password, modify group members |
| `WriteDacl` | Dangerous ACL | Modify access control entries | Grant principal `GenericAll` over target |
| `WriteOwner` | Dangerous ACL | Take ownership of AD object | Grant principal full control |
| `ForceChangePassword` | Dangerous ACL | Reset user password directly | Takeover account without knowing password |
| `AllowedToDelegate` | Delegation | Constrained delegation | Impersonate arbitrary domain users to SPN |

---

## 3. Feasibility Classification Contract

Every generated attack path is classified into one of three feasibility states:
1. **`potential`**: All steps backed by observed static directory configuration. Prerequisites (e.g. valid credentials, host availability) must be validated.
2. **`conditional`**: Includes DACL or potential ACL edges. Exploitability depends on runtime conditions not fully captured in static graph dumps.
3. **`unsupported`**: Insufficient topological connectivity or contradictory permissions.
