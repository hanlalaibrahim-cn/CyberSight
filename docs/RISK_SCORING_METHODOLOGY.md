# CyberSight Risk Scoring Methodology

## 1. Principles of Explainable Risk

CyberSight does NOT fabricate external vulnerability data. Risk scores are grounded strictly in observable configuration evidence, target criticality, and topological path mechanics.

Score Range: **0.0 to 10.0**
- **Critical**: 8.0 – 10.0
- **High**: 6.0 – 7.9
- **Medium**: 4.0 – 5.9
- **Low**: 2.0 – 3.9
- **Informational**: 0.0 – 1.9

---

## 2. Multi-Factor Formula

The attack-path risk score is computed as:

$$\text{CyberSight Path Risk} = \left( \sum_{i} W_i \cdot S_i \right) \times \text{Completeness Factor}$$

Where component weights ($W$) default to:
1. **Finding Severity on Path ($W = 0.25$)**: Maximum severity of linked configuration weaknesses along the path steps.
2. **Target Privilege Level ($W = 0.25$)**: Whether target is Domain Admin, Enterprise Admin, or standard asset.
3. **Asset Criticality ($W = 0.20$)**: Domain Controller vs Member Server vs Workstation.
4. **Path Length / Proximity ($W = 0.15$)**: Shorter paths represent higher immediate risk (inverted length).
5. **Evidence Confidence ($W = 0.10$)**: Ratio of observed vs inferred relationships.
6. **Access Requirement ($W = 0.05$)**: Required access level (unauthenticated vs authenticated domain user).

---

## 3. Separation of Risk Types

- **CyberSight Path Risk**: Topological feasibility of lateral movement to Tier-0.
- **CVSS (Common Vulnerability Scoring System)**: Reserved strictly for verified software CVE vulnerabilities. Stored as null if scanner data is absent.
- **EPSS (Exploit Prediction Scoring System)**: Probability of external exploitation.
- **CISA KEV**: Known Exploited Vulnerability catalog matching.
