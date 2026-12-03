# 🛡️ CyberSight V3

### Active Directory Security Assessment & Attack-Path Analysis

\<p align="center">
&#x20; A graph-based security assessment platform designed to explore Active Directory environments, analyze identity relationships, and identify potential attack paths.
\</p>

\<p align="center">
&#x20; \<img src="[https://img.shields.io/badge/Python-3.11-blue?logo=python&logoColor=white](https://img.shields.io/badge/Python-3.11-blue?logo=python\&logoColor=white)" />
&#x20; \<img src="[https://img.shields.io/badge/Framework-Flask-black?logo=flask](https://img.shields.io/badge/Framework-Flask-black?logo=flask)" />
&#x20; \<img src="[https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-informational](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-informational)" />
&#x20; \<img src="[https://img.shields.io/badge/Project-Under%20Development-orange](https://img.shields.io/badge/Project-Under%20Development-orange)" />
\</p>

---

## ◈ Overview

**CyberSight V3** is a Python-based Active Directory security assessment project focused on understanding directory structures, identity relationships, permissions, and potential attack paths.

It combines directory data processing with graph-based analysis to help security practitioners explore how identities, systems, and permissions interact within an Active Directory environment.

The project aims to make complex directory relationships easier to understand through structured analysis, visualization, and security-focused reporting.

## ◈ Core Capabilities

\<table>
\<tr>
\<td width="50%">

### 🔍 Identity & Asset Analysis

Explore users, groups, computers, and other directory objects.

\</td>
\<td width="50%">

### 🕸️ Attack-Path Analysis

Represent privilege relationships and potential paths through graph-based analysis.

\</td>
\</tr>
\<tr>
\<td width="50%">

### 🔐 Permission Analysis

Examine access-control relationships and directory permissions.

\</td>
\<td width="50%">

### 📊 Risk Assessment

Support the identification and prioritization of security-relevant relationships.

\</td>
\</tr>
\<tr>
\<td width="50%">

### 🎯 MITRE ATT&CK Mapping

Organize relevant security observations with ATT&CK methodology.

\</td>
\<td width="50%">

### 📄 Security Reporting

Support evidence review and structured assessment reporting.

\</td> \</tr> \</table>

*Feature availability and implementation completeness vary. Refer to the source code and documentation for current functionality.*

## ◈ Technology Stack

| Component      | Technology                       |
| -------------- | -------------------------------- |
| Language       | Python 3.11                      |
| Backend        | Flask                            |
| Frontend       | HTML, CSS, JavaScript            |
| Analysis       | Graph-based processing           |
| Authentication | Flask-Login, Argon2id            |
| Data Storage   | JSON-based local account storage |

## ◈ Architecture

```text
                 CYBERSIGHT V3
                       │
              ┌────────┴────────┐
              │                 │
         Data Ingestion     Web Interface
              │                 │
              ▼                 ▼
       Directory Data       Flask Backend
              │                 │
              └────────┬────────┘
                       │
                Analysis Engine
                       │
          ┌────────────┼────────────┐
          │            │            │
       Identity     Permission   Attack-Path
       Analysis      Analysis     Analysis
          │            │            │
          └────────────┼────────────┘
                       │
                       ▼
                Risk Assessment
                       │
                       ▼
               Security Insights
                       │
                       ▼
                 Reporting
```

*Conceptual architecture illustrating the intended analysis workflow.*

## ◈ Project Structure

```text
CyberSight/
│
├── app/                 # Flask application and web interface
├── src/                 # Graph and data-processing modules
├── config/              # Application configuration
├── scripts/             # Supporting scripts
├── tests/               # Automated tests
├── docs/                # Technical documentation
│
├── requirements.txt
├── requirements-lock.txt
├── run.py
├── init_admin.py
├── .env.example
├── .gitignore
└── README.md
```

## ◈ Installation

**Prerequisites:** Python 3.11 and Git.

### 1. Clone the repository

```bash
git clone https://github.com/hanlalaibrahim-cn/CyberSight.git
cd CyberSight
```

### 2. Create a virtual environment

**Windows PowerShell**

```powershell
py -3.11 -m venv .venv
.venv\Scripts\Activate.ps1
```

**Linux / macOS**

```bash
python3.11 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 4. Configure the environment

Review `.env.example` and the configuration documentation.

Never commit application secrets, credentials, account databases, or collected assessment data.

### 5. Run the application

```bash
python run.py
```

The included Flask development server is intended for local development only.

## ◈ Testing

Run the existing unittest suite:

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

Run tests in a clean environment before relying on the application. No test-passing or production-readiness claim is made here.

## ◈ Documentation

| Documentation                                          | Description              |
| ------------------------------------------------------ | ------------------------ |
| [Architecture](docs/ARCHITECTURE.md)                   | System architecture      |
| [Installation](docs/INSTALLATION_GUIDE.md)             | Setup instructions       |
| [User Guide](docs/USER_GUIDE.md)                       | Application usage        |
| [Administration](docs/ADMINISTRATION_GUIDE.md)         | Administration guide     |
| [API Reference](docs/API_DOCUMENTATION.md)             | API documentation        |
| [Security](docs/SECURITY.md)                           | Security considerations  |
| [Attack-Path Engine](docs/ATTACK_PATH_ENGINE.md)       | Attack-path analysis     |
| [Data Ingestion](docs/DATA_INGESTION_GUIDE.md)         | Data processing workflow |
| [MITRE Methodology](docs/MITRE_MAPPING_METHODOLOGY.md) | ATT&CK mapping           |
| [Risk Methodology](docs/RISK_SCORING_METHODOLOGY.md)   | Risk scoring             |
| [Changelog](docs/CHANGELOG.md)                         | Project updates          |

## ◈ Responsible Use

CyberSight is intended for authorized Active Directory security assessments, controlled lab environments, and cybersecurity research.

- Only assess systems for which you have explicit authorization.
- Protect collected directory information and assessment evidence.
- Never publish real credentials, signing keys, or sensitive assessment datasets.
- Follow applicable laws and organizational security policies.

## ◈ Security Notice

**CyberSight V3 is not currently approved for production deployment.**

The current source contains a predictable administrator bootstrap credential (`admin` / `admin`) and functionality capable of restoring those default credentials.

This must be remediated before deployment beyond an isolated local test environment. Additional security hardening and independent testing are also required.

See [Security Documentation](docs/SECURITY.md).

## ◈ Development Status

CyberSight V3 is an evolving project. Some components and workflows may require further development, testing, and validation.

Contributions, technical feedback, and suggestions are welcome.

## ◈ License

A root-level open-source license was not present when this README was reviewed. All rights remain reserved until a license is added.

---

\<p align="center">   \<b>CyberSight V3\</b>\<br/>   \<i>See the relationships. Understand the paths. Assess the risk.\</i>   \<br/>\<br/>   Developed by \<a href="[https://github.com/hanlalaibrahim-cn](https://github.com/hanlalaibrahim-cn)">Hanlala Ibrahim\</a>   \<br/>   \<a href="[https://github.com/hanlalaibrahim-cn/CyberSight](https://github.com/hanlalaibrahim-cn/CyberSight)">GitHub Repository\</a> \</p>
