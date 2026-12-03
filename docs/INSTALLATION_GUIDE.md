# CyberSight Installation Guide

## 1. Prerequisites
- **Operating System**: Windows 10, Windows 11, or Windows Server 2019/2022.
- **Python**: Python 3.11 x64 (configured inside project-local virtual environment).
- **Network**: Completely self-contained; zero external internet connectivity required at runtime.

---

## 2. Directory Structure Verification

Ensure the application is located in the permitted workspace:
`C:\cybersight v2\CyberSight`

---

## 3. Step-by-Step Installation (PowerShell)

### Step 1: Open PowerShell and Navigate to Workspace
```powershell
cd "C:\cybersight v2\CyberSight"
```

### Step 2: Initialize or Verify Virtual Environment
The virtual environment is pre-configured at `venv`. If reinstalling dependencies:
```powershell
.\venv\Scripts\python.exe -m pip install -r requirements.txt
```

Core dependencies in `requirements.txt`:
```
flask>=3.0.0
flask-login>=0.6.3
flask-limiter>=4.0.0
argon2-cffi>=23.1.0
networkx>=3.0
```

### Step 3: Run Full Platform Verification Tests
```powershell
$env:PYTHONPATH = "C:\cybersight v2\CyberSight"
.\venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py"
```
Expected output:
```
Ran 80 tests in 12.047s
OK
```

### Step 4: Administrator Account Initialization
To initialize or recover the default administrator credentials (`admin` / `admin`):
```powershell
.\venv\Scripts\python.exe run.py --init-admin
```

### Step 5: Start CyberSight Web Application
```powershell
.\venv\Scripts\python.exe run.py
```
Default URL: `http://127.0.0.1:5000`

Optional Environment Variables:
- `CYBERSIGHT_PORT`: Custom listening port (default `5000`).
- `CYBERSIGHT_HOST`: Custom bind address (default `127.0.0.1`).
- `CYBERSIGHT_DEBUG`: Enable debug mode (`true` / `false`).
- `CYBERSIGHT_HTTPS`: Enforce secure cookie attributes (`true` / `false`).
