"""CyberSight V3 Centralized Configuration & Path Resolution.

Resolves all runtime directories, security flags, and dataset paths strictly
inside the CyberSight V3 project root, respecting environment variables and
Flask app.config overrides for clean test isolation.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Optional

try:
    from dotenv import load_dotenv
    _HAS_DOTENV = True
except ImportError:
    _HAS_DOTENV = False


PROJECT_ROOT = Path(__file__).resolve().parent.parent

if _HAS_DOTENV:
    _env_file = PROJECT_ROOT / ".env"
    if _env_file.is_file():
        load_dotenv(_env_file, override=False)


def _resolve_path(raw: Optional[str], default_rel: str) -> Path:
    if raw and raw.strip():
        candidate = Path(raw.strip())
        if not candidate.is_absolute():
            candidate = PROJECT_ROOT / candidate
        return candidate.resolve()
    return (PROJECT_ROOT / default_rel).resolve()


def _bool_env(name: str, fallback_name: Optional[str] = None, default: bool = False) -> bool:
    val = os.environ.get(name)
    if val is None and fallback_name:
        val = os.environ.get(fallback_name)
    if val is None:
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


def _int_env(name: str, fallback_name: Optional[str] = None, default: int = 0) -> int:
    val = os.environ.get(name)
    if val is None and fallback_name:
        val = os.environ.get(fallback_name)
    if val is None:
        return default
    try:
        return int(val.strip())
    except ValueError:
        return default


@dataclass(frozen=True)
class CyberSightConfig:
    """Immutable configuration snapshot for CyberSight V3."""

    app_name: str = "CyberSight — Active Directory Security Intelligence Platform"
    app_version: str = "3.0.0"
    project_root: Path = PROJECT_ROOT
    host: str = "127.0.0.1"
    port: int = 5050
    debug: bool = False
    https_enabled: bool = False
    hsts_seconds: int = 31536000
    session_timeout_minutes: int = 60

    # Authoritative read-only datasets
    processed_dir: Path = PROJECT_ROOT / "processed" / "normalized"
    supplemental_dir: Path = PROJECT_ROOT / "processed" / "normalized_supplemental"
    graph_dir: Path = PROJECT_ROOT / "unified_graph_validation2"
    intel_dir: Path = PROJECT_ROOT / "intelligence"

    # V3 operational directories
    data_dir: Path = PROJECT_ROOT / "data"
    users_path: Path = PROJECT_ROOT / "data" / "users.json"
    secret_key_path: Path = PROJECT_ROOT / "data" / "secret.key"
    settings_path: Path = PROJECT_ROOT / "data" / "settings.json"
    snapshots_dir: Path = PROJECT_ROOT / "data" / "snapshots"
    investigations_dir: Path = PROJECT_ROOT / "data" / "investigations"
    audit_dir: Path = PROJECT_ROOT / "data" / "audit"
    evidence_dir: Path = PROJECT_ROOT / "data" / "evidence"
    validation_path: Path = PROJECT_ROOT / "data" / "stage3" / "validation_records.json"
    compliance_history_path: Path = PROJECT_ROOT / "data" / "stage3" / "compliance_history.json"
    report_json_dir: Path = PROJECT_ROOT / "output" / "attack_graph" / "reports"
    reports_dir: Path = PROJECT_ROOT / "reports"
    logs_dir: Path = PROJECT_ROOT / "logs"

    # Security defaults
    max_content_length: int = 4 * 1024 * 1024
    default_theme: str = "light"

    def ensure_runtime_dirs(self) -> None:
        """Create required operational subdirectories inside CyberSight_V3."""
        for directory in (
            self.data_dir,
            self.snapshots_dir,
            self.investigations_dir,
            self.audit_dir,
            self.evidence_dir,
            self.validation_path.parent,
            self.report_json_dir,
            self.reports_dir,
            self.logs_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)


def get_config(overrides: Optional[Mapping[str, Any]] = None) -> CyberSightConfig:
    """Build CyberSightConfig from environment variables plus optional overrides."""
    overrides = overrides or {}
    return CyberSightConfig(
        host=str(overrides.get("HOST", os.environ.get("CYBERSIGHT_HOST", os.environ.get("VEYTRIX_HOST", "127.0.0.1")))),
        port=int(overrides.get("PORT", _int_env("CYBERSIGHT_PORT", "VEYTRIX_PORT", 5050))),
        debug=bool(overrides.get("DEBUG", _bool_env("CYBERSIGHT_DEBUG", "VEYTRIX_DEBUG", False))),
        https_enabled=bool(overrides.get("HTTPS", _bool_env("CYBERSIGHT_HTTPS", "VEYTRIX_HTTPS", False))),
        hsts_seconds=int(overrides.get("HSTS_SECONDS", _int_env("CYBERSIGHT_HSTS_SECONDS", None, 31536000))),
        session_timeout_minutes=int(overrides.get("SESSION_MINUTES", _int_env("CYBERSIGHT_SESSION_MINUTES", None, 60))),
        users_path=_resolve_path(overrides.get("USERS_PATH") or os.environ.get("CYBERSIGHT_USERS_PATH") or os.environ.get("VEYTRIX_USERS_PATH"), "data/users.json"),
        snapshots_dir=_resolve_path(overrides.get("SNAPSHOTS_DIR") or os.environ.get("CYBERSIGHT_SNAPSHOTS_DIR"), "data/snapshots"),
        investigations_dir=_resolve_path(overrides.get("INVESTIGATIONS_DIR") or os.environ.get("CYBERSIGHT_INVESTIGATIONS_DIR"), "data/investigations"),
        audit_dir=_resolve_path(overrides.get("AUDIT_DIR") or os.environ.get("CYBERSIGHT_AUDIT_DIR"), "data/audit"),
        evidence_dir=_resolve_path(overrides.get("EVIDENCE_DIR") or os.environ.get("CYBERSIGHT_EVIDENCE_DIR"), "data/evidence"),
        validation_path=_resolve_path(overrides.get("VALIDATION_PATH") or os.environ.get("CYBERSIGHT_VALIDATION_PATH"), "data/stage3/validation_records.json"),
        compliance_history_path=_resolve_path(overrides.get("COMPLIANCE_HISTORY_PATH") or os.environ.get("CYBERSIGHT_COMPLIANCE_HISTORY_PATH"), "data/stage3/compliance_history.json"),
        report_json_dir=_resolve_path(overrides.get("REPORT_JSON_DIR") or os.environ.get("CYBERSIGHT_REPORT_JSON_DIR"), "output/attack_graph/reports"),
        reports_dir=_resolve_path(overrides.get("REPORTS_DIR") or os.environ.get("CYBERSIGHT_REPORTS_DIR"), "reports"),
        logs_dir=_resolve_path(overrides.get("LOG_DIR") or os.environ.get("CYBERSIGHT_LOG_DIR"), "logs"),
    )
