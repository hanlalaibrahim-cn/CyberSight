"""CyberSight V3 — Case & Evidence Investigation Center Engine.

Provides full lifecycle persistence for security investigation cases:
create -> assign -> note -> attach verified evidence -> link findings/paths
-> update status (Open / In Progress / Resolved / Closed) -> reopen -> audit trail.

Strict Security & Integrity Policy:
- Zero fabricated default/seed cases when the investigation directory is empty.
- Strict case ID validation and canonical containment via `app.file_security`.
- Collision-resistant identifiers (`INV-YYYYMMDDHHMMSS-<hex6>`).
- Backend authorization enforced by Flask routes and REST APIs.
"""
from __future__ import annotations

import json
import logging
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .file_security import (
    compute_sha256,
    resolve_project_evidence_file,
    safe_resolve_contained_file,
    validate_case_id,
)

log = logging.getLogger("cybersight.investigation_engine")

_DEFAULT_DATA_DIR = Path(__file__).resolve().parent.parent / "data" / "investigations"

VALID_CASE_STATUSES = ("Open", "In Progress", "Resolved", "Closed", "Reopened")
VALID_PRIORITIES = ("Critical", "High", "Medium", "Low")


def _get_data_dir() -> Path:
    try:
        from flask import current_app, has_app_context
        if has_app_context():
            cfg = current_app.config.get("INVESTIGATIONS_DIR")
            if cfg:
                return Path(cfg).resolve()
    except Exception:
        pass
    env_dir = os.environ.get("CYBERSIGHT_INVESTIGATIONS_DIR")
    if env_dir:
        return Path(env_dir).resolve()
    return _DEFAULT_DATA_DIR.resolve()


def _ensure_dir() -> Path:
    data_dir = _get_data_dir()
    data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir


def _save_case(case: Dict[str, Any]) -> None:
    data_dir = _ensure_dir()
    case_id = str(case.get("id") or "").strip()
    if not validate_case_id(case_id):
        raise ValueError(f"Invalid investigation case identifier: {case_id!r}")
    path = safe_resolve_contained_file(data_dir, f"{case_id}.json", allowed_extensions=frozenset({".json"}))
    tmp_path = path.with_suffix(".tmp")
    with open(tmp_path, "w", encoding="utf-8") as handle:
        json.dump(case, handle, indent=2)
    os.replace(tmp_path, path)


def list_investigations() -> List[Dict[str, Any]]:
    """Return all persisted investigation cases sorted newest-updated first (no fake seeds)."""
    data_dir = _get_data_dir()
    if not data_dir.is_dir():
        return []

    cases: List[Dict[str, Any]] = []
    for path in data_dir.glob("INV-*.json"):
        if not validate_case_id(path.stem):
            continue
        try:
            with open(path, encoding="utf-8") as handle:
                rec = json.load(handle)
            if isinstance(rec, dict) and rec.get("id"):
                rec.setdefault("notes", [])
                rec.setdefault("evidence_refs", [])
                rec.setdefault("finding_ids", [])
                rec.setdefault("path_ids", [])
                rec.setdefault("audit_log", [])
                cases.append(rec)
        except Exception as exc:
            log.error("Failed loading investigation case %s: %s", path.name, exc)

    cases.sort(key=lambda item: str(item.get("updated_at") or item.get("created_at") or ""), reverse=True)
    return cases


def get_investigation(case_id: str) -> Optional[Dict[str, Any]]:
    """Retrieve a single investigation case strictly within investigations dir."""
    if not validate_case_id(case_id):
        log.warning("Rejected invalid investigation case_id: %r", case_id)
        return None
    data_dir = _get_data_dir()
    if not data_dir.is_dir():
        return None
    try:
        path = safe_resolve_contained_file(data_dir, f"{case_id}.json", allowed_extensions=frozenset({".json"}))
    except ValueError:
        return None
    if not path.is_file():
        return None
    try:
        with open(path, encoding="utf-8") as handle:
            rec = json.load(handle)
        if not isinstance(rec, dict):
            return None
        rec.setdefault("notes", [])
        rec.setdefault("evidence_refs", [])
        rec.setdefault("finding_ids", [])
        rec.setdefault("path_ids", [])
        rec.setdefault("audit_log", [])
        return rec
    except Exception as exc:
        log.error("Failed reading investigation %s: %s", case_id, exc)
        return None


def create_investigation(
    title: str,
    subject_type: str,
    subject_id: str,
    priority: str = "High",
    analyst: str = "system",
    initial_note: str = "",
    assigned_analyst: Optional[str] = None,
    finding_ids: Optional[List[str]] = None,
    path_ids: Optional[List[str]] = None,
    evidence_ids: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Create and persist a new investigation case."""
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat()
    case_id = f"INV-{now_dt.strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6].upper()}"

    clean_priority = priority if priority in VALID_PRIORITIES else "High"
    clean_assignee = (assigned_analyst or analyst or "unassigned").strip()[:64]

    notes = []
    if initial_note and initial_note.strip():
        notes.append({
            "timestamp": now_iso,
            "analyst": analyst,
            "text": initial_note.strip(),
        })

    clean_findings = [str(f).strip() for f in (finding_ids or []) if str(f).strip()]
    clean_paths = [str(p).strip() for p in (path_ids or []) if str(p).strip()]
    clean_evidence_refs = [
        {"evidence_id": str(ev).strip(), "attached_by": analyst, "attached_at": now_iso, "verified": False}
        for ev in (evidence_ids or [])
        if str(ev).strip()
    ]

    case: Dict[str, Any] = {
        "id": case_id,
        "title": title.strip()[:200],
        "subject_type": subject_type.strip()[:64],
        "subject_id": subject_id.strip()[:160],
        "priority": clean_priority,
        "status": "Open",
        "assigned_analyst": clean_assignee,
        "created_by": analyst,
        "created_at": now_iso,
        "updated_at": now_iso,
        "closed_at": None,
        "reopened_count": 0,
        "finding_ids": clean_findings,
        "path_ids": clean_paths,
        "evidence_refs": clean_evidence_refs,
        "notes": notes,
        "audit_log": [
            {"timestamp": now_iso, "analyst": analyst, "action": f"Case created (assigned to {clean_assignee})"}
        ],
    }
    _save_case(case)
    log.info("Created investigation case %s by %s", case_id, analyst)
    return case


def assign_investigation(case_id: str, assignee: str, analyst: str = "system") -> bool:
    """Assign or reassign an investigation case to an analyst."""
    case = get_investigation(case_id)
    if not case or not assignee or not assignee.strip():
        return False
    now_iso = datetime.now(timezone.utc).isoformat()
    old_assignee = case.get("assigned_analyst", "unassigned")
    new_assignee = assignee.strip()[:64]
    case["assigned_analyst"] = new_assignee
    case["updated_at"] = now_iso
    case["audit_log"].append({
        "timestamp": now_iso,
        "analyst": analyst,
        "action": f"Reassigned analyst: {old_assignee} -> {new_assignee}",
    })
    _save_case(case)
    return True


def add_note_to_investigation(case_id: str, note_text: str, analyst: str = "system") -> bool:
    """Append an analyst triage note to an existing investigation case."""
    case = get_investigation(case_id)
    if not case or not note_text or not note_text.strip():
        return False
    now_iso = datetime.now(timezone.utc).isoformat()
    case["notes"].append({
        "timestamp": now_iso,
        "analyst": analyst,
        "text": note_text.strip(),
    })
    case["updated_at"] = now_iso
    case["audit_log"].append({
        "timestamp": now_iso,
        "analyst": analyst,
        "action": "Added investigation note",
    })
    _save_case(case)
    return True


def update_investigation_status(
    case_id: str,
    new_status: str,
    analyst: str = "system",
    reason: str = "",
) -> bool:
    """Transition an investigation status safely with lifecycle tracking."""
    case = get_investigation(case_id)
    if not case or new_status not in VALID_CASE_STATUSES:
        return False
    now_iso = datetime.now(timezone.utc).isoformat()
    old_status = case.get("status", "Open")

    if old_status in ("Resolved", "Closed") and new_status in ("Open", "In Progress", "Reopened"):
        case["reopened_count"] = int(case.get("reopened_count", 0)) + 1
        case["closed_at"] = None
    elif new_status in ("Resolved", "Closed"):
        case["closed_at"] = now_iso

    case["status"] = new_status
    case["updated_at"] = now_iso
    detail = f"Status changed: {old_status} -> {new_status}"
    if reason and reason.strip():
        detail += f" ({reason.strip()[:160]})"
    case["audit_log"].append({
        "timestamp": now_iso,
        "analyst": analyst,
        "action": detail,
    })
    _save_case(case)
    return True


def reopen_investigation(case_id: str, reason: str = "", analyst: str = "system") -> bool:
    """Reopen a resolved or closed investigation case."""
    case = get_investigation(case_id)
    if not case:
        return False
    return update_investigation_status(case_id, "Open", analyst=analyst, reason=reason or "Case reopened")


def attach_evidence_to_investigation(
    case_id: str,
    evidence_id: str,
    source_file: str = "",
    note: str = "",
    analyst: str = "system",
) -> Optional[Dict[str, Any]]:
    """Attach an evidence reference to a case with on-disk integrity verification."""
    case = get_investigation(case_id)
    if not case:
        return None
    ev_id = (evidence_id or "").strip()[:64]
    sf = (source_file or "").strip()
    if not ev_id and not sf:
        raise ValueError("Provide an evidence_id or approved source_file path.")

    sha256_digest = None
    byte_size = None
    exists_on_disk = False
    if sf:
        resolved = resolve_project_evidence_file(sf)
        if resolved is None:
            raise ValueError(f"Rejected unverified or missing evidence path: {sf!r}")
        exists_on_disk = True
        sha256_digest = compute_sha256(resolved)
        byte_size = resolved.stat().st_size

    now_iso = datetime.now(timezone.utc).isoformat()
    attachment = {
        "evidence_id": ev_id or f"ATT-{uuid.uuid4().hex[:8].upper()}",
        "source_file": sf,
        "note": note.strip()[:240],
        "attached_by": analyst,
        "attached_at": now_iso,
        "exists_on_disk": exists_on_disk,
        "sha256": sha256_digest,
        "byte_size": byte_size,
        "verified": bool(exists_on_disk and sha256_digest),
    }
    case["evidence_refs"].append(attachment)
    case["updated_at"] = now_iso
    case["audit_log"].append({
        "timestamp": now_iso,
        "analyst": analyst,
        "action": f"Attached evidence {attachment['evidence_id']}" + (f" (SHA256 {sha256_digest[:12]})" if sha256_digest else ""),
    })
    _save_case(case)
    return attachment


def link_findings_and_paths(
    case_id: str,
    finding_ids: Optional[List[str]] = None,
    path_ids: Optional[List[str]] = None,
    analyst: str = "system",
) -> bool:
    """Associate verified Stage 3 finding IDs and attack path IDs with a case."""
    case = get_investigation(case_id)
    if not case:
        return False
    now_iso = datetime.now(timezone.utc).isoformat()

    added_f = []
    for fid in (finding_ids or []):
        f_clean = str(fid).strip()
        if f_clean and f_clean not in case["finding_ids"]:
            case["finding_ids"].append(f_clean)
            added_f.append(f_clean)

    added_p = []
    for pid in (path_ids or []):
        p_clean = str(pid).strip()
        if p_clean and p_clean not in case["path_ids"]:
            case["path_ids"].append(p_clean)
            added_p.append(p_clean)

    if added_f or added_p:
        case["updated_at"] = now_iso
        case["audit_log"].append({
            "timestamp": now_iso,
            "analyst": analyst,
            "action": f"Linked findings={added_f} paths={added_p}",
        })
        _save_case(case)
    return True
