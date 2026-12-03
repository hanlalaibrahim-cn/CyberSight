"""CyberSight V3 Stage 3 — Module 6: Controlled Lab Validation Store.

Manages validation workflow records for authorized lab attack path testing.

SAFETY POLICY:
  - All validation requires explicit analyst initiation.
  - No automatic exploitation of any discovered system.
  - Validation is recorded, not executed — the platform records analyst-initiated tests.
  - No destructive actions are performed by this module.
  - No AD modifications are performed automatically.
  - No plaintext credentials are stored.
  - Validation scope is configured externally; this module enforces scope checks.
  - A path is NOT marked validated merely because its graph relationships exist.

Validation status lifecycle:
  not_validated → selected → pending → partial | success | failed
                                                   ↓
                                              (evidence attached)
"""
from __future__ import annotations

import json
import logging
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

log = logging.getLogger("cybersight.stage3.validation_store")

_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
_STORE_PATH = _PROJECT_ROOT / "data" / "stage3" / "validation_records.json"


def _get_store_path() -> Path:
    """Resolve validation store path, honoring app config/env overrides for test isolation."""
    import os
    try:
        from flask import current_app, has_app_context
        if has_app_context():
            custom = current_app.config.get("VALIDATION_PATH")
            if custom:
                return Path(custom).resolve()
    except Exception:
        pass
    env_p = os.environ.get("CYBERSIGHT_VALIDATION_PATH")
    if env_p:
        return Path(env_p).resolve()
    return _STORE_PATH.resolve()
_lock = threading.RLock()

VALID_RESULTS = frozenset({"pending", "partial", "success", "failed", "not_validated"})
VALID_STATUSES = frozenset({"not_validated", "selected", "pending", "partial", "success", "failed"})

# Authorized lab scope — hosts that may be targeted for validation.
# This list is read from config; validation against hosts NOT in this list is blocked.
_AUTHORIZED_SCOPE = frozenset({
    "192.168.56.10",
    "kingslanding.sevenkingdoms.local",
    "kingslanding",
    "KINGSLANDING",
})


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _load_store() -> List[dict]:
    store_path = _get_store_path()
    if not store_path.is_file():
        return []
    try:
        with open(store_path, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except (json.JSONDecodeError, OSError) as exc:
        log.error("Failed to load validation store: %s", exc)
        return []


def _save_store(records: List[dict]) -> None:
    store_path = _get_store_path()
    store_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = store_path.with_suffix(".tmp")
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(records, f, indent=2, ensure_ascii=False)
        tmp.replace(store_path)
    except OSError as exc:
        log.error("Failed to save validation store: %s", exc)
        raise


def _check_scope(target_host: str) -> bool:
    """Return True if the target host is within the authorized lab scope."""
    target_lower = target_host.strip().lower()
    return any(h.lower() == target_lower for h in _AUTHORIZED_SCOPE)


def create_validation_record(
    *,
    path_id: str,
    step_index: Optional[int] = None,
    target_host: str,
    analyst: str,
    test_performed: str,
    notes: str = "",
) -> tuple[Optional[dict], Optional[str]]:
    """
    Create a new validation record for an attack path.

    Returns (record, error_message). Error is non-None if creation failed.

    Safety: Returns error if target_host is not in authorized lab scope.
    """
    if not path_id or not path_id.strip():
        return None, "path_id is required."
    if not target_host or not target_host.strip():
        return None, "target_host is required."
    if not analyst or not analyst.strip():
        return None, "analyst is required."
    if not test_performed or not test_performed.strip():
        return None, "test_performed description is required."

    # Enforce lab scope
    if not _check_scope(target_host):
        log.warning("Validation attempt against out-of-scope target blocked: %s (analyst: %s)",
                    target_host, analyst)
        return None, (
            f"Target '{target_host}' is not within the authorized lab scope. "
            "Only explicitly configured lab targets may be used for validation."
        )

    record = {
        "validation_id": str(uuid.uuid4()),
        "path_id": path_id.strip()[:200],
        "step_index": step_index,
        "target_host": target_host.strip()[:200],
        "timestamp": _now_iso(),
        "analyst": analyst.strip()[:100],
        "test_performed": test_performed.strip()[:2000],
        "result": "pending",
        "evidence_reference": None,
        "obtained_access": None,
        "failure_reason": None,
        "notes": notes.strip()[:2000],
        "created_at": _now_iso(),
        "updated_at": _now_iso(),
    }

    with _lock:
        records = _load_store()
        records.append(record)
        _save_store(records)

    log.info("Validation record created: %s for path %s by %s",
             record["validation_id"], path_id, analyst)
    return record, None


def update_validation_record(
    validation_id: str,
    *,
    result: Optional[str] = None,
    evidence_reference: Optional[str] = None,
    obtained_access: Optional[str] = None,
    failure_reason: Optional[str] = None,
    notes: Optional[str] = None,
    analyst: str = "",
) -> tuple[Optional[dict], Optional[str]]:
    """
    Update a validation record with result and evidence.

    A record is only marked 'success' when evidence_reference is also provided.
    """
    if result and result not in VALID_RESULTS:
        return None, f"Invalid result value. Must be one of: {', '.join(sorted(VALID_RESULTS))}"

    if result == "success" and not evidence_reference:
        return None, (
            "A validation record cannot be marked 'success' without an evidence_reference. "
            "Please provide the evidence that confirms successful validation."
        )

    with _lock:
        records = _load_store()
        target = None
        for r in records:
            if r.get("validation_id") == validation_id:
                target = r
                break

        if not target:
            return None, f"Validation record '{validation_id}' not found."

        if result:
            target["result"] = result
        if evidence_reference is not None:
            target["evidence_reference"] = evidence_reference.strip()[:1000]
        if obtained_access is not None:
            target["obtained_access"] = obtained_access.strip()[:500]
        if failure_reason is not None:
            target["failure_reason"] = failure_reason.strip()[:1000]
        if notes is not None:
            target["notes"] = notes.strip()[:2000]
        target["updated_at"] = _now_iso()
        if analyst:
            target["updated_by"] = analyst.strip()[:100]

        _save_store(records)

    log.info("Validation record updated: %s → result=%s", validation_id, result)
    return target, None


def get_validation_records(path_id: Optional[str] = None) -> List[dict]:
    """Return all validation records, optionally filtered by path_id."""
    with _lock:
        records = _load_store()
    if path_id:
        return [r for r in records if r.get("path_id") == path_id]
    return records


def get_validation_record(validation_id: str) -> Optional[dict]:
    """Return a single validation record by ID."""
    with _lock:
        records = _load_store()
    for r in records:
        if r.get("validation_id") == validation_id:
            return r
    return None


def get_validation_summary() -> dict:
    """Return a summary of all validation records."""
    records = get_validation_records()
    by_result: dict[str, int] = {}
    for r in records:
        res = r.get("result", "unknown")
        by_result[res] = by_result.get(res, 0) + 1
    return {
        "total_records": len(records),
        "by_result": by_result,
        "authorized_scope": sorted(_AUTHORIZED_SCOPE),
        "safety_policy": (
            "All validation is analyst-initiated. "
            "No automatic exploitation is performed. "
            "Only authorized lab targets may be validated. "
            "Successful validation requires evidence_reference."
        ),
    }


def apply_validation_to_path(path: dict) -> dict:
    """Enrich a path dict with its validation records and aggregate status."""
    path_id = path.get("stable_path_id") or path.get("path_id", "")
    if not path_id:
        return path

    records = get_validation_records(path_id=path_id)
    if not records:
        path["validation_status"] = "not_validated"
        path["validation_records"] = []
        return path

    results = [r.get("result", "pending") for r in records]
    if "success" in results:
        agg = "success"
    elif "partial" in results:
        agg = "partial"
    elif "failed" in results and "pending" not in results:
        agg = "failed"
    elif "pending" in results:
        agg = "pending"
    else:
        agg = "not_validated"

    path["validation_status"] = agg
    path["validation_records"] = records
    return path
