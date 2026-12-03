"""CyberSight V3 — PDF Integrity Manifest & SHA-256 Verification."""
from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..file_security import compute_sha256, safe_resolve_contained_file, validate_report_id

log = logging.getLogger("cybersight.reporting.integrity")


def _manifest_path(reports_dir: Path) -> Path:
    return safe_resolve_contained_file(
        reports_dir,
        "pdf_manifest.json",
        allowed_extensions=frozenset({".json"}),
    )


def load_pdf_manifest(reports_dir: Path) -> List[Dict[str, Any]]:
    reports_dir.mkdir(parents=True, exist_ok=True)
    mpath = _manifest_path(reports_dir)
    if not mpath.is_file():
        return []
    try:
        data = json.loads(mpath.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception as exc:
        log.warning("Failed reading PDF manifest %s: %s", mpath, exc)
        return []


def record_pdf_artifact(
    reports_dir: Path,
    pdf_path: Path,
    meta: Dict[str, Any],
    qa_result: Dict[str, Any],
) -> Dict[str, Any]:
    """Compute SHA-256 hash & file metadata for generated PDF and persist ledger."""
    reports_dir.mkdir(parents=True, exist_ok=True)
    digest = compute_sha256(pdf_path)
    byte_size = pdf_path.stat().st_size

    entry = {
        "report_id": meta["report_id"],
        "profile_id": meta.get("profile_id", "comprehensive_technical"),
        "title": meta.get("title", ""),
        "filename": pdf_path.name,
        "generated_at": meta.get("generated_at"),
        "generated_by": meta.get("generated_by"),
        "domain": meta.get("domain"),
        "sha256": digest,
        "byte_size": byte_size,
        "page_count": qa_result.get("page_count", 0),
        "qa_passed": bool(qa_result.get("passed", False)),
    }

    ledger = [item for item in load_pdf_manifest(reports_dir) if item.get("filename") != pdf_path.name]
    ledger.insert(0, entry)
    mpath = _manifest_path(reports_dir)
    tmp = mpath.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(ledger, handle, indent=2)
    os.replace(tmp, mpath)
    return entry


def resolve_manifest_pdf_path(reports_dir: Path, report_id: str) -> Optional[Path]:
    """Resolve an archived PDF strictly within reports_dir via manifest filename or canonical report_id.pdf."""
    if not validate_report_id(report_id):
        return None
    manifest = load_pdf_manifest(reports_dir)
    rec = next((m for m in manifest if m.get("report_id") == report_id), None)
    if rec and rec.get("filename"):
        try:
            candidate = safe_resolve_contained_file(
                reports_dir, str(rec["filename"]), allowed_extensions=frozenset({".pdf"})
            )
            if candidate.is_file():
                return candidate
        except ValueError:
            return None
    try:
        fallback = safe_resolve_contained_file(
            reports_dir, f"{report_id}.pdf", allowed_extensions=frozenset({".pdf"})
        )
        return fallback
    except ValueError:
        return None


def verify_pdf_artifact(reports_dir: Path, report_id: str) -> Dict[str, Any]:
    """Verify PDF existence on disk and SHA-256 consistency against pdf_manifest.json."""
    if not validate_report_id(report_id):
        return {"valid": False, "status": "invalid_id", "error": "Invalid report ID format."}

    pdf_path = resolve_manifest_pdf_path(reports_dir, report_id)
    if pdf_path is None:
        return {"valid": False, "status": "invalid_path", "error": "Resolved PDF path rejected by containment policy."}

    if not pdf_path.is_file():
        return {"valid": False, "status": "missing", "error": "PDF file not present on disk."}

    live_hash = compute_sha256(pdf_path)
    manifest = load_pdf_manifest(reports_dir)
    rec = next((m for m in manifest if m.get("report_id") == report_id), None)

    if rec is None:
        return {
            "valid": True,
            "status": "unindexed_on_disk",
            "report_id": report_id,
            "live_sha256": live_hash,
            "byte_size": pdf_path.stat().st_size,
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }

    matches = (rec.get("sha256") == live_hash)
    return {
        "valid": matches,
        "status": "verified" if matches else "tampered_hash_mismatch",
        "report_id": report_id,
        "expected_sha256": rec.get("sha256"),
        "live_sha256": live_hash,
        "byte_size": pdf_path.stat().st_size,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }
