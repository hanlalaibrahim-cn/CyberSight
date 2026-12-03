"""CyberSight V3 — Enterprise PDF Reporting Engine Facade."""
from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..file_security import reports_dir as default_reports_dir, safe_resolve_contained_file
from .report_builder import build_pdf_report
from .report_data_service import collect_report_dataset
from .report_integrity import load_pdf_manifest, record_pdf_artifact, resolve_manifest_pdf_path, verify_pdf_artifact
from .report_metadata import REPORT_PROFILES, build_report_metadata, list_report_profiles
from .report_permissions import resolve_named_pdf_path, resolve_pdf_path
from .report_validation import validate_generated_pdf

log = logging.getLogger("cybersight.reporting.engine")


def get_reports_directory() -> Path:
    """Resolve active PDF reports output directory safely."""
    try:
        from flask import current_app, has_app_context
        if has_app_context():
            cfg = current_app.config.get("REPORTS_DIR")
            if cfg:
                return Path(cfg).resolve()
    except Exception:
        pass
    env_dir = os.environ.get("CYBERSIGHT_REPORTS_DIR")
    if env_dir:
        return Path(env_dir).resolve()
    return default_reports_dir().resolve()


def generate_pdf_report(
    *,
    profile_id: str = "comprehensive_technical",
    analyst: str = "administrator",
    custom_title: str = "",
    output_filename: Optional[str] = None,
    custom_audit_sections: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Assemble live data, compile A4 PDF, run PyMuPDF QA validation, and record SHA-256 ledger."""
    if profile_id not in REPORT_PROFILES:
        raise ValueError(f"Unsupported PDF report profile: {profile_id!r}")

    out_dir = get_reports_directory()
    out_dir.mkdir(parents=True, exist_ok=True)

    dataset = collect_report_dataset()
    meta = build_report_metadata(
        profile_id=profile_id,
        analyst=analyst,
        domain=dataset.get("domain", "SEVENKINGDOMS.LOCAL"),
        custom_title=custom_title,
    )

    if output_filename:
        pdf_path = resolve_named_pdf_path(out_dir, output_filename)
    else:
        pdf_path = resolve_pdf_path(out_dir, meta["report_id"])

    build_pdf_report(
        output_path=pdf_path,
        meta=meta,
        dataset=dataset,
        custom_audit_sections=custom_audit_sections,
    )

    qa_result = validate_generated_pdf(
        pdf_path,
        expected_report_id=meta["report_id"],
        required_keywords=["CyberSight", "Executive" if profile_id != "detection_engineering" else "Detection"],
        min_pages=3,
        require_images=True,
    )
    ledger_entry = record_pdf_artifact(out_dir, pdf_path, meta, qa_result)

    return {
        "metadata": meta,
        "artifact": ledger_entry,
        "qa": qa_result,
        "path": str(pdf_path),
    }


def list_pdf_reports() -> List[Dict[str, Any]]:
    """Return recorded PDF reports verified present in `reports/`."""
    out_dir = get_reports_directory()
    entries = load_pdf_manifest(out_dir)
    valid_entries: List[Dict[str, Any]] = []
    for item in entries:
        fn = item.get("filename")
        if not fn:
            continue
        try:
            fp = safe_resolve_contained_file(out_dir, fn, allowed_extensions=frozenset({".pdf"}))
            if fp.is_file():
                valid_entries.append(item)
        except ValueError:
            continue
    return valid_entries


def verify_pdf_report(report_id: str) -> Dict[str, Any]:
    return verify_pdf_artifact(get_reports_directory(), report_id)


def get_pdf_file_for_download(report_id: str) -> Optional[Path]:
    """Return canonical safe path to an existing PDF report or None."""
    out_dir = get_reports_directory()
    path = resolve_manifest_pdf_path(out_dir, report_id)
    if path is not None and path.is_file():
        return path
    return None
