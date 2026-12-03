"""CyberSight V3 — PDF Reporting RBAC & Safe Containment Policy."""
from __future__ import annotations

from pathlib import Path
from typing import Tuple

from ..file_security import safe_resolve_contained_file, validate_report_id


def can_generate_pdf(user: object) -> Tuple[bool, str]:
    """Only authenticated Administrators are authorized to compile archived PDF reports."""
    if not user or not getattr(user, "is_authenticated", False):
        return False, "Authentication required."
    if getattr(user, "is_admin", False):
        return True, "Authorized"
    return False, "Administrator privileges required to generate official PDF reports."


def can_view_or_download_pdf(user: object) -> Tuple[bool, str]:
    """Authenticated users (administrator, analyst, user, readonly) may inspect/download PDFs."""
    if not user or not getattr(user, "is_authenticated", False):
        return False, "Authentication required."
    return True, "Authorized"


def resolve_pdf_path(reports_dir: Path, report_id: str) -> Path:
    """Resolve `<report_id>.pdf` strictly inside `reports_dir`."""
    if not validate_report_id(report_id):
        raise ValueError(f"Invalid PDF report identifier: {report_id!r}")
    return safe_resolve_contained_file(
        reports_dir,
        f"{report_id}.pdf",
        allowed_extensions=frozenset({".pdf"}),
    )


def resolve_named_pdf_path(reports_dir: Path, filename: str) -> Path:
    """Resolve a specific named deliverable `.pdf` strictly inside `reports_dir`."""
    return safe_resolve_contained_file(
        reports_dir,
        filename,
        allowed_extensions=frozenset({".pdf"}),
    )
