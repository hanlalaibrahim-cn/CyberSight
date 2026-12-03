"""CyberSight V3 — Secure Filesystem, Identifier & Containment Utilities.

Centralizes identifier validation, path-traversal prevention (including Windows
backslash and URL-encoded bypass patterns), canonical path resolution, symlink
containment checks, and strict extension allowlisting across CyberSight V3.
"""
from __future__ import annotations

import hashlib
import logging
import re
from pathlib import Path
from typing import FrozenSet, Optional

log = logging.getLogger("cybersight.file_security")

_PROJECT_ROOT: Path = Path(__file__).resolve().parent.parent
_GRAPH_DATA_DIR: Path = _PROJECT_ROOT / "unified_graph_validation2"
_INTELLIGENCE_DIR: Path = _PROJECT_ROOT / "intelligence"
_OUTPUT_DIR: Path = _PROJECT_ROOT / "output"
_DATA_DIR: Path = _PROJECT_ROOT / "data"
_PROCESSED_DIR: Path = _PROJECT_ROOT / "processed"
_REPORTS_DIR: Path = _PROJECT_ROOT / "reports"
_LOGS_DIR: Path = _PROJECT_ROOT / "logs"

_ALLOWED_ROOTS: tuple[Path, ...] = (
    _GRAPH_DATA_DIR,
    _INTELLIGENCE_DIR,
    _OUTPUT_DIR,
    _DATA_DIR,
    _PROCESSED_DIR,
    _REPORTS_DIR,
    _LOGS_DIR,
)

# Canonical allowlists for file reads
_ALLOWED_EXTENSIONS: frozenset[str] = frozenset({".json", ".jsonl", ".graphml"})
_ARTIFACT_EXTENSIONS: frozenset[str] = frozenset({
    ".json", ".jsonl", ".graphml", ".pdf", ".yaml", ".yml", ".txt", ".csv", ".log", ".png"
})

# Strict identifier formats
REPORT_ID_PATTERN = re.compile(r"^(?:CS|VEYTRIX)-RPT-\d{14}(?:-[0-9A-Fa-f]{6,12})?$")
CASE_ID_PATTERN = re.compile(r"^INV-\d{8}(?:\d{6})?(?:-[0-9A-Fa-f]{6,12}|-\d{2,4})?$")
SNAPSHOT_ID_PATTERN = re.compile(r"^SNAP-[A-Za-z0-9][A-Za-z0-9_-]{1,64}$")
SIMPLE_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,96}$")


def _has_traversal_markers(value: str) -> bool:
    """Return True if value contains path separators, null bytes, or traversal segments."""
    if not value or not isinstance(value, str):
        return True
    if "\x00" in value or "/" in value or "\\" in value:
        return True
    if value.startswith(".") or ".." in value or ":" in value:
        return True
    lowered = value.lower()
    if "%2e" in lowered or "%2f" in lowered or "%5c" in lowered:
        return True
    return False


def validate_report_id(report_id: str) -> bool:
    """Validate report ID strictly (supports CS-RPT-* and legacy VEYTRIX-RPT-*)."""
    if _has_traversal_markers(report_id):
        return False
    return bool(REPORT_ID_PATTERN.match(report_id))


def validate_case_id(case_id: str) -> bool:
    """Validate investigation case ID strictly (INV-*)."""
    if _has_traversal_markers(case_id):
        return False
    return bool(CASE_ID_PATTERN.match(case_id))


def validate_snapshot_id(snapshot_id: str) -> bool:
    """Validate historical snapshot identifier strictly (SNAP-*)."""
    if _has_traversal_markers(snapshot_id):
        return False
    return bool(SNAPSHOT_ID_PATTERN.match(snapshot_id))


def validate_safe_identifier(identifier: str) -> bool:
    """Validate generic single-segment ID with no separators or traversal tokens."""
    if _has_traversal_markers(identifier):
        return False
    return bool(SIMPLE_ID_PATTERN.match(identifier))


def validate_safe_filename(filename: str, allowed_extensions: FrozenSet[str] = _ARTIFACT_EXTENSIONS) -> bool:
    """Validate a single-segment filename against traversal and extension allowlists."""
    if _has_traversal_markers(filename):
        return False
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,140}$", filename):
        return False
    suffix = Path(filename).suffix.lower()
    return suffix in allowed_extensions


def safe_resolve_contained_file(
    base_dir: Path,
    filename: str,
    allowed_extensions: FrozenSet[str] = _ARTIFACT_EXTENSIONS,
) -> Path:
    """Resolve a single-segment filename strictly inside base_dir.

    Enforces identifier/filename syntax, extension allowlist, canonical path
    containment, and symlink chain containment within ``base_dir``.
    Raises ValueError on any invalid input or containment breach.
    """
    if not validate_safe_filename(filename, allowed_extensions=allowed_extensions):
        log.warning("Rejected unsafe filename: %r", filename)
        raise ValueError(f"Unsafe or disallowed filename: {filename!r}")

    resolved_base = base_dir.resolve()
    candidate = resolved_base / filename
    _check_symlink_chain(candidate, resolved_base)
    resolved_candidate = candidate.resolve(strict=False)
    if not _is_subpath(resolved_candidate, resolved_base) or resolved_candidate.parent != resolved_base:
        log.warning("Directory containment breach rejected: %s not directly under %s", resolved_candidate, resolved_base)
        raise ValueError("Path traversal detected: file escapes target directory.")
    return resolved_candidate


def safe_read_bytes(
    base_dir: Path,
    filename: str,
    allowed_extensions: FrozenSet[str] = _ARTIFACT_EXTENSIONS,
) -> Optional[bytes]:
    """Safely read bytes of a contained file inside base_dir, or None if missing."""
    target = safe_resolve_contained_file(base_dir, filename, allowed_extensions=allowed_extensions)
    if not target.is_file():
        return None
    if target.is_symlink():
        raise ValueError("Refusing to read symlinked artifact.")
    return target.read_bytes()


def safe_read_json(relative_path: str, root: Path) -> Optional[bytes]:
    """Read a JSON-family file strictly inside a pre-registered project root."""
    resolved = _resolve_safe(relative_path, root)
    if resolved.suffix.lower() not in _ALLOWED_EXTENSIONS:
        raise ValueError(f"Disallowed file extension: {resolved.suffix!r}")
    if not resolved.is_file():
        return None
    return resolved.read_bytes()


def safe_path_under(root: Path, *parts: str) -> Path:
    """Resolve sub-path segments safely under a pre-registered root directory."""
    joined = "/".join(p.strip("/\\") for p in parts if p)
    return _resolve_safe(joined, root)


def resolve_project_evidence_file(source_file: str) -> Optional[Path]:
    """Safely resolve a normalized dataset relative path inside CyberSight_V3.

    Accepts forward or Windows relative paths rooted in approved evidence directories
    (processed, unified_graph_validation2, data, output, intelligence). Returns None
    if malformed, outside allowed roots, symlinked outside, or absent on disk.
    """
    if not source_file or not isinstance(source_file, str) or "\x00" in source_file:
        return None
    clean = source_file.replace("\\", "/").lstrip("/")
    if not clean or ":" in clean or clean.startswith("."):
        return None
    parts = [seg for seg in clean.split("/") if seg]
    if not parts or any(seg in {".", ".."} for seg in parts):
        return None

    allowed_top = {"processed", "unified_graph_validation2", "data", "output", "intelligence", "reports"}
    if parts[0] not in allowed_top:
        return None

    root_dir = (_PROJECT_ROOT / parts[0]).resolve()
    candidate = root_dir
    for seg in parts[1:]:
        candidate = candidate / seg
    try:
        _check_symlink_chain(candidate, root_dir)
        resolved = candidate.resolve(strict=True)
    except (OSError, ValueError):
        return None
    if not _is_subpath(resolved, root_dir) or not resolved.is_file():
        return None
    return resolved


def compute_sha256(path: Path) -> str:
    """Compute hex SHA-256 digest of a file on disk using bounded chunk reads."""
    hasher = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def graph_data_dir() -> Path:
    return _GRAPH_DATA_DIR


def processed_data_dir() -> Path:
    return _PROCESSED_DIR


def intelligence_dir() -> Path:
    return _INTELLIGENCE_DIR


def output_dir() -> Path:
    return _OUTPUT_DIR


def reports_dir() -> Path:
    return _REPORTS_DIR


def data_dir() -> Path:
    return _DATA_DIR


def _assert_allowed_root(root: Path) -> None:
    resolved_root = root.resolve()
    for allowed in _ALLOWED_ROOTS:
        if resolved_root == allowed.resolve():
            return
    raise ValueError(f"Access denied: {root!r} is not an authorised data directory.")


def _resolve_safe(relative_path: str, root: Path) -> Path:
    if not relative_path or not isinstance(relative_path, str):
        raise ValueError("Path must be a non-empty string.")
    if "\x00" in relative_path:
        raise ValueError("Invalid null byte in path.")

    _assert_allowed_root(root)
    resolved_root = root.resolve()

    clean_rel = relative_path.replace("\\", "/")
    if clean_rel.startswith("/") or ":" in clean_rel:
        raise ValueError(f"Absolute path not permitted: {relative_path!r}")
    if ".." in clean_rel.split("/"):
        raise ValueError(f"Path traversal sequence rejected: {relative_path!r}")

    candidate = resolved_root / clean_rel
    _check_symlink_chain(candidate, resolved_root)
    resolved_target = candidate.resolve(strict=False)

    if not _is_subpath(resolved_target, resolved_root):
        raise ValueError(
            f"Path traversal rejected: {relative_path!r} resolves outside {resolved_root}"
        )
    return resolved_target


def _is_subpath(candidate: Path, parent: Path) -> bool:
    try:
        candidate.relative_to(parent)
        return True
    except ValueError:
        return False


def _check_symlink_chain(path: Path, root: Path) -> None:
    resolved_root = root.resolve()
    try:
        rel_parts = path.relative_to(root).parts
    except ValueError:
        try:
            rel_parts = path.relative_to(resolved_root).parts
        except ValueError:
            raise ValueError("Path escapes root boundary during symlink check.")

    current = resolved_root
    for part in rel_parts:
        current = current / part
        if current.is_symlink():
            target = current.resolve()
            if not _is_subpath(target, resolved_root):
                raise ValueError(f"Symlink {current} points outside authorised directory {resolved_root}.")
