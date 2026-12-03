"""CyberSight – MITRE ATT&CK data service.

Reads the locally stored ATT&CK Enterprise dataset (imported by
scripts/import_attack.py).  Never requires internet connectivity at runtime.
"""
from __future__ import annotations

import json
import logging
import threading
from pathlib import Path
from typing import Any, Optional

log = logging.getLogger("cybersight.attack_service")

_INTEL_DIR = Path(__file__).resolve().parent.parent / "intelligence" / "attack"
_lock = threading.RLock()
_cache: dict[str, Any] = {}


def _load_json(filename: str) -> Any:
    """Load a JSON file from the intelligence/attack directory.

    Uses a simple in-memory cache.  Only files within the intelligence/attack
    directory are accessible — no user-controlled path components are accepted.
    """
    if filename in _cache:
        return _cache[filename]
    allowed = {"tactics.json", "techniques.json", "mappings.json", "metadata.json"}
    if filename not in allowed:
        raise ValueError(f"Unauthorized intelligence file: {filename!r}")
    path = (_INTEL_DIR / filename).resolve()
    # Confirm resolved path is still inside the intelligence directory
    try:
        path.relative_to(_INTEL_DIR.resolve())
    except ValueError:
        raise ValueError("Path traversal detected in ATT&CK file load.")
    if not path.is_file():
        return None
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    with _lock:
        _cache[filename] = data
    return data


def invalidate_cache() -> None:
    """Clear cached ATT&CK data (call after dataset update)."""
    with _lock:
        _cache.clear()


def get_tactics() -> list[dict]:
    """Return ATT&CK Enterprise tactics in tactic order."""
    data = _load_json("tactics.json")
    if not data:
        return []
    return data.get("tactics", [])


def get_techniques() -> list[dict]:
    """Return all ATT&CK Enterprise techniques (excluding revoked/deprecated)."""
    data = _load_json("techniques.json")
    if not data:
        return []
    return [t for t in data.get("techniques", [])
            if not t.get("revoked") and not t.get("deprecated")]


def get_technique(technique_id: str) -> Optional[dict]:
    """Return a single technique by its ATT&CK ID (e.g. 'T1078')."""
    for t in get_techniques():
        if t.get("attack_id") == technique_id:
            return t
    return None


def get_metadata() -> dict:
    """Return ATT&CK dataset metadata (version, import date, etc.)."""
    data = _load_json("metadata.json")
    return data or {"status": "not_imported"}


def get_mappings() -> list[dict]:
    """Return all graph-relationship → ATT&CK technique mappings."""
    data = _load_json("mappings.json")
    if not data:
        return []
    return data.get("mappings", [])


def get_matrix_data() -> dict:
    """Return data structured for the ATT&CK matrix view.

    Returns tactic columns, each containing techniques with sub-techniques.
    Only includes techniques that are active (not revoked/deprecated).
    """
    tactics = get_tactics()
    techniques = get_techniques()
    mappings = get_mappings()
    mapped_ids = {m["technique_id"] for m in mappings}

    # Index techniques by tactic
    tactic_map: dict[str, list[dict]] = {t["short_name"]: [] for t in tactics}
    for tech in techniques:
        if tech.get("is_subtechnique"):
            continue   # sub-techniques are nested under their parent below
        for tactic_ref in tech.get("tactics", []):
            if tactic_ref in tactic_map:
                tactic_map[tactic_ref].append(tech)

    # Nest sub-techniques
    sub_index: dict[str, list[dict]] = {}
    for tech in techniques:
        if tech.get("is_subtechnique") and tech.get("parent_id"):
            sub_index.setdefault(tech["parent_id"], []).append(tech)

    columns = []
    for tactic in tactics:
        short = tactic["short_name"]
        column_techs = []
        for tech in tactic_map.get(short, []):
            tid = tech.get("attack_id", "")
            subs = [dict(s, is_mapped=(s.get("attack_id") in mapped_ids))
                    for s in sub_index.get(tid, [])]
            column_techs.append(dict(
                tech,
                subtechniques=subs,
                is_mapped=(tid in mapped_ids),
            ))
        columns.append({
            "tactic_id": tactic.get("tactic_id", ""),
            "name": tactic["name"],
            "short_name": short,
            "techniques": column_techs,
        })

    return {
        "columns": columns,
        "mapped_count": len(mapped_ids),
        "total_techniques": len([t for t in techniques if not t.get("is_subtechnique")]),
        "metadata": get_metadata(),
    }


def get_mappings_for_technique(technique_id: str) -> list[dict]:
    """Return all mappings that reference a specific technique."""
    return [m for m in get_mappings() if m.get("technique_id") == technique_id]


def dataset_available() -> bool:
    """Return True if the ATT&CK dataset has been imported."""
    meta = get_metadata()
    return meta.get("status") != "not_imported" and bool(meta.get("version"))
