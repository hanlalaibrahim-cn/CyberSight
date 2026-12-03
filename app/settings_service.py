"""CyberSight V3 – Settings service.

Persists application preferences to data/settings.json.
Only known, validated settings keys are accepted.
"""
from __future__ import annotations

import json
import logging
import threading
from pathlib import Path
from typing import Any

log = logging.getLogger("cybersight.settings")

_SETTINGS_PATH = Path(__file__).resolve().parent.parent / "data" / "settings.json"
_lock = threading.RLock()

# Default values for all recognised settings keys
_DEFAULTS: dict[str, Any] = {
    # General
    "theme": "light",
    "graph_show_labels": True,
    "graph_show_derived": True,
    # Security
    "session_timeout_minutes": 60,
    # Application
    "cybersight_version": "3.0.0",
    "milestone_version": "V3 Enterprise Release",
}

# Only these keys are accepted from user input
_ALLOWED_KEYS: frozenset[str] = frozenset(_DEFAULTS.keys())


def get_all() -> dict[str, Any]:
    """Return all settings, merging stored values with defaults."""
    stored = _load()
    return {**_DEFAULTS, **{k: v for k, v in stored.items() if k in _ALLOWED_KEYS}}


def get(key: str) -> Any:
    """Return a single setting value."""
    return get_all().get(key, _DEFAULTS.get(key))


def update(updates: dict[str, Any]) -> tuple[bool, str]:
    """Update one or more settings.  Unknown keys are silently ignored."""
    safe = {k: v for k, v in updates.items() if k in _ALLOWED_KEYS}
    if not safe:
        return False, "No valid settings keys provided."
    with _lock:
        stored = _load()
        stored.update(safe)
        _save(stored)
    return True, ""


def _load() -> dict:
    if not _SETTINGS_PATH.is_file():
        return {}
    try:
        with open(_SETTINGS_PATH, encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return {}


def _save(data: dict) -> None:
    _SETTINGS_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = _SETTINGS_PATH.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    tmp.replace(_SETTINGS_PATH)
