"""CyberSight V3 — Controlled Administrator Account Initialization & Recovery Tool.

Explicitly initializes or re-establishes the default lab administrator credentials
('admin' / 'admin') with mandatory first-login password change.
Preserves all unrelated user accounts and application state.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from app import create_app
from app.models import init_or_recover_admin

if __name__ == "__main__":
    app = create_app({"TESTING": False})
    with app.app_context():
        success, message = init_or_recover_admin(force=True)
        print(f"[CyberSight Admin Init] Success={success}: {message}")
