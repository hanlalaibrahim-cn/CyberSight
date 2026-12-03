"""CyberSight — Active Directory Security Intelligence Platform.

Application startup script.
"""
from __future__ import annotations

import os
from config.settings import get_config
from app import create_app
from app.models import ensure_default_admin

_cfg = get_config()
_cfg.ensure_runtime_dirs()
app = create_app()

if __name__ == "__main__":
    import sys
    init_env = os.environ.get("CYBERSIGHT_INIT_ADMIN", os.environ.get("VEYTRIX_INIT_ADMIN", "")).lower() == "true"
    if "--init-admin" in sys.argv or "--recover-admin" in sys.argv or init_env:
        with app.app_context():
            from app.models import init_or_recover_admin
            ok, msg = init_or_recover_admin(force=True)
            print(f"[*] CyberSight Administrator Initialization: {msg}")
            if "--init-admin" in sys.argv or "--recover-admin" in sys.argv:
                sys.exit(0)
    else:
        with app.app_context():
            ensure_default_admin()
    port = int(os.environ.get("CYBERSIGHT_PORT", os.environ.get("VEYTRIX_PORT", 5000)))
    host = os.environ.get("CYBERSIGHT_HOST", os.environ.get("VEYTRIX_HOST", "127.0.0.1"))
    debug = os.environ.get("CYBERSIGHT_DEBUG", os.environ.get("VEYTRIX_DEBUG", "false")).lower() == "true"
    print(f"[*] Starting CyberSight on http://{host}:{port}")
    app.run(host=host, port=port, debug=debug)
