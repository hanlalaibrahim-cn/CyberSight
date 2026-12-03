"""CyberSight – User and session data models.

Stores users in a JSON file under data/users.json.
Passwords are hashed with Argon2id.
No plaintext credentials are stored anywhere.
"""
from __future__ import annotations

import json
import logging
import re
import secrets
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError
from flask_login import UserMixin

log = logging.getLogger("cybersight.models")

# --------------------------------------------------------------------------- constants
USERS_PATH = Path(__file__).resolve().parent.parent / "data" / "users.json"
_lock = threading.RLock()

# Argon2id with conservative parameters (OWASP recommended minimum)
_ph = PasswordHasher(
    time_cost=2,
    memory_cost=65536,   # 64 MiB
    parallelism=2,
    hash_len=32,
    salt_len=16,
)

ROLE_ADMIN = "administrator"
ROLE_ANALYST = "analyst"
ROLE_USER = "user"
ROLE_READONLY = "readonly"

# Username constraints: 3-32 characters, alphanumeric plus underscore and hyphen
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_\-]{3,32}$")
PASSWORD_MIN_LEN = 8
DEFAULT_ADMIN_USERNAME = "admin"
# The default password is a first-run bootstrap credential only.
# It is replaced on first login and never stored in plaintext.
_DEFAULT_ADMIN_PASSWORD = "admin"


# --------------------------------------------------------------------------- helpers

def get_users_path() -> Path:
    """Return the active users JSON path, allowing test configuration or environment override."""
    import os
    try:
        from flask import current_app, has_app_context
        if has_app_context():
            custom_path = current_app.config.get("USERS_PATH")
            if custom_path:
                return Path(custom_path)
    except Exception:
        pass
    env_path = os.environ.get("CYBERSIGHT_USERS_PATH", os.environ.get("VEYTRIX_USERS_PATH"))
    if env_path:
        return Path(env_path)
    return USERS_PATH


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _load_raw() -> dict:
    """Load raw users store.  Returns empty structure on missing file."""
    path = get_users_path()
    if not path.is_file():
        return {"users": {}}
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict) or "users" not in data:
            return {"users": {}}
        return data
    except (json.JSONDecodeError, OSError) as exc:
        log.error("Failed to load users file from %s: %s", path, exc)
        return {"users": {}}


def _save_raw(data: dict) -> None:
    """Persist users store atomically."""
    path = get_users_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(f".tmp.{uuid.uuid4().hex[:8]}")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    tmp.replace(path)


# --------------------------------------------------------------------------- User model

class User(UserMixin):
    """Flask-Login compatible user object.  Never exposes the password hash."""

    def __init__(self, record: dict) -> None:
        self._id: str = record["id"]
        self.username: str = record["username"]
        self.display_name: str = record.get("display_name") or record["username"]
        self.role: str = record.get("role", ROLE_USER)
        self.created_at: str = record.get("created_at", _now_iso())
        self.last_login: Optional[str] = record.get("last_login")
        self.must_change_password: bool = bool(record.get("must_change_password", False))
        self.active: bool = bool(record.get("active", True))

    def get_id(self) -> str:
        return self._id

    @property
    def is_active(self) -> bool:              # type: ignore[override]
        return self.active

    @property
    def is_admin(self) -> bool:
        return self.role == ROLE_ADMIN

    @property
    def is_analyst(self) -> bool:
        return self.role in (ROLE_ADMIN, ROLE_ANALYST, ROLE_USER)

    @property
    def is_readonly(self) -> bool:
        return self.role in (ROLE_READONLY, "read_only", "auditor", "viewer")

    def to_profile_dict(self) -> dict:
        """Safe public profile — no password hash."""
        return {
            "id": self._id,
            "username": self.username,
            "display_name": self.display_name,
            "role": self.role,
            "created_at": self.created_at,
            "last_login": self.last_login,
            "must_change_password": self.must_change_password,
        }


# --------------------------------------------------------------------------- storage operations

def ensure_default_admin() -> None:
    """Ensure the default administrator account exists and is ready for use.

    - If no admin account exists, create 'admin' with initial password 'admin' (Argon2id)
      and must_change_password=True.
    - If 'admin' exists and has never logged in (last_login is None) with must_change_password=True,
      verify that its password hash matches the bootstrap password ('admin'). If mismatched (e.g.
      after a test execution or corrupted setup), restore it so initial setup can proceed.
    - Never overwrites custom passwords of administrators who have completed the initial login
      and password change.
    - Preserves all other users and application state.
    """
    with _lock:
        data = _load_raw()
        users = data.get("users", {})

        admin_uid = None
        for uid, rec in users.items():
            if rec.get("username", "").lower() == DEFAULT_ADMIN_USERNAME.lower():
                admin_uid = uid
                break
            elif rec.get("role") == ROLE_ADMIN and not admin_uid:
                admin_uid = uid

        pw_hash = _ph.hash(_DEFAULT_ADMIN_PASSWORD)

        if not admin_uid:
            uid = str(uuid.uuid4())
            users[uid] = {
                "id": uid,
                "username": DEFAULT_ADMIN_USERNAME,
                "display_name": "Administrator",
                "role": ROLE_ADMIN,
                "password_hash": pw_hash,
                "must_change_password": True,
                "active": True,
                "created_at": _now_iso(),
                "last_login": None,
                "audit_events": [
                    {"event": "admin_initialized", "timestamp": _now_iso(), "note": "Fresh installation bootstrap"}
                ],
            }
            _save_raw(data)
            log.info("Default administrator account created (username: %s).", DEFAULT_ADMIN_USERNAME)
            return

        admin_rec = users[admin_uid]
        # If admin account is still in uncompleted first-login state (last_login is None and must_change_password is True),
        # ensure that it verifies against the default bootstrap password 'admin'
        if admin_rec.get("last_login") is None and admin_rec.get("must_change_password") is True:
            needs_hash_reset = False
            try:
                _ph.verify(admin_rec.get("password_hash", ""), _DEFAULT_ADMIN_PASSWORD)
            except Exception:
                needs_hash_reset = True

            if needs_hash_reset:
                admin_rec["password_hash"] = pw_hash
                admin_rec["role"] = ROLE_ADMIN
                admin_rec["active"] = True
                _save_raw(data)
                log.info("Default administrator password reset to initial lab bootstrap credential.")


def init_or_recover_admin(force: bool = False) -> tuple[bool, str]:
    """Controlled administrator initialization and recovery mechanism.

    - Detects an existing administrator account.
    - Allows intended default administrator credentials ('admin' / 'admin') to be established
      through an explicit initialization or recovery operation.
    - Preserves unrelated users and their records.
    - Does not overwrite an existing password silently on every startup.
    - Does not delete the complete user database.
    - Does not create duplicate administrator accounts.
    - Enforces must_change_password=True on first login.
    - Records the account initialization or recovery event appropriately.
    """
    with _lock:
        data = _load_raw()
        users = data.get("users", {})

        # Find existing administrator account
        admin_uid = None
        for uid, rec in users.items():
            if rec.get("username", "").lower() == DEFAULT_ADMIN_USERNAME.lower() or rec.get("role") == ROLE_ADMIN:
                admin_uid = uid
                break

        pw_hash = _ph.hash(_DEFAULT_ADMIN_PASSWORD)

        if not admin_uid:
            uid = str(uuid.uuid4())
            users[uid] = {
                "id": uid,
                "username": DEFAULT_ADMIN_USERNAME,
                "display_name": "Administrator",
                "role": ROLE_ADMIN,
                "password_hash": pw_hash,
                "must_change_password": True,
                "active": True,
                "created_at": _now_iso(),
                "last_login": None,
                "audit_events": [
                    {"event": "admin_initialized", "timestamp": _now_iso(), "note": "Explicit administrator initialization"}
                ],
            }
            _save_raw(data)
            log.info("Default administrator account created (username: %s). Password change required on first login.", DEFAULT_ADMIN_USERNAME)
            return True, f"Default administrator account created successfully ({DEFAULT_ADMIN_USERNAME})."

        if force:
            admin_record = users[admin_uid]
            admin_record["username"] = DEFAULT_ADMIN_USERNAME
            admin_record["role"] = ROLE_ADMIN
            admin_record["password_hash"] = pw_hash
            admin_record["must_change_password"] = True
            admin_record["active"] = True
            events = admin_record.setdefault("audit_events", [])
            events.append({
                "event": "admin_credentials_recovered",
                "timestamp": _now_iso(),
                "note": "Explicit administrator recovery operation"
            })
            _save_raw(data)
            log.info("Administrator credentials re-established to default lab state for user_id=%s. Password change required.", admin_uid)
            return True, f"Administrator account ({DEFAULT_ADMIN_USERNAME}) re-established to default lab credentials."

        return False, "Administrator account already exists. Specify force=True to re-establish default credentials."


def load_user_by_id(user_id: str) -> Optional[User]:
    """Flask-Login user_loader callback."""
    with _lock:
        data = _load_raw()
    record = data["users"].get(user_id)
    if record and record.get("active", True):
        return User(record)
    return None


def authenticate_with_status(username: str, password: str) -> tuple[Optional[User], str]:
    """Verify credentials and return (User, status_string).

    Status values: 'ok', 'invalid_credentials', 'inactive', 'missing_credentials'.
    Always takes constant-time verify step to resist timing-based username enumeration.
    """
    if not username or not password:
        return None, "missing_credentials"
    with _lock:
        data = _load_raw()
    found_record: Optional[dict] = None
    for record in data["users"].values():
        if record.get("username", "").lower() == username.lower():
            found_record = record
            break

    dummy_hash = _ph.hash("dummy_password_for_timing_safety")
    check_hash = found_record["password_hash"] if found_record else dummy_hash
    try:
        _ph.verify(check_hash, password)
        verified = True
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        verified = False

    if not verified or found_record is None:
        return None, "invalid_credentials"
    if not found_record.get("active", True):
        return None, "inactive"

    with _lock:
        data = _load_raw()
        if found_record["id"] in data["users"]:
            data["users"][found_record["id"]]["last_login"] = _now_iso()
            if _ph.check_needs_rehash(check_hash):
                data["users"][found_record["id"]]["password_hash"] = _ph.hash(password)
            _save_raw(data)

    return User(found_record), "ok"


def authenticate(username: str, password: str) -> Optional[User]:
    """Verify credentials.

    Returns a User on success, None on failure.
    Always takes the same code path for valid and invalid usernames to
    resist timing-based username enumeration.
    """
    user, _ = authenticate_with_status(username, password)
    return user


def change_password(
    user_id: str,
    current_password: str,
    new_password: str,
) -> tuple[bool, str]:
    """Change a user's password.

    Returns (success, error_message).
    """
    if len(new_password) < PASSWORD_MIN_LEN:
        return False, f"Password must be at least {PASSWORD_MIN_LEN} characters."
    if new_password == current_password:
        return False, "New password must differ from the current password."

    with _lock:
        data = _load_raw()
        record = data["users"].get(user_id)
        if not record:
            return False, "User not found."
        try:
            _ph.verify(record["password_hash"], current_password)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False, "Current password is incorrect."
        data["users"][user_id]["password_hash"] = _ph.hash(new_password)
        data["users"][user_id]["must_change_password"] = False
        _save_raw(data)
    return True, ""


def admin_set_password(user_id: str, new_password: str) -> tuple[bool, str]:
    """Administrator-initiated password reset (no current password required)."""
    if len(new_password) < PASSWORD_MIN_LEN:
        return False, f"Password must be at least {PASSWORD_MIN_LEN} characters."
    with _lock:
        data = _load_raw()
        if user_id not in data["users"]:
            return False, "User not found."
        data["users"][user_id]["password_hash"] = _ph.hash(new_password)
        data["users"][user_id]["must_change_password"] = True
        _save_raw(data)
    return True, ""


def update_profile(user_id: str, display_name: str) -> tuple[bool, str]:
    """Update the user's display name."""
    display_name = display_name.strip()
    if not display_name or len(display_name) > 64:
        return False, "Display name must be 1-64 characters."
    with _lock:
        data = _load_raw()
        if user_id not in data["users"]:
            return False, "User not found."
        data["users"][user_id]["display_name"] = display_name
        _save_raw(data)
    return True, ""


def update_username(user_id: str, new_username: str) -> tuple[bool, str]:
    """Change a user's username (uniqueness enforced)."""
    if not USERNAME_RE.match(new_username):
        return False, "Username must be 3-32 characters (letters, digits, _ or -)."
    with _lock:
        data = _load_raw()
        existing = {r["username"].lower() for uid, r in data["users"].items() if uid != user_id}
        if new_username.lower() in existing:
            return False, "Username already taken."
        if user_id not in data["users"]:
            return False, "User not found."
        data["users"][user_id]["username"] = new_username
        _save_raw(data)
    return True, ""


def list_users() -> list[dict]:
    """Return all users as safe profile dicts (admin use)."""
    with _lock:
        data = _load_raw()
    return [User(r).to_profile_dict() for r in data["users"].values()]


def create_user(
    username: str,
    password: str,
    role: str = ROLE_USER,
    display_name: str = "",
) -> tuple[bool, str]:
    """Create a new user account."""
    if not USERNAME_RE.match(username):
        return False, "Username must be 3-32 characters (letters, digits, _ or -)."
    if len(password) < PASSWORD_MIN_LEN:
        return False, f"Password must be at least {PASSWORD_MIN_LEN} characters."
    if role not in (ROLE_ADMIN, ROLE_USER, ROLE_ANALYST, ROLE_READONLY, "auditor"):
        return False, "Invalid role."
    with _lock:
        data = _load_raw()
        existing = {r["username"].lower() for r in data["users"].values()}
        if username.lower() in existing:
            return False, "Username already taken."
        uid = str(uuid.uuid4())
        data["users"][uid] = {
            "id": uid,
            "username": username,
            "display_name": display_name or username,
            "role": role,
            "password_hash": _ph.hash(password),
            "must_change_password": False,
            "active": True,
            "created_at": _now_iso(),
            "last_login": None,
        }
        _save_raw(data)
    return True, ""


def deactivate_user(user_id: str) -> tuple[bool, str]:
    """Deactivate (soft-delete) a user account."""
    with _lock:
        data = _load_raw()
        if user_id not in data["users"]:
            return False, "User not found."
        data["users"][user_id]["active"] = False
        _save_raw(data)
    return True, ""
