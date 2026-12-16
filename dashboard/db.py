"""Single-admin SQLite user store with bootstrap-token protection and audit trail."""
import hmac
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.getenv("DASHBOARD_DB_PATH") or (BASE_DIR / "dashboard.db")).resolve()
ALLOWED_MANAGED_ROLES = {"analyst", "viewer"}
ph = PasswordHasher()

def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()

@contextmanager
def get_conn():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()

def init_db():
    with get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('admin', 'analyst', 'viewer')),
                created_by TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_single_admin
            ON users(role) WHERE role = 'admin'
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                actor TEXT NOT NULL,
                actor_role TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                details TEXT NOT NULL
            )
            """
        )

def has_admin() -> bool:
    with get_conn() as conn:
        row = conn.execute("SELECT 1 FROM users WHERE role = 'admin' LIMIT 1").fetchone()
        return row is not None

def log_event(actor: str, actor_role: str, action: str, target: str, details: str = ""):
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO audit_logs (timestamp, actor, actor_role, action, target, details)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (now_iso(), actor, actor_role, action, target, details),
        )

def bootstrap_admin(username: str, password: str, provided_token: str = ""):
    expected_token = os.getenv("BOOTSTRAP_TOKEN", "").strip()
    if expected_token and not hmac.compare_digest(provided_token.strip(), expected_token):
        raise PermissionError("Invalid Bootstrap Setup Token.")
    clean_user = username.strip().lower()
    if len(clean_user) < 3 or len(password) < 10:
        raise ValueError("Username needs 3+ characters and password needs 10+ characters.")
    pw_hash = ph.hash(password)
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO users (username, password_hash, role, created_by, created_at)
            VALUES (?, ?, 'admin', 'bootstrap', ?)
            """,
            (clean_user, pw_hash, now_iso()),
        )
    log_event(clean_user, "admin", "bootstrap_admin", clean_user, "Initial single admin created")

def authenticate(username: str, password: str):
    clean_user = username.strip().lower()
    with get_conn() as conn:
        row = conn.execute(
            "SELECT id, username, password_hash, role FROM users WHERE username = ?",
            (clean_user,),
        ).fetchone()
    if not row:
        log_event(clean_user or "unknown", "unknown", "login_failed", clean_user or "unknown", "User not found")
        return None
    try:
        ph.verify(row["password_hash"], password)
    except VerifyMismatchError:
        log_event(row["username"], row["role"], "login_failed", row["username"], "Wrong password")
        return None
    user = {"id": row["id"], "username": row["username"], "role": row["role"]}
    log_event(user["username"], user["role"], "login_success", user["username"], "Authenticated via Argon2")
    return user

def create_member(actor_user: dict, username: str, password: str, role: str):
    if actor_user.get("role") != "admin":
        raise PermissionError("Only the admin can add accounts.")
    clean_user = username.strip().lower()
    if role not in ALLOWED_MANAGED_ROLES:
        raise ValueError("Role must be 'analyst' or 'viewer'; only one admin is allowed.")
    if len(clean_user) < 3 or len(password) < 10:
        raise ValueError("Username needs 3+ characters and password needs 10+ characters.")
    pw_hash = ph.hash(password)
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO users (username, password_hash, role, created_by, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (clean_user, pw_hash, role, actor_user["username"], now_iso()),
        )
    log_event(actor_user["username"], "admin", "create_user", clean_user, f"Assigned role={role}")

def delete_member(actor_user: dict, username: str):
    if actor_user.get("role") != "admin":
        raise PermissionError("Only the admin can delete accounts.")
    clean_user = username.strip().lower()
    with get_conn() as conn:
        row = conn.execute(
            "SELECT username, role FROM users WHERE username = ?",
            (clean_user,),
        ).fetchone()
        if not row:
            raise ValueError(f"User '{clean_user}' not found.")
        if row["role"] == "admin" or row["username"] == actor_user["username"]:
            raise PermissionError("The single admin account cannot be deleted.")
        conn.execute("DELETE FROM users WHERE username = ?", (clean_user,))
    log_event(actor_user["username"], "admin", "delete_user", clean_user, f"Removed role={row['role']}")

def list_users() -> list:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT username, role, created_by, created_at FROM users ORDER BY id ASC"
        ).fetchall()
        return [dict(r) for r in rows]

def list_audit_logs(limit: int = 200) -> list:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT timestamp, actor, actor_role, action, target, details FROM audit_logs ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]
