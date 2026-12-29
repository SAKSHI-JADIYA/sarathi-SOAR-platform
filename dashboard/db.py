"""Single-admin SQLite store with assignments, SLA tracking, non-block closure notes, and containment ledger."""
import hmac
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.getenv("DASHBOARD_DB_PATH") or (BASE_DIR / "dashboard.db")).resolve()
ALLOWED_MANAGED_ROLES = {"analyst", "viewer"}
IST = timezone(timedelta(hours=5, minutes=30))
ph = PasswordHasher()

SLA_POLICIES = {
    "P1": ("P1 Critical (15m / 4h)", 15, 240),
    "P2": ("P2 High (30m / 8h)", 30, 480),
    "P3": ("P3 Medium (1h / 24h)", 60, 1440),
    "P4": ("P4 Low (4h / 48h)", 240, 2880),
}

def now_utc() -> datetime:
    return datetime.now(timezone.utc)

def now_iso() -> str:
    return now_utc().strftime("%Y-%m-%dT%H:%M:%SZ")

def parse_iso(ts: str | None) -> datetime:
    if not ts:
        return now_utc()
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return now_utc()

def fmt_ist(dt: datetime | None) -> str:
    if not dt:
        return "Pending"
    return dt.astimezone(IST).strftime("%d %b %Y, %I:%M %p IST")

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
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ticket_workflow (
                incident_id TEXT PRIMARY KEY,
                assigned_to TEXT,
                assigned_by TEXT,
                assigned_at TEXT,
                first_responded_at TEXT,
                resolved_at TEXT,
                resolved_by TEXT,
                resolution_code TEXT,
                root_cause_notes TEXT DEFAULT '',
                paused_duration_minutes INTEGER DEFAULT 0
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS containment_ledger (
                action_key TEXT PRIMARY KEY,
                recommended_action TEXT NOT NULL,
                target TEXT NOT NULL,
                executed_by TEXT NOT NULL,
                executed_at TEXT NOT NULL,
                source_incident_id TEXT NOT NULL,
                command_result TEXT NOT NULL
            )
            """
        )

def has_admin() -> bool:
    with get_conn() as conn:
        return conn.execute("SELECT 1 FROM users WHERE role = 'admin' LIMIT 1").fetchone() is not None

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

def list_analysts() -> list[str]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT username FROM users WHERE role = 'analyst' ORDER BY username ASC"
        ).fetchall()
        return [r["username"] for r in rows]

def list_audit_logs(limit: int = 200) -> list:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT timestamp, actor, actor_role, action, target, details FROM audit_logs ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]

def assign_incident(actor_user: dict, incident_id: str, analyst_username: str):
    if actor_user.get("role") != "admin":
        raise PermissionError("Only the admin can assign workbook tasks.")
    clean_analyst = analyst_username.strip().lower()
    with get_conn() as conn:
        exists = conn.execute(
            "SELECT 1 FROM users WHERE username = ? AND role = 'analyst'",
            (clean_analyst,),
        ).fetchone()
        if not exists:
            raise ValueError(f"Analyst '{clean_analyst}' does not exist.")
        conn.execute(
            """
            INSERT INTO ticket_workflow (incident_id, assigned_to, assigned_by, assigned_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(incident_id) DO UPDATE SET
                assigned_to = excluded.assigned_to,
                assigned_by = excluded.assigned_by,
                assigned_at = excluded.assigned_at
            """,
            (incident_id, clean_analyst, actor_user["username"], now_iso()),
        )
    log_event(actor_user["username"], "admin", "assign_incident", incident_id, f"Assigned to {clean_analyst}")

def mark_first_response(incident_id: str):
    with get_conn() as conn:
        row = conn.execute(
            "SELECT first_responded_at FROM ticket_workflow WHERE incident_id = ?",
            (incident_id,),
        ).fetchone()
        if row and row["first_responded_at"]:
            return
        conn.execute(
            """
            INSERT INTO ticket_workflow (incident_id, first_responded_at)
            VALUES (?, ?)
            ON CONFLICT(incident_id) DO UPDATE SET
                first_responded_at = COALESCE(ticket_workflow.first_responded_at, excluded.first_responded_at)
            """,
            (incident_id, now_iso()),
        )

def close_ticket_workflow(
    incident_id: str,
    actor_user: dict,
    resolution_code: str,
    root_cause_notes: str = "",
):
    clean_notes = root_cause_notes.strip()
    if resolution_code == "Closed_Without_Block" and len(clean_notes) < 8:
        raise ValueError("Please enter a clear justification (at least 8 characters) explaining why the target was not blocked.")
    ts = now_iso()
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO ticket_workflow (
                incident_id, first_responded_at, resolved_at, resolved_by, resolution_code, root_cause_notes
            )
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(incident_id) DO UPDATE SET
                first_responded_at = COALESCE(ticket_workflow.first_responded_at, excluded.first_responded_at),
                resolved_at = excluded.resolved_at,
                resolved_by = excluded.resolved_by,
                resolution_code = excluded.resolution_code,
                root_cause_notes = excluded.root_cause_notes
            """,
            (incident_id, ts, ts, actor_user["username"], resolution_code, clean_notes),
        )
    log_event(
        actor_user["username"],
        actor_user["role"],
        resolution_code.lower(),
        incident_id,
        clean_notes or resolution_code,
    )

def get_all_workflows() -> dict[str, dict]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM ticket_workflow").fetchall()
        return {r["incident_id"]: dict(r) for r in rows}

def make_action_key(recommended_action: str, target: str) -> str:
    return f"{recommended_action}:{target}".strip()

def get_ledger_entry(recommended_action: str, target: str) -> dict | None:
    key = make_action_key(recommended_action, target)
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM containment_ledger WHERE action_key = ?",
            (key,),
        ).fetchone()
        return dict(row) if row else None

def record_ledger_entry(
    recommended_action: str,
    target: str,
    executed_by: str,
    source_incident_id: str,
    command_result: str,
):
    key = make_action_key(recommended_action, target)
    with get_conn() as conn:
        conn.execute(
            """
            INSERT OR IGNORE INTO containment_ledger (
                action_key, recommended_action, target, executed_by, executed_at, source_incident_id, command_result
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (key, recommended_action, target, executed_by, now_iso(), source_incident_id, command_result),
        )

def remove_ledger_target(target: str):
    with get_conn() as conn:
        conn.execute("DELETE FROM containment_ledger WHERE target = ?", (target.strip(),))

def build_sla_summary(inc: dict, wf: dict | None, ledger: dict | None) -> dict:
    wf = wf or {}
    prio = str(inc.get("priority") or "P3").upper()
    policy_label, resp_mins, res_mins = SLA_POLICIES.get(prio, ("P3 Medium (1h / 24h)", 60, 1440))
    created_dt = parse_iso(inc.get("timestamp"))
    resp_due = created_dt + timedelta(minutes=resp_mins)
    res_due = created_dt + timedelta(minutes=res_mins)

    first_resp_str = wf.get("first_responded_at")
    first_resp_dt = parse_iso(first_resp_str) if first_resp_str else None
    resolved_str = wf.get("resolved_at") or inc.get("resolved_at")
    resolved_dt = parse_iso(resolved_str) if resolved_str else None

    raw_status = str(inc.get("status") or "PENDING_APPROVAL")
    res_code = wf.get("resolution_code") or ""
    if raw_status == "PENDING_APPROVAL":
        display_status = "In Progress" if wf.get("assigned_to") else "Open"
    elif raw_status == "APPROVED_EXECUTED":
        display_status = "Closed - Blocked"
    elif res_code == "Closed_Without_Block":
        display_status = "Closed - Not Blocked"
    elif raw_status == "DISMISSED":
        display_status = "Closed - Dismissed"
    else:
        display_status = raw_status

    check_resp = first_resp_dt or resolved_dt or now_utc()
    response_met = check_resp <= resp_due
    response_minutes = round(max(0.0, (check_resp - created_dt).total_seconds() / 60.0), 1)

    if resolved_dt:
        sla_state = "Met" if resolved_dt <= res_due else "Breached"
    else:
        now_dt = now_utc()
        if now_dt > res_due or (not first_resp_dt and now_dt > resp_due):
            sla_state = "Breached"
        elif (res_due - now_dt).total_seconds() <= 900:
            sla_state = "At Risk"
        else:
            sla_state = "On Track"

    notes = wf.get("root_cause_notes") or inc.get("resolution_note") or ""
    if ledger and not notes:
        notes = f"Already blocked by {ledger['executed_by']} ({fmt_ist(parse_iso(ledger['executed_at']))})."

    return {
        "ticket_id": f"INC-{created_dt.year}-{str(inc.get('incident_id', '0000')).upper()}",
        "assigned_to": wf.get("assigned_to") or "Unassigned",
        "resolved_by": wf.get("resolved_by") or "Pending",
        "display_status": display_status,
        "policy_label": policy_label,
        "created_dt": created_dt,
        "created_ist": fmt_ist(created_dt),
        "resp_due_ist": fmt_ist(resp_due),
        "res_due_ist": fmt_ist(res_due),
        "resolved_ist": fmt_ist(resolved_dt),
        "resolution_minutes": round(max(0.0, (resolved_dt - created_dt).total_seconds() / 60.0), 1) if resolved_dt else None,
        "response_target": resp_mins,
        "resolve_target": res_mins,
        "response_met": response_met,
        "response_minutes": response_minutes,
        "sla_state": sla_state,
        "resolution_code": res_code or ("Blocked" if raw_status == "APPROVED_EXECUTED" else "Pending"),
        "notes": notes or "No analyst comment recorded.",
    }