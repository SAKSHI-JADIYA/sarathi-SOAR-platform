"""AegisSOAR Streamlit analyst console matching the Swiss-editorial layout."""
import base64
import os
from datetime import datetime, timedelta, timezone
import requests
import streamlit as st
from dotenv import load_dotenv
from db import (
    authenticate,
    bootstrap_admin,
    create_member,
    delete_member,
    has_admin,
    init_db,
    list_audit_logs,
    list_users,
    log_event,
)

load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))
for _k in ("AGENTD_URL", "AGENTD_TOKEN", "BOOTSTRAP_TOKEN", "DASHBOARD_DB_PATH"):
    if not os.getenv(_k):
        try:
            if _k in st.secrets:
                os.environ[_k] = str(st.secrets[_k])
        except Exception:
            pass
AGENTD_URL = os.getenv("AGENTD_URL", "http://192.168.56.101:9090").rstrip("/")
AGENTD_TOKEN = os.getenv("AGENTD_TOKEN", "")
APP_NAME = "S.A.R.A.T.H.I."

st.set_page_config(page_title=APP_NAME, layout="wide", initial_sidebar_state="expanded")
init_db()

RULE_LOGIC_NOTES = {
    "LIN-001": "Triggers when 3 or more SSH authentication failures or OpenSSH penalty drops originate from one source IP within a 900-second rolling window.",
    "LIN-002": "Triggers on the first sudo execution recorded in /var/log/auth.log by any account outside the authorized admin allowlist (sakshi and root).",
    "LIN-003": "Triggers immediately when /var/log/auth.log records creation of a new local user account to flag unauthorized persistence.",
    "WEB-001": "Triggers when 20 or more HTTP 401, 403, 404, or 500 responses or directory-fuzzing signatures accumulate from one source IP inside 900 seconds.",
    "WEB-002": "Triggers when 3 or more SQL injection or path-traversal probes (decoded twice for URL obfuscation) hit Apache within 900 seconds.",
    "NET-001": "Separates single-target ICMP floods (T1498), narrow-port low-handshake SYN floods (T1498.001), OS/version probes (T1592.002), and multi-port scans (T1046).",
}

HARDENING_NOTES = {
    "T1190": "Use parameterized SQL queries across all web endpoints and place a Web Application Firewall rule blocking encoded UNION/OR injection payloads.",
    "T1110.001": "Disable SSH password logins with PasswordAuthentication no in /etc/ssh/sshd_config and require Ed25519 key-based authentication.",
    "T1595.003": "Rate-limit high-frequency 404/403 clients at the reverse proxy and remove unused admin or backup paths from the web root.",
    "T1498": "Limit inbound ICMP echo rates in firewall policy and drop unsolicited flood bursts upstream of application services.",
    "T1498.001": "Enable TCP SYN cookies (net.ipv4.tcp_syncookies = 1) and apply per-source SYN rate limits on exposed listener ports.",
    "T1592.002": "Restrict service banners (ServerTokens Prod in Apache) and drop unsolicited malformed TCP probe packets on host firewalls.",
    "T1046": "Expose only required listener ports per interface and keep host-management services bound strictly to the Host-Only adapter.",
    "T1548.003": "Audit /etc/sudoers and /etc/sudoers.d/ to remove wildcard NOPASSWD grants and restrict sudo access to dedicated admin accounts.",
    "T1136.001": "Inspect /etc/passwd, /etc/group, and authorized_keys for unauthorized entries and remove unapproved local accounts.",
}

CSS = """
<style>
@import url('https://googleapis.com');
@import url('https://googleapis.com');
.sarathi-hero-title { font-family: 'Cinzel', serif; font-size: 1.95rem; font-weight: 800; letter-spacing: 0.14em; color: #0F172A; text-align: center; margin: 0.35rem 0 0.25rem 0; }
.sarathi-hero-sub { font-family: 'Rajdhani', sans-serif; font-size: 1.15rem; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase; color: #0284C7; text-align: center; line-height: 1.35; margin: 0 0 1.25rem 0; }
.logo-wrap { display: flex; justify-content: center; margin-bottom: 0.25rem; }
.logo-wrap img { width: 112px; height: 112px; object-fit: contain; border-radius: 16px; background: #0F172A; padding: 8px; border: 1px solid #1E293B; }
html, body, [class*="css"] { font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif; color: #0F172A; }
.stApp { background-color: #F8FAFC; }
header[data-testid="stHeader"] { background: transparent; }
section[data-testid="stSidebar"] { background-color: #FFFFFF; border-right: 1px solid #E2E8F0; }
section[data-testid="stSidebar"] > div { padding-top: 1.25rem; }
.brand-header { display: flex; align-items: center; gap: 10px; font-size: 1.05rem; font-weight: 700; color: #0F172A; margin-bottom: 1rem; }
.brand-center { justify-content: center; margin-bottom: 1.25rem; font-size: 1.15rem; }
.top-strip {
    background: #FFFFFF; border: 1px solid #E2E8F0; border-radius: 10px;
    padding: 10px 16px; margin-bottom: 1.25rem;
    display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px;
    font-size: 0.85rem; color: #334155;
}
.pill { display: inline-flex; align-items: center; gap: 6px; padding: 2px 10px; border-radius: 999px; font-weight: 600; font-size: 0.78rem; }
.pill-run { background: #DCFCE7; color: #166534; }
.pill-stop { background: #FEE2E2; color: #991B1B; }
.pill-neutral { background: #F1F5F9; color: #334155; border: 1px solid #E2E8F0; }
.pill-p1 { background: #FEE2E2; color: #991B1B; }
.pill-p2 { background: #FFEDD5; color: #9A3412; }
.pill-p3 { background: #FEF3C7; color: #92400E; }
.pill-p4 { background: #E0F2FE; color: #075985; }
.page-head { display: flex; justify-content: space-between; align-items: flex-end; margin-bottom: 0.9rem; }
.page-title { font-size: 1.45rem; font-weight: 700; color: #0F172A; margin: 0; line-height: 1.2; }
.page-sub { font-size: 0.86rem; color: #64748B; margin: 4px 0 0 0; }
.page-count { font-size: 0.82rem; color: #64748B; font-weight: 500; }
.inc-banner {
    display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px;
    background: #F8FAFC; border: 1px solid #E2E8F0; border-radius: 8px; padding: 8px 12px; margin-bottom: 0.65rem;
}
.inc-title { font-size: 0.92rem; color: #0F172A; font-weight: 600; } .inc-meta { font-size: 0.78rem; color: #64748B; margin-top: 2px; }
.kv-table { width: 100%; border-collapse: collapse; margin-top: 0.35rem; font-size: 0.86rem; }
.kv-table td { border: 1px solid #E2E8F0; padding: 10px 14px; vertical-align: top; }
.kv-key { width: 28%; background: #F8FAFC; font-weight: 600; color: #334155; }
.kv-val { background: #FFFFFF; color: #1E293B; line-height: 1.45; }
.stButton > button { border-radius: 8px; font-weight: 500; border: 1px solid #CBD5E1; }
.stButton > button[kind="primary"] { background-color: #1E293B; border-color: #1E293B; color: #FFFFFF; }
.stButton > button[kind="primary"]:hover { background-color: #0F172A; border-color: #0F172A; }
div[data-testid="stVerticalBlockBorderWrapper"] {
    background-color: #FFFFFF; border: 1px solid #E2E8F0; border-radius: 12px;
}
</style>
"""
st.markdown(CSS, unsafe_allow_html=True)

SHIELD_SVG = '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#1E293B" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>'

def get_logo_html(size: int = 112) -> str:
    logo_path = os.path.join(os.path.dirname(__file__), "assets", "image.png")
    if os.path.exists(logo_path):
        b64 = base64.b64encode(open(logo_path, "rb").read()).decode("ascii")
        return f'<img src="data:image/png;base64,{b64}" style="width:{size}px;height:{size}px;object-fit:contain;border-radius:14px;background:#0F172A;padding:6px;border:1px solid #1E293B;" alt="S.A.R.A.T.H.I. Logo"/>'
    return SHIELD_SVG


def agent_get(path: str):
    headers = {"Authorization": f"Bearer {AGENTD_TOKEN}"}
    resp = requests.get(f"{AGENTD_URL}{path}", headers=headers, timeout=10)
    resp.raise_for_status()
    return resp.json()

def agent_post(path: str, user: dict, payload: dict | None = None):
    if DEMO_MODE:
        ds = demo_state()
        body = dict(payload or {})
        act = path.rsplit("/", 1)[-1]
        if act == "start_sensor":
            ds["sensor_running"] = True
            res = "started (cloud demo)"
        elif act == "stop_sensor":
            ds["sensor_running"] = False
            res = "stopped (cloud demo)"
        elif act == "ensure_network":
            ds["enp0s3"] = "enp0s3 UP 10.0.0.20/24"
            res = "enp0s3 UP 10.0.0.20/24 (cloud demo)"
        elif act == "approve_incident":
            inc_id = body.get("incident_id", "")
            match = next((r for r in ds["incidents"] if r.get("incident_id") == inc_id), None)
            count = 0
            if match:
                for r in ds["incidents"]:
                    if r.get("status") == "PENDING_APPROVAL" and r.get("recommended_action") == match.get("recommended_action") and r.get("target") == match.get("target"):
                        r["status"] = "APPROVED_EXECUTED"
                        count += 1
                rule_line = f"[ {len(ds['ufw_status'])}] Anywhere DENY IN {match.get('target')}"
                if rule_line not in ds["ufw_status"]:
                    ds["ufw_status"].append(rule_line)
            res = f"BLOCKED {match.get('target')} (resolved {count} matching incident(s) in demo)"
        elif act == "dismiss_incident":
            inc_id = body.get("incident_id", "")
            for r in ds["incidents"]:
                if r.get("incident_id") == inc_id:
                    r["status"] = "DISMISSED"
            res = "DISMISSED"
        elif act == "block_ip":
            t = body.get("target", "")
            ds["ufw_status"].append(f"[ {len(ds['ufw_status'])}] Anywhere DENY IN {t}")
            res = f"BLOCKED {t}"
        elif act == "unblock_ip":
            t = body.get("target", "")
            ds["ufw_status"] = [ln for ln in ds["ufw_status"] if t not in ln]
            res = f"UNBLOCKED {t}"
        else:
            res = "OK"
        log_event(user["username"], user["role"], act, str(body.get("target") or body.get("incident_id") or "host"), res)
        return {"ok": True, "result": res}
    headers = {"Authorization": f"Bearer {AGENTD_TOKEN}"}
    body = dict(payload or {})
    body["actor"] = user["username"]
    resp = requests.post(f"{AGENTD_URL}{path}", headers=headers, json=body, timeout=15)
    data = resp.json()
    if not resp.ok:
        raise RuntimeError(data.get("error", f"HTTP {resp.status_code}"))
    log_event(
        user["username"],
        user["role"],
        path.rsplit("/", 1)[-1],
        str(body.get("target") or body.get("incident_id") or "host"),
        str(data.get("result", "")),
    )
    return data

def render_auth_gate():
    _, center, _ = st.columns([1.2, 1.4, 1.2])
    with center:
        st.markdown(f'<div class="logo-wrap">{get_logo_html(112)}</div>', unsafe_allow_html=True)
        st.markdown(f'<div class="sarathi-hero-title">{APP_NAME}</div>', unsafe_allow_html=True)
        st.markdown('<div class="sarathi-hero-sub">Security Automation, Response, Analytics &amp; Threat Intelligence</div>', unsafe_allow_html=True)
        with st.container(border=True):
            if not has_admin():
                st.subheader("Create Single Admin")
                st.caption("No administrator exists in SQLite. Provision the sole admin account to unlock the console.")
                with st.form("bootstrap_form", border=False):
                    u = st.text_input("Admin username", help="Minimum 3 characters.")
                    tok = st.text_input("Bootstrap Setup Token", type="password", help="Required secret token from .env or Streamlit Secrets.")
                    p1 = st.text_input("Password", type="password", help="Minimum 10 characters (salted Argon2 hash).")
                    p2 = st.text_input("Confirm password", type="password")
                    submitted = st.form_submit_button("Create Single Admin", type="primary", use_container_width=True)
                if submitted:
                    if p1 != p2:
                        st.error("Passwords do not match.")
                    else:
                        try:
                            bootstrap_admin(u, p1, tok)
                            st.success("Admin created. Sign in below.")
                            st.rerun()
                        except Exception as exc:
                            st.error(str(exc))
                st.divider()
                st.caption("SQLite partial unique index enforces a single admin account in dashboard/dashboard.db.")
            else:
                st.subheader("Sign In")
                st.caption("Authenticate with your local dashboard account to access triage and sensor controls.")
                with st.form("login_form", border=False):
                    u = st.text_input("Username")
                    p = st.text_input("Password", type="password")
                    ok = st.form_submit_button("Sign In", type="primary", use_container_width=True)
                if ok:
                    user = authenticate(u, p)
                    if user:
                        st.session_state["user"] = user
                        st.rerun()
                    else:
                        st.error("Invalid username or password.")
                st.divider()
                st.caption("Verified against salted Argon2 hashes in dashboard/dashboard.db. All login_success and login_failed events are recorded.")
    st.stop()

def priority_pill(prio: str) -> str:
    p = (prio or "P3").upper()
    cls = {"P1": "pill-p1", "P2": "pill-p2", "P3": "pill-p3"}.get(p, "pill-p4")
    return f'<span class="pill {cls}">{p}</span>'

def kv_table_html(rows: list[tuple[str, str]]) -> str:
    cells = "".join(f'<tr><td class="kv-key">{k}</td><td class="kv-val">{v}</td></tr>' for k, v in rows)
    return f'<table class="kv-table">{cells}</table>'

def render_incident_card(inc: dict, repeats: list, mitre_cache: dict, user: dict, scope: str):
    can_operate = user["role"] in {"admin", "analyst"}
    inc_id = str(inc.get("incident_id", ""))
    target = str(inc.get("target", ""))
    rule_id = str(inc.get("rule_id", "UNKNOWN"))
    mitre_id = str(inc.get("mitre_id", ""))
    mitre_entry = mitre_cache.get(mitre_id, {})
    prior_repeats = sum(1 for r in repeats if r.get("target") == target)
    action = str(inc.get("recommended_action", "ESCALATE_HUMAN"))
    cmd_preview = (
        f"ufw deny from {target}"
        if action == "BLOCK_IP"
        else f"usermod -L {target}"
        if action == "LOCK_USER"
        else "Manual analyst review (no automated OS change)"
    )
    status = str(inc.get("status", ""))

    summary_txt = str(inc.get("what_happened") or "").strip()
    if not summary_txt:
        summary_txt = f"Suspicious {rule_id} activity detected against {target}"
    with st.container(border=True):
        st.markdown(
            f'<div class="inc-banner">'
            f'<div style="display:flex;align-items:flex-start;gap:10px;">'
            f'{priority_pill(inc.get("priority", "P3"))}'
            f'<div><div class="inc-title">{summary_txt}</div>'
            f'<div class="inc-meta">Target: <code>{target}</code> &middot; Action: <code>{cmd_preview}</code> &middot; {mitre_id} &middot; ID {inc_id}</div></div>'
            f'</div>'
            f'<span class="pill pill-neutral">{status}</span>'
            f'</div>',
            unsafe_allow_html=True,
        )

        tab_what, tab_why, tab_do = st.tabs(["What Happened", "Why It Happened", "What Should Be Done"])

        with tab_what:
            st.markdown(
                kv_table_html([
                    ("Event & Summary", f"<code>{inc.get('timestamp')}</code> &middot; <code>{rule_id}</code> on sensor host <code>10.0.0.20</code>. {inc.get('what_happened', 'Suspicious activity crossed threshold.')}"),
                    ("Target vs. Threat-Intel Alias", f"Real target: <code>{target}</code> &middot; VirusTotal IOC alias: <code>185.220.101.4</code> (used solely for public threat-intel lookups on private lab IPs)."),
                    ("Status & Suppressed Repeats", f"<code>{status}</code> &middot; <code>{prior_repeats}</code> subsequent repeat hits recorded for <code>{target}</code> in <code>repeat_attacks.jsonl</code>."),
                    ("Sanitized Evidence", "Sensitive credentials, usernames, and tokens are stripped before queuing so analysts review clean telemetry safely."),
                ]),
                unsafe_allow_html=True,
            )

        with tab_why:
            rule_note = RULE_LOGIC_NOTES.get(rule_id, "Triggered by a deterministic Layer-1 threshold rule prior to AI triage.")
            stix_url = inc.get("mitre_url") or mitre_entry.get("url") or "https://mitre.org"
            mitre_label = f"{mitre_id} - {inc.get('mitre_name') or mitre_entry.get('name', 'Verified Technique')} ({inc.get('mitre_tactics') or mitre_entry.get('tactics', 'Unknown')})"
            st.markdown(
                kv_table_html([
                    ("Layer-1 Rule Threshold", f"{rule_note} Deterministic Layer-1 pinning locks both rule ID and target."),
                    ("Priority & AI Rationale", f"Assigned <code>{inc.get('priority', 'P3')}</code>: {inc.get('reason', 'Matched verified attack criteria.')}"),
                    ("STIX MITRE ATT&CK", f'<a href="{stix_url}" target="_blank">{mitre_label}</a>'),
                    ("Guardrail Check", f"Validated <code>{target}</code> against <code>SAFE_IPS</code> and <code>SAFE_USERS</code> allowlists prior to queuing."),
                ]),
                unsafe_allow_html=True,
            )

        with tab_do:
            hardening = HARDENING_NOTES.get(mitre_id, "Apply least-privilege network and account controls after containment.")
            st.markdown(
                kv_table_html([
                    ("Containment Command", f"Executing approval runs <code>{cmd_preview}</code> via <code>soc-agentd</code> without pausing <code>soc_monitor.py</code>."),
                    ("Collateral-Access Impact", "Management SSH and dashboard control stay bound to <code>192.168.56.1 &harr; 192.168.56.101</code>, keeping operator access isolated."),
                    ("Post-Action Verification", f"Verify the rule under Sensor &rarr; Live Firewall and confirm retries from <code>{target}</code> route into Repeat Suppressions."),
                    ("Rollback & Hardening", f"Use Unblock / Unlock in Sensor controls to revert. Long-term fix: {hardening}"),
                ]),
                unsafe_allow_html=True,
            )

            if can_operate and status == "PENDING_APPROVAL":
                st.write("")
                _, b_app, b_dis, b_ioc = st.columns([2.2, 1.1, 0.8, 1.5])
                if b_app.button("Approve & Execute", key=f"{scope}_app_{inc_id}", type="primary", use_container_width=True):
                    res = agent_post("/action/approve_incident", user, {"incident_id": inc_id})
                    st.success(res.get("result"))
                    st.rerun()
                if b_dis.button("Dismiss", key=f"{scope}_dis_{inc_id}", use_container_width=True):
                    agent_post("/action/dismiss_incident", user, {"incident_id": inc_id})
                    st.info("Dismissed.")
                    st.rerun()
                if b_ioc.button("Block IOC (185.220.101.4)", key=f"{scope}_ioc_{inc_id}", use_container_width=True):
                    res = agent_post("/action/block_ip", user, {"target": "185.220.101.4"})
                    st.success(res.get("result"))
                    st.rerun()

if "user" not in st.session_state:
    render_auth_gate()

user = st.session_state["user"]
can_operate = user["role"] in {"admin", "analyst"}

def demo_state() -> dict:
    if "demo_state" not in st.session_state:
        st.session_state["demo_state"] = {
            "demo_mode": True,
            "sensor_running": True,
            "sensor_pid": 4120,
            "enp0s3": "enp0s3 UP 10.0.0.20/24",
            "ufw_status": [
                "Status: active",
                "[ 1] 22 ALLOW IN 192.168.56.1",
                "[ 2] 9090 ALLOW IN 192.168.56.1",
            ],
            "incidents": [
                {
                    "incident_id": "demo71a2",
                    "timestamp": "2026-12-16T09:45:12+00:00",
                    "priority": "P2",
                    "rule_id": "WEB-002",
                    "what_happened": "Multiple SQL injection probes detected against the internal web server",
                    "reason": "Double-decoded UNION SELECT and OR 1=1 payloads crossed threshold within 900s; threat-intel lookup flagged public test alias.",
                    "mitre_id": "T1190",
                    "mitre_name": "Exploit Public-Facing Application",
                    "mitre_tactics": "Initial Access",
                    "mitre_url": "https://mitre.org",
                    "recommended_action": "BLOCK_IP",
                    "target": "10.0.0.10",
                    "status": "PENDING_APPROVAL",
                },
                {
                    "incident_id": "demo88c4",
                    "timestamp": "2026-12-16T09:42:05+00:00",
                    "priority": "P2",
                    "rule_id": "LIN-001",
                    "what_happened": "Multiple SSH login failures indicating a credential brute-force attempt",
                    "reason": "Repeated OpenSSH authentication failures exceeded threshold in rolling window.",
                    "mitre_id": "T1110.001",
                    "mitre_name": "Password Guessing",
                    "mitre_tactics": "Credential Access",
                    "mitre_url": "https://mitre.org",
                    "recommended_action": "BLOCK_IP",
                    "target": "10.0.0.10",
                    "status": "PENDING_APPROVAL",
                },
            ],
            "repeats": [
                {
                    "timestamp": "2026-12-16T09:46:01+00:00",
                    "target": "10.0.0.10",
                    "rule_id": "NET-001",
                    "status": "ALREADY_BLOCKED_SUPPRESSED",
                    "detail": "Network Port & Service Discovery",
                }
            ],
            "audit": [],
            "stdout_tail": [
                "[+] Layer 1 Sensor started (Cloud Demo Mode ? private lab host 192.168.56.101 offline).",
                "[*] Layer 1 Sensor active on any (15s capture window)...",
                "[L1 VERIFIED] WEB-002 (SQL Injection / Web Exploit Probing | T1190) -> Queued.",
            ],
            "mitre_cache": {},
        }
    return st.session_state["demo_state"]

DEMO_MODE = False
try:
    state = agent_get("/state")
except Exception:
    DEMO_MODE = True
    state = demo_state()

pending_count = sum(1 for r in state["incidents"] if r.get("status") == "PENDING_APPROVAL")
is_running = bool(state["sensor_running"])
enp0s3_ok = "10.0.0.20/24" in state["enp0s3"]
ist_now = datetime.now(timezone(timedelta(hours=5, minutes=30))).strftime("%I:%M:%S %p IST")

with st.sidebar:
    st.markdown(f'<div class="brand-header">{get_logo_html(30)}<span>{APP_NAME}</span></div>', unsafe_allow_html=True)
    nav_items = ["Queue", "Incidents", "Repeats", "Sensor", "Audit"]
    if user["role"] == "admin":
        nav_items.append("Accounts")
    page = st.radio(
        "Navigation",
        nav_items,
        format_func=lambda x: f"Queue  ({pending_count})" if x == "Queue" and pending_count else x,
        label_visibility="collapsed",
    )
    st.divider()
    pill_cls = "pill-run" if is_running else "pill-stop"
    pill_txt = "Running" if is_running else "Stopped"
    st.markdown(f'Packet Capture &nbsp;<span class="pill {pill_cls}">&bull; {pill_txt}</span>', unsafe_allow_html=True)
    st.write("")
    if can_operate:
        if is_running:
            if st.button("Stop Sensor", use_container_width=True):
                agent_post("/action/stop_sensor", user)
                st.rerun()
        else:
            if st.button("Start Sensor", type="primary", use_container_width=True):
                agent_post("/action/start_sensor", user)
                st.rerun()
    c_ref, c_out = st.columns(2)
    if c_ref.button("Refresh", use_container_width=True):
        st.rerun()
    if c_out.button("Log Out", use_container_width=True):
        log_event(user["username"], user["role"], "logout", user["username"], "Session cleared")
        del st.session_state["user"]
        st.rerun()
    st.caption(f"Signed in as {user['username']} ({user['role']})")

status_badge = '<span class="pill pill-run">&bull; Running</span>' if is_running else '<span class="pill pill-stop">&bull; Stopped</span>'
iface_txt = "10.0.0.20" if enp0s3_ok else "missing IP"
st.markdown(
    f'<div class="top-strip">'
    f'<div>Sensor: {status_badge} &nbsp;&nbsp;&middot;&nbsp;&nbsp; <code>enp0s3: {iface_txt}</code> &nbsp;&nbsp;&middot;&nbsp;&nbsp; Pending: <strong>{pending_count}</strong></div>'
    f'<div>{"Cloud Demo Mode (Lab Host Offline) &middot; " if DEMO_MODE else ""}Updated {ist_now}</div>'
    f'</div>',
    unsafe_allow_html=True,
)

if page == "Queue":
    pending = [r for r in reversed(state["incidents"]) if r.get("status") == "PENDING_APPROVAL"]
    st.markdown(
        f'<div class="page-head"><div><h1 class="page-title">Pending Queue</h1><p class="page-sub">Newest-first incidents with status PENDING_APPROVAL awaiting containment decision.</p></div><div class="page-count">{len(pending)} pending approval</div></div>',
        unsafe_allow_html=True,
    )
    if not pending:
        st.info("No incidents waiting for human approval.")
    for inc in pending:
        render_incident_card(inc, state["repeats"], state["mitre_cache"], user, "queue")

elif page == "Incidents":
    history = list(reversed(state["incidents"]))
    st.markdown(
        f'<div class="page-head"><div><h1 class="page-title">All Incidents</h1><p class="page-sub">Complete incident history across all triage and containment states.</p></div><div class="page-count">{len(history)} total incidents</div></div>',
        unsafe_allow_html=True,
    )
    if not history:
        st.info("No recorded incidents yet.")
    for inc in history:
        render_incident_card(inc, state["repeats"], state["mitre_cache"], user, "all")

elif page == "Repeats":
    repeats = list(reversed(state["repeats"]))
    st.markdown(
        f'<div class="page-head"><div><h1 class="page-title">Repeat Suppressions</h1><p class="page-sub">Repeated hits from already-blocked targets in data/repeat_attacks.jsonl that bypassed AI triage and Gmail alerts.</p></div><div class="page-count">{len(repeats)} suppressed events</div></div>',
        unsafe_allow_html=True,
    )
    with st.container(border=True):
        if not repeats:
            st.info("No repeat attacks suppressed yet.")
        else:
            st.dataframe(repeats, use_container_width=True, hide_index=True)

elif page == "Sensor":
    h_left, h_right = st.columns([2.2, 2.0])
    with h_left:
        st.markdown(
            '<div class="page-head"><div><h1 class="page-title">Sensor Heartbeat &amp; Firewall</h1><p class="page-sub">Manage packet capture, interface preparation, active ufw rules, and sensor stdout logs.</p></div></div>',
            unsafe_allow_html=True,
        )
    with h_right:
        if can_operate:
            b1, b2, b3, b4 = st.columns(4)
            if b1.button("Start", type="primary", use_container_width=True):
                agent_post("/action/start_sensor", user)
                st.rerun()
            if b2.button("Stop", use_container_width=True):
                agent_post("/action/stop_sensor", user)
                st.rerun()
            if b3.button("Prepare Net", use_container_width=True):
                res = agent_post("/action/ensure_network", user)
                st.success(res.get("result"))
                st.rerun()
            if b4.button("Unblock", use_container_width=True):
                res = agent_post("/action/unblock_ip", user, {"target": "10.0.0.10"})
                st.info(res.get("result"))
                st.rerun()

    with st.container(border=True):
        st.markdown("**Live Firewall (ufw status numbered)**")
        st.code("\n".join(state["ufw_status"]) or "No rules returned", language="text")

    with st.container(border=True):
        c_l, c_r = st.columns([3, 1.3])
        c_l.markdown("**Sensor Stdout (data/sensor.log — last 50 lines)**")
        if c_r.button("Prepare Full sensor.log Download", use_container_width=True):
            full_log = agent_get("/sensor_log").get("sensor_log", "")
            st.download_button("Download Full sensor.log", data=full_log, file_name="sensor.log", mime="text/plain", use_container_width=True)
        st.code("\n".join(state["stdout_tail"]) or "Sensor log is empty.", language="text")

elif page == "Audit":
    logs = list_audit_logs(200)
    st.markdown(
        f'<div class="page-head"><div><h1 class="page-title">Audit Trail</h1><p class="page-sub">Latest 200 rows from SQLite audit_logs newest-first, tracking logins, logouts, accounts, sensor controls, and containment decisions.</p></div><div class="page-count">Showing latest {len(logs)} rows</div></div>',
        unsafe_allow_html=True,
    )
    with st.container(border=True):
        if not logs:
            st.info("No audit entries recorded yet.")
        else:
            st.dataframe(logs, use_container_width=True, hide_index=True)

elif page == "Accounts" and user["role"] == "admin":
    users = list_users()
    st.markdown(
        f'<div class="page-head"><div><h1 class="page-title">Admin Accounts</h1><p class="page-sub">Visible to the admin role only. Manage registered analyst and viewer accounts.</p></div><div class="page-count">{len(users)} registered accounts</div></div>',
        unsafe_allow_html=True,
    )
    with st.container(border=True):
        st.dataframe(users, use_container_width=True, hide_index=True)

    c_add, c_del = st.columns(2)
    with c_add:
        with st.container(border=True):
            st.subheader("Add Account")
            st.caption("Restricted to analyst or viewer roles with 10+ character passwords.")
            with st.form("add_member_form", border=False):
                nu = st.text_input("Username")
                nr = st.selectbox("Role", ["analyst", "viewer"])
                np = st.text_input("Password", type="password", help="Minimum 10 characters.")
                if st.form_submit_button("Create Account", type="primary"):
                    try:
                        create_member(user, nu, np, nr)
                        st.success(f"Created {nr} account '{nu}'.")
                        st.rerun()
                    except Exception as exc:
                        st.error(str(exc))
    with c_del:
        with st.container(border=True):
            st.subheader("Delete Account")
            st.caption("Only non-admin accounts are eligible for deletion; the sole admin account cannot be removed.")
            removable = [f"{u['username']} ({u['role']})" for u in users if u["role"] != "admin"]
            if removable:
                with st.form("del_member_form", border=False):
                    choice = st.selectbox("Select non-admin account", removable)
                    if st.form_submit_button("Delete Selected Account"):
                        target_u = choice.split(" (", 1)[0]
                        try:
                            delete_member(user, target_u)
                            st.warning(f"Deleted '{target_u}'.")
                            st.rerun()
                        except Exception as exc:
                            st.error(str(exc))
            else:
                st.info("No analyst or viewer accounts to remove.")
