"""S.A.R.A.T.H.I. local Streamlit analyst console with SOC Workbook, SLA tracking, and RBAC."""

import base64
import html
import os
from datetime import datetime, timedelta, timezone

import requests
import streamlit as st
from dotenv import load_dotenv
load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))
from db import (
    assign_incident, authenticate, bootstrap_admin, build_sla_summary,
    close_ticket_workflow, create_member, delete_member, get_all_workflows,
    get_ledger_entry, has_admin, init_db, list_analysts, list_audit_logs,
    list_users, log_event, mark_first_response, record_ledger_entry,
    remove_ledger_target, parse_iso,
)

from report_gen import generate_ciso_pdf

load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))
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
@import url('https://fonts.googleapis.com/css2?family=Cinzel:wght@700;800&family=Inter:wght@400;500;600;700&family=Rajdhani:wght@600;700&display=swap');
html, body, [class*="css"] { font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif; color: #0F172A; }
.stApp { background-color: #F8FAFC; }
header[data-testid="stHeader"] { background: transparent; }
section[data-testid="stSidebar"] { background-color: #FFFFFF; border-right: 1px solid #E2E8F0; }
section[data-testid="stSidebar"] > div { padding-top: 1.25rem; }
.brand-header { display: flex; align-items: center; gap: 10px; font-size: 1.05rem; font-weight: 700; color: #0F172A; margin-bottom: 1rem; }
.sarathi-hero-title { font-family: 'Cinzel', serif; font-size: 1.95rem; font-weight: 800; letter-spacing: 0.14em; color: #0F172A; text-align: center; margin: 0.35rem 0 0.25rem 0; }
.sarathi-hero-sub { font-family: 'Rajdhani', sans-serif; font-size: 1.15rem; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase; color: #0284C7; text-align: center; line-height: 1.35; margin: 0 0 1.25rem 0; }
.logo-wrap { display: flex; justify-content: center; margin-bottom: 0.25rem; }
.top-strip { background: #FFFFFF; border: 1px solid #E2E8F0; border-radius: 10px; padding: 10px 16px; margin-bottom: 1.25rem; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; font-size: 0.85rem; color: #334155; }
.pill { display: inline-flex; align-items: center; gap: 6px; padding: 2px 10px; border-radius: 999px; font-weight: 600; font-size: 0.78rem; }
.pill-run { background: #DCFCE7; color: #166534; }
.pill-stop { background: #FEE2E2; color: #991B1B; }
.pill-neutral { background: #F1F5F9; color: #334155; border: 1px solid #E2E8F0; }
.pill-assign { background: #E0F2FE; color: #075985; border: 1px solid #BAE6FD; }
.pill-p1 { background: #FEE2E2; color: #991B1B; }
.pill-p2 { background: #FFEDD5; color: #9A3412; }
.pill-p3 { background: #FEF3C7; color: #92400E; }
.pill-p4 { background: #E0F2FE; color: #075985; }
.page-head { display: flex; justify-content: space-between; align-items: flex-end; margin-bottom: 0.9rem; }
.page-title { font-size: 1.45rem; font-weight: 700; color: #0F172A; margin: 0; line-height: 1.2; }
.page-sub { font-size: 0.86rem; color: #64748B; margin: 4px 0 0 0; }
.page-count { font-size: 0.82rem; color: #64748B; font-weight: 500; }
.inc-banner { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; background: #F8FAFC; border: 1px solid #E2E8F0; border-radius: 8px; padding: 10px 14px; margin-bottom: 0.65rem; }
.inc-title { font-size: 0.94rem; color: #0F172A; font-weight: 600; }
.inc-meta { font-size: 0.78rem; color: #64748B; margin-top: 3px; }
.kv-table { width: 100%; border-collapse: collapse; margin-top: 0.35rem; font-size: 0.86rem; }
.kv-table td { border: 1px solid #E2E8F0; padding: 10px 14px; vertical-align: top; }
.kv-key { width: 28%; background: #F8FAFC; font-weight: 600; color: #334155; }
.kv-val { background: #FFFFFF; color: #1E293B; line-height: 1.45; }
.stButton > button { border-radius: 8px; font-weight: 500; border: 1px solid #CBD5E1; }
.stButton > button[kind="primary"] { background-color: #1E293B; border-color: #1E293B; color: #FFFFFF; }
.stButton > button[kind="primary"]:hover { background-color: #0F172A; border-color: #0F172A; }
div[data-testid="stVerticalBlockBorderWrapper"] { background-color: #FFFFFF; border: 1px solid #E2E8F0; border-radius: 12px; }
</style>
"""
st.markdown(CSS, unsafe_allow_html=True)

SHIELD_SVG = '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#1E293B" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>'


def get_logo_html(size: int = 112) -> str:
    logo_path = os.path.join(os.path.dirname(__file__), "assets", "image.png")
    if os.path.exists(logo_path):
        with open(logo_path, "rb") as logo_file:
            b64 = base64.b64encode(logo_file.read()).decode("ascii")
        return f'<img src="data:image/png;base64,{b64}" style="width:{size}px;height:{size}px;object-fit:contain;border-radius:14px;background:#0F172A;padding:6px;border:1px solid #1E293B;" alt="S.A.R.A.T.H.I. Logo"/>'
    return SHIELD_SVG


def agent_get(path: str):
    headers = {"Authorization": f"Bearer {AGENTD_TOKEN}"}
    resp = requests.get(f"{AGENTD_URL}{path}", headers=headers, timeout=10)
    resp.raise_for_status()
    return resp.json()


def agent_post(path: str, user: dict, payload: dict | None = None):
    headers = {"Authorization": f"Bearer {AGENTD_TOKEN}"}
    body = dict(payload or {})
    body["actor"] = user["username"]
    resp = requests.post(f"{AGENTD_URL}{path}", headers=headers, json=body, timeout=15)
    data = resp.json()
    if not resp.ok:
        raise RuntimeError(data.get("error", f"HTTP {resp.status_code}"))
    log_event(
        user["username"], user["role"], path.rsplit("/", 1)[-1],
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
                st.caption("No administrator exists in SQLite. Provision the sole admin account using your .env Bootstrap Setup Token.")
                with st.form("bootstrap_form", border=False):
                    u = st.text_input("Admin username", help="Minimum 3 characters.")
                    tok = st.text_input("Bootstrap Setup Token", type="password", help="Required secret token from dashboard/.env.")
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
                st.caption("Authenticate with your local dashboard account to access SOC Workbook triage and sensor controls.")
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
    return f'<span class="pill {cls}">{html.escape(p)}</span>'


def kv_table_html(rows: list[tuple[str, str]]) -> str:
    cells = "".join(f'<tr><td class="kv-key">{html.escape(str(k))}</td><td class="kv-val">{v}</td></tr>' for k, v in rows)
    return f'<table class="kv-table">{cells}</table>'


def execute_workbook_approval(inc: dict, user: dict):
    inc_id = str(inc.get("incident_id", ""))
    action = str(inc.get("recommended_action", ""))
    target = str(inc.get("target", ""))
    prior = get_ledger_entry(action, target)
    if prior:
        note = f"Action already taken: {action} on {target} was executed by {prior['executed_by']} at {prior['executed_at']} (ticket {prior['source_incident_id']})."
        agent_post("/action/dismiss_incident", user, {"incident_id": inc_id})
        close_ticket_workflow(inc_id, user, "Duplicate_Action_Verified", note)
        st.session_state["flash_warning"] = f"Already executed: {action} on {target} was already completed by '{prior['executed_by']}' at {prior['executed_at']}. Ticket verified and moved to Incident History."
        return
    res = agent_post("/action/approve_incident", user, {"incident_id": inc_id})
    cmd_res = str(res.get("result", f"Executed {action} on {target}"))
    record_ledger_entry(action, target, user["username"], inc_id, cmd_res)
    close_ticket_workflow(inc_id, user, f"{action}_Executed", cmd_res)
    st.session_state["flash_success"] = f"Containment executed by {user['username']}: {cmd_res}. Ticket moved to Incident History."


def render_incident_card(
    inc: dict,
    repeats: list,
    mitre_cache: dict,
    user: dict,
    scope: str,
    wf: dict | None,
    analysts: list[str],
):
    can_operate = user["role"] in {"admin", "analyst"}
    is_admin = user["role"] == "admin"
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
    ledger = get_ledger_entry(action, target)
    sla = build_sla_summary(inc, wf, ledger)
    assigned_to = sla["assigned_to"]

    if user["role"] == "analyst" and status == "PENDING_APPROVAL" and assigned_to == user["username"]:
        mark_first_response(inc_id)
        wf = get_all_workflows().get(inc_id)
        sla = build_sla_summary(inc, wf, ledger)

    summary_txt = str(inc.get("title") or inc.get("summary") or inc.get("mitre_name") or f"{rule_id} alert on {target}")
    assign_badge = (
        f"Assigned: {assigned_to}" if assigned_to != "Unassigned" else "Unassigned"
    )

    with st.container(border=True):
        st.markdown(
            f'<div class="inc-banner"><div>'
            f'{priority_pill(inc.get("priority", "P3"))} '
            f'<span class="inc-title">{html.escape(summary_txt)}</span>'
            f'<div class="inc-meta">{html.escape(sla["ticket_id"])} · Target: {html.escape(target)} · {html.escape(mitre_id)}</div>'
            f'</div><div><span class="pill pill-assign">{html.escape(assign_badge)}</span> '
            f'<span class="pill pill-neutral">SLA: {html.escape(sla["sla_state"])}</span> '
            f'<span class="pill pill-neutral">{html.escape(sla["display_status"])}</span></div></div>',
            unsafe_allow_html=True,
        )

        if is_admin and status == "PENDING_APPROVAL":
            a_col1, a_col2, _ = st.columns([1.8, 1.0, 2.8])
            if not analysts:
                a_col1.caption("Add an analyst account in Admin Accounts to assign tasks.")
            else:
                default_idx = analysts.index(assigned_to) if assigned_to in analysts else 0
                chosen = a_col1.selectbox(
                    "Assign task to analyst", analysts, index=default_idx,
                    key=f"{scope}_sel_{inc_id}", label_visibility="collapsed",
                )
                if a_col2.button("Assign Analyst", key=f"{scope}_asg_{inc_id}", use_container_width=True):
                    assign_incident(user, inc_id, chosen)
                    st.session_state["flash_success"] = f"Assigned {sla['ticket_id']} to analyst '{chosen}'."
                    st.rerun()

        tab_sum, tab_act, tab_sla = st.tabs(["Summary", "Action", "SLA"])
        with tab_sum:
            st.markdown(kv_table_html([
                ("What happened", html.escape(f"{summary_txt} · target {target} · {prior_repeats} repeat hits")),
                ("Why flagged", html.escape(str(inc.get("reason") or "Matched a detection rule threshold."))),
            ]), unsafe_allow_html=True)
            with st.expander("Technical details"):
                url = str(inc.get("mitre_url") or mitre_entry.get("url") or "https://attack.mitre.org/")
                st.markdown(f"**Rule {rule_id}:** {RULE_LOGIC_NOTES.get(rule_id, 'Layer-1 threshold rule.')}")
                st.markdown(f"**MITRE:** [{mitre_id} {inc.get('mitre_name') or mitre_entry.get('name', '')}]({url}) · **Detected:** {sla['created_ist']}")

        with tab_act:
            st.markdown(kv_table_html([
                ("Recommended", html.escape(cmd_preview)),
                ("Long-term fix", html.escape(HARDENING_NOTES.get(mitre_id, "Apply least-privilege network and account controls."))),
            ]), unsafe_allow_html=True)
            if ledger and status == "PENDING_APPROVAL":
                st.info(f"Already executed by {ledger['executed_by']}. Approving only closes this ticket.")
            if status == "PENDING_APPROVAL" and can_operate and (is_admin or assigned_to == user["username"]):
                b_app, b_ioc = st.columns(2)
                if b_app.button("Approve & Execute", key=f"{scope}_app_{inc_id}", type="primary", use_container_width=True):
                    execute_workbook_approval(inc, user)
                    st.rerun()
                if b_ioc.button("Block IOC (185.220.101.4)", key=f"{scope}_ioc_{inc_id}", use_container_width=True):
                    res = agent_post("/action/block_ip", user, {"target": "185.220.101.4"})
                    st.session_state["flash_success"] = str(res.get("result"))
                    st.rerun()
                with st.form(f"{scope}_noblock_{inc_id}"):
                    st.markdown("**Close without blocking**")
                    why = st.selectbox("Reason", ["False positive", "Authorised activity or test", "Business-critical source", "Monitoring only", "Other"])
                    comment = st.text_area("Why are you not blocking? (required)")
                    if st.form_submit_button("Close ticket"):
                        if len(comment.strip()) < 8:
                            st.error("Please write at least 8 characters.")
                        else:
                            agent_post("/action/dismiss_incident", user, {"incident_id": inc_id})
                            close_ticket_workflow(inc_id, user, "Closed_Without_Block", f"{why}: {comment.strip()}")
                            st.session_state["flash_info"] = f"Closed {sla['ticket_id']} without blocking."
                            st.rerun()

        with tab_sla:
            rows = [
                ("SLA", f"<strong>{sla['sla_state']}</strong> ({html.escape(sla['policy_label'])})"),
                ("First response", ("On time" if sla["response_met"] else "Late") if (wf or {}).get("first_responded_at") else f"Due {sla['resp_due_ist']}"),
                ("Resolution", f"Closed {sla['resolved_ist']}" if (wf or {}).get("resolved_at") else f"Due {sla['res_due_ist']}"),
                ("Owner", html.escape(assigned_to)),
            ]
            if (wf or {}).get("resolved_at"):
                rows.append(("Analyst comment", html.escape(sla["notes"])))
            st.markdown(kv_table_html(rows), unsafe_allow_html=True)


if "user" not in st.session_state:
    render_auth_gate()

user = st.session_state["user"]
can_operate = user["role"] in {"admin", "analyst"}
try:
    state = agent_get("/state")
except Exception as exc:
    st.error(f"Cannot reach Ubuntu daemon at {AGENTD_URL}: {exc}. Confirm your Ubuntu VM is running and soc-agentd is active.")
    st.stop()

workflows = get_all_workflows()
analysts = list_analysts()
all_pending = [r for r in reversed(state["incidents"]) if r.get("status") == "PENDING_APPROVAL"]
if user["role"] == "analyst":
    visible_workbook = [
        r for r in all_pending if (workflows.get(r.get("incident_id", "")) or {}).get("assigned_to") == user["username"]
    ]
else:
    visible_workbook = all_pending

workbook_count = len(visible_workbook)
is_running = bool(state["sensor_running"])
enp0s3_ok = "10.0.0.20/24" in state["enp0s3"]
ist_now = datetime.now(timezone(timedelta(hours=5, minutes=30))).strftime("%I:%M:%S %p IST")

with st.sidebar:
    st.markdown(f'<div class="brand-header">{get_logo_html(30)}{APP_NAME}</div>', unsafe_allow_html=True)
    nav_items = ["SOC Workbook", "Incident History", "Repeat Suppressions", "Sensor", "Audit"]
    if user["role"] in {"admin", "viewer"}:
        nav_items.append("Reports")
    if user["role"] == "admin":
        nav_items.append("Accounts")
    page = st.radio(
        "Navigation", nav_items,
        format_func=lambda x: f"SOC Workbook ({workbook_count})" if x == "SOC Workbook" and workbook_count else x,
        label_visibility="collapsed",
    )
    st.divider()
    pill_cls = "pill-run" if is_running else "pill-stop"
    pill_txt = "Running" if is_running else "Stopped"
    st.markdown(f'<span class="pill {pill_cls}">Packet Capture · {pill_txt}</span>', unsafe_allow_html=True)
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

status_badge = '• Running' if is_running else '• Stopped'
iface_txt = "10.0.0.20" if enp0s3_ok else "missing IP"
st.markdown(
    f'<div class="top-strip"><span>Sensor: {status_badge} · enp0s3: {iface_txt} · Workbook Tasks: <strong>{workbook_count}</strong></span>'
    f'<span>Updated {ist_now}</span></div>', unsafe_allow_html=True,
)
for flash_key, fn in (("flash_success", st.success), ("flash_warning", st.warning), ("flash_info", st.info)):
    if flash_key in st.session_state:
        fn(st.session_state.pop(flash_key))


def page_header(title: str, subtitle: str, count: str = ""):
    st.markdown(
        f'<div class="page-head"><div><div class="page-title">{html.escape(title)}</div>'
        f'<p class="page-sub">{html.escape(subtitle)}</p></div>'
        f'<div class="page-count">{html.escape(count)}</div></div>', unsafe_allow_html=True,
    )


if page == "SOC Workbook":
    sub_txt = (
        f"Assigned triage tasks for analyst '{user['username']}'. Review and approve each assigned ticket to move it to Incident History."
        if user["role"] == "analyst"
        else "Assign incoming incidents to specific analysts or execute direct containment."
    )
    page_header("SOC Workbook", sub_txt, f"{workbook_count} active workbook task(s)")
    if not visible_workbook:
        st.info("No workbook tasks are currently assigned to your account." if user["role"] == "analyst" else "No open incidents waiting in SOC Workbook.")
    for inc in visible_workbook:
        wf = workflows.get(inc.get("incident_id", ""))
        render_incident_card(inc, state["repeats"], state["mitre_cache"], user, "workbook", wf, analysts)

elif page == "Incident History":
    closed_statuses = {"APPROVED_EXECUTED", "DISMISSED", "GUARDRAIL_BLOCKED"}
    history = [r for r in reversed(state["incidents"]) if r.get("status") in closed_statuses]
    if user["role"] == "analyst":
        history = [
            r for r in history
            if (workflows.get(r.get("incident_id", "")) or {}).get("assigned_to") == user["username"]
            or (workflows.get(r.get("incident_id", "")) or {}).get("resolved_by") == user["username"]
        ]
    page_header("Incident History", "Closed and resolved incidents with full SLA compliance records and resolution notes.", f"{len(history)} closed incident(s)")
    if not history:
        st.info("No closed incidents in Incident History yet.")
    for inc in history:
        wf = workflows.get(inc.get("incident_id", ""))
        render_incident_card(inc, state["repeats"], state["mitre_cache"], user, "history", wf, analysts)

elif page == "Repeat Suppressions":
    repeats = list(reversed(state["repeats"]))
    page_header("Repeat Suppressions", "Repeated hits from already-blocked targets in data/repeat_attacks.jsonl that bypassed AI triage and Gmail alerts.", f"{len(repeats)} suppressed events")
    with st.container(border=True):
        if not repeats:
            st.info("No repeat attacks suppressed yet.")
        else:
            st.dataframe(repeats, use_container_width=True, hide_index=True)

elif page == "Sensor":
    h_left, h_right = st.columns([2.2, 2.0])
    with h_left:
        page_header("Sensor Heartbeat & Firewall", "Manage packet capture, interface preparation, active ufw rules, and sensor stdout logs.")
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
                remove_ledger_target("10.0.0.10")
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

elif page == "Reports" and user["role"] in {"admin", "viewer"}:
    page_header("CISO Report", "One-page PDF for any date range.")
    today = datetime.now(timezone(timedelta(hours=5, minutes=30))).date()
    preset = st.radio("Period", ["Last 7 days", "Last 30 days", "Last 90 days", "Last 365 days", "Custom"], horizontal=True)
    if preset == "Custom":
        c1, c2 = st.columns(2)
        start = c1.date_input("From", today - timedelta(days=29))
        end = c2.date_input("To", today)
    else:
        start, end = today - timedelta(days=int(preset.split()[1]) - 1), today
        st.caption(f"{start} to {end}")
    if start > end:
        st.error("'From' must be on or before 'To'.")
    else:
        pdf = generate_ciso_pdf(state["incidents"], state["repeats"], workflows, start, end, user["username"])
        st.download_button("Download PDF", pdf, f"CISO_report_{start}_to_{end}.pdf", "application/pdf", type="primary")

elif page == "Audit":
    logs = list_audit_logs(200)
    page_header("Audit Trail", "Latest 200 rows from SQLite audit_logs newest-first, tracking logins, logouts, assignments, sensor controls, and containment decisions.", f"Showing latest {len(logs)} rows")
    with st.container(border=True):
        if not logs:
            st.info("No audit entries recorded yet.")
        else:
            st.dataframe(logs, use_container_width=True, hide_index=True)

elif page == "Accounts" and user["role"] == "admin":
    users = list_users()
    page_header("Admin Accounts", "Visible to the admin role only. Manage registered analyst and viewer accounts.", f"{len(users)} registered accounts")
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