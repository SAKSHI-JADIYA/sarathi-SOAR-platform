"""Streamlit control dashboard for the autonomous AI SOC lab."""
import os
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
AGENTD_URL = os.getenv("AGENTD_URL", "http://192.168.56.101:9090").rstrip("/")
AGENTD_TOKEN = os.getenv("AGENTD_TOKEN", "")

st.set_page_config(page_title="AI SOC Analyst Console", layout="wide")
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
    log_event(user["username"], user["role"], path.rsplit("/", 1)[-1], str(body.get("target") or body.get("incident_id") or "host"), str(data.get("result", "")))
    return data


def render_auth_gate():
    st.title("AI SOC Analyst Console")
    if not has_admin():
        st.info("First-time setup: create the single administrator account (minimum 10-character password).")
        with st.form("bootstrap_form"):
            u = st.text_input("Admin username")
            p1 = st.text_input("Password", type="password")
            p2 = st.text_input("Confirm password", type="password")
            submitted = st.form_submit_button("Create Single Admin")
        if submitted:
            if p1 != p2:
                st.error("Passwords do not match.")
            else:
                try:
                    bootstrap_admin(u, p1)
                    st.success("Admin created. Sign in below.")
                    st.rerun()
                except Exception as exc:
                    st.error(str(exc))
        st.stop()

    with st.form("login_form"):
        u = st.text_input("Username")
        p = st.text_input("Password", type="password")
        ok = st.form_submit_button("Sign In")
    if ok:
        user = authenticate(u, p)
        if user:
            st.session_state["user"] = user
            st.rerun()
        else:
            st.error("Invalid username or password.")
    st.stop()


def render_incident_tabs(inc: dict, repeats: list, mitre_cache: dict, user: dict):
    can_operate = user["role"] in {"admin", "analyst"}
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

    tab_what, tab_why, tab_do = st.tabs(["What Happened", "Why It Happened", "What Should Be Done"])

    with tab_what:
        st.markdown(
            f"- **Observed event and timeline:** Incident `{inc.get('incident_id')}` was recorded at `{inc.get('timestamp')}` under rule `{rule_id}` on Ubuntu sensor host `10.0.0.20`. {inc.get('what_happened', 'Suspicious traffic or authentication activity crossed the configured detection threshold.')}\n"
            f"- **Sender attribution vs. enrichment alias:** Containment targets `{target}` directly on the isolated lab network, while public indicator `185.220.101.4` is used solely as a routable VirusTotal lookup alias for RFC 1918 lab addresses.\n"
            f"- **Recurrence and status tracking:** Current queue state is `{inc.get('status')}`, with `{prior_repeats}` subsequent repeat hits from `{target}` suppressed into `repeat_attacks.jsonl` without generating duplicate emails.\n"
            f"- **Sanitized evidence context:** Sensitive credentials and tokens are stripped before queuing so analysts review clean rule telemetry without exposing passwords in browser sessions."
        )

    with tab_why:
        rule_note = RULE_LOGIC_NOTES.get(rule_id, "Triggered by a deterministic Layer-1 threshold rule before AI triage ran.")
        stix_url = inc.get("mitre_url") or mitre_entry.get("url") or "https://mitre.org"
        st.markdown(
            f"- **Deterministic rule logic:** {rule_note} Layer 1 pins both the rule ID and containment target so model phrasing cannot redirect enforcement.\n"
            f"- **AI triage reasoning and severity:** Assigned priority `{inc.get('priority', 'P3')}` based on behavioral telemetry and threat-intelligence context. Model rationale: {inc.get('reason', 'Matched verified attack criteria.')}\n"
            f"- **MITRE ATT&CK STIX verification:** Mapped to `{mitre_id}` — {inc.get('mitre_name') or mitre_entry.get('name', 'Verified Technique')} under tactic `{inc.get('mitre_tactics') or mitre_entry.get('tactics', 'Unknown')}` ([MITRE reference]({stix_url})).\n"
            f"- **Allowlist and guardrail check:** Checked against `SAFE_IPS` and `SAFE_USERS` prior to queuing; entries marked `GUARDRAIL_BLOCKED` cannot be executed against protected hosts or admin accounts."
        )

    with tab_do:
        hardening = HARDENING_NOTES.get(mitre_id, "Apply least-privilege network and account controls on the affected service after containment completes.")
        st.markdown(
            f"- **Primary containment command:** Approving this incident executes `{cmd_preview}` via `soc-agentd` on Ubuntu without interrupting the background `soc_monitor.py` capture loop.\n"
            f"- **Collateral-access impact:** Management SSH and dashboard control stay bound to `192.168.56.1` <-> `192.168.56.101`, so blocking `10.0.0.10` isolates lab attack traffic without locking out operator control.\n"
            f"- **Verification checks after approval:** Confirm the new rule appears under Active Firewall Rules below, verify follow-up probes from `{target}` drop, and monitor Repeat Suppressions for silenced retries.\n"
            f"- **Rollback and long-term hardening:** Use Unblock / Unlock in the Controls panel once testing finishes. Long-term fix: {hardening}"
        )

        if can_operate and inc.get("status") == "PENDING_APPROVAL":
            c1, c2, c3 = st.columns(3)
            if c1.button("Approve & Execute", key=f"app_{inc['incident_id']}", type="primary"):
                res = agent_post("/action/approve_incident", user, {"incident_id": inc["incident_id"]})
                st.success(res.get("result"))
                st.rerun()
            if c2.button("Dismiss", key=f"dis_{inc['incident_id']}"):
                agent_post("/action/dismiss_incident", user, {"incident_id": inc["incident_id"]})
                st.info("Incident dismissed.")
                st.rerun()
            if c3.button("Block Threat-Intel IOC (185.220.101.4)", key=f"ioc_{inc['incident_id']}"):
                res = agent_post("/action/block_ip", user, {"target": "185.220.101.4"})
                st.success(res.get("result"))
                st.rerun()


if "user" not in st.session_state:
    render_auth_gate()

user = st.session_state["user"]
can_operate = user["role"] in {"admin", "analyst"}

with st.sidebar:
    st.subheader(f"{user['username']} ({user['role']})")
    if st.button("Refresh Now"):
        st.rerun()
    if st.button("Log Out"):
        log_event(user["username"], user["role"], "logout", user["username"], "Session cleared")
        del st.session_state["user"]
        st.rerun()

st.title("AI SOC Analyst Console")

try:
    state = agent_get("/state")
except Exception as exc:
    st.error(f"Cannot reach Ubuntu daemon at {AGENTD_URL}: {exc}")
    st.stop()

m1, m2, m3, m4 = st.columns(4)
m1.metric("Sensor Status", "RUNNING" if state["sensor_running"] else "STOPPED")
m2.metric("Pending Approvals", sum(1 for r in state["incidents"] if r.get("status") == "PENDING_APPROVAL"))
m3.metric("Suppressed Repeats", len(state["repeats"]))
m4.metric("enp0s3 Interface", "10.0.0.20 UP" if "10.0.0.20/24" in state["enp0s3"] else "MISSING IP")

if can_operate:
    b1, b2, b3, b4 = st.columns(4)
    if b1.button("Prepare Network (enp0s3)"):
        res = agent_post("/action/ensure_network", user)
        st.success(res.get("result"))
        st.rerun()
    if b2.button("Start Sensor", type="primary"):
        res = agent_post("/action/start_sensor", user)
        st.success(res.get("result"))
        st.rerun()
    if b3.button("Stop Sensor"):
        res = agent_post("/action/stop_sensor", user)
        st.warning(res.get("result"))
        st.rerun()
    if b4.button("Unblock 10.0.0.10"):
        res = agent_post("/action/unblock_ip", user, {"target": "10.0.0.10"})
        st.info(res.get("result"))
        st.rerun()

view_names = ["Pending Queue", "All Incidents", "Repeat Suppressions", "Sensor Heartbeat & Firewall", "Audit Trail"]
if user["role"] == "admin":
    view_names.append("Admin Accounts")
views = st.tabs(view_names)

with views[0]:
    pending = [r for r in reversed(state["incidents"]) if r.get("status") == "PENDING_APPROVAL"]
    if not pending:
        st.info("No incidents waiting for human approval.")
    for inc in pending:
        label = f"[{inc.get('priority')}] {inc.get('incident_id')} | {inc.get('rule_id')} | {inc.get('mitre_id')} -> {inc.get('recommended_action')} {inc.get('target')}"
        with st.expander(label, expanded=True):
            render_incident_tabs(inc, state["repeats"], state["mitre_cache"], user)

with views[1]:
    history = list(reversed(state["incidents"]))
    if not history:
        st.info("No recorded incidents yet.")
    for inc in history:
        label = f"[{inc.get('status')}] [{inc.get('priority')}] {inc.get('incident_id')} | {inc.get('rule_id')} | {inc.get('mitre_id')} -> {inc.get('target')}"
        with st.expander(label, expanded=False):
            render_incident_tabs(inc, state["repeats"], state["mitre_cache"], user)

with views[2]:
    repeats = list(reversed(state["repeats"]))
    if not repeats:
        st.info("No repeat attacks suppressed yet.")
    else:
        st.dataframe(repeats, use_container_width=True)

with views[3]:
    st.subheader("Active UFW Firewall Rules")
    st.code("\n".join(state["ufw_status"]) or "No rules returned", language="text")
    st.subheader("Live Sensor Heartbeat (Last 50 Stdout Lines)")
    st.code("\n".join(state["stdout_tail"]) or "Sensor log is empty.", language="text")
    if st.button("Prepare Full sensor.log Download"):
        full_log = agent_get("/sensor_log").get("sensor_log", "")
        st.download_button("Download Full sensor.log", data=full_log, file_name="sensor.log", mime="text/plain")

with views[4]:
    st.subheader("Dashboard User & Action Audit Trail (SQLite)")
    st.dataframe(list_audit_logs(200), use_container_width=True)

if user["role"] == "admin":
    with views[5]:
        st.subheader("Registered Accounts (Single Admin Enforced)")
        st.dataframe(list_users(), use_container_width=True)
        c_add, c_del = st.columns(2)
        with c_add:
            with st.form("add_member_form"):
                nu = st.text_input("New username")
                np = st.text_input("Temporary password (10+ chars)", type="password")
                nr = st.selectbox("Role", ["analyst", "viewer"])
                if st.form_submit_button("Add Account"):
                    try:
                        create_member(user, nu, np, nr)
                        st.success(f"Created {nr} account '{nu}'.")
                        st.rerun()
                    except Exception as exc:
                        st.error(str(exc))
        with c_del:
            removable = [u["username"] for u in list_users() if u["role"] != "admin"]
            if removable:
                with st.form("del_member_form"):
                    target_u = st.selectbox("Select analyst/viewer to delete", removable)
                    if st.form_submit_button("Delete Account"):
                        try:
                            delete_member(user, target_u)
                            st.warning(f"Deleted '{target_u}'.")
                            st.rerun()
                        except Exception as exc:
                            st.error(str(exc))
            else:
                st.info("No analyst or viewer accounts to remove.")
