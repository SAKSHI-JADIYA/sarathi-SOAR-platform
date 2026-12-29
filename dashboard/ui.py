"""Theme, login art, home page and ticket wording."""
import html
from collections import Counter

import streamlit as st

LIGHT = dict(bg="#F5F7FB", card="#FFFFFF", text="#0F172A", muted="#64748B", line="#E2E8F0", accent="#0284C7")
DARK = dict(bg="#07111F", card="#0F1C2E", text="#E6EDF7", muted="#93A4BD", line="#22344F", accent="#22D3EE")

CSS = """
.stApp, section[data-testid="stSidebar"] { background: var(--bg); color: var(--text); }
header[data-testid="stHeader"] { background: transparent; }
.stApp :is(h1,h2,h3,p,label,li,summary,summary span,[data-testid="stMarkdownContainer"]) { color: var(--text); }
div[data-testid="stExpander"] details, div[data-testid="stForm"], div[data-testid="stVerticalBlockBorderWrapper"] { border-color: var(--line); border-radius: 12px; }
div[data-testid="stExpander"] details { background: var(--card); }
.stApp [data-baseweb="input"], .stApp [data-baseweb="base-input"], .stApp [data-baseweb="textarea"], .stApp [data-baseweb="select"] > div, .stApp input, .stApp textarea, [data-baseweb="popover"] :is(ul, li, div[data-testid="stPopoverBody"], [data-baseweb="calendar"]) { background: var(--card); color: var(--text); }
.stApp button, .stDownloadButton button { background: var(--card); color: var(--text); border: 1px solid var(--line); border-radius: 8px; }
.stApp button[kind^="primary"] { background: var(--accent); border-color: var(--accent); }
.stApp button[kind^="primary"] p { color: #04121F; font-weight: 600; }
.stApp [data-testid="stCode"] pre { background: var(--card); } .stApp [data-testid="stCode"] code { color: var(--text); }
.card { background: var(--card); border: 1px solid var(--line); border-radius: 14px; padding: 16px 18px; margin-bottom: 14px; }
.kpi b { display: block; font-size: 2rem; } .kpi span, .muted { color: var(--muted); font-size: .85rem; }
.hero { text-align: center; margin-bottom: 1.2rem; } .hero img, .hero svg { width: 96px; height: 96px; }
.hero h1 { font-size: clamp(2.6rem, 7vw, 5rem); letter-spacing: .18em; margin: 0; font-weight: 800; }
.donut { width: 190px; height: 190px; border-radius: 50%; margin: 8px auto; display: grid; place-items: center; }
.donut div { width: 120px; height: 120px; border-radius: 50%; background: var(--card); display: grid; place-items: center; font-size: 1.8rem; font-weight: 700; }
.legend i { display: inline-block; width: 10px; height: 10px; border-radius: 3px; margin-right: 8px; }
.scroll { overflow: auto; max-height: 520px; }
.tbl, .kv-table { width: 100%; border-collapse: collapse; font-size: .85rem; }
.tbl td, .tbl th, .kv-table td { border: 1px solid var(--line); padding: 8px 12px; text-align: left; vertical-align: top; }
.kv-key { width: 24%; font-weight: 600; }
.page-title { font-size: 1.45rem; font-weight: 700; } .page-sub, .page-count { color: var(--muted); }
.page-head { display: flex; justify-content: space-between; align-items: flex-end; }
.top-strip { display: flex; justify-content: space-between; color: var(--muted); font-size: .85rem; margin-bottom: 1rem; }
.pill { padding: 2px 10px; border-radius: 999px; font-weight: 600; font-size: .78rem; }
.pill-run { background: #DCFCE7; color: #166534; } .pill-stop { background: #FEE2E2; color: #991B1B; }
.stApp input::placeholder, .stApp textarea::placeholder { color: var(--muted); }
.brand-header { display: flex; gap: 10px; align-items: center; font-weight: 700; margin-bottom: 1rem; }
"""

LOGIN_CSS = """
section[data-testid="stSidebar"], [data-testid="stSidebarCollapsedControl"] { display: none; }
.stApp { background: radial-gradient(circle at 70% 50%, #0E3457 0%, #06121F 45%, #040714 100%); }
div[data-testid="stForm"] { background: rgba(255,255,255,.09); backdrop-filter: blur(14px); border: 1px solid rgba(255,255,255,.18); border-radius: 28px; padding: 36px; }
.stApp button[kind^="primary"] { background: #2EE6FF; min-height: 48px; }
.welcome { font-size: 1.1rem; } .welcome em { color: #2EE6FF; font-style: normal; font-weight: 600; }
.signin { font-size: 3rem; font-weight: 600; margin: 4px 0 12px; }
.art { display: block; margin: 8vh auto 0; width: 100%; max-width: 440px; filter: drop-shadow(0 0 28px #22D3EE88); }
"""

LOCK_ART = (
    '<svg class="art" viewBox="0 0 300 320" fill="none" stroke="#2EE6FF">'
    '<circle cx="150" cy="180" r="138" stroke-opacity=".18"/><circle cx="150" cy="180" r="112" stroke-opacity=".3" stroke-dasharray="3 9"/>'
    '<path d="M100 150v-40a50 50 0 0 1 100 0v40" stroke-width="14"/>'
    '<rect x="72" y="146" width="156" height="120" rx="18" stroke-width="4" fill="#0EA5E9" fill-opacity=".3"/>'
    '<circle cx="150" cy="195" r="14" fill="#BFF8FF"/><path d="M150 205v28" stroke="#BFF8FF" stroke-width="9"/></svg>'
)


def apply_theme(login: bool = False):
    colors = DARK if login or st.session_state.get("dark") else LIGHT
    root = "".join(f"--{k}:{v};" for k, v in colors.items())
    st.markdown(f"<style>:root{{{root}}}{CSS}{LOGIN_CSS if login else ''}</style>", unsafe_allow_html=True)


def table(rows: list[dict]):
    """HTML table, so it follows the light/dark theme."""
    head = "".join(f"<th>{html.escape(str(k))}</th>" for k in rows[0])
    body = "".join("<tr>" + "".join(f"<td>{html.escape(str(v))}</td>" for v in r.values()) + "</tr>" for r in rows)
    st.markdown(f'<div class="scroll"><table class="tbl"><tr>{head}</tr>{body}</table></div>', unsafe_allow_html=True)


PLAIN = {
    "T1190": "Someone tried SQL injection / web exploits from {t}",
    "T1110.001": "Someone is guessing SSH passwords from {t}",
    "T1595.003": "Someone is probing for hidden web pages from {t}",
    "T1498": "Ping (ICMP) flood from {t}",
    "T1498.001": "TCP SYN flood from {t}",
    "T1592.002": "Someone is fingerprinting our OS and services from {t}",
    "T1046": "Port scan from {t}",
    "T1548.003": "Unapproved sudo (admin) use by {t}",
    "T1136.001": "New local account created: {t}",
}


def headline(inc: dict) -> str:
    mitre = str(inc.get("mitre_id", ""))
    fallback = f"{inc.get('mitre_name') or 'Suspicious activity'} involving {{t}}"
    return PLAIN.get(mitre, fallback).format(t=inc.get("target", "unknown"))


def home(logo: str, incidents: list, workflows: dict, summarize):
    st.markdown(
        f'<div class="hero">{logo}<h1>SARATHI</h1><p class="muted">Security Automation, Response, Analytics &amp; Threat Intelligence</p></div>',
        unsafe_allow_html=True,
    )
    rows = [(i, summarize(i, workflows.get(i.get("incident_id", "")), None)) for i in incidents]
    state = Counter(
        "Open" if i.get("status") == "PENDING_APPROVAL" else "Blocked" if i.get("status") == "APPROVED_EXECUTED" else "Not blocked"
        for i, _ in rows
    )
    kpis = [
        ("Total incidents", len(rows)),
        ("Waiting for action", state["Open"]),
        ("Urgent open (P1/P2)", sum(i.get("status") == "PENDING_APPROVAL" and i.get("priority") in ("P1", "P2") for i, _ in rows)),
        ("SLA breached", sum(s["sla_state"] == "Breached" for _, s in rows)),
    ]
    for col, (label, value) in zip(st.columns(4), kpis):
        col.markdown(f'<div class="card kpi"><span>{label}</span><b>{value}</b></div>', unsafe_allow_html=True)
    if not rows:
        st.info("No incidents in the last 90 days.")
        return
    colors = {"Open": "#F59E0B", "Blocked": "#10B981", "Not blocked": "#38BDF8"}
    start, stops, legend = 0.0, [], ""
    for name, color in colors.items():
        end = start + 100 * state[name] / len(rows)
        stops.append(f"{color} {start}% {end}%")
        legend += f'<div class="legend"><i style="background:{color}"></i>{name}: {state[name]}</div>'
        start = end
    left, right = st.columns([1, 1.5])
    left.markdown(
        f'<div class="card"><b>Ticket outcomes (90 days)</b><div class="donut" style="background:conic-gradient({",".join(stops)})"><div>{len(rows)}</div></div>{legend}</div>',
        unsafe_allow_html=True,
    )
    latest = sorted(rows, key=lambda r: r[1]["created_dt"], reverse=True)[:5]
    items = "".join(
        f'<p>{html.escape(headline(i))}<br><span class="muted">{s["created_ist"]} · {html.escape(s["display_status"])}</span></p>'
        for i, s in latest
    )
    right.markdown(f'<div class="card"><b>Latest activity</b>{items}</div>', unsafe_allow_html=True)