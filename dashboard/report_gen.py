"""1-Page CISO Executive PDF Report Generator with charts, vulnerability analysis, and SLA metrics."""
import io
from collections import Counter
from datetime import timedelta
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from fpdf import FPDF
from db import IST, SLA_POLICIES, build_sla_summary, parse_iso

VULN_AND_DEFENSE = {
    "T1190": (
        "SQL Injection / Web Exploit Probing",
        "Unsanitized HTTP query parameters exposed to UNION/OR payload injection.",
        "Enforce parameterized SQL queries, input validation, and WAF rules.",
    ),
    "T1110.001": (
        "SSH Credential Brute-Force",
        "Password-based SSH authentication exposed to automated credential guessing.",
        "Disable PasswordAuthentication in sshd_config; enforce Ed25519 keys & fail2ban.",
    ),
    "T1595.003": (
        "Web Directory & Endpoint Fuzzing",
        "Verbose HTTP 401/403/404 responses revealing hidden application paths.",
        "Apply reverse-proxy rate limiting and strip unused admin/backup routes.",
    ),
    "T1498": (
        "ICMP Network Denial-of-Service Flood",
        "Unthrottled inbound ICMP echo requests saturating host network processing.",
        "Apply kernel/firewall ICMP rate caps and drop flood bursts at the perimeter.",
    ),
    "T1498.001": (
        "Direct TCP SYN Flood",
        "Half-open TCP SYN queue exhaustion risk on exposed listener ports.",
        "Enable net.ipv4.tcp_syncookies=1 and per-IP SYN connection rate limits.",
    ),
    "T1592.002": (
        "OS & Service Version Fingerprinting",
        "Unrestricted service banners and TCP/ICMP stack responses aiding recon.",
        "Set Apache ServerTokens Prod and filter unsolicited malformed TCP probes.",
    ),
    "T1046": (
        "Network Port & Service Discovery",
        "Broad port visibility across non-management network interfaces.",
        "Bind admin services strictly to Host-Only interfaces and enforce default-deny UFW.",
    ),
    "T1548.003": (
        "Unauthorized Sudo Privilege Escalation",
        "Over-permissive sudoers privileges allowing unauthorized root execution.",
        "Audit /etc/sudoers, remove wildcard grants, and enforce least-privilege RBAC.",
    ),
    "T1136.001": (
        "Local Persistence Account Creation",
        "Unmonitored local account provisioning enabling adversary persistence.",
        "Alert on /etc/passwd changes and restrict useradd/adduser execution.",
    ),
}

def _pdf_safe(text: str) -> str:
    return str(text).encode("latin-1", "replace").decode("latin-1")

HOW = {
    "T1190": "Crafted SQL/path payloads sent to the web server",
    "T1110.001": "Repeated SSH password guesses",
    "T1595.003": "Automated requests probing hidden web paths",
    "T1498": "High-rate ICMP echo flood",
    "T1498.001": "Burst of TCP SYNs without completed handshakes",
    "T1592.002": "Probe packets to identify OS and service versions",
    "T1046": "Scan across many ports",
    "T1548.003": "sudo run by a non-approved account",
    "T1136.001": "New local user account created",
}


def _dur(m):
    if m is None:
        return "-"
    return f"{round(m)}m" if m < 60 else f"{m / 60:.1f}h" if m < 2880 else f"{m / 1440:.1f}d"


def _avg(vals):
    return sum(vals) / len(vals) if vals else None


def _chart(fig):
    buf = io.BytesIO()
    fig.tight_layout()
    fig.savefig(buf, format="png", dpi=180)
    plt.close(fig)
    buf.seek(0)
    return buf


def _fit(pdf, x, y, w, text, lines, h):
    """Wrap text into at most `lines` lines so the report stays on one page."""
    out = pdf.multi_cell(w, h, _pdf_safe(text), dry_run=True, output="LINES")
    if len(out) > lines:
        out = out[:lines]
        out[-1] = out[-1][:-3] + "..."
    for i, line in enumerate(out):
        pdf.set_xy(x, y + i * h)
        pdf.cell(w, h, line)


def _table(pdf, y, widths, rows, lines=1, h=3.2):
    for n, row in enumerate(rows):
        row_h = 5 if n == 0 else lines * h + 1
        pdf.set_font("Helvetica", "B" if n == 0 else "", 6.8)
        x = 10
        for w, val in zip(widths, row):
            pdf.set_fill_color(226, 232, 240)
            pdf.rect(x, y, w, row_h, "DF" if n == 0 else "D")
            _fit(pdf, x + 0.5, y + 0.6, w - 1, str(val), 1 if n == 0 else lines, h)
            x += w
        y += row_h
    return y


def _title(pdf, y, text):
    pdf.set_font("Helvetica", "B", 9)
    pdf.set_xy(10, y)
    pdf.cell(190, 5, _pdf_safe(text))
    return y + 5.5


def generate_ciso_pdf(incidents, repeats, workflows, start_date, end_date, generated_by) -> bytes:
    def day(item):
        return parse_iso(item.get("timestamp")).astimezone(IST).date()

    chosen = [i for i in incidents if start_date <= day(i) <= end_date]
    n_rep = sum(1 for r in repeats if start_date <= day(r) <= end_date)
    outcomes, groups, prios, comments = Counter(), {}, {}, []
    for inc in chosen:
        wf = workflows.get(str(inc.get("incident_id", ""))) or {}
        s = build_sla_summary(inc, wf, None)
        status = str(inc.get("status") or "PENDING_APPROVAL")
        if status == "APPROVED_EXECUTED":
            outcomes["Blocked"] += 1
        elif status == "PENDING_APPROVAL":
            outcomes["Open"] += 1
        else:
            outcomes["Not blocked"] += 1
            comments.append((day(inc), f"{s['ticket_id']} ({inc.get('target')}), {s['resolved_by']}: {s['notes']}"))
        s["target"] = str(inc.get("target", "?"))
        # A response is judged once it happened or its deadline passed
        s["judged"] = bool(wf.get("first_responded_at") or wf.get("resolved_at")) or not s["response_met"]
        groups.setdefault(str(inc.get("mitre_id") or "Unmapped"), []).append(s)
        p = str(inc.get("priority") or "P3").upper()
        prios.setdefault(p if p in SLA_POLICIES else "P3", []).append(s)

    total = len(chosen)
    every = [s for g in groups.values() for s in g]
    judged = [s for s in every if s["judged"]]
    sla_pct = f"{round(100 * sum(s['response_met'] for s in judged) / len(judged))}%" if judged else "n/a"
    breached = sum(s["sla_state"] == "Breached" for s in every)
    ranked = sorted(groups.items(), key=lambda kv: -len(kv[1]))
    top = VULN_AND_DEFENSE.get(ranked[0][0], (ranked[0][0],))[0] if ranked else None

    pdf = FPDF(format="A4")
    pdf.set_auto_page_break(False)
    pdf.add_page()
    pdf.set_fill_color(15, 23, 42)
    pdf.rect(0, 0, 210, 20, "F")
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 13)
    pdf.set_xy(10, 4)
    pdf.cell(190, 6, "S.A.R.A.T.H.I. | CISO Security Brief")
    pdf.set_font("Helvetica", "", 8)
    pdf.set_xy(10, 12)
    pdf.cell(190, 4, _pdf_safe(f"Period: {start_date} to {end_date}   |   Prepared by: {generated_by}"))
    pdf.set_text_color(15, 23, 42)

    summary = (
        f"{total} incidents were detected. {outcomes['Blocked']} were blocked, {outcomes['Not blocked']} closed without blocking "
        f"and {outcomes['Open']} remain open. Most frequent attack: {top}. Response SLA: {sla_pct}; {breached} ticket(s) breached SLA."
        if total else "No incidents were recorded in this period."
    )
    pdf.set_font("Helvetica", "", 8.5)
    _fit(pdf, 10, 23, 190, summary, 2, 4.2)

    kpis = [("Incidents", total), ("Blocked", outcomes["Blocked"]), ("Not blocked", outcomes["Not blocked"]),
            ("Open", outcomes["Open"]), ("SLA breached", breached), ("Repeats suppressed", n_rep)]
    for i, (label, value) in enumerate(kpis):
        x = 10 + i * 32
        pdf.set_draw_color(203, 213, 225)
        pdf.rect(x, 33, 30, 13)
        pdf.set_xy(x, 34)
        pdf.set_font("Helvetica", "", 7)
        pdf.cell(30, 4, label, align="C")
        pdf.set_xy(x, 39)
        pdf.set_font("Helvetica", "B", 11)
        pdf.cell(30, 5, str(value), align="C")

    if total:
        plt.rcParams.update({"font.size": 7})
        span = (end_date - start_date).days + 1
        step, unit = (1, "day") if span <= 14 else (7, "week") if span <= 92 else (30, "30 days")
        counts = Counter((day(i) - start_date).days // step for i in chosen)
        n = (span - 1) // step + 1
        fig, ax = plt.subplots(figsize=(3.7, 1.7))
        ax.bar(range(n), [counts[k] for k in range(n)], color="#0284C7")
        ticks = range(0, n, max(1, n // 6))
        ax.set_xticks(list(ticks), [(start_date + timedelta(days=k * step)).strftime("%d %b") for k in ticks])
        ax.yaxis.get_major_locator().set_params(integer=True)
        ax.set_title(f"Incidents per {unit}")
        pdf.image(_chart(fig), x=10, y=49, w=94)
        fig, ax = plt.subplots(figsize=(3.7, 1.7))
        ax.barh([k for k, _ in ranked[:5]][::-1], [len(v) for _, v in ranked[:5]][::-1], color="#1E293B")
        ax.xaxis.get_major_locator().set_params(integer=True)
        ax.set_title("Top attack techniques (MITRE)")
        pdf.image(_chart(fig), x=106, y=49, w=94)

    y = _title(pdf, 94, "What happened, how, and how to prevent it")
    rows = [("Attack (hits)", "How it happened", "Vulnerability", "Future protection")]
    for mid, items in ranked[:9]:
        name, vuln, fix = VULN_AND_DEFENSE.get(mid, (mid, "Needs analyst review.", "Apply least-privilege hardening."))
        targets = ", ".join(sorted({s["target"] for s in items}))
        rows.append((f"{name} ({len(items)})", f"{HOW.get(mid, 'Detection rule triggered')}. Target: {targets}", vuln, fix))
    y = _table(pdf, y, [35, 50, 50, 55], rows, lines=3, h=2.8)
    if len(ranked) > 9:
        pdf.set_xy(10, y)
        pdf.cell(190, 4, f"+ {len(ranked) - 9} more technique(s) not shown")

    y = _title(pdf, y + 3, "SLA timings")
    rows = [("Priority", "Tickets", "Respond target", "Avg response", "On time", "Resolve target", "Avg resolution", "Breached")]
    for p in sorted(prios):
        g = prios[p]
        j = [s for s in g if s["judged"]]
        answered = [s for s in j if s["resolved_ist"] != "Pending" or s["response_met"]]
        rows.append((p, len(g), _dur(g[0]["response_target"]), _dur(_avg([s["response_minutes"] for s in answered])),
                     f"{sum(s['response_met'] for s in j)}/{len(j)}", _dur(g[0]["resolve_target"]),
                     _dur(_avg([s["resolution_minutes"] for s in g if s["resolution_minutes"] is not None])),
                     sum(s["sla_state"] == "Breached" for s in g)))
    y = _table(pdf, y, [20, 18, 28, 26, 20, 28, 28, 22], rows)

    if comments:
        y = _title(pdf, y + 3, f"Not blocked: analyst justification (latest {min(3, len(comments))} of {len(comments)})")
        pdf.set_font("Helvetica", "", 7)
        for _, text in sorted(comments, reverse=True)[:3]:
            _fit(pdf, 10, y, 190, "- " + text, 1, 3.8)
            y += 3.8

    y = _title(pdf, y + 3, "Conclusion and next steps")
    actions = [VULN_AND_DEFENSE[m][2] for m, _ in ranked if m in VULN_AND_DEFENSE][:3]
    if not total:
        verdict = "No incidents to assess. Confirm the sensor was running during this period."
    elif breached or outcomes["Open"]:
        verdict = f"Attention needed: {breached} SLA breach(es) and {outcomes['Open']} open ticket(s)."
    else:
        verdict = "All tickets are closed with no SLA breach."
    pdf.set_font("Helvetica", "", 7.5)
    _fit(pdf, 10, y, 190, verdict, 1, 3.8)
    for k, action in enumerate(actions, 1):
        _fit(pdf, 10, y + k * 3.8, 190, f"{k}. {action}", 1, 3.8)
    return bytes(pdf.output())
