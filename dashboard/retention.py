"""Email a PDF report and audit CSV for records older than 90 days, then delete them.

Run on a schedule. Preview without sending or deleting: python retention.py --dry-run
"""
import csv
import io
import os
import smtplib
import sys
from datetime import timedelta
from email.message import EmailMessage

import requests
from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))
from db import IST, get_all_workflows, get_conn, log_event, now_utc, parse_iso  # noqa: E402
from report_gen import generate_ciso_pdf  # noqa: E402

KEEP_DAYS = 90


def main(dry_run: bool = False):
    cutoff = now_utc() - timedelta(days=KEEP_DAYS)
    stamp = cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")
    with get_conn() as conn:
        logs = [dict(r) for r in conn.execute("SELECT * FROM audit_logs WHERE timestamp < ?", (stamp,))]
        tickets = [dict(r) for r in conn.execute("SELECT * FROM ticket_workflow WHERE resolved_at < ?", (stamp,))]
    print(f"Older than {KEEP_DAYS} days: {len(logs)} audit logs, {len(tickets)} closed tickets")
    if dry_run or not (logs or tickets):
        return

    # Any failure before the delete (daemon, PDF, mail) leaves the data untouched
    resp = requests.get(
        os.environ["AGENTD_URL"].rstrip("/") + "/state",
        headers={"Authorization": f"Bearer {os.environ['AGENTD_TOKEN']}"}, timeout=15,
    )
    resp.raise_for_status()
    state = resp.json()
    ids = {t["incident_id"] for t in tickets}
    incidents = [i for i in state["incidents"] if i.get("incident_id") in ids]
    dates = [parse_iso(i.get("timestamp")) for i in incidents] + [parse_iso(r["timestamp"]) for r in logs]
    start = min(dates, default=cutoff).astimezone(IST).date()
    end = cutoff.astimezone(IST).date()
    pdf = generate_ciso_pdf(incidents, state["repeats"], get_all_workflows(), start, end, "auto-archive")

    msg = EmailMessage()
    msg["Subject"] = f"SARATHI archive report {start} to {end}"
    msg["From"] = os.environ["SMTP_USER"]
    msg["To"] = os.environ["REPORT_TO"]
    msg.set_content("Attached: CISO report and the records being removed from the dashboard database.")
    msg.add_attachment(pdf, maintype="application", subtype="pdf", filename=f"sarathi_{end}.pdf")
    for name, rows in (("audit_logs", logs), ("closed_tickets", tickets)):
        if rows:
            out = io.StringIO()
            writer = csv.DictWriter(out, fieldnames=rows[0].keys())
            writer.writeheader()
            writer.writerows(rows)
            msg.add_attachment(out.getvalue().encode(), maintype="text", subtype="csv", filename=f"{name}_{end}.csv")
    with smtplib.SMTP(os.environ["SMTP_HOST"], int(os.getenv("SMTP_PORT", "587")), timeout=30) as smtp:
        smtp.starttls()
        smtp.login(os.environ["SMTP_USER"], os.environ["SMTP_PASSWORD"])
        smtp.send_message(msg)

    with get_conn() as conn:
        conn.executemany("DELETE FROM audit_logs WHERE id = ?", [(r["id"],) for r in logs])
        conn.executemany("DELETE FROM ticket_workflow WHERE incident_id = ?", [(i,) for i in ids])
    log_event("system", "system", "retention_purge", "database", f"Mailed and deleted {len(logs)} logs, {len(ids)} tickets")


if __name__ == "__main__":
    main("--dry-run" in sys.argv)