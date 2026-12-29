# S.A.R.A.T.H.I.

**Security Automation, Response, Analytics & Threat Intelligence**

A lightweight, human-in-the-loop SOAR console for small SOC teams and security labs. It takes a detection from "something happened" to "someone decided, here is why, and here is the report for the CISO".

*Sarathi* (सारथी) means charioteer: the system guides, and the analyst decides.

---

## The problem

Automated response is easy to start and hard to trust. A script that blocks every suspicious IP can also block a legitimate one. A dashboard full of fields gets skimmed. And when an analyst chooses *not* to act, the reason is often lost.

SARATHI is built around three questions every ticket should answer:

1. **What happened?** In one plain sentence.
2. **What did we decide, and why?** Including the decision not to block.
3. **Did we respond in time?** Measured against an SLA.

## What makes it different

| USP | What it means |
|---|---|
| **A "no" is a recorded decision** | A ticket cannot be closed without blocking unless the analyst gives a reason and a written justification. |
| **Human approval before containment** | An analyst or admin approves each block or account lock from the workbook. |
| **Deterministic first, AI second** | Threshold rules fix the rule ID and target before AI triage adds context. |
| **No repeated containment** | A ledger records executed actions, so a duplicate ticket is verified and closed without running the command again. |
| **Headlines people can read** | "Someone is guessing SSH passwords from 10.0.0.10" instead of a rule code. |
| **One-page CISO brief** | Attacks, method, vulnerability, protection, SLA timings and non-block justifications for a chosen period. |
| **Mail before delete** | Expired records are removed only after the report and CSV copies are accepted by the mail server. |
| **Small footprint** | Python, Streamlit and SQLite, with a single agent on the monitored host. |

## How it compares

These are established open-source projects with a much wider scope. SARATHI is not a replacement for them.

| Project | Main focus | Choose it when |
|---|---|---|
| [Shuffle](https://github.com/Shuffle/Shuffle) | General security automation with workflows and many app integrations | You need to connect many tools |
| [Tracecat](https://github.com/TracecatHQ/tracecat) | No-code and code-based workflow automation | You want to build custom automations |
| [TheHive](https://github.com/TheHive-Project/TheHive) + [Cortex](https://github.com/TheHive-Project/Cortex) | Collaborative case management, observable analysis and responders | You run deeper investigations |
| [Catalyst](https://github.com/SecurityBrewery/catalyst) | Tickets, playbooks and custom dashboards | You want configurable incident processes |
| **SARATHI** | One guided path from detection to decision to CISO report | You have a small team or lab and want something easy to read and audit |

## Architecture

```mermaid
flowchart LR
    A[Attack traffic and auth logs] --> B[Sensor on Ubuntu host]
    B --> C[Layer-1 threshold rules]
    C --> D[AI triage and MITRE ATT&CK mapping]
    D --> E[soc-agentd API]
    E <-->|Bearer token| F[Streamlit console]
    F --> G{Analyst decision}
    G -->|Approve| H[ufw block or account lock]
    G -->|Do not block| I[Reason and comment]
    F <--> J[(SQLite: users, workflow, ledger, audit)]
    J --> K[One-page PDF report]
    J --> L[retention.py: email, then delete]
```

The console never changes the host firewall itself. It asks the agent to do it.

## Design thinking

- **Decision over data.** Each ticket is a collapsed row. Open it for three tabs: Summary, Action and SLA. Technical detail is one click away.
- **Accountability by default.** Logins, assignments, sensor controls and closures go to an audit log.
- **Honest numbers.** Assigning a ticket is not a response. The analyst acknowledges it or acts on it.
- **Least privilege.** Analysts act on their own tickets, viewers read, and there is exactly one admin.
- **Real data only.** The Home page shows counts from actual incidents, with no placeholder maps or scores.

## Features

- **Home:** incident counts, outcome donut chart and latest activity.
- **SOC Workbook:** assignment, acknowledgement, approve and execute, or close without blocking.
- **Incident History:** closed tickets with comments and SLA results.
- **Repeat Suppressions:** repeat hits from already contained sources.
- **Sensor:** start, stop, prepare network, unblock, live firewall rules and logs.
- **Audit:** the latest 200 recorded events.
- **Reports:** 7, 30, 90 day or custom PDF (admin and viewer).
- **Accounts:** admin creates and removes analyst and viewer accounts.
- **Light and dark mode.**
- **Retention:** 90-day archive by email, then database cleanup.

## Detections

| Rule | Detects |
|---|---|
| LIN-001 | SSH brute force |
| LIN-002 | Unapproved sudo use |
| LIN-003 | New local account |
| WEB-001 | Web directory fuzzing |
| WEB-002 | SQL injection and path traversal probes |
| NET-001 | ICMP flood, SYN flood, OS fingerprinting, port scan |

## SLA policy

| Priority | Respond within | Resolve within |
|---|---|---|
| P1 Critical | 15 minutes | 4 hours |
| P2 High | 30 minutes | 8 hours |
| P3 Medium | 1 hour | 24 hours |
| P4 Low | 4 hours | 48 hours |

## Getting started

You need Python 3.10 or later and a running `soc-agentd` on the monitored Ubuntu host.

```bash
pip install -r requirements.txt
streamlit run app.py
```

Create a `.env` file beside `app.py`. Never commit it.

```
AGENTD_URL=http://192.168.56.101:9090
AGENTD_TOKEN=change_me
BOOTSTRAP_TOKEN=change_me
DASHBOARD_DB_PATH=

SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=you@example.com
SMTP_PASSWORD=app_password
REPORT_TO=ciso@example.com
```

On first launch, create the admin account with your bootstrap token, then add analysts under **Accounts**.

### Retention

```bash
python retention.py --dry-run   # show what has expired
python retention.py             # email, then delete
```

Schedule it weekly with Task Scheduler or cron. It clears expired audit logs and closed-ticket records from the console database. Incident data held by the agent is not deleted.

## Project structure

```
app.py             Console pages, roles and ticket actions
ui.py              Themes, Home page and ticket headlines
db.py              SQLite storage, authentication and SLA logic
report_gen.py      One-page CISO PDF
retention.py       90-day email and cleanup job
requirements.txt   Python dependencies
.streamlit/        Streamlit theme settings
```

## Security notes

- Passwords are stored as Argon2 hashes.
- The console authenticates to the agent with a bearer token. Use it on an isolated network or add TLS.
- Keep `.env` and `dashboard.db` out of Git.

## Current limits

- Built and intended for a lab or small environment with one monitored host.
- Containment covers IP blocking and local account locking.
- The IOC alias shown by the Block IOC button is a fixed demonstration address.

## Roadmap

- Multiple sensor hosts
- Agent-side retention
- Notifications for SLA breaches