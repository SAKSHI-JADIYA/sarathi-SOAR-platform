"""Unified Layer-1 Sensor + rule-ordered classifier for SOC lab monitoring."""
import csv
import io
import json
import os
import re
import subprocess
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from urllib.parse import unquote_plus
import requests
from responder import enqueue_incident, is_ip_blocked, log_repeat_attack

GW_PREFIX = "10.0.4"
N8N_WEBHOOK_URL = os.getenv("N8N_WEBHOOK_URL", f"http://{GW_PREFIX}.2:5678/webhook/soc-alert")
SERVER_IP = "10.0.0.20"
LOG_WINDOW_SECONDS = 900

CFG = {
    "sqli_hits": 3,
    "ssh_failures": 3,
    "http_errors": 20,
    "icmp_flood_min": 30,
    "icmp_flood_ratio": 0.5,
    "syn_flood_min": 100,
    "syn_flood_max_ports": 2,
    "syn_flood_max_completed": 0.05,
    "fingerprint_odd_pkts": 3,
    "scan_min_ports": 10,
}

RULE_ID_BY_MITRE = {
    "T1190": "WEB-002",
    "T1110.001": "LIN-001",
    "T1595.003": "WEB-001",
    "T1498": "NET-001",
    "T1498.001": "NET-001",
    "T1592.002": "NET-001",
    "T1046": "NET-001",
    "T1548.003": "LIN-002",
    "T1136.001": "LIN-003",
}

SQLI_RE = re.compile(
    r"(?i)(\bunion\b.{0,40}\bselect\b|'\s*or\s*'?1'?\s*=\s*'?1|\bor\s+1\s*=\s*1"
    r"|\bsleep\s*\(|benchmark\s*\(|information_schema|updatexml\(|extractvalue\(|sqlmap)"
)
SSH_FAIL_RE = re.compile(
    r"(?:Failed password for (?:invalid user )?\S+ from|"
    r"maximum authentication attempts exceeded for (?:invalid user )?\S+ from|"
    r"penalty: failed authentication.*\[|rhost=)(\d+\.\d+\.\d+\.\d+)"
)
SUDO_ESC_RE = re.compile(r"sudo:\s+(?!sakshi\b|root\b)(\S+)\s+:.*COMMAND=(.*)")
NEW_USER_RE = re.compile(r"new user: name=([^,\s]+)")
APACHE_RE = re.compile(r'^(\d+\.\d+\.\d+\.\d+) .*?"(?:GET|POST|HEAD|PUT) (\S+) [^"]*" (\d{3})')

FILE_OFFSETS = {}
LOG_HISTORY = defaultdict(deque)


def sqli_in(request_path: str) -> bool:
    return bool(SQLI_RE.search(unquote_plus(unquote_plus(request_path))))


def sanitize_text(text: str) -> str:
    text = re.sub(r"user(?:name)?=[\w.-]+", "user=[REDACTED]", text, flags=re.IGNORECASE)
    return re.sub(r"(password|token|secret)=[^\s&]+", r"\1=[REDACTED]", text, flags=re.IGNORECASE)


@dataclass
class Features:
    total_pkts: int = 0
    icmp_echo: int = 0
    icmp_other: int = 0
    syn_pkts: int = 0
    completed_handshakes: int = 0
    odd_flag_pkts: int = 0
    dst_ips: set = field(default_factory=set)
    dst_ports: set = field(default_factory=set)
    ssh_failures: int = 0
    http_errors: int = 0
    sqli_hits: int = 0


def classify(f: Features):
    """Return (mitre_id, title) in specificity order or None."""
    c = CFG
    if f.sqli_hits >= c["sqli_hits"]:
        return "T1190", "SQL Injection / Web Exploit Probing"
    if f.ssh_failures >= c["ssh_failures"]:
        return "T1110.001", "SSH Credential Brute-Force"
    if f.http_errors >= c["http_errors"]:
        return "T1595.003", "Web Directory / Vulnerability Fuzzing"
    if (
        len(f.dst_ips) <= 1
        and f.icmp_echo >= c["icmp_flood_min"]
        and f.icmp_echo >= f.total_pkts * c["icmp_flood_ratio"]
    ):
        return "T1498", "ICMP Network Denial of Service Flood"
    if (
        f.syn_pkts >= c["syn_flood_min"]
        and len(f.dst_ports) <= c["syn_flood_max_ports"]
        and f.completed_handshakes <= f.syn_pkts * c["syn_flood_max_completed"]
    ):
        return "T1498.001", "Direct Network Flood (TCP SYN)"
    if f.odd_flag_pkts >= c["fingerprint_odd_pkts"] or f.icmp_other >= 1:
        return "T1592.002", "OS & Service Version Fingerprinting"
    if len(f.dst_ports) >= c["scan_min_ports"]:
        return "T1046", "Network Port & Service Discovery"
    return None


def read_new_lines(log_path: str) -> str:
    if not os.path.exists(log_path):
        return ""
    size = os.path.getsize(log_path)
    last_pos = FILE_OFFSETS.get(log_path, size)
    if size < last_pos:
        last_pos = 0
    with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
        f.seek(last_pos)
        data = f.read()
        FILE_OFFSETS[log_path] = f.tell()
    return data


def prune_count(key, now: float) -> int:
    q = LOG_HISTORY[key]
    while q and (now - q[0]) > LOG_WINDOW_SECONDS:
        q.popleft()
    return len(q)


def dispatch_alert(alert: dict):
    target = alert["target"]
    if target.count(".") == 3 and is_ip_blocked(target):
        log_repeat_attack(target, alert["rule_id"], alert["rule_title"])
        return
    print(f"[L1 VERIFIED] {alert['rule_id']} ({alert['rule_title']} | {alert['mitre_hint']}) -> Sending to n8n...")
    try:
        resp = requests.post(N8N_WEBHOOK_URL, json=alert, timeout=30)
        ai_decision = json.loads(resp.text)
        ai_decision["rule_id"] = alert["rule_id"]
        ai_decision["target"] = alert["target"]
        ai_decision["mitre_attack"] = alert["mitre_hint"]
        enqueue_incident(ai_decision, layer1_verified=True)
    except Exception as e:
        print(f"[ERROR] Failed to process n8n response: {e}")


def capture_and_detect():
    print("\n[*] Layer 1 Sensor active on any (15s capture window)...")
    cmd = [
        "tshark", "-i", "any", "-p", "-a", "duration:15",
        "-Y", f"ip.addr == {SERVER_IP} and not tcp.port == 5678",
        "-T", "fields",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "tcp.dstport",
        "-e", "tcp.srcport",
        "-e", "tcp.flags",
        "-e", "icmp.type",
        "-E", "header=y",
        "-E", "separator=,",
    ]
    result = subprocess.run(cmd, capture_output=True, text=True)
    reader = csv.DictReader(io.StringIO(result.stdout))
    per_ip = defaultdict(Features)

    for row in reader:
        src = (row.get("ip.src") or "").strip()
        dst = (row.get("ip.dst") or "").strip()
        dport = (row.get("tcp.dstport") or "").strip()
        sport = (row.get("tcp.srcport") or "").strip()
        flags_raw = (row.get("tcp.flags") or "").strip()
        icmp_t = (row.get("icmp.type") or "").strip()

        if src == SERVER_IP and dst and flags_raw:
            try:
                fv = int(flags_raw, 16)
            except ValueError:
                fv = -1
            if (fv & 0x12) == 0x12 and sport in {"22", "80", "443"}:
                per_ip[dst].completed_handshakes += 1
            continue

        if not src or src == SERVER_IP:
            continue

        feat = per_ip[src]
        feat.total_pkts += 1
        if dst:
            feat.dst_ips.add(dst)
        if dport.isdigit():
            feat.dst_ports.add(int(dport))

        if icmp_t == "8":
            feat.icmp_echo += 1
        elif icmp_t in {"13", "15", "17"}:
            feat.icmp_other += 1

        if flags_raw:
            try:
                fv = int(flags_raw, 16)
            except ValueError:
                fv = -1
            if fv >= 0:
                if (fv & 0x02) and not (fv & 0x10):
                    feat.syn_pkts += 1
                elif fv in {0x00, 0x01, 0x10, 0x29}:
                    feat.odd_flag_pkts += 1

    now = time.time()
    local_alerts = []

    auth_text = read_new_lines("/var/log/auth.log")
    for line in auth_text.splitlines():
        m_ssh = SSH_FAIL_RE.search(line)
        if m_ssh:
            ip = m_ssh.group(1)
            LOG_HISTORY[("ssh", ip)].append(now)
            per_ip[ip]
        m_sudo = SUDO_ESC_RE.search(line)
        if m_sudo:
            user = m_sudo.group(1)
            local_alerts.append({
                "rule_id": "LIN-002",
                "rule_title": "Unauthorized Sudo Privilege Escalation",
                "src_ip": SERVER_IP,
                "target": user,
                "threat_intel_ip": "185.220.101.4",
                "mitre_hint": "T1548.003",
                "sanitized_sample": sanitize_text(line),
            })
        m_user = NEW_USER_RE.search(line)
        if m_user:
            user = m_user.group(1)
            local_alerts.append({
                "rule_id": "LIN-003",
                "rule_title": "Local Persistence Account Created",
                "src_ip": SERVER_IP,
                "target": user,
                "threat_intel_ip": "185.220.101.4",
                "mitre_hint": "T1136.001",
                "sanitized_sample": sanitize_text(line),
            })

    web_text = read_new_lines("/var/log/apache2/access.log")
    for line in web_text.splitlines():
        m_web = APACHE_RE.match(line)
        if not m_web:
            continue
        ip, path, status = m_web.group(1), m_web.group(2), m_web.group(3)
        if sqli_in(path) or "sqlmap" in line.lower():
            LOG_HISTORY[("sqli", ip)].append(now)
            per_ip[ip]
        elif status in {"401", "403", "404", "500"}:
            LOG_HISTORY[("http_err", ip)].append(now)
            per_ip[ip]

    for alert in local_alerts:
        dispatch_alert(alert)

    for src_ip, feat in list(per_ip.items()):
        feat.ssh_failures = prune_count(("ssh", src_ip), now)
        feat.sqli_hits = prune_count(("sqli", src_ip), now)
        feat.http_errors = prune_count(("http_err", src_ip), now)
        verdict = classify(feat)
        if not verdict:
            continue
        mitre_id, title = verdict
        if mitre_id == "T1110.001":
            LOG_HISTORY[("ssh", src_ip)].clear()
        elif mitre_id == "T1190":
            LOG_HISTORY[("sqli", src_ip)].clear()
        elif mitre_id == "T1595.003":
            LOG_HISTORY[("http_err", src_ip)].clear()

        dispatch_alert({
            "rule_id": RULE_ID_BY_MITRE.get(mitre_id, "NET-001"),
            "rule_title": title,
            "src_ip": src_ip,
            "target": src_ip,
            "threat_intel_ip": "185.220.101.4" if src_ip.startswith("10.0.") else src_ip,
            "packet_count_15s": feat.total_pkts,
            "unique_ports_targeted": len(feat.dst_ports),
            "sample_ports": sorted(feat.dst_ports)[:10],
            "ssh_failures": feat.ssh_failures,
            "sqli_hits": feat.sqli_hits,
            "http_errors": feat.http_errors,
            "mitre_hint": mitre_id,
        })


def run_self_test():
    T = {
        "1 nmap -sS -F":      (Features(total_pkts=120, syn_pkts=100, dst_ips={"B"}, dst_ports=set(range(100))), "T1046"),
        "2 nmap -sV -O":      (Features(total_pkts=1500, syn_pkts=1000, odd_flag_pkts=6, icmp_other=2, dst_ips={"B"}, dst_ports=set(range(1000))), "T1592.002"),
        "3 hydra ssh":        (Features(total_pkts=300, syn_pkts=40, completed_handshakes=40, dst_ips={"B"}, dst_ports={22}, ssh_failures=60), "T1110.001"),
        "4 gobuster/nikto":   (Features(total_pkts=900, syn_pkts=50, completed_handshakes=50, dst_ips={"B"}, dst_ports={80}, http_errors=400), "T1595.003"),
        "5 sqlmap":           (Features(total_pkts=200, dst_ips={"B"}, dst_ports={80}, sqli_hits=40, http_errors=3), "T1190"),
        "6 hping3 SYN flood": (Features(total_pkts=5000, syn_pkts=5000, dst_ips={"B"}, dst_ports={80}), "T1498.001"),
        "7 ping -f":          (Features(total_pkts=100, icmp_echo=100, dst_ips={"B"}), "T1498"),
        "N big download":     (Features(total_pkts=5000, syn_pkts=2, completed_handshakes=2, dst_ips={"B"}, dst_ports={443}), None),
        "N ping sweep":       (Features(total_pkts=254, icmp_echo=254, dst_ips={str(i) for i in range(254)}), None),
        "N 3 pings":          (Features(total_pkts=3, icmp_echo=3, dst_ips={"B"}), None),
    }
    bad = 0
    for name, (feat, want) in T.items():
        got = classify(feat)
        got_id = got[0] if got else None
        ok = got_id == want
        bad += not ok
        print(f"{'PASS' if ok else 'FAIL'}  {name:20s} -> {got_id}")
    assert sqli_in("/page.php?id=1%27%20OR%201%3D1--") and sqli_in("/x?id=1%20UNION%20SELECT%201,2")
    assert not sqli_in("/index.html")
    raise SystemExit(bad)


if __name__ == "__main__":
    import sys
    if "--test" in sys.argv:
        run_self_test()
    read_new_lines("/var/log/auth.log")
    read_new_lines("/var/log/apache2/access.log")
    print("[+] Layer 1 Sensor started (rule-ordered 7-attack classifier + 15m log windows).")
    while True:
        capture_and_detect()
