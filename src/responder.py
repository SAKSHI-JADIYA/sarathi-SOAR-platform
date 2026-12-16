import ipaddress
import json
import os
import subprocess
import uuid
from datetime import datetime, timezone
from mitre_lookup import verify_mitre_id

SAFE_IPS = {"127.0.0.1", "10.0.0.20", "10.0.4.2", "192.168.56.1"}
SAFE_USERS = {"root", "ubuntu", "sakshi", "admin", "syslog", "www-data"}
INCIDENTS_FILE = "data/incidents.jsonl"
REPEATS_FILE = "data/repeat_attacks.jsonl"

os.makedirs("data", exist_ok=True)

def now_iso():
    return datetime.now(timezone.utc).isoformat()

def is_valid_ip(ip_str):
    try:
        ipaddress.ip_address(ip_str)
        return True
    except ValueError:
        return False

def is_ip_blocked(ip_str):
    res = subprocess.run(["sudo", "ufw", "status"], capture_output=True, text=True)
    for line in res.stdout.splitlines():
        if ip_str in line and "DENY" in line:
            return True
    return False

def append_jsonl(path, record):
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")

def log_repeat_attack(source_target, rule_id, detail):
    entry = {
        "timestamp": now_iso(),
        "target": source_target,
        "rule_id": rule_id,
        "status": "ALREADY_BLOCKED_SUPPRESSED",
        "detail": detail,
    }
    append_jsonl(REPEATS_FILE, entry)
    print(f"[REPEAT BLOCK] {source_target} is ALREADY BLOCKED ({rule_id}) -> logged to {REPEATS_FILE}; skipping AI/approval.")

def enqueue_incident(ai_decision: dict, layer1_verified: bool):
    action = ai_decision.get("recommended_action", "ESCALATE_HUMAN")
    target = str(ai_decision.get("target", "")).strip()
    priority = ai_decision.get("priority", "P3")
    mitre_info = verify_mitre_id(ai_decision.get("mitre_attack", "T1046"))

    if action == "BLOCK_IP" and (not is_valid_ip(target) or target in SAFE_IPS):
        status = "GUARDRAIL_BLOCKED"
    elif action == "LOCK_USER" and (not target.isalnum() or target in SAFE_USERS):
        status = "GUARDRAIL_BLOCKED"
    elif not layer1_verified or action == "ESCALATE_HUMAN":
        status = "ANALYST_REVIEW"
    else:
        status = "PENDING_APPROVAL"

    incident = {
        "incident_id": str(uuid.uuid4())[:8],
        "timestamp": now_iso(),
        "priority": priority,
        "rule_id": ai_decision.get("rule_id", "UNKNOWN"),
        "what_happened": ai_decision.get("what_happened", ""),
        "reason": ai_decision.get("reason", ""),
        "mitre_id": mitre_info["mitre_id"],
        "mitre_name": mitre_info["name"],
        "mitre_tactics": mitre_info["tactics"],
        "mitre_url": mitre_info["url"],
        "recommended_action": action,
        "target": target,
        "status": status,
    }
    append_jsonl(INCIDENTS_FILE, incident)
    print(f"[{priority} | {status}] ID={incident['incident_id']} {mitre_info['mitre_id']} -> {action} {target} (queued; scanner continues)")
    return incident

def apply_approved_action(incident: dict):
    action = incident["recommended_action"]
    target = incident["target"]
    if action == "BLOCK_IP" and is_valid_ip(target) and target not in SAFE_IPS:
        subprocess.run(["sudo", "ufw", "deny", "from", target], check=True)
        return f"BLOCKED {target}"
    if action == "LOCK_USER" and target.isalnum() and target not in SAFE_USERS:
        subprocess.run(["sudo", "usermod", "-L", target], check=True)
        return f"LOCKED {target}"
    return "NO_ACTION"
