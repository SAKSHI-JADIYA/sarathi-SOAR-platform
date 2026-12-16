"""Allowlisted Host-Only control daemon for the Windows Streamlit SOC dashboard."""
import fcntl
import hmac
import json
import os
import signal
import subprocess
import sys
from collections import deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE_DIR = "/home/sakshi/soc-agent"
SRC_DIR = os.path.join(BASE_DIR, "src")
DATA_DIR = os.path.join(BASE_DIR, "data")
INCIDENTS_PATH = os.path.join(DATA_DIR, "incidents.jsonl")
REPEATS_PATH = os.path.join(DATA_DIR, "repeat_attacks.jsonl")
AUDIT_PATH = os.path.join(DATA_DIR, "audit_log.jsonl")
SENSOR_LOG_PATH = os.path.join(DATA_DIR, "sensor.log")
MITRE_CACHE_PATH = os.path.join(BASE_DIR, "mitre_cache.json")
TOKEN_PATH = os.path.join(BASE_DIR, ".agent_token")

BIND_HOST = "192.168.56.101"
BIND_PORT = 9090

sys.path.insert(0, SRC_DIR)
from responder import SAFE_IPS, SAFE_USERS, apply_approved_action, is_valid_ip  # noqa: E402

with open(TOKEN_PATH, "r", encoding="utf-8") as tf:
    API_TOKEN = tf.read().strip()

os.makedirs(DATA_DIR, exist_ok=True)
SENSOR_PROC = None
SENSOR_LOG_FH = None


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def read_jsonl(path: str) -> list:
    if not os.path.exists(path):
        return []
    rows = []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        fcntl.flock(f.fileno(), fcntl.LOCK_SH)
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        fcntl.flock(f.fileno(), fcntl.LOCK_UN)
    return rows


def append_audit(actor: str, action: str, target: str, result: str):
    entry = {
        "timestamp": now_iso(),
        "actor": actor,
        "action": action,
        "target": target,
        "result": result,
    }
    with open(AUDIT_PATH, "a", encoding="utf-8") as f:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        f.write(json.dumps(entry) + "\n")
        fcntl.flock(f.fileno(), fcntl.LOCK_UN)


def update_incident_status(incident_id: str, new_status: str, note: str = ""):
    if not os.path.exists(INCIDENTS_PATH):
        return None
    updated = None
    with open(INCIDENTS_PATH, "r+", encoding="utf-8") as f:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        rows = [json.loads(ln) for ln in f if ln.strip()]
        for row in rows:
            if row.get("incident_id") == incident_id:
                row["status"] = new_status
                row["resolved_at"] = now_iso()
                if note:
                    row["resolution_note"] = note
                updated = row
                break
        f.seek(0)
        f.truncate()
        for row in rows:
            f.write(json.dumps(row) + "\n")
        fcntl.flock(f.fileno(), fcntl.LOCK_UN)
    return updated


def tail_lines(path: str, count: int = 50) -> list:
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        return [ln.rstrip("\n") for ln in deque(f, maxlen=count)]


def sensor_running() -> bool:
    return SENSOR_PROC is not None and SENSOR_PROC.poll() is None


def load_mitre_cache() -> dict:
    if not os.path.exists(MITRE_CACHE_PATH):
        return {}
    with open(MITRE_CACHE_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def ufw_rules() -> list:
    res = subprocess.run(["ufw", "status", "numbered"], capture_output=True, text=True)
    return [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]


def ensure_network() -> str:
    ip_check = subprocess.run(["ip", "-4", "-br", "addr", "show", "enp0s3"], capture_output=True, text=True)
    if "10.0.0.20/24" not in ip_check.stdout:
        up_res = subprocess.run(["nmcli", "con", "up", "soc-lab"], capture_output=True, text=True)
        if up_res.returncode != 0:
            subprocess.run(["ip", "addr", "replace", "10.0.0.20/24", "dev", "enp0s3"], check=False)
            subprocess.run(["ip", "link", "set", "enp0s3", "up"], check=False)
    final_check = subprocess.run(["ip", "-4", "-br", "addr", "show", "enp0s3"], capture_output=True, text=True)
    return final_check.stdout.strip()


def start_sensor() -> str:
    global SENSOR_PROC, SENSOR_LOG_FH
    if sensor_running():
        return f"already_running (pid={SENSOR_PROC.pid})"
    SENSOR_LOG_FH = open(SENSOR_LOG_PATH, "a", encoding="utf-8", buffering=1)
    SENSOR_PROC = subprocess.Popen(
        ["python3", "-u", "src/soc_monitor.py"],
        cwd=BASE_DIR,
        stdout=SENSOR_LOG_FH,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    return f"started (pid={SENSOR_PROC.pid})"


def stop_sensor() -> str:
    global SENSOR_PROC, SENSOR_LOG_FH
    if not sensor_running():
        return "not_running"
    os.killpg(os.getpgid(SENSOR_PROC.pid), signal.SIGTERM)
    SENSOR_PROC.wait(timeout=5)
    SENSOR_PROC = None
    if SENSOR_LOG_FH:
        SENSOR_LOG_FH.close()
        SENSOR_LOG_FH = None
    return "stopped"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def _authorized(self) -> bool:
        header = self.headers.get("Authorization", "")
        return hmac.compare_digest(header, f"Bearer {API_TOKEN}")

    def _send(self, code: int, payload: dict):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self._authorized():
            self._send(401, {"error": "unauthorized"})
            return
        if self.path == "/state":
            self._send(200, {
                "sensor_running": sensor_running(),
                "sensor_pid": SENSOR_PROC.pid if sensor_running() else None,
                "enp0s3": subprocess.run(
                    ["ip", "-4", "-br", "addr", "show", "enp0s3"], capture_output=True, text=True
                ).stdout.strip(),
                "ufw_status": ufw_rules(),
                "incidents": read_jsonl(INCIDENTS_PATH),
                "repeats": read_jsonl(REPEATS_PATH),
                "audit": read_jsonl(AUDIT_PATH),
                "stdout_tail": tail_lines(SENSOR_LOG_PATH, 50),
                "mitre_cache": load_mitre_cache(),
            })
            return
        if self.path == "/sensor_log":
            raw = ""
            if os.path.exists(SENSOR_LOG_PATH):
                with open(SENSOR_LOG_PATH, "r", encoding="utf-8", errors="ignore") as lf:
                    raw = lf.read()
            self._send(200, {"sensor_log": raw})
            return
        self._send(404, {"error": "not_found"})

    def do_POST(self):
        if not self._authorized():
            self._send(401, {"error": "unauthorized"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        actor = str(body.get("actor", "analyst"))

        if self.path == "/action/ensure_network":
            res = ensure_network()
            append_audit(actor, "ensure_network", "enp0s3", res)
            self._send(200, {"ok": True, "result": res})
            return
        if self.path == "/action/start_sensor":
            ensure_network()
            res = start_sensor()
            append_audit(actor, "start_sensor", "soc_monitor.py", res)
            self._send(200, {"ok": True, "result": res})
            return
        if self.path == "/action/stop_sensor":
            res = stop_sensor()
            append_audit(actor, "stop_sensor", "soc_monitor.py", res)
            self._send(200, {"ok": True, "result": res})
            return
        if self.path == "/action/approve_incident":
            inc_id = str(body.get("incident_id", ""))
            rows = read_jsonl(INCIDENTS_PATH)
            match = next((r for r in rows if r.get("incident_id") == inc_id), None)
            if not match or match.get("status") != "PENDING_APPROVAL":
                self._send(400, {"error": "incident_not_pending"})
                return
            result = apply_approved_action(match)
            req_action = match.get("recommended_action")
            req_target = match.get("target")
            resolved_count = 0
            with open(INCIDENTS_PATH, "r+", encoding="utf-8") as f:
                fcntl.flock(f.fileno(), fcntl.LOCK_EX)
                all_rows = [json.loads(ln) for ln in f if ln.strip()]
                for row in all_rows:
                    if (
                        row.get("status") == "PENDING_APPROVAL"
                        and row.get("recommended_action") == req_action
                        and row.get("target") == req_target
                    ):
                        row["status"] = "APPROVED_EXECUTED"
                        row["resolved_at"] = now_iso()
                        row["resolution_note"] = (
                            result if row.get("incident_id") == inc_id
                            else f"Auto-resolved with {inc_id} ({result})"
                        )
                        resolved_count += 1
                f.seek(0)
                f.truncate()
                for row in all_rows:
                    f.write(json.dumps(row) + "\n")
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)
            summary = f"{result} (resolved {resolved_count} matching incident(s))"
            append_audit(actor, "approve_incident", str(req_target), summary)
            self._send(200, {"ok": True, "result": summary})
            return
        if self.path == "/action/dismiss_incident":
            inc_id = str(body.get("incident_id", ""))
            updated = update_incident_status(inc_id, "DISMISSED", "Dismissed by analyst")
            if not updated:
                self._send(404, {"error": "not_found"})
                return
            append_audit(actor, "dismiss_incident", updated.get("target", ""), "DISMISSED")
            self._send(200, {"ok": True, "result": "DISMISSED"})
            return
        if self.path == "/action/block_ip":
            target = str(body.get("target", "")).strip()
            if not is_valid_ip(target) or target in SAFE_IPS:
                self._send(400, {"error": "invalid_or_protected_ip"})
                return
            subprocess.run(["ufw", "deny", "from", target], check=True)
            append_audit(actor, "block_ip", target, f"BLOCKED {target}")
            self._send(200, {"ok": True, "result": f"BLOCKED {target}"})
            return
        if self.path == "/action/unblock_ip":
            target = str(body.get("target", "")).strip()
            if not is_valid_ip(target):
                self._send(400, {"error": "invalid_ip"})
                return
            subprocess.run(["ufw", "delete", "deny", "from", target], check=False)
            append_audit(actor, "unblock_ip", target, f"UNBLOCKED {target}")
            self._send(200, {"ok": True, "result": f"UNBLOCKED {target}"})
            return
        if self.path == "/action/unlock_user":
            target = str(body.get("target", "")).strip()
            if not target.isalnum() or target in SAFE_USERS:
                self._send(400, {"error": "invalid_or_protected_user"})
                return
            subprocess.run(["usermod", "-U", target], check=False)
            append_audit(actor, "unlock_user", target, f"UNLOCKED {target}")
            self._send(200, {"ok": True, "result": f"UNLOCKED {target}"})
            return
        self._send(404, {"error": "not_found"})


if __name__ == "__main__":
    server = ThreadingHTTPServer((BIND_HOST, BIND_PORT), Handler)
    print(f"[+] soc-agentd listening on http://{BIND_HOST}:{BIND_PORT}")
    server.serve_forever()
