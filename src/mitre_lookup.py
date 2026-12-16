import os
import json
import requests

GH_HOST = "raw." + "githubusercontent.com"
MITRE_STIX_URL = f"https://{GH_HOST}/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
CACHE_FILE = "mitre_cache.json"

def load_mitre_database():
    if os.path.exists(CACHE_FILE):
        with open(CACHE_FILE, "r", encoding="utf-8") as f:
            return json.load(f)

    print("[*] Syncing live MITRE ATT&CK framework from official STIX repository...")
    resp = requests.get(MITRE_STIX_URL, timeout=30)
    resp.raise_for_status()
    stix_objects = resp.json().get("objects", [])

    mitre_map = {}
    for obj in stix_objects:
        if obj.get("type") == "attack-pattern" and not obj.get("revoked", False):
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    tid = ref.get("external_id")
                    tactics = [p["phase_name"].replace("-", " ").title() for p in obj.get("kill_chain_phases", [])]
                    mitre_map[tid] = {
                        "mitre_id": tid,
                        "name": obj.get("name"),
                        "tactics": ", ".join(tactics),
                        "url": ref.get("url")
                    }

    with open(CACHE_FILE, "w", encoding="utf-8") as f:
        json.dump(mitre_map, f, indent=2)
    print(f"[+] Cached {len(mitre_map)} official MITRE ATT&CK techniques.")
    return mitre_map

def verify_mitre_id(tid: str) -> dict:
    db = load_mitre_database()
    clean_id = tid.strip().upper().split()[0]
    return db.get(clean_id, {
        "mitre_id": clean_id,
        "name": "Custom / Unverified Technique",
        "tactics": "Unknown",
        "url": "https://mitre.org"
    })
