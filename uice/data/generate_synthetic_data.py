"""
M1 - Data Layer: Synthetic Data Generator
--------------------------------------------------
Generates realistic, tool-shaped raw data for 4 sources, modeling ONE
attack chain end-to-end, buried inside normal background noise (so the
correlation engine actually has to work, not just read a clean list).

Attack story simulated (matches real-world pattern from industry research):
  1. Phishing email lands in user's inbox (initial access - T1566)
  2. User's credentials get used to log in from an unusual location (T1078)
  3. Endpoint shows credential-dumping-like process behavior (T1003)
  4. Endpoint beacons out to a C2 IP (T1071)
  5. Attempted lateral movement to a second host (T1021)

Each source is generated the way that REAL tool would emit it:
  - email.json     -> shaped like a mail gateway log
  - siem_logs.json  -> shaped like Splunk/Elastic network+auth events
  - edr_events.json -> shaped like Sysmon/CrowdStrike process events
  - identity_logs.json -> shaped like Entra ID / Okta sign-in logs

Run: python3 generate_synthetic_data.py
Outputs JSON files into ./raw/
"""

import json
import os
import random
from datetime import datetime, timedelta

random.seed(42)
OUT_DIR = os.path.join(os.path.dirname(__file__), "raw")
os.makedirs(OUT_DIR, exist_ok=True)

BASE_TIME = datetime(2026, 7, 10, 9, 0, 0)
VICTIM_USER = "j.smith"
VICTIM_HOST = "WIN-DESKTOP-04"
TARGET_HOST_2 = "WIN-SRV-DB01"          # lateral movement target
ATTACKER_IP = "198.51.100.23"           # C2 server
ANOMALOUS_LOGIN_IP = "203.0.113.77"     # geolocation attacker logged in from

BENIGN_USERS = ["a.khan", "r.patel", "m.chen", "s.gomez", "d.ivanov"]
BENIGN_HOSTS = ["WIN-DESKTOP-01", "WIN-DESKTOP-02", "WIN-DESKTOP-03", "WIN-LAPTOP-07"]


def ts(offset_minutes):
    return (BASE_TIME + timedelta(minutes=offset_minutes)).isoformat()


# ---------- 1. EMAIL (mail gateway log shape) ----------
def gen_email_logs():
    emails = []
    # THE malicious phishing email
    emails.append({
        "message_id": "MSG-88213",
        "timestamp": ts(0),
        "recipient": f"{VICTIM_USER}@corp.local",
        "sender": "it-support@corp-secure-login.com",   # lookalike domain
        "subject": "Urgent: Your password expires today - Verify Now",
        "body_snippet": "Click here immediately to verify your credentials or your account will be locked...",
        "attachments": [],
        "links": ["http://corp-secure-login.com/verify?u=jsmith"],
        "spf_pass": False,
        "dkim_pass": False,
        "reply_to_mismatch": True,
    })
    # benign noise emails
    subjects = ["Team lunch Friday", "Q3 report draft", "Meeting notes", "Server maintenance window", "Newsletter"]
    for i in range(12):
        emails.append({
            "message_id": f"MSG-{90000+i}",
            "timestamp": ts(random.randint(-500, 500)),
            "recipient": f"{random.choice(BENIGN_USERS)}@corp.local",
            "sender": f"colleague{i}@corp.local",
            "subject": random.choice(subjects),
            "body_snippet": "Regular internal correspondence.",
            "attachments": [],
            "links": [],
            "spf_pass": True,
            "dkim_pass": True,
            "reply_to_mismatch": False,
        })
    return emails


# ---------- 2. IDENTITY (Entra ID / Okta sign-in log shape) ----------
def gen_identity_logs():
    logins = []
    # legitimate morning login for victim (normal)
    logins.append({
        "event": "SignInLogs",
        "timestamp": ts(-30),
        "user": VICTIM_USER,
        "src_ip": "10.0.4.22",       # internal/corp IP
        "location": "Hyderabad, IN",
        "mfa": True,
        "result": "success",
        "device": VICTIM_HOST,
    })
    # THE anomalous login - credentials stolen via phishing, used remotely, minutes after click
    logins.append({
        "event": "SignInLogs",
        "timestamp": ts(6),
        "user": VICTIM_USER,
        "src_ip": ANOMALOUS_LOGIN_IP,
        "location": "Unknown (VPN exit - Eastern Europe)",
        "mfa": False,                 # MFA fatigue / legacy auth bypass
        "result": "success",
        "device": "UNRECOGNIZED-DEVICE",
    })
    # benign noise
    for i in range(15):
        logins.append({
            "event": "SignInLogs",
            "timestamp": ts(random.randint(-500, 500)),
            "user": random.choice(BENIGN_USERS),
            "src_ip": f"10.0.4.{random.randint(2,250)}",
            "location": "Hyderabad, IN",
            "mfa": True,
            "result": "success",
            "device": random.choice(BENIGN_HOSTS),
        })
    return logins


# ---------- 3. EDR (Sysmon-style process/network event shape) ----------
def gen_edr_events():
    events = []
    # user clicks link -> browser spawns nothing malicious directly, but shortly after,
    # credential dumping tool runs (simulating a dropped payload)
    events.append({
        "event_id": 1,
        "event_type": "ProcessCreate",
        "timestamp": ts(8),
        "host": VICTIM_HOST,
        "user": VICTIM_USER,
        "image": "C:\\Windows\\Temp\\update_svc.exe",
        "parent_image": "C:\\Program Files\\Google\\Chrome\\chrome.exe",
        "command_line": "update_svc.exe --dump lsass",
        "hashes": "SHA256=3f9a1c...b02e",
    })
    events.append({
        "event_id": 10,
        "event_type": "ProcessAccess",   # LSASS access = credential dumping (T1003)
        "timestamp": ts(9),
        "host": VICTIM_HOST,
        "user": VICTIM_USER,
        "image": "C:\\Windows\\Temp\\update_svc.exe",
        "target_image": "C:\\Windows\\System32\\lsass.exe",
        "access_granted": "0x1010",
    })
    # C2 beaconing right after credential dump
    events.append({
        "event_id": 3,
        "event_type": "NetworkConnect",
        "timestamp": ts(11),
        "host": VICTIM_HOST,
        "user": VICTIM_USER,
        "image": "C:\\Windows\\Temp\\update_svc.exe",
        "dst_ip": ATTACKER_IP,
        "dst_port": 443,
        "protocol": "TCP",
    })
    # attempted lateral movement to DB server using stolen creds
    events.append({
        "event_id": 3,
        "event_type": "NetworkConnect",
        "timestamp": ts(18),
        "host": VICTIM_HOST,
        "user": VICTIM_USER,
        "image": "C:\\Windows\\System32\\net.exe",
        "dst_ip": "10.0.5.10",   # internal IP of TARGET_HOST_2
        "dst_port": 445,          # SMB
        "protocol": "TCP",
        "command_line": f"net use \\\\{TARGET_HOST_2}\\C$ /user:{VICTIM_USER}",
    })
    # benign noise processes across other hosts
    benign_procs = ["explorer.exe", "outlook.exe", "teams.exe", "chrome.exe", "excel.exe"]
    for i in range(20):
        events.append({
            "event_id": 1,
            "event_type": "ProcessCreate",
            "timestamp": ts(random.randint(-500, 500)),
            "host": random.choice(BENIGN_HOSTS),
            "user": random.choice(BENIGN_USERS),
            "image": f"C:\\Program Files\\{random.choice(benign_procs)}",
            "parent_image": "C:\\Windows\\explorer.exe",
            "command_line": random.choice(benign_procs),
            "hashes": "SHA256=benign_hash",
        })
    return events


# ---------- 4. SIEM (Splunk/Elastic style aggregated network+firewall log shape) ----------
def gen_siem_logs():
    logs = []
    # firewall log matching the C2 beacon seen in EDR
    logs.append({
        "sourcetype": "firewall",
        "timestamp": ts(11),
        "src_ip": "10.0.4.55",   # internal IP of VICTIM_HOST
        "dst_ip": ATTACKER_IP,
        "dst_port": 443,
        "action": "allowed",
        "bytes_out": 48200,
        "host": VICTIM_HOST,
    })
    # DNS log - domain resolution for C2, known bad TLD pattern
    logs.append({
        "sourcetype": "dns",
        "timestamp": ts(10),
        "query": "upd-cdn-relay.net",
        "resolved_ip": ATTACKER_IP,
        "host": VICTIM_HOST,
        "query_type": "A",
    })
    # threat intel match log
    logs.append({
        "sourcetype": "threat_intel",
        "timestamp": ts(11),
        "indicator": ATTACKER_IP,
        "ioc_type": "ip",
        "feed": "AbuseIPDB",
        "confidence": 92,
        "categories": ["C2", "Malware Distribution"],
    })
    # benign firewall noise
    for i in range(25):
        logs.append({
            "sourcetype": "firewall",
            "timestamp": ts(random.randint(-500, 500)),
            "src_ip": f"10.0.4.{random.randint(2,250)}",
            "dst_ip": f"93.184.{random.randint(1,255)}.{random.randint(1,255)}",
            "dst_port": random.choice([443, 80]),
            "action": "allowed",
            "bytes_out": random.randint(500, 20000),
            "host": random.choice(BENIGN_HOSTS),
        })
    return logs


def main():
    datasets = {
        "email.json": gen_email_logs(),
        "identity_logs.json": gen_identity_logs(),
        "edr_events.json": gen_edr_events(),
        "siem_logs.json": gen_siem_logs(),
    }
    for filename, data in datasets.items():
        path = os.path.join(OUT_DIR, filename)
        with open(path, "w") as f:
            json.dump(data, f, indent=2)
        print(f"Wrote {len(data):3d} records -> {path}")

    print("\nGround truth (for evaluation later):")
    print(f"  Victim user:      {VICTIM_USER}")
    print(f"  Victim host:      {VICTIM_HOST}")
    print(f"  Attacker C2 IP:   {ATTACKER_IP}")
    print(f"  Lateral target:   {TARGET_HOST_2}")


if __name__ == "__main__":
    main()
