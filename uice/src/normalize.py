"""
M1 - Data Layer: Normalization Layer
--------------------------------------------------
Converts each source's native shape into a NormalizedEvent. This is the
adapter layer - it's the only place in the codebase that needs to know
what a raw Splunk/Sysmon/Entra/mail-gateway record actually looks like.
Everything downstream (correlation, MITRE mapping, AI layer) only ever
sees NormalizedEvent objects, regardless of source.
"""

import json
import os
from schema import NormalizedEvent
from phishing_detector import score_email

RAW_DIR = os.path.join(os.path.dirname(__file__), "..", "data", "raw")


def normalize_email(records):
    out = []
    for r in records:
        verdict = score_email(r)  # M4: real phishing scoring, not a hardcoded flag
        severity = "high" if verdict["verdict"] == "phishing" else (
                   "medium" if verdict["verdict"] == "suspicious" else "info")
        r_with_verdict = {**r, "phishing_score": verdict["score"], "phishing_signals": verdict["signals"]}
        out.append(NormalizedEvent(
            timestamp=r["timestamp"],
            source="email",
            event_type="email_received",
            user=r["recipient"].split("@")[0],
            email_subject=r["subject"],
            email_sender=r["sender"],
            severity_hint=severity,
            raw=r_with_verdict,
        ))
    return out


def normalize_identity(records):
    out = []
    for r in records:
        out.append(NormalizedEvent(
            timestamp=r["timestamp"],
            source="identity",
            event_type="login",
            user=r["user"],
            src_ip=r["src_ip"],
            host=r.get("device"),
            severity_hint="high" if not r["mfa"] or r["device"] == "UNRECOGNIZED-DEVICE" else "info",
            raw=r,
        ))
    return out


def normalize_edr(records):
    out = []
    for r in records:
        etype_map = {
            "ProcessCreate": "process_create",
            "ProcessAccess": "process_access",
            "NetworkConnect": "network_connection",
        }
        out.append(NormalizedEvent(
            timestamp=r["timestamp"],
            source="edr",
            event_type=etype_map.get(r["event_type"], r["event_type"]),
            host=r.get("host"),
            user=r.get("user"),
            dst_ip=r.get("dst_ip"),
            process_name=r.get("image"),
            parent_process=r.get("parent_image"),
            severity_hint="high" if r["event_type"] == "ProcessAccess" and "lsass" in r.get("target_image", "").lower() else "info",
            raw=r,
        ))
    return out


def normalize_siem(records):
    out = []
    for r in records:
        if r["sourcetype"] == "firewall":
            out.append(NormalizedEvent(
                timestamp=r["timestamp"], source="siem", event_type="network_connection",
                host=r.get("host"), src_ip=r.get("src_ip"), dst_ip=r.get("dst_ip"),
                severity_hint="info", raw=r,
            ))
        elif r["sourcetype"] == "dns":
            out.append(NormalizedEvent(
                timestamp=r["timestamp"], source="siem", event_type="dns_query",
                host=r.get("host"), dst_ip=r.get("resolved_ip"),
                severity_hint="info", raw=r,
            ))
        elif r["sourcetype"] == "threat_intel":
            out.append(NormalizedEvent(
                timestamp=r["timestamp"], source="siem", event_type="threat_intel_match",
                dst_ip=r.get("indicator"),
                severity_hint="high" if r.get("confidence", 0) > 70 else "medium",
                raw=r,
            ))
    return out


def load_all_normalized():
    with open(os.path.join(RAW_DIR, "email.json")) as f:
        email = normalize_email(json.load(f))
    with open(os.path.join(RAW_DIR, "identity_logs.json")) as f:
        identity = normalize_identity(json.load(f))
    with open(os.path.join(RAW_DIR, "edr_events.json")) as f:
        edr = normalize_edr(json.load(f))
    with open(os.path.join(RAW_DIR, "siem_logs.json")) as f:
        siem = normalize_siem(json.load(f))

    all_events = email + identity + edr + siem
    all_events.sort(key=lambda e: e.timestamp)
    return all_events


if __name__ == "__main__":
    events = load_all_normalized()
    print(f"Total normalized events: {len(events)}")
    high_sev = [e for e in events if e.severity_hint == "high"]
    print(f"High-severity-hint events: {len(high_sev)}")
    for e in high_sev:
        print(f"  [{e.source:8s}] {e.timestamp}  {e.event_type:20s} host={e.host} user={e.user}")
