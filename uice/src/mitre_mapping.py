"""
M3 - MITRE ATT&CK Mapping
--------------------------------------------------
Takes an IncidentCluster (from M2) and matches its events against a
rule-based lookup table of MITRE ATT&CK techniques. This is what turns
"a pile of correlated logs" into "a named, industry-standard attack
narrative" - MITRE ATT&CK is the common language every real SOC, SIEM,
and EDR vendor already maps to, so this is what makes the output
credible to someone with a security background, not just "AI said so."

Design note: like the correlation engine, this is rule-based (pattern
matching on event_type + fields), not ML-based. That's a deliberate
choice - technique mapping needs to be explainable and auditable, and
a lookup table is easy to extend as you add more detection patterns.
"""

import sys, os
sys.path.append(os.path.dirname(__file__))
from schema import NormalizedEvent
from correlate import IncidentCluster, correlate
from normalize import load_all_normalized


# Each rule: (matcher function, technique_id, technique_name, tactic)
def _rule_phishing(e: NormalizedEvent):
    return e.source == "email" and e.severity_hint == "high"

def _rule_valid_accounts(e: NormalizedEvent):
    return (e.source == "identity" and e.event_type == "login"
            and (not e.raw.get("mfa", True) or e.raw.get("device") == "UNRECOGNIZED-DEVICE"))

def _rule_cred_dumping(e: NormalizedEvent):
    return (e.source == "edr" and e.event_type == "process_access"
            and "lsass" in str(e.raw.get("target_image", "")).lower())

def _rule_c2(e: NormalizedEvent):
    return e.source == "siem" and e.event_type == "threat_intel_match"

def _rule_c2_edr(e: NormalizedEvent):
    return e.source == "edr" and e.event_type == "network_connection" and e.dst_ip

def _rule_lateral_movement(e: NormalizedEvent):
    return (e.source == "edr" and e.event_type == "network_connection"
            and "net use" in str(e.raw.get("command_line", "")).lower())

MITRE_RULES = [
    (_rule_phishing,        "T1566.002", "Phishing: Spearphishing Link",         "Initial Access"),
    (_rule_valid_accounts,  "T1078",     "Valid Accounts (compromised creds)",   "Defense Evasion / Initial Access"),
    (_rule_cred_dumping,    "T1003.001", "OS Credential Dumping: LSASS Memory",  "Credential Access"),
    (_rule_c2,              "T1071.001", "Application Layer Protocol: Web (C2)","Command and Control"),
    (_rule_c2_edr,          "T1071",     "Application Layer Protocol (C2 beacon)", "Command and Control"),
    (_rule_lateral_movement,"T1021.002", "Remote Services: SMB/Windows Admin Shares", "Lateral Movement"),
]

# de-dupe: prefer the more specific C2 rule (threat-intel-confirmed) over the generic EDR one
def _dedupe_techniques(matches):
    ids_present = {m["technique_id"] for m in matches}
    if "T1071.001" in ids_present and "T1071" in ids_present:
        matches = [m for m in matches if not (m["technique_id"] == "T1071" and m not in
                   [x for x in matches if x["technique_id"] == "T1071.001"])]
        matches = [m for m in matches if m["technique_id"] != "T1071"]
    return matches


def map_cluster_to_mitre(cluster: IncidentCluster) -> dict:
    matches = []
    for event in cluster.events:
        for matcher, tid, tname, tactic in MITRE_RULES:
            if matcher(event):
                matches.append({
                    "technique_id": tid,
                    "technique_name": tname,
                    "tactic": tactic,
                    "matched_event_time": event.timestamp,
                    "matched_event_source": event.source,
                    "evidence": event.raw,
                })
    matches = _dedupe_techniques(matches)
    # order by kill-chain-ish tactic order for a readable narrative
    tactic_order = ["Initial Access", "Defense Evasion / Initial Access", "Credential Access",
                     "Command and Control", "Lateral Movement"]
    matches.sort(key=lambda m: tactic_order.index(m["tactic"]) if m["tactic"] in tactic_order else 99)

    return {
        "cluster_id": cluster.cluster_id,
        "kill_chain": matches,
        "technique_ids": [m["technique_id"] for m in matches],
        "tactics_covered": sorted(set(m["tactic"] for m in matches)),
    }


if __name__ == "__main__":
    events = load_all_normalized()
    clusters = correlate(events)
    for c in clusters:
        result = map_cluster_to_mitre(c)
        print(f"=== {result['cluster_id']} - MITRE ATT&CK Kill Chain ===")
        for step in result["kill_chain"]:
            print(f"  [{step['matched_event_time']}] {step['technique_id']:12s} "
                  f"{step['technique_name']:45s} (tactic: {step['tactic']})")
        print(f"\n  Tactics covered: {result['tactics_covered']}")
        print(f"  Technique IDs:   {result['technique_ids']}")
