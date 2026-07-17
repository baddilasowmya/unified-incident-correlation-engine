"""
M4 - Phishing Detector
--------------------------------------------------
A standalone, explainable phishing risk scorer for inbound email - this is
the module that detects the INITIAL ACCESS vector (T1566), before anything
else in the chain has happened yet. In a real SOC this is the earliest
possible point of detection, so making it good matters.

Design choice: weighted heuristic scoring, not a black-box ML classifier.
Reasons this is the right call for this project:
  1. Explainability - every score comes with WHY, which is required for the
     human-approval gate later, and for justifying results to an interviewer.
  2. Zero-cost / zero-training-data-needed - works immediately on synthetic
     or real sample data without needing a labeled training corpus.
  3. This mirrors how real mail security gateways actually work under the
     hood (Proofpoint, Mimecast, M365 Defender all combine SPF/DKIM/DMARC
     checks + heuristic content scoring + threat intel, not pure ML).

Each signal is scored 0-1 and weighted; final score >= 0.5 = phishing.
"""

import re
import sys, os
sys.path.append(os.path.dirname(__file__))

URGENCY_KEYWORDS = [
    "urgent", "immediately", "verify now", "act now", "suspended",
    "will be locked", "expires today", "click here", "confirm your account",
    "unusual activity", "password expires",
]

# lightweight lookalike-domain heuristic: known-good corp domain vs sender domain
TRUSTED_DOMAIN = "corp.local"


def _domain_of(email_addr: str) -> str:
    return email_addr.split("@")[-1].lower() if "@" in email_addr else ""


def _looks_like_lookalike(sender_domain: str, trusted=TRUSTED_DOMAIN) -> bool:
    if sender_domain == trusted:
        return False
    # crude lookalike heuristic: shares a substring with the trusted brand/company name
    company = trusted.split(".")[0]
    return company in sender_domain and sender_domain != trusted


def score_email(email_record: dict) -> dict:
    signals = []
    score = 0.0

    # 1. SPF/DKIM authentication failures - strong technical signal
    if not email_record.get("spf_pass", True):
        signals.append(("SPF authentication failed", 0.20))
        score += 0.20
    if not email_record.get("dkim_pass", True):
        signals.append(("DKIM authentication failed", 0.15))
        score += 0.15

    # 2. Reply-To mismatch (classic BEC/phishing indicator)
    if email_record.get("reply_to_mismatch", False):
        signals.append(("Reply-To domain mismatch", 0.15))
        score += 0.15

    # 3. Lookalike sender domain
    sender_domain = _domain_of(email_record.get("sender", ""))
    if _looks_like_lookalike(sender_domain):
        signals.append((f"Sender domain '{sender_domain}' resembles trusted domain (lookalike)", 0.25))
        score += 0.25

    # 4. Urgency / social-engineering language in subject + body
    text = (email_record.get("subject", "") + " " + email_record.get("body_snippet", "")).lower()
    hits = [kw for kw in URGENCY_KEYWORDS if kw in text]
    if hits:
        weight = min(0.05 * len(hits), 0.20)
        signals.append((f"Urgency/social-engineering language detected: {hits}", weight))
        score += weight

    # 5. Suspicious links (non-corp domain links asking for credentials)
    links = email_record.get("links", [])
    suspicious_links = [l for l in links if TRUSTED_DOMAIN not in l]
    if suspicious_links:
        signals.append((f"Contains link(s) to non-corporate domain: {suspicious_links}", 0.15))
        score += 0.15

    score = min(round(score, 2), 1.0)
    verdict = "phishing" if score >= 0.5 else ("suspicious" if score >= 0.25 else "benign")

    return {
        "message_id": email_record.get("message_id"),
        "score": score,
        "verdict": verdict,
        "signals": signals,
    }


def score_all(email_records: list) -> list:
    return [score_email(r) for r in email_records]


if __name__ == "__main__":
    import json
    raw_dir = os.path.join(os.path.dirname(__file__), "..", "data", "raw")
    with open(os.path.join(raw_dir, "email.json")) as f:
        emails = json.load(f)

    results = score_all(emails)
    flagged = [r for r in results if r["verdict"] != "benign"]

    print(f"Scored {len(results)} emails, flagged {len(flagged)} as suspicious/phishing\n")
    for r in flagged:
        print(f"{r['message_id']}  score={r['score']}  verdict={r['verdict'].upper()}")
        for reason, weight in r["signals"]:
            print(f"    +{weight:.2f}  {reason}")
        print()
