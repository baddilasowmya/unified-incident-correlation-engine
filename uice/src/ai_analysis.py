"""
M5 - AI Reasoning Layer
--------------------------------------------------
Takes a correlated IncidentCluster (M2) + its MITRE ATT&CK kill chain (M3)
and produces the final analyst-facing output:
  1. A confidence score (0-100), broken down by contributing factor
  2. A human-readable incident narrative
  3. A recommended response playbook, mapped per-technique, with each
     action's own confidence and the specific evidence behind it

DESIGN PRINCIPLE (deliberate, not a limitation): this module NEVER executes
an action. Every recommended action carries requires_human_approval=True.
This matches the real industry consensus - "there will never be a fully
autonomous SOC" - the AI's job is to compress hours of manual correlation
into a reviewable recommendation, not to act unilaterally.

PLUGGABLE LLM DESIGN: generate_narrative() works out of the box with zero
cost using a template-based generator (deterministic, explainable, good
enough for a demo/report). If ANTHROPIC_API_KEY is set in the environment,
it will instead call the real Claude API to produce a more natural-language
narrative from the same structured evidence - same inputs, richer prose.
Nothing else in the pipeline needs to change either way.
"""

import os
import sys
from datetime import datetime

sys.path.append(os.path.dirname(__file__))
from correlate import IncidentCluster, correlate
from mitre_mapping import map_cluster_to_mitre
from normalize import load_all_normalized


# ---------------------------------------------------------------------------
# 1. CONFIDENCE SCORING
# ---------------------------------------------------------------------------
def compute_confidence(cluster: IncidentCluster, mitre_result: dict) -> dict:
    breakdown = []

    # more sources involved = more independent confirmation, not just one tool's opinion
    n_sources = len(set(e.source for e in cluster.events))
    source_score = min(n_sources * 15, 45)   # cap at 45 (4 sources = 45)
    breakdown.append((f"{n_sources} independent sources correlated", source_score))

    # kill chain coverage - more tactic stages confirmed = higher confidence this is real
    n_tactics = len(mitre_result["tactics_covered"])
    tactic_score = min(n_tactics * 8, 35)
    breakdown.append((f"{n_tactics} MITRE ATT&CK tactics confirmed in kill chain", tactic_score))

    # raw correlation strength (IP-overlap-heavy clusters score higher, see M2 weights)
    corr_score = min(cluster.correlation_score, 20)
    breakdown.append((f"Correlation strength score ({cluster.correlation_score})", corr_score))

    total = min(round(sum(s for _, s in breakdown)), 100)
    return {"total_confidence": total, "breakdown": breakdown}


# ---------------------------------------------------------------------------
# 2. RECOMMENDED ACTION PLAYBOOK (per MITRE technique)
# ---------------------------------------------------------------------------
def _get(evidence, *keys, default=None):
    for k in keys:
        if k in evidence:
            return evidence[k]
    return default


def generate_recommended_actions(cluster: IncidentCluster, mitre_result: dict) -> list:
    actions = []
    hosts = cluster.entities["hosts"]
    users = cluster.entities["users"]
    ips = cluster.entities["ips"]

    for step in mitre_result["kill_chain"]:
        tid, ev = step["technique_id"], step["evidence"]

        if tid == "T1566.002":
            actions.append({
                "action": f"Quarantine/delete phishing email (msg_id={_get(ev,'message_id')}) from all inboxes; "
                           f"block sender domain '{_get(ev,'sender','').split('@')[-1]}' at mail gateway",
                "technique_id": tid, "priority": "high",
                "reasoning": "Confirmed phishing indicators (SPF/DKIM fail, lookalike domain, credential-harvesting link)",
                "requires_human_approval": True,
            })
        elif tid == "T1078":
            for u in users:
                actions.append({
                    "action": f"Force password reset + revoke active sessions for user '{u}'; require MFA re-enrollment",
                    "technique_id": tid, "priority": "high",
                    "reasoning": "Login observed from unrecognized device without MFA shortly after phishing email opened",
                    "requires_human_approval": True,
                })
            login_ip = _get(ev, "src_ip")
            if login_ip:
                actions.append({
                    "action": f"Flag/monitor source IP '{login_ip}' (anomalous sign-in origin) - distinct from the "
                               f"malware C2 IP, this is the credential-theft login source, not a C2 channel",
                    "technique_id": tid, "priority": "medium",
                    "reasoning": "Anomalous geolocation + unrecognized device + no MFA at time of sign-in",
                    "requires_human_approval": True,
                })
        elif tid == "T1003.001":
            for h in hosts:
                if "UNRECOGNIZED" not in h:
                    actions.append({
                        "action": f"Isolate host '{h}' from network immediately (EDR containment)",
                        "technique_id": tid, "priority": "critical",
                        "reasoning": "LSASS memory access detected - active credential dumping in progress",
                        "requires_human_approval": True,
                    })
                    actions.append({
                        "action": f"Collect forensic memory image from '{h}' before remediation for IOC/root-cause analysis",
                        "technique_id": tid, "priority": "medium",
                        "reasoning": "Preserve evidence prior to containment actions per IR best practice",
                        "requires_human_approval": True,
                    })
        elif tid == "T1071.001":
            # pull the IP directly from THIS technique's own evidence (threat-intel indicator /
            # resolved_ip), not a loose prefix guess across every IP seen anywhere in the cluster -
            # otherwise unrelated IPs (e.g. the login source IP) get wrongly recommended for blocking
            c2_ip = _get(ev, "indicator", "resolved_ip", "dst_ip")
            if c2_ip:
                actions.append({
                    "action": f"Block IP '{c2_ip}' at perimeter firewall; add to threat-intel blocklist org-wide",
                    "technique_id": tid, "priority": "critical",
                    "reasoning": "Confirmed C2 destination via threat-intel feed match (AbuseIPDB) + DNS + EDR network telemetry",
                    "requires_human_approval": True,
                })
        elif tid == "T1021.002":
            actions.append({
                "action": f"Audit and, if unauthorized, disable SMB/admin-share access from affected host to internal servers; "
                           f"review DB server for signs of compromise",
                "technique_id": tid, "priority": "high",
                "reasoning": "Attempted lateral movement via SMB using compromised credentials",
                "requires_human_approval": True,
            })

    # cross-cutting / always-recommend actions once 2+ tactics confirmed (real IR practice)
    if len(mitre_result["tactics_covered"]) >= 3:
        actions.append({
            "action": "Threat-hunt across environment for the same file hash / C2 IP on other endpoints",
            "technique_id": "N/A", "priority": "medium",
            "reasoning": "Multi-stage confirmed attack - check for lateral spread beyond currently observed hosts",
            "requires_human_approval": True,
        })

    return actions


# ---------------------------------------------------------------------------
# 3. NARRATIVE GENERATION (template-based, zero-cost, deterministic)
# ---------------------------------------------------------------------------
def generate_narrative_template(cluster: IncidentCluster, mitre_result: dict, confidence: dict) -> str:
    s = cluster.summary_dict()
    lines = []
    lines.append(
        f"Incident {s['cluster_id']}: a multi-stage attack was reconstructed by correlating "
        f"{s['num_events']} events across {len(s['sources_involved'])} data sources "
        f"({', '.join(s['sources_involved'])}) between {s['start_time']} and {s['end_time']}."
    )
    lines.append(
        f"Affected user(s): {', '.join(s['users']) or 'n/a'}. "
        f"Affected host(s): {', '.join(s['hosts']) or 'n/a'}."
    )
    lines.append("\nReconstructed attack chain:")
    for i, step in enumerate(mitre_result["kill_chain"], 1):
        lines.append(f"  {i}. [{step['tactic']}] {step['technique_id']} - {step['technique_name']} "
                      f"(observed at {step['matched_event_time']})")

    lines.append(f"\nOverall confidence: {confidence['total_confidence']}/100, based on:")
    for reason, score in confidence["breakdown"]:
        lines.append(f"  - {reason}: +{score}")

    lines.append(
        "\nThis is a rule-based, evidence-linked reconstruction. All recommended actions below "
        "require human review and approval before execution - no containment action is taken automatically."
    )
    return "\n".join(lines)


def _build_evidence_and_prompt(cluster, mitre_result, confidence):
    """Shared by both LLM paths - same structured evidence in, regardless of which model answers."""
    import json
    evidence_summary = {
        "cluster": cluster.summary_dict(),
        "kill_chain": [
            {"technique_id": s["technique_id"], "technique_name": s["technique_name"],
             "tactic": s["tactic"], "time": s["matched_event_time"]}
            for s in mitre_result["kill_chain"]
        ],
        "confidence": confidence,
    }
    prompt = (
        "You are a SOC Tier-2 analyst assistant. Given this correlated, evidence-linked "
        "security incident (already correlated and MITRE-mapped by upstream rule-based systems - "
        "do not re-analyze raw logs, just summarize this structured evidence), write a concise, "
        "professional incident narrative (150-250 words) for a human analyst reviewing this before "
        "approving any response action. Do not invent facts not present in the evidence.\n\n"
        f"Evidence:\n{json.dumps(evidence_summary, indent=2, default=str)}"
    )
    return prompt


def generate_narrative_anthropic(cluster: IncidentCluster, mitre_result: dict, confidence: dict) -> str:
    """
    Optional real-LLM path via Claude API. Only runs if ANTHROPIC_API_KEY is set -
    otherwise callers should fall back to another path. Requires a paid Anthropic key.
    """
    import json
    import urllib.request

    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        raise RuntimeError("ANTHROPIC_API_KEY not set")

    prompt = _build_evidence_and_prompt(cluster, mitre_result, confidence)

    body = json.dumps({
        "model": "claude-sonnet-4-6",
        "max_tokens": 500,
        "messages": [{"role": "user", "content": prompt}],
    }).encode()

    req = urllib.request.Request(
        "https://api.anthropic.com/v1/messages",
        data=body,
        headers={
            "Content-Type": "application/json",
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
        },
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read())
    return "".join(block.get("text", "") for block in data.get("content", []))


def generate_narrative_huggingface(cluster: IncidentCluster, mitre_result: dict, confidence: dict,
                                    model: str = "meta-llama/Llama-3.1-8B-Instruct") -> str:
    """
    Free-tier LLM path via the Hugging Face Inference API. Only runs if HF_TOKEN
    is set in the environment - a free account token from huggingface.co/settings/tokens
    is enough, no payment required. This is the preferred "real AI" path for this
    project since it costs nothing, which matters when deploying on Hugging Face
    Spaces anyway (see README for setup).
    """
    from huggingface_hub import InferenceClient

    hf_token = os.environ.get("HF_TOKEN")
    if not hf_token:
        raise RuntimeError("HF_TOKEN not set")

    prompt = _build_evidence_and_prompt(cluster, mitre_result, confidence)
    client = InferenceClient(token=hf_token)
    response = client.chat_completion(
        model=model,
        messages=[{"role": "user", "content": prompt}],
        max_tokens=500,
    )
    return response.choices[0].message.content


def generate_narrative(cluster, mitre_result, confidence, prefer_llm=True):
    """
    Priority order: free Hugging Face model -> paid Anthropic API -> deterministic
    template. Each step only runs if its required token/key is present in the
    environment; any failure (missing key, network error, rate limit) falls
    through to the next option rather than crashing the whole report.
    """
    if prefer_llm and os.environ.get("HF_TOKEN"):
        try:
            return generate_narrative_huggingface(cluster, mitre_result, confidence), "huggingface"
        except Exception as e:
            print(f"[warn] Hugging Face narrative failed ({e}), trying next option")
    if prefer_llm and os.environ.get("ANTHROPIC_API_KEY"):
        try:
            return generate_narrative_anthropic(cluster, mitre_result, confidence), "anthropic"
        except Exception as e:
            print(f"[warn] Anthropic narrative failed ({e}), falling back to template")
    return generate_narrative_template(cluster, mitre_result, confidence), "template"


# ---------------------------------------------------------------------------
# 4. FULL REPORT ASSEMBLY
# ---------------------------------------------------------------------------
def generate_incident_report(cluster: IncidentCluster) -> dict:
    mitre_result = map_cluster_to_mitre(cluster)
    confidence = compute_confidence(cluster, mitre_result)
    narrative, narrative_source = generate_narrative(cluster, mitre_result, confidence)
    actions = generate_recommended_actions(cluster, mitre_result)

    return {
        "cluster_summary": cluster.summary_dict(),
        "mitre_kill_chain": mitre_result,
        "confidence": confidence,
        "narrative": narrative,
        "narrative_source": narrative_source,   # "llm" or "template" - transparency about how it was generated
        "recommended_actions": actions,
        "human_approval_required": True,
        "generated_at": datetime.utcnow().isoformat(),
    }


if __name__ == "__main__":
    events = load_all_normalized()
    clusters = correlate(events)
    for c in clusters:
        report = generate_incident_report(c)
        print("=" * 70)
        print(report["narrative"])
        print("=" * 70)
        print(f"\nNarrative generated by: {report['narrative_source']}")
        print(f"\nRECOMMENDED ACTIONS ({len(report['recommended_actions'])}) - all require human approval:")
        for a in report["recommended_actions"]:
            print(f"  [{a['priority'].upper():8s}] {a['action']}")
            print(f"             reason: {a['reasoning']}")
