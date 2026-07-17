# Methodology & Interview Talking Points

## Research approach

This project was designed by researching how real-world AI-SOC and XDR platforms are architected in 2026 (CrowdStrike Charlotte AI, Google SecOps/SecLM, Huntress Managed SIEM/EDR/ITDR, various XDR vendors), rather than guessing at plausible-sounding features. The key finding that shaped the architecture: **correlation across sources — not detection within any single source — is the actual bottleneck and value driver** in modern SOC operations. A stolen credential can span endpoint access, lateral movement, and data theft across four different telemetry sources; without correlation, that's three separate tickets investigated by three different people over multiple days.

## Design decisions and why

| Decision | Reasoning |
|---|---|
| Rule-based correlation, not ML | Explainability — every link between events must be auditable, since the output feeds a human-approval decision |
| Common normalized schema (M1) | Lets one correlation/reasoning layer work across N sources instead of needing N separate bots |
| IP-overlap weighted higher than user/host match | An independently-confirmed indicator (e.g. threat-intel-flagged IP appearing in both EDR and SIEM) is stronger evidence than simple co-occurrence |
| MITRE ATT&CK mapping instead of custom severity labels | Industry-standard taxonomy — output is immediately actionable to anyone with SOC experience, not just "AI says high risk" |
| Human-approval gate on every action | Matches current industry consensus (Gartner: "there will never be a fully autonomous SOC") — a false positive on an automated firewall block or host isolation causes real outages |
| Template-based narrative by default, LLM optional | Zero-cost, deterministic, and works without any API key; real LLM call is a drop-in upgrade path using the same structured evidence |

## Bugs found and fixed during development (good interview material)

1. **IP misattribution**: an early version of the action-recommendation logic used a loose IP-prefix heuristic across all cluster IPs, which incorrectly recommended firewall-blocking the anomalous *login source* IP as if it were the malware's *C2* IP — two different roles in the attack that happen to both be "suspicious IPs." Fixed by pulling each recommendation's IP directly from that specific technique's own matched-event evidence, and added a separate, correctly-labeled recommendation for the login IP.
2. **Noise-in-cluster tradeoff**: the correlation engine initially swept a legitimate, MFA'd login into the same cluster as the malicious one (same user, same time window). This is a known tradeoff of time-window + entity-based clustering and is documented as a known limitation rather than hidden — a good thing to be upfront about if asked.

## Metrics achieved (see `src/evaluate.py` for reproducible run)

- Correlation accuracy: correctly identified victim user, victim host, and attacker C2 IP; zero unrelated entities leaked into the incident
- MITRE technique precision/recall: 100% / 100% (F1: 100%) against the 5 ground-truth techniques
- Confidence score: 100/100, driven by 4/4 source coverage + full kill-chain coverage + strong correlation signal

## Likely interview questions and how to answer them

**"What happens if the AI is wrong?"**
Every recommendation includes a confidence score and requires human approval before execution. Nothing is auto-executed. Low-confidence or single-source events don't get escalated into a "confirmed incident" in the first place — the correlation engine only forms a cluster from severity-flagged events with cross-source corroboration.

**"Why didn't you let it auto-block the firewall?"**
Because a false positive on an automated containment action (isolating a host, blocking an IP) can cause a real outage, and that risk is asymmetric — the cost of a slightly slower human-approved action is much lower than the cost of an incorrect automated one. This mirrors how real platforms like the ones I researched are designed.

**"How is this different from just calling an LLM on the alerts?"**
The LLM only touches the reasoning/narrative layer (M5) — it never does the correlation or technique attribution itself. The correlation engine (M2) and MITRE mapping (M3) are deterministic, rule-based, and explainable, which is what makes the LLM's output trustworthy: it's summarizing structured, already-verified evidence, not hallucinating a narrative from raw logs.

**"What would you need to make this production-ready?"**
Real connectors to Splunk/Elastic, CrowdStrike/SentinelOne, Entra ID/Okta, and a mail security gateway APIs at the M1 normalization layer (the architecture is designed so this doesn't require changing anything downstream); a labeled dataset of real (or Atomic-Red-Team-simulated) incidents for broader evaluation beyond the one scenario tested here; and tuning the correlation time-window and severity thresholds against real alert volume to manage false-positive rate at scale.
