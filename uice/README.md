# 🛡️ Unified Incident Correlation Engine

An AI-driven security system that automatically correlates alerts across **SIEM, EDR, identity, and email** sources into a single reconstructed attack incident, maps it to the **MITRE ATT&CK** framework, and generates a confidence-scored, **human-approved** response playbook — reducing what normally takes hours of manual cross-tool investigation into a single automated report.

> Real SOC analysts juggle 500-1000+ alerts a day across 4-5 disconnected consoles. A single real attack (phishing → stolen credential → endpoint compromise → lateral movement) shows up as 3-4 *separate* alerts in 3-4 *separate* tools. This project reconstructs that full story automatically.

## What it does

```
Phishing email (initial access)
        │
        ▼
Stolen credential → anomalous login (identity)
        │
        ▼
Endpoint shows credential dumping (EDR)
        │
        ▼
Beacon to C2 IP, confirmed via threat intel (SIEM)
        │
        ▼
Attempted lateral movement (EDR)
        │
        ▼
╔══════════════════════════════════════╗
║  Unified Incident Correlation Engine  ║
║  → reconstructs full attack chain     ║
║  → maps to MITRE ATT&CK               ║
║  → scores confidence                  ║
║  → recommends response (human-approved)║
╚══════════════════════════════════════╝
```

## Results (measured, on synthetic ground-truth data)

| Metric | Result |
|---|---|
| Cross-source correlation accuracy | 100% (correct user, host, C2 IP identified) |
| False-positive entities leaked into incident | 0 |
| MITRE technique precision / recall | 100% / 100% (F1: 100%) |
| Overall confidence score | 100/100 |
| Automated processing time | < 1 second |
| Estimated manual investigation time (industry MTTI figures) | ~4.7 hours for the same 4-alert incident |

Run `python3 src/evaluate.py` to reproduce these numbers yourself.

## Architecture

- **M1 — Data Layer** (`src/schema.py`, `src/normalize.py`, `data/generate_synthetic_data.py`): normalizes 4 heterogeneous sources (email, identity, EDR, SIEM) into one common event schema.
- **M2 — Correlation Engine** (`src/correlate.py`): rule-based clustering — links events across sources via shared user, host, or IP-overlap within a time window. Weighted so IP-overlap (strongest signal) outranks simple co-occurrence.
- **M3 — MITRE ATT&CK Mapping** (`src/mitre_mapping.py`): pattern-matches correlated events to named MITRE techniques (e.g. T1566.002, T1003.001), producing a proper kill chain instead of raw logs.
- **M4 — Phishing Detector** (`src/phishing_detector.py`): explainable, weighted heuristic scorer on inbound email (SPF/DKIM, lookalike domains, urgency language, suspicious links) — detects the initial access vector.
- **M5 — AI Reasoning Layer** (`src/ai_analysis.py`): confidence scoring, human-readable narrative generation (template-based by default, optional real LLM call via `ANTHROPIC_API_KEY`), and a specific, evidence-backed recommended action playbook. **Every action requires human approval — nothing is auto-executed.**
- **M6 — Dashboard** (`dashboard/app.py`): Streamlit UI showing the reconstructed timeline, kill chain, confidence breakdown, and approval-gated playbook.
- **M7 — Evaluation** (`src/evaluate.py`): precision/recall against ground truth + estimated analyst time saved.

## Why human-approval-gated, not autonomous

Every recommended action (block IP, isolate host, reset credentials) is generated with reasoning and evidence, but **never auto-executed**. This mirrors current industry consensus — full SOC autonomy isn't considered safe or standard yet, since a false positive on an automated firewall block or host isolation can cause real outages. The system's job is to compress hours of manual correlation into a reviewable recommendation, not to act unilaterally.

## Quickstart

```bash
pip install -r requirements.txt

# 1. Generate synthetic attack data (SIEM/EDR/identity/email, tool-shaped)
python3 data/generate_synthetic_data.py

# 2. Run the pipeline end-to-end (correlation + MITRE mapping + AI report)
python3 src/ai_analysis.py

# 3. See evaluation metrics against ground truth
python3 src/evaluate.py

# 4. Launch the dashboard
cd dashboard && streamlit run app.py
```

Optional: set an `HF_TOKEN` environment variable (free — get one at huggingface.co/settings/tokens, no payment needed) to switch the narrative generator from the free template to a real open-source LLM (Llama 3.1 8B via Hugging Face's Inference API). If you'd rather use Claude/GPT instead, set `ANTHROPIC_API_KEY` (paid). Priority order: Hugging Face (free) → Anthropic (paid) → template. Any missing key or failed call automatically falls through to the next option — no code changes needed either way.

## Tech stack

Python · rule-based correlation & heuristic scoring · MITRE ATT&CK framework · Claude/GPT-compatible LLM integration (optional) · Streamlit

## Project status / honest scope note

This validates the correlation, MITRE-mapping, and reasoning logic end-to-end on realistic, tool-shaped **synthetic** data (not live production tools) — the architecture is designed so real Splunk/EDR/Entra/mail-gateway connectors could be swapped in at the M1 normalization layer without changing anything downstream.

## License

MIT
