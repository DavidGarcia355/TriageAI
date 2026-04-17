# TriageAI

**AI-powered SIEM dashboard for real-time threat detection, triage, and response**

🚧 **Actively in development**

---

TriageAI is a self-hosted security operations dashboard that connects to a local Wazuh SIEM and a local Ollama LLM to bring AI-assisted threat triage directly into your SOC workflow — with zero external API calls, zero data leaving your network. It ingests live alerts from Wazuh via OpenSearch, correlates them into incidents, and generates structured AI analysis with Technical, Analyst, and Executive views so every stakeholder gets the right level of detail.

---

## Features

- **Real-time Wazuh alert ingestion** — pulls live alerts from OpenSearch, auto-refreshes every 30 seconds with new-alert highlighting
- **AI triage with three views** — Technical (raw indicators, rule IDs, detection logic), Analyst (full narrative, attack chain, actions), Executive (business impact only, zero jargon)
- **MITRE ATT&CK mapping** — technique name, ID, and tactic auto-mapped per alert
- **Confidence scoring** — 0–100% score with one-sentence reasoning from the model
- **Business impact analysis** — plain-English explanation of what the event means for the organisation, plus what happens if it goes unaddressed
- **Incident correlation** — groups alerts by source IP and rule within a 10-minute window into correlated incidents
- **Risk score dashboard** — animated gauge (0–100) with breakdown bars across failed logins, malware, suspicious processes, and file integrity
- **Natural language threat queries** — ask anything about your current alert set in plain English and get an AI analyst response inline

---

## Upcoming Features

- 🎯 **Simulated attack mode** — replay known attack patterns against the dashboard for training and testing
- 🍯 **Honeytoken detection** — alert on access to canary files, credentials, and DNS entries
- 🔍 **CVE monitoring** — cross-reference agent OS/software versions against live CVE feeds
- 📊 **Behavioral baseline** — detect anomalies by learning normal activity per agent over time
- 🤖 **Auto-remediation** — one-click (or automatic) response actions triggered by triage output

---

## Tech Stack

| Layer | Technology |
|---|---|
| Backend | Python Flask |
| SIEM | Wazuh 4.12 |
| Alert index | OpenSearch (via `wazuh-alerts-*`) |
| AI engine | Ollama — `llama3.2` (fully local, no external API) |
| Frontend | HTML / CSS / Vanilla JS — no framework |

---

## Prerequisites

- Python 3.11+
- Wazuh 4.x running locally with OpenSearch indexer at `https://127.0.0.1:9200`
- Ollama running locally with `llama3.2` pulled: `ollama pull llama3.2`

---

## Setup

```bash
git clone https://github.com/YOUR_USERNAME/TriageAI.git
cd TriageAI
pip install -r requirements.txt
# Edit wazuh.py — set WAZUH_BASE, WAZUH_USER, WAZUH_PASS, INDEXER_BASE, INDEXER_USER, INDEXER_PASS
python app.py
# Open http://localhost:5000
```

---

## License

MIT
