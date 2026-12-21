# SecOps AI Agent

An AI agent that reads **Wazuh** alerts through an **MCP server**, triages them with an LLM, correlates them into incidents, maps them to **MITRE ATT&CK**, scores them and writes a report. Critical incidents wait for a human analyst before any response.

> Wazuh detects with known rules. The agent adds what single rules miss — multi-step attacks, triage of false positives and a plain-language summary — to reduce alert fatigue. It does not replace the SIEM.

```
Wazuh Indexer ──► MCP server (tools) ◄──► LangGraph agent
                                            ingest → enrich → triage ─┬─► correlate → score → human review → report
                                                                       └─► report (nothing suspicious)
```

## What it shows on the demo data

8 Wazuh alerts in, 4 incidents out:

| Severity | Host | Incident |
|---|---|---|
| 🔴 critical 83 | web-01 | Brute force, then a **successful login from the same IP** (level 3, Wazuh alone ignores it), then `/etc/passwd` modified → compromised account + persistence |
| 🟡 medium 57 | web-02 | SQL injection from a known-bad IP |
| 🟡 medium 45 | db-01 | CVE-2024-6387 on openssh-server + SSH root login allowed (CIS) |
| 🟢 low 32 | fw-gw | Port scan from an **internal** host |

A routine `sudo rsync` by the backup account is filtered as a false positive.

## Quick start (5 minutes, no Wazuh needed)

```bash
git clone <your-repo> secops-agent && cd secops-agent
python -m venv .venv
.venv\Scripts\activate            # Windows   (Linux/Mac: source .venv/bin/activate)
pip install -r requirements-dev.txt

python -m secops_agent            # writes reports/report.md and reports/incidents.json
python -m secops_agent --interactive   # you approve or reject critical incidents
python -m secops_agent --stdio    # MCP server runs as a separate process
pytest                            # 6 tests
```

## Use a real LLM (local, free)

1. Install [Ollama](https://ollama.com/download), then `ollama pull llama3.1:8b`.
2. `copy .env.example .env` and set `SECOPS_LLM=ollama`.
3. `python -m secops_agent` — the header of the report shows `triage engine: ollama`.

**Or a cloud API (Groq, xAI Grok, OpenAI...):** in `.env` set `SECOPS_LLM=openai`, `LLM_BASE_URL`, `LLM_MODEL` and `LLM_API_KEY` (see `.env.example`). Note: alert data is then sent to that provider, so use demo or lab data only.

If the model is down or returns bad JSON, the agent falls back to the rules, so it never blocks.

## Connect to a real Wazuh

1. Run Wazuh in Docker (single node): <https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html>
2. In `.env`: `SECOPS_BACKEND=wazuh` plus the Indexer URL, user and password. **Never commit `.env`.**
3. Generate alerts on a monitored VM (e.g. failed SSH logins with `hydra` against your own lab VM), then run the agent.

## Use the MCP server from Claude Desktop or any MCP client

```json
{ "mcpServers": { "wazuh-secops": {
    "command": "python", "args": ["-m", "secops_agent.mcp_server"],
    "cwd": "C:/path/to/secops-agent" } } }
```

Tools: `search_alerts`, `get_agent`, `get_vulnerabilities`, `lookup_mitre`, `check_ip_reputation`.

## Project layout

```
secops_agent/
  backends.py    demo data or real Wazuh Indexer (OpenSearch)
  mcp_server.py  MCP tools (read-only)
  llm.py         triage + summary: Ollama or rule-based fallback
  graph.py       LangGraph state machine (the agent)
  report.py      Markdown report
  __main__.py    CLI
data/            sample Wazuh alerts, MITRE subset, demo IP reputation feed
tests/
```

## Security choices

- The MCP tools are **read-only**: the agent recommends, a human approves.
- Critical incidents stop at `human_review` (human-in-the-loop).
- Local LLM by default: alert data does not leave the machine.
- Secrets only in `.env` (git-ignored).
- Demo IPs use documentation ranges (RFC 5737), and the reputation feed is fake demo data.

## Roadmap

- [ ] Real threat intel: AbuseIPDB / VirusTotal in `check_ip_reputation`
- [ ] Anomaly detection (Isolation Forest on login times / volumes per user)
- [ ] Response tools behind approval: block IP via Wazuh active response, open a ticket
- [ ] Streamlit dashboard for the incidents
- [ ] Evaluation set: labelled alerts to measure triage precision / recall
