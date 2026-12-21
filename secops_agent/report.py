"""Turn the final agent state into a Markdown report and a JSON file."""
from __future__ import annotations

from datetime import datetime, timezone

ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}


def to_markdown(state: dict) -> str:
    alerts = state.get("alerts", [])
    triage = state.get("triage", {})
    fp = sum(1 for t in triage.values() if t["verdict"] == "false_positive")
    incidents = state.get("incidents", [])
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# SecOps AI Agent – Incident Report",
        f"_Generated {now} · triage engine: {state.get('llm')} · MCP tool calls: {state.get('tool_calls')}_",
        "",
        "## Summary",
        state.get("summary", ""),
        "",
        f"| Alerts read | False positives filtered | Incidents |",
        f"|---|---|---|",
        f"| {len(alerts)} | {fp} | {len(incidents)} |",
        "",
    ]
    for n, inc in enumerate(incidents, 1):
        lines += [
            f"## {n}. {ICON[inc['severity']]} {inc['title']}",
            f"**Severity:** {inc['severity']} ({inc['score']}/100) · **Host:** {inc['agent']} · "
            f"**Source:** `{inc['source']}` · **Status:** {inc['status']}",
            "",
        ]
        if inc["mitre"]:
            lines.append("**MITRE ATT&CK:** " + ", ".join(inc["mitre"]))
            lines.append("")
        if inc["chain"]:
            lines.append("**Attack chain detected by the agent:**")
            lines += [f"- {c}" for c in inc["chain"]]
            lines.append("")
        lines.append("**Recommended actions:**")
        lines += [f"{i}. {a}" for i, a in enumerate(inc["actions"], 1)]
        lines += ["", "<details><summary>Evidence</summary>", "",
                  "| Time | Rule | Level | Description | Verdict |", "|---|---|---|---|---|"]
        lines += [f"| {e['time']} | {e['rule']} | {e['level']} | {e['description']} | {e['verdict']} |"
                  for e in inc["evidence"]]
        lines += ["", "</details>", ""]
    return "\n".join(lines)
