"""Command line entry point.

    python -m secops_agent                    # demo data, rule-based triage
    python -m secops_agent --interactive      # ask you before marking critical incidents as approved
    python -m secops_agent --stdio            # talk to the MCP server as a separate process
    SECOPS_LLM=ollama python -m secops_agent  # triage with a local LLM via Ollama
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import anyio
from mcp.client.client import Client
from mcp.client.stdio import StdioServerParameters

from .graph import Tools, build_graph
from .report import to_markdown


def ask(incident: dict) -> bool:
    print(f"\n⚠️  CRITICAL: {incident['title']} on {incident['agent']} (score {incident['score']})")
    for a in incident["actions"][:3]:
        print(f"   - {a}")
    return input("Approve response actions? [y/N] ").strip().lower() == "y"


async def run(args) -> dict:
    if args.stdio:
        target = StdioServerParameters(command=sys.executable, args=["-m", "secops_agent.mcp_server"])
    else:
        from .mcp_server import server as target  # in-process, same MCP protocol
    async with Client(target) as client:
        graph = build_graph(Tools(client), approve=ask if args.interactive else None)
        return await graph.ainvoke({"min_level": args.min_level})


def main() -> None:
    p = argparse.ArgumentParser(prog="secops_agent", description="SecOps AI agent for Wazuh alerts")
    p.add_argument("--min-level", type=int, default=3, help="ignore Wazuh alerts below this rule level")
    p.add_argument("--out", default="reports", help="output folder")
    p.add_argument("--interactive", action="store_true", help="human validation for critical incidents")
    p.add_argument("--stdio", action="store_true", help="run the MCP server as a subprocess")
    args = p.parse_args()

    state = anyio.run(run, args)
    out = Path(args.out)
    out.mkdir(exist_ok=True)
    (out / "report.md").write_text(to_markdown(state), encoding="utf-8")
    (out / "incidents.json").write_text(json.dumps(state.get("incidents", []), indent=2), encoding="utf-8")

    print(f"\n{len(state['alerts'])} alerts → {len(state.get('incidents', []))} incidents "
          f"(triage: {state['llm']}, MCP calls: {state['tool_calls']})")
    for i in state.get("incidents", []):
        print(f"  [{i['severity'].upper():8}] {i['score']:3}/100  {i['agent']:7} {i['title']}")
    print(f"\nReport: {out / 'report.md'}")


if __name__ == "__main__":
    main()
