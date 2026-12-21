"""The SecOps agent as a LangGraph state machine.

    ingest -> enrich -> triage -> correlate -> score -> human_review -> report
                          |
                          +-- (nothing suspicious) --> report

Every data access goes through the MCP server (tools), never straight to Wazuh,
so the same agent works with the demo data or a real Wazuh Indexer.
"""
from __future__ import annotations

import json
from collections import defaultdict
from typing import Any, Callable, TypedDict

from langgraph.graph import END, START, StateGraph

from .llm import make_llm

VERDICT_WEIGHT = {"false_positive": 0, "suspicious": 0.6, "malicious": 1.0}


class AgentState(TypedDict, total=False):
    min_level: int
    alerts: list[dict]
    enriched: dict[str, dict]       # alert id -> enrichment
    triage: dict[str, dict]         # alert id -> verdict
    incidents: list[dict]
    summary: str
    tool_calls: int
    llm: str


class Tools:
    """Thin wrapper around an MCP client session."""

    def __init__(self, client):
        self.client = client
        self.calls = 0

    async def __call__(self, name: str, **args) -> Any:
        self.calls += 1
        res = await self.client.call_tool(name, args)
        if res.is_error:
            raise RuntimeError(f"MCP tool {name} failed: {res.content}")
        return json.loads(res.content[0].text)


def build_graph(tools: Tools, approve: Callable[[dict], bool] | None = None):
    llm = make_llm()

    async def ingest(state: AgentState) -> AgentState:
        out = await tools("search_alerts", min_level=state.get("min_level", 0), limit=500)
        return {"alerts": out["alerts"], "llm": llm.name}

    async def enrich(state: AgentState) -> AgentState:
        enriched: dict[str, dict] = {}
        cache: dict[tuple, Any] = {}

        async def cached(name, **kw):
            key = (name, tuple(sorted(kw.items())))
            if key not in cache:
                cache[key] = await tools(name, **kw)
            return cache[key]

        for a in state["alerts"]:
            e: dict = {"mitre": []}
            for tid in a["rule"].get("mitre", {}).get("id", []):
                e["mitre"].append(await cached("lookup_mitre", technique_id=tid))
            ip = a.get("data", {}).get("srcip")
            if ip:
                e["ip_reputation"] = await cached("check_ip_reputation", ip=ip)
            if "vulnerability-detector" in a["rule"].get("groups", []):
                e["vulnerabilities"] = (await cached("get_vulnerabilities", agent=a["agent"]["name"]))["vulnerabilities"]
            enriched[a["id"]] = e
        return {"enriched": enriched}

    async def triage(state: AgentState) -> AgentState:
        return {"triage": {a["id"]: llm.triage(a, state["enriched"][a["id"]]) for a in state["alerts"]}}

    def has_findings(state: AgentState) -> str:
        bad = [t for t in state["triage"].values() if t["verdict"] != "false_positive"]
        return "correlate" if bad else "report"

    async def correlate(state: AgentState) -> AgentState:
        """Group alerts into incidents and catch multi-step attacks the rules miss alone."""
        by_key: dict[str, list[dict]] = defaultdict(list)
        for a in state["alerts"]:
            if state["triage"][a["id"]]["verdict"] == "false_positive":
                continue
            ip = a.get("data", {}).get("srcip")
            by_key[f"ip:{ip}" if ip else f"host:{a['agent']['name']}"].append(a)

        # Same host: attach host-only alerts (e.g. FIM) to an IP incident on that host.
        for key in [k for k in by_key if k.startswith("host:")]:
            host = key[5:]
            target = next((k for k, v in by_key.items() if k.startswith("ip:")
                           and any(x["agent"]["name"] == host for x in v)), None)
            if target:
                by_key[target].extend(by_key.pop(key))

        incidents = []
        for key, alerts in by_key.items():
            alerts.sort(key=lambda x: x["timestamp"])
            groups = [set(x["rule"].get("groups", [])) for x in alerts]
            chain = []
            fail_i = next((i for i, g in enumerate(groups) if "authentication_failures" in g), None)
            ok_i = next((i for i, g in enumerate(groups) if "authentication_success" in g), None)
            if fail_i is not None and ok_i is not None and ok_i > fail_i:
                chain.append("Brute force followed by a successful login from the same IP: likely compromised account")
            if ok_i is not None and any("syscheck" in g for g in groups[ok_i:]):
                chain.append("Sensitive file modified after the login: possible persistence")
            incidents.append({"key": key, "alerts": alerts, "chain": chain})
        return {"incidents": incidents}

    async def score(state: AgentState) -> AgentState:
        scored = []
        for inc in state["incidents"]:
            alerts = inc["alerts"]
            top = max(alerts, key=lambda a: a["rule"]["level"])
            level = top["rule"]["level"] / 15 * 50
            verdict = max(VERDICT_WEIGHT[state["triage"][a["id"]]["verdict"]] for a in alerts) * 20
            rep = max((state["enriched"][a["id"]].get("ip_reputation", {}).get("score", 0) for a in alerts), default=0) / 100 * 15
            chain = 15 if inc["chain"] else 0
            s = round(min(100, level + verdict + rep + chain))
            techniques = {m["id"]: m for a in alerts for m in state["enriched"][a["id"]]["mitre"] if m.get("found")}
            actions = [m["mitigation"] for m in techniques.values()]
            for a in alerts:
                for v in state["enriched"][a["id"]].get("vulnerabilities", []):
                    actions.insert(0, f"Patch {v['package']['name']} ({v['cve']}, {v['severity']})")
            if inc["chain"]:
                actions.insert(0, "Isolate the host and reset the affected account's credentials")
            scored.append({
                "title": inc["chain"][0] if inc["chain"] else top["rule"]["description"],
                "agent": top["agent"]["name"],
                "source": inc["key"],
                "score": s,
                "severity": "critical" if s >= 80 else "high" if s >= 60 else "medium" if s >= 40 else "low",
                "chain": inc["chain"],
                "mitre": [f"{t} {m['name']}" for t, m in techniques.items()],
                "actions": actions or ["Review the alert and the host configuration"],
                "evidence": [{"time": a["timestamp"], "rule": a["rule"]["id"], "level": a["rule"]["level"],
                              "description": a["rule"]["description"],
                              "verdict": state["triage"][a["id"]]["verdict"],
                              "reason": state["triage"][a["id"]]["reason"]} for a in alerts],
                "status": "open",
            })
        scored.sort(key=lambda i: -i["score"])
        return {"incidents": scored}

    async def human_review(state: AgentState) -> AgentState:
        """Human-in-the-loop: the agent never acts on a critical incident by itself."""
        for inc in state["incidents"]:
            if inc["severity"] == "critical":
                if approve is None:
                    inc["status"] = "pending analyst approval"
                else:
                    inc["status"] = "approved for response" if approve(inc) else "rejected by analyst"
        return {"incidents": state["incidents"]}

    async def report(state: AgentState) -> AgentState:
        incidents = state.get("incidents", [])
        return {"incidents": incidents, "summary": llm.summarize(incidents), "tool_calls": tools.calls}

    g = StateGraph(AgentState)
    for name, fn in [("ingest", ingest), ("enrich", enrich), ("triage", triage), ("correlate", correlate),
                     ("score", score), ("human_review", human_review), ("report", report)]:
        g.add_node(name, fn)
    g.add_edge(START, "ingest")
    g.add_edge("ingest", "enrich")
    g.add_edge("enrich", "triage")
    g.add_conditional_edges("triage", has_findings, {"correlate": "correlate", "report": "report"})
    g.add_edge("correlate", "score")
    g.add_edge("score", "human_review")
    g.add_edge("human_review", "report")
    g.add_edge("report", END)
    return g.compile()
