import json

import anyio
from mcp.client.client import Client

from secops_agent.backends import DemoBackend
from secops_agent.graph import Tools, build_graph
from secops_agent.mcp_server import server


def run(min_level=3, approve=None):
    async def go():
        async with Client(server) as c:
            return await build_graph(Tools(c), approve=approve).ainvoke({"min_level": min_level})
    return anyio.run(go)


def test_mcp_exposes_tools():
    async def go():
        async with Client(server) as c:
            return {t.name for t in (await c.list_tools()).tools}
    assert anyio.run(go) == {"search_alerts", "get_agent", "get_vulnerabilities", "lookup_mitre", "check_ip_reputation"}


def test_internal_ip_is_not_scored_as_reputation():
    b = DemoBackend()
    assert b.check_ip_reputation("10.0.3.44")["internal"] is True
    assert b.check_ip_reputation("203.0.113.45")["score"] == 95


def test_brute_force_then_login_becomes_critical():
    state = run()
    top = state["incidents"][0]
    assert top["severity"] == "critical"
    assert top["agent"] == "web-01"
    assert len(top["chain"]) == 2  # compromised account + persistence
    assert top["status"] == "pending analyst approval"


def test_routine_sudo_is_filtered_as_false_positive():
    state = run()
    assert state["triage"]["a7"]["verdict"] == "false_positive"
    assert all(e["rule"] != "5402" for i in state["incidents"] for e in i["evidence"])


def test_human_validation_is_recorded():
    state = run(approve=lambda inc: False)
    assert state["incidents"][0]["status"] == "rejected by analyst"


def test_high_min_level_skips_correlation(tmp_path, monkeypatch):
    state = run(min_level=15)
    assert state["alerts"] == [] and state["incidents"] == []
