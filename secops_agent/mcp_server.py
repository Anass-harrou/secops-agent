"""MCP server that exposes Wazuh data as tools.

Run it on its own (stdio) to plug it into any MCP client, e.g. Claude Desktop:
    python -m secops_agent.mcp_server
The LangGraph agent uses the same server through an MCP client.
"""
from __future__ import annotations

from mcp.server.mcpserver import MCPServer

from .backends import make_backend

backend = make_backend()
server = MCPServer(
    name="wazuh-secops",
    instructions="Read-only access to Wazuh alerts, agents, vulnerabilities, MITRE ATT&CK and IP reputation.",
)


@server.tool()
def search_alerts(min_level: int = 0, limit: int = 100) -> dict:
    """Return Wazuh alerts with rule.level >= min_level, oldest first."""
    return {"alerts": backend.search_alerts(min_level, limit)}


@server.tool()
def get_agent(name: str) -> dict:
    """Return basic information about a Wazuh agent (monitored host)."""
    return backend.get_agent(name)


@server.tool()
def get_vulnerabilities(agent: str) -> dict:
    """Return CVEs that Wazuh Vulnerability Detector found on an agent."""
    return {"agent": agent, "vulnerabilities": backend.get_vulnerabilities(agent)}


@server.tool()
def lookup_mitre(technique_id: str) -> dict:
    """Return name, tactic and mitigation for a MITRE ATT&CK technique ID such as T1110."""
    return backend.lookup_mitre(technique_id)


@server.tool()
def check_ip_reputation(ip: str) -> dict:
    """Return a 0-100 abuse score and category for an IP address."""
    return backend.check_ip_reputation(ip)


if __name__ == "__main__":
    server.run()
