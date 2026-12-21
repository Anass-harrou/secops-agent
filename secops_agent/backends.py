"""Data sources for the agent.

DemoBackend reads the JSON files in data/ so the project runs with no Wazuh.
WazuhIndexerBackend queries a real Wazuh Indexer (OpenSearch) over HTTPS.
Both expose the same methods, so the MCP server does not care which one it uses.
"""
from __future__ import annotations

import ipaddress
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

INTERNAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]
DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def _load(name: str):
    with open(DATA_DIR / name, encoding="utf-8") as f:
        return json.load(f)


class DemoBackend:
    """Offline backend built on the sample files."""

    def __init__(self, alerts_file: str | None = None):
        path = Path(alerts_file) if alerts_file else DATA_DIR / "sample_alerts.json"
        with open(path, encoding="utf-8") as f:
            self.alerts = json.load(f)
        self.mitre = _load("mitre.json")
        self.reputation = _load("ip_reputation.json")

    def search_alerts(self, min_level: int = 0, limit: int = 100) -> list[dict]:
        hits = [a for a in self.alerts if a["rule"]["level"] >= min_level]
        return sorted(hits, key=lambda a: a["timestamp"])[:limit]

    def get_agent(self, name: str) -> dict:
        own = [a for a in self.alerts if a["agent"]["name"] == name]
        if not own:
            return {"name": name, "found": False}
        return {"name": name, "found": True, "ip": own[0]["agent"]["ip"], "alert_count": len(own)}

    def get_vulnerabilities(self, agent: str) -> list[dict]:
        return [
            a["data"]["vulnerability"]
            for a in self.alerts
            if a["agent"]["name"] == agent and "vulnerability" in a.get("data", {})
        ]

    def lookup_mitre(self, technique_id: str) -> dict:
        info = self.mitre.get(technique_id)
        return {"id": technique_id, "found": info is not None, **(info or {})}

    def check_ip_reputation(self, ip: str) -> dict:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return {"ip": ip, "valid": False}
        # RFC 1918 only: ipaddress.is_private also flags documentation ranges.
        if any(addr in n for n in INTERNAL_NETS):
            return {"ip": ip, "valid": True, "internal": True, "score": 0,
                    "category": "internal address (investigate the host, not the IP)"}
        rep = self.reputation.get(ip)
        return {"ip": ip, "valid": True, "internal": False,
                "score": rep["score"] if rep else 0,
                "category": rep["category"] if rep else "unknown"}


class WazuhIndexerBackend(DemoBackend):
    """Reads real alerts from the Wazuh Indexer (index wazuh-alerts-*).

    MITRE and IP reputation still come from the local files; swap
    check_ip_reputation for AbuseIPDB / VirusTotal when you have an API key.
    """

    def __init__(self):
        import httpx  # only needed for the real backend

        super().__init__()
        self.url = os.environ["WAZUH_INDEXER_URL"].rstrip("/")
        self.client = httpx.Client(
            auth=(os.environ["WAZUH_INDEXER_USER"], os.environ["WAZUH_INDEXER_PASSWORD"]),
            verify=os.environ.get("WAZUH_VERIFY_TLS", "true").lower() == "true",
            timeout=20,
        )
        self.hours = int(os.environ.get("WAZUH_LOOKBACK_HOURS", "24"))

    def search_alerts(self, min_level: int = 0, limit: int = 100) -> list[dict]:
        since = (datetime.now(timezone.utc) - timedelta(hours=self.hours)).isoformat()
        query = {
            "size": limit,
            "sort": [{"timestamp": "asc"}],
            "query": {"bool": {"filter": [
                {"range": {"rule.level": {"gte": min_level}}},
                {"range": {"timestamp": {"gte": since}}},
            ]}},
        }
        r = self.client.post(f"{self.url}/wazuh-alerts-*/_search", json=query)
        r.raise_for_status()
        return [{"id": h["_id"], **h["_source"]} for h in r.json()["hits"]["hits"]]


def make_backend() -> DemoBackend:
    if os.environ.get("SECOPS_BACKEND", "demo") == "wazuh":
        return WazuhIndexerBackend()
    return DemoBackend(os.environ.get("SECOPS_ALERTS_FILE"))
