"""LLM layer for triage.

Two options, picked with SECOPS_LLM:
  - "ollama" (default if reachable): local model through Ollama, no data leaves the machine.
  - "none": deterministic rules, so the pipeline and tests run without any model.
The LLM only gets alert data, never credentials, and must answer in JSON.
"""
from __future__ import annotations

import json
import os

TRIAGE_PROMPT = """You are a SOC tier-1 analyst. Classify this Wazuh alert.
Context from enrichment is included. Answer ONLY with JSON:
{{"verdict": "false_positive" | "suspicious" | "malicious",
  "confidence": 0-100,
  "reason": "one sentence"}}

Alert:
{alert}

Enrichment:
{enrichment}
"""

SUMMARY_PROMPT = """You are a SOC analyst writing for a manager. In 4-6 sentences of plain
English, summarise what happened, what matters most and what to do first.
Incidents (JSON):
{incidents}
"""


class RuleLLM:
    """Fallback 'model': transparent rules, good enough for a demo and for tests."""

    name = "rules"

    def triage(self, alert: dict, enrichment: dict) -> dict:
        level = alert["rule"]["level"]
        rep = enrichment.get("ip_reputation", {}).get("score", 0)
        groups = set(alert["rule"].get("groups", []))
        if "sudo" in groups and level <= 3:
            return {"verdict": "false_positive", "confidence": 70,
                    "reason": "Routine sudo by a service account, low rule level."}
        if groups & {"vulnerability-detector", "sca"}:
            return {"verdict": "suspicious", "confidence": 80,
                    "reason": "Exposure (vulnerability or misconfiguration), not an active attack."}
        if rep >= 80 or level >= 10:
            return {"verdict": "malicious", "confidence": 85,
                    "reason": f"Rule level {level} and IP reputation {rep}/100."}
        if level >= 5 or enrichment.get("correlated"):
            return {"verdict": "suspicious", "confidence": 60,
                    "reason": "Medium-level rule or correlated with other alerts."}
        return {"verdict": "false_positive", "confidence": 55, "reason": "Low level, no supporting evidence."}

    def summarize(self, incidents: list[dict]) -> str:
        if not incidents:
            return "No incident needs attention in this period."
        top = incidents[0]
        return (f"{len(incidents)} incident(s) need attention. The most severe is "
                f"'{top['title']}' on {top['agent']} (score {top['score']}/100). "
                f"Start with: {top['actions'][0]}")


class OllamaLLM(RuleLLM):
    name = "ollama"

    def __init__(self):
        import httpx

        self.http = httpx.Client(timeout=120)
        self.url = os.environ.get("OLLAMA_URL", "http://localhost:11434").rstrip("/")
        self.model = os.environ.get("OLLAMA_MODEL", "llama3.1:8b")

    def _chat(self, prompt: str, as_json: bool) -> str:
        body = {"model": self.model, "stream": False,
                "messages": [{"role": "user", "content": prompt}],
                "options": {"temperature": 0}}
        if as_json:
            body["format"] = "json"
        r = self.http.post(f"{self.url}/api/chat", json=body)
        r.raise_for_status()
        return r.json()["message"]["content"]

    def triage(self, alert: dict, enrichment: dict) -> dict:
        try:
            out = json.loads(self._chat(TRIAGE_PROMPT.format(
                alert=json.dumps(alert, indent=1), enrichment=json.dumps(enrichment, indent=1)), True))
            if out.get("verdict") in {"false_positive", "suspicious", "malicious"}:
                return out
        except Exception:  # bad JSON or model down: never block the pipeline
            pass
        return super().triage(alert, enrichment)

    def summarize(self, incidents: list[dict]) -> str:
        try:
            return self._chat(SUMMARY_PROMPT.format(incidents=json.dumps(incidents, indent=1)), False).strip()
        except Exception:
            return super().summarize(incidents)


class OpenAICompatLLM(OllamaLLM):
    """Any OpenAI-compatible API: Groq, xAI Grok, OpenAI, GitHub Models, OpenRouter...

    Set LLM_BASE_URL, LLM_API_KEY and LLM_MODEL in .env (never in the code).
    """

    name = "openai-compatible"

    def __init__(self):
        import httpx

        self.http = httpx.Client(timeout=120)
        self.url = os.environ.get("LLM_BASE_URL", "https://api.groq.com/openai/v1").rstrip("/")
        self.key = os.environ["LLM_API_KEY"]
        self.model = os.environ.get("LLM_MODEL", "llama-3.3-70b-versatile")
        self.name = f"{self.model} @ {self.url.split('/')[2]}"

    def _chat(self, prompt: str, as_json: bool) -> str:
        body = {"model": self.model, "temperature": 0,
                "messages": [{"role": "user", "content": prompt}]}
        if as_json:
            body["response_format"] = {"type": "json_object"}
        r = self.http.post(f"{self.url}/chat/completions", json=body,
                           headers={"Authorization": f"Bearer {self.key}"})
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"]


def make_llm():
    choice = os.environ.get("SECOPS_LLM", "none")
    if choice == "ollama":
        return OllamaLLM()
    if choice == "openai":
        return OpenAICompatLLM()
    return RuleLLM()
