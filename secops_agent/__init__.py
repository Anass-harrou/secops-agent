"""SecOps AI agent: Wazuh alerts -> MCP tools -> LangGraph triage -> incident report."""
import os
from pathlib import Path

# Minimal .env loader (no extra dependency). Real environment variables win.
_env = Path(__file__).resolve().parent.parent / ".env"
if _env.exists():
    for _line in _env.read_text(encoding="utf-8").splitlines():
        if "=" in _line and not _line.lstrip().startswith("#"):
            _k, _v = _line.split("=", 1)
            os.environ.setdefault(_k.strip(), _v.strip())
