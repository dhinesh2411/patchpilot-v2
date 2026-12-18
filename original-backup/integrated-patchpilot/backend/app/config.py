"""PatchPilot runtime configuration. All settings are env-overridable."""
from __future__ import annotations

import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _parse_dotenv_value(raw: str) -> str:
    """Parse a .env value: honour single/double quotes and strip an unquoted `  # comment` tail."""
    value = raw.strip()
    if not value or value.startswith("#"):
        return ""
    if value[:1] in {"'", '"'}:
        quote = value[0]
        end = value.find(quote, 1)
        return value[1:end] if end != -1 else value[1:]
    match = re.search(r"\s+#", value)
    if match:
        value = value[:match.start()]
    return value.strip()


def _load_dotenv() -> None:
    """Load KEY=VALUE pairs without overriding variables already present in the process environment.

    Precedence: existing process env > PATCHPILOT_ENV_FILE (if set) > patchpilot/.env > repo-root .env.
    The repo-root .env is the shared aisocbench configuration (SOC_AI_*, OPENAI_API_KEY, SOC_OLLAMA_URL,
    Vertex AI service-account variables), so PatchPilot reuses the same LLM settings by default.
    """
    candidates: list[Path] = []
    override = os.getenv("PATCHPILOT_ENV_FILE")
    if override:
        candidates.append(Path(override))
    candidates += [ROOT / ".env", ROOT.parent / ".env"]
    seen: set[Path] = set()
    for env_path in candidates:
        try:
            key_path = env_path.resolve()
        except OSError:
            continue
        if key_path in seen or not env_path.is_file():
            continue
        seen.add(key_path)
        try:
            for raw in env_path.read_text(encoding="utf-8").splitlines():
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                value = _parse_dotenv_value(value)
                if key and value != "" and key.replace("_", "").isalnum():
                    os.environ.setdefault(key, value)
        except OSError:
            pass


_load_dotenv()

DATA_DIR = Path(os.getenv("PATCHPILOT_DATA_DIR", str(ROOT / "data")))
DB_PATH = Path(os.getenv("PATCHPILOT_DB") or str(DATA_DIR / "patchpilot.db"))

# Read-only neighbours (never written by PatchPilot unless explicitly configured)
AISOCBENCH_DB = Path(
    os.getenv("AISOCBENCH_DB", str(ROOT.parent / "aisocbench-main" / "data" / "local" / "investigations.db"))
)
AISOCBENCH_API = os.getenv("AISOCBENCH_API", "http://127.0.0.1:8000").rstrip("/")
AISOCBENCH_TENANT = os.getenv("AISOCBENCH_TENANT", "local")
AGENTIC_SOC_API = os.getenv("AGENTIC_SOC_API", "http://127.0.0.1:8010").rstrip("/")

MAX_PARALLEL_FINDINGS = int(os.getenv("PATCHPILOT_MAX_PARALLEL", "4"))
AGENT_STEP_DELAY_SECONDS = float(os.getenv("PATCHPILOT_AGENT_DELAY", "0.06"))
AUTOPILOT_INTERVAL_SECONDS = float(os.getenv("PATCHPILOT_AUTOPILOT_INTERVAL", "6"))
SIMULATED_NOW_DAYS_AGO_ANCHOR = os.getenv("PATCHPILOT_SEED_DATE", "")

# LLM agent layer (required for prioritisation, orchestration planning & narrative — live only).
# PATCHPILOT_LLM_* are optional overrides; defaults come from the shared aisocbench config
# (SOC_AI_* / OPENAI_API_KEY / SOC_OLLAMA_URL / Vertex AI) — see app/llm.py:settings().
LLM_BASE_URL = (os.getenv("PATCHPILOT_LLM_BASE_URL") or os.getenv("SOC_AI_BASE_URL") or "").rstrip("/")
LLM_API_KEY = os.getenv("PATCHPILOT_LLM_API_KEY") or os.getenv("OPENAI_API_KEY") or ""
LLM_MODEL = os.getenv("PATCHPILOT_LLM_MODEL") or os.getenv("SOC_AI_MODEL") or ""
LLM_PROVIDER = os.getenv("PATCHPILOT_LLM_PROVIDER") or os.getenv("SOC_AI_PROVIDER") or "auto"
