"""LLM agent reasoning layer for PatchPilot — REAL LLM ONLY (no mock, no deterministic fallbacks).

The LLM agents make the prioritisation, orchestration, threat-intel focus review and analyst
decisions for each run, and write the executive narrative. There is no simulator and no
if/else fallback: when the LLM is not configured or a call fails / returns invalid output the
operation fails closed with an explicit error (and the run/finding is marked failed).

What stays deterministic on purpose (safety boundaries, not reasoning):
  * schema validation of the LLM's JSON output (ids must exist, priority ∈ P0..P3);
  * the policy engine's authorisation boundary (autonomy scope, approval ceiling, reboot/window
    rules — it executes what the LLM prioritised/orchestrated, and never lets a model bypass
    policy), the transport and the scoring arithmetic that feeds the LLM as evidence.

Configuration is shared with aisocbench: by default the provider, endpoint, model and credentials come
from the repo-root ``.env`` environment (``SOC_AI_PROVIDER``, ``SOC_AI_MODEL``, ``SOC_AI_BASE_URL``,
``OPENAI_API_KEY`` / ``OPENAI_API_KEY_FILE``, ``SOC_OLLAMA_URL``, or Vertex AI service-account variables
``GOOGLE_APPLICATION_CREDENTIALS`` / ``SOC_VERTEX_CREDENTIALS_FILE``, ``SOC_VERTEX_PROJECT`` /
``GOOGLE_CLOUD_PROJECT``, ``SOC_VERTEX_LOCATION`` / ``GOOGLE_CLOUD_LOCATION``).
``PATCHPILOT_LLM_*`` variables remain optional per-service overrides.

Providers (``PATCHPILOT_LLM_PROVIDER`` — auto | openai | ollama | vertex):
  * ``openai``  any OpenAI-compatible ``/chat/completions`` endpoint (OpenAI, OpenCode API,
                OpenRouter, Groq, vLLM …): ``PATCHPILOT_LLM_BASE_URL``, ``PATCHPILOT_LLM_API_KEY``,
                ``PATCHPILOT_LLM_MODEL`` (base URL defaults to https://api.openai.com/v1 with a key).
  * ``ollama``  local Ollama ``/api/chat`` (auto-detected for ``…/api/chat`` URLs / port 11434).
  * ``vertex``  Google Vertex AI OpenAI-compatible chat endpoint, authenticated with a service-account
                key file (short-lived OAuth access tokens minted and refreshed automatically).
  * anything else → ``unconfigured``: every LLM-dependent operation fails closed.
"""
from __future__ import annotations

import base64
import json
import os
import re
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from . import config, db

PRIORITIES = ("P0", "P1", "P2", "P3")
URGENCIES = ("immediate", "high", "normal")
_SESSION_ID = str(uuid.uuid4())  # stable per-process session id for OpenCode Go prompt-cache affinity
_LOG_LOCK = threading.Lock()


class LLMError(RuntimeError):
    def __init__(self, message: str, *, kind: str = "llm_error", configured: bool = True):
        super().__init__(message)
        self.kind = kind          # "not_configured" | "llm_error" | "invalid_output"
        self.configured = configured


ANALYST_SYSTEM = (
    "You are the LLM analyst agent inside an autonomous SOC patch-management team. "
    "Write a concise 2-3 sentence assessment of this finding: what the CVE is, why it is ranked this way, "
    "the remediation target and the policy decision. Use ONLY facts from the JSON context; do not invent "
    "versions, dates or actors. Plain text, no markdown headings, no bullet lists, no authorisation commands."
)
EXEC_SYSTEM = (
    "You are a CISO advisor writing the narrative section of an executive patch-management report. "
    "Using ONLY the supplied JSON metrics, write 3-4 short clear paragraphs covering exposure (open/KEV/SLA), "
    "remediation progress (verified, mitigated, rolled back, risk reduction, compliance), governance & "
    "autonomy mode, and remaining focus areas. Do not invent numbers or facts. Return STRICT JSON only: "
    '{"narrative": ["paragraph 1", "paragraph 2", ...]}.'
)
PRIORITIZER_SYSTEM = (
    "You are the LLM risk-scout agent of an autonomous SOC patch-management team. "
    "You receive JSON {items:[...]} where each item is one open vulnerability finding with its "
    "deterministic base_priority (evidence only), CVSS, EPSS, KEV, public-exploit flag, threat actor, "
    "exposure, asset criticality, environment, age and SLA status. You decide the FINAL prioritisation "
    "for every finding — you may confirm, escalate or reduce the base priority based on your reasoning. "
    "Use only supplied facts. Return STRICT JSON only, no markdown: "
    '{"summary":"one sentence","items":[{"finding_id":"...","priority":"P0|P1|P2|P3","rationale":"<=25 words citing supplied facts"}]}. '
    "Include every finding_id from the input exactly once."
)
PLANNER_SYSTEM = (
    "You are the LLM orchestration-planner agent of an autonomous SOC patch-management team. "
    "You receive JSON context with autonomy mode, policy names, concurrency limits and the ranked findings "
    "(finding_id, priority decided by the risk-scout agents, risk_score, KEV, public-exploit flag, exposure, "
    "criticality, environment, patch_available, sla_status). Decide the orchestration plan for this run: "
    "the execution order of ALL finding_ids (highest urgency first), up to 4 focus findings that deserve "
    "an extra LLM threat-intelligence review before patching, and maintenance waves grouping the order so "
    "each wave respects max_concurrent. You cannot change policies, invent ids or drop findings. "
    "Return STRICT JSON only, no markdown: "
    '{"strategy":"one sentence","order":["finding_id",...],"focus":[{"finding_id":"...","reason":"<=20 words"}],'
    '"waves":[{"name":"wave-1","finding_ids":["..."],"reason":"<=15 words"}]}.'
)
INTEL_REVIEW_SYSTEM = (
    "You are the LLM threat-intelligence review agent. Given one finding's JSON context (CVE, CVSS, EPSS, KEV, "
    "public-exploit flag, threat actor, asset exposure/criticality, environment, planner focus reason), assess "
    "the exploitation relevance for this asset in at most 2 sentences. Return STRICT JSON only, no markdown: "
    '{"assessment":"<=45 words","urgency":"immediate|high|normal","exploited":true|false}.'
)


# --------------------------------------------------------------------------- configuration
def _env(name: str, default: str = "") -> str:
    value = os.getenv(name)
    if value is not None and value.strip() != "":
        return value.strip()
    return default


def _setting(name: str) -> str:
    """Env value with optional ``<NAME>_FILE`` indirection (as supported by the shared aisocbench config)."""
    value = _env(name)
    if value:
        return value
    path = _env(name + "_FILE")
    if not path:
        return ""
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class ServiceAccountToken:
    """Short-lived Google OAuth access tokens minted from a service-account key file (RS256 JWT)."""

    SCOPE = "https://www.googleapis.com/auth/cloud-platform"

    def __init__(self, path: str):
        try:
            info = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ValueError(f"cannot read service account file: {type(exc).__name__}") from None
        if not isinstance(info, dict) or info.get("type") != "service_account" or not all(
                isinstance(info.get(k), str) and info[k] for k in ("client_email", "private_key", "token_uri")):
            raise ValueError("Invalid service account file")
        uri = urlsplit(info["token_uri"])
        if uri.scheme != "https" or uri.hostname != "oauth2.googleapis.com":
            raise ValueError("Unexpected service account token endpoint")
        from cryptography.hazmat.primitives import serialization
        try:
            self._key = serialization.load_pem_private_key(info["private_key"].encode("utf-8"), password=None)
        except Exception as exc:
            raise ValueError(f"invalid service account private key: {type(exc).__name__}") from None
        self._email, self._uri = info["client_email"], info["token_uri"]
        self.project = info.get("project_id") if isinstance(info.get("project_id"), str) else ""
        self._lock = threading.Lock()
        self._token, self._expiry = "", 0.0

    def __call__(self) -> str:
        with self._lock:
            now = time.time()
            if self._token and now < self._expiry - 120:
                return self._token
            iat = int(now)
            header = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
            claims = _b64url(json.dumps({
                "iss": self._email, "scope": self.SCOPE, "aud": self._uri, "iat": iat, "exp": iat + 3600,
            }, separators=(",", ":")).encode("utf-8"))
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import padding
            signature = self._key.sign(f"{header}.{claims}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
            assertion = f"{header}.{claims}.{_b64url(signature)}"
            try:
                with httpx.Client(timeout=15, follow_redirects=False) as client:
                    resp = client.post(self._uri, data={
                        "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": assertion,
                    })
            except Exception as exc:
                raise LLMError(f"Google service-account token request failed: {type(exc).__name__}: {str(exc)[:200]}") from None
            if resp.status_code >= 400:
                raise LLMError(f"Google service-account token request HTTP {resp.status_code}: {resp.text[:200]}")
            try:
                data = resp.json()
            except ValueError:
                data = {}
            token = data.get("access_token") if isinstance(data, dict) else None
            if not isinstance(token, str) or not token:
                raise LLMError("Google service-account token response is missing access_token")
            try:
                expires_in = int(data.get("expires_in") or 3600)
            except (TypeError, ValueError):
                expires_in = 3600
            self._token, self._expiry = token, now + expires_in
            return token

    def invalidate(self) -> None:
        """Drop the cached access token so the next call mints a fresh one (used after a provider 401)."""
        with self._lock:
            self._token, self._expiry = "", 0.0


def _vertex_endpoint(project: str, location: str) -> str:
    if (not re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", project or "")
            or not re.fullmatch(r"[a-z0-9-]{2,32}", location or "")):
        raise ValueError("Invalid Vertex AI project or location")
    host = "aiplatform.googleapis.com" if location == "global" else f"{location}-aiplatform.googleapis.com"
    return f"https://{host}/v1/projects/{project}/locations/{location}/endpoints/openapi/chat/completions"


def _shared_aisoc_llm() -> dict[str, Any]:
    """LLM configuration shared with aisocbench (root ``.env``: SOC_AI_* / OPENAI_API_KEY / SOC_OLLAMA_URL / Vertex)."""
    provider = _env("SOC_AI_PROVIDER").lower()
    model = _env("SOC_AI_MODEL")
    ollama_url = _env("SOC_OLLAMA_URL").rstrip("/")
    creds = _env("SOC_VERTEX_CREDENTIALS_FILE") or _env("GOOGLE_APPLICATION_CREDENTIALS")
    unconfigured = {"provider": "unconfigured", "baseUrl": "", "apiKey": "", "model": model, "bearer": None}

    def vertex() -> dict[str, Any]:
        if not creds:
            return {**unconfigured, "reason": "Vertex AI requires SOC_VERTEX_CREDENTIALS_FILE or GOOGLE_APPLICATION_CREDENTIALS"}
        try:
            bearer = ServiceAccountToken(creds)
            project = _env("SOC_VERTEX_PROJECT") or _env("GOOGLE_CLOUD_PROJECT") or bearer.project
            location = _env("SOC_VERTEX_LOCATION") or _env("GOOGLE_CLOUD_LOCATION") or "global"
            base = _vertex_endpoint(project, location)
        except ValueError as exc:
            return {**unconfigured, "reason": f"invalid Vertex AI configuration: {exc}"}
        return {"provider": "vertex", "baseUrl": base, "apiKey": "", "model": model, "bearer": bearer}

    if provider == "vertex":
        return vertex()
    ollama = bool(ollama_url) or provider == "ollama"
    openai_key = "" if ollama_url else _setting("OPENAI_API_KEY")
    if creds:
        # A service-account key alone selects Vertex AI (mirrors ai-agents/analyst.py).
        if ollama or openai_key:
            return {**unconfigured, "reason": "configure one model provider (Vertex credentials and another provider are both set)"}
        return vertex()
    if ollama:
        base = ollama_url or _env("SOC_AI_BASE_URL").rstrip("/")
        if not (base and model):
            return unconfigured
        return {"provider": "ollama", "baseUrl": base, "apiKey": "", "model": model, "bearer": None}
    if provider not in {"", "openai"}:
        return {**unconfigured, "reason": f"unsupported SOC_AI_PROVIDER: {provider}"}
    base = _env("SOC_AI_BASE_URL").rstrip("/")
    if not (model and (openai_key or base)):
        return unconfigured
    return {"provider": "openai", "baseUrl": base, "apiKey": openai_key, "model": model, "bearer": None}


def settings() -> dict[str, Any]:
    shared = _shared_aisoc_llm()
    # PATCHPILOT_LLM_* remain optional overrides; by default PatchPilot uses aisocbench's shared config.
    base = _env("PATCHPILOT_LLM_BASE_URL", shared["baseUrl"]).rstrip("/")
    key = _env("PATCHPILOT_LLM_API_KEY", shared["apiKey"])
    model = _env("PATCHPILOT_LLM_MODEL", shared["model"])
    explicit_raw = _env("PATCHPILOT_LLM_PROVIDER").lower()
    explicit = "" if explicit_raw == "auto" else explicit_raw
    bearer = shared.get("bearer")
    if explicit:
        hint = explicit
    elif shared["provider"] in {"openai", "ollama", "vertex"}:
        hint = shared["provider"]
    elif shared.get("reason"):
        # Shared aisocbench config is present but invalid -> fail closed instead of silently ignoring it.
        hint = "off"
    else:
        hint = "auto"
    if hint == "vertex" and bearer is None:
        # Explicit PATCHPILOT_LLM_PROVIDER=vertex override without the shared Vertex config.
        creds = _env("SOC_VERTEX_CREDENTIALS_FILE") or _env("GOOGLE_APPLICATION_CREDENTIALS")
        try:
            if creds:
                bearer = ServiceAccountToken(creds)
            if not base and bearer is not None:
                project = _env("SOC_VERTEX_PROJECT") or _env("GOOGLE_CLOUD_PROJECT") or bearer.project
                location = _env("SOC_VERTEX_LOCATION") or _env("GOOGLE_CLOUD_LOCATION") or "global"
                base = _vertex_endpoint(project, location)
        except ValueError:
            bearer = None
    try:
        timeout = float(_env("PATCHPILOT_LLM_TIMEOUT", "90") or 90)
    except ValueError:
        timeout = 90.0
    provider = _resolve_provider(hint, base, key, model, bearer)
    if provider == "openai" and not base:
        base = "https://api.openai.com/v1"
    result: dict[str, Any] = {
        "provider": provider, "baseUrl": base if provider != "unconfigured" else "",
        "apiKey": key if provider == "openai" else "", "model": model if provider != "unconfigured" else "",
        "timeout": timeout, "explicit": hint, "bearer": bearer if provider == "vertex" else None,
    }
    if provider == "unconfigured" and shared.get("reason") and not explicit and not _env("PATCHPILOT_LLM_BASE_URL"):
        result["reason"] = shared["reason"]
    return result


def _resolve_provider(explicit: str, base: str, key: str, model: str, bearer: Any = None) -> str:
    if explicit in {"mock", "off", "none", "disabled", "false", "0"}:
        return "unconfigured"
    if explicit == "ollama":
        return "ollama" if base and model else "unconfigured"
    if explicit == "vertex":
        return "vertex" if base and model and bearer is not None else "unconfigured"
    if explicit in {"openai", "openai_compatible", "live"}:
        return "openai" if model and (key or base) else "unconfigured"
    # auto: Ollama when the URL looks like Ollama or no key is supplied for a local URL;
    # otherwise any OpenAI-compatible endpoint with a model + key.
    if base and model and (base.endswith("/api/chat") or (not key and "11434" in base)):
        return "ollama"
    if model and (key or base):
        return "openai"
    return "unconfigured"


def status() -> dict[str, Any]:
    s = settings()
    provider = s["provider"]
    if provider == "openai":
        label = f"live LLM · openai-compatible · {s['model']} @ {s['baseUrl']}"
    elif provider == "ollama":
        label = f"live LLM · ollama · {s['model']} @ {s['baseUrl']}"
    elif provider == "vertex":
        label = f"live LLM · vertex · {s['model']} @ {s['baseUrl']}"
    else:
        label = ("LLM NOT CONFIGURED — agent prioritisation/orchestration requires a live LLM; set "
                 "SOC_AI_MODEL, SOC_AI_BASE_URL and OPENAI_API_KEY (or SOC_OLLAMA_URL / Vertex AI credentials) in the "
                 "repo .env shared with aisocbench, or PATCHPILOT_LLM_BASE_URL/_API_KEY/_MODEL, and restart")
        if s.get("reason"):
            label += f" ({s['reason']})"
    return {"provider": provider, "configured": provider != "unconfigured", "live": provider != "unconfigured",
            "model": s["model"], "endpoint": s["baseUrl"], "label": label,
            "mode": "live LLM agents" if provider != "unconfigured" else "unconfigured (runs blocked)"}


def require_configured() -> dict[str, Any]:
    s = settings()
    if s["provider"] == "unconfigured":
        raise LLMError(status()["label"], kind="not_configured", configured=False)
    return s


# --------------------------------------------------------------------------- transport
def _post(url: str, payload: dict[str, Any], headers: dict[str, str], timeout: float) -> httpx.Response:
    """Single HTTP call site for OpenAI-compatible / Ollama requests."""
    with httpx.Client(timeout=timeout) as client:
        return client.post(url, json=payload, headers=headers)


def _endpoint(base: str, provider: str) -> str:
    base = base.rstrip("/")
    if base.endswith("/chat/completions") or base.endswith("/api/chat"):
        return base
    return base + ("/api/chat" if provider == "ollama" else "/chat/completions")


def _request_headers(settings_dict: dict[str, Any], provider: str) -> dict[str, str]:
    """Request headers: non-generic User-Agent, Bearer auth, and OpenCode Go session affinity."""
    headers = {"Content-Type": "application/json", "User-Agent": "PatchPilot/1.0 llm-agents"}
    if provider == "vertex" and settings_dict.get("bearer") is not None:
        headers["Authorization"] = "Bearer " + settings_dict["bearer"]()
    elif provider == "openai" and settings_dict.get("apiKey"):
        headers["Authorization"] = f"Bearer {settings_dict['apiKey']}"
    if "opencode.ai" in str(settings_dict.get("baseUrl") or "").lower():
        # OpenCode Go rejects requests without x-opencode-session (HTTP 400 MissingSessionID).
        headers["x-opencode-session"] = _env("PATCHPILOT_LLM_SESSION_ID") or _SESSION_ID
    return headers


def _parse_json_text(text: str) -> dict[str, Any] | None:
    """Extract a JSON object from LLM text.

    Handles plain JSON, fenced ```json ... ``` blocks, and leading/trailing prose
    (reasoning models often wrap or follow the JSON object with extra text).
    Returns None only when no complete JSON object can be decoded.
    """
    if not text:
        return None
    s = text.strip()
    candidates: list[str] = []
    for match in re.finditer(r"```(?:json|JSON)?\s*(.*?)```", s, flags=re.S):
        candidates.append(match.group(1).strip())
    cleaned = re.sub(r"^```(?:json)?\s*", "", s, flags=re.I)
    cleaned = re.sub(r"\s*```$", "", cleaned)
    candidates.extend([s, cleaned.strip()])
    for cand in candidates:
        if not cand:
            continue
        try:
            data = json.loads(cand)
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    decoder = json.JSONDecoder()
    for cand in candidates:
        for i, ch in enumerate(cand):
            if ch != "{":
                continue
            try:
                data, _end = decoder.raw_decode(cand[i:])
            except Exception:
                continue
            if isinstance(data, dict):
                return data
    return None


def _llm_log_path() -> Path:
    configured = _env("PATCHPILOT_LLM_LOG")
    return Path(configured) if configured else (Path(config.ROOT) / "logs" / "llm.log")


def _log_llm_exchange(entry: dict[str, Any]) -> None:
    """Append one JSONL record per LLM call (raw output/error) to logs/llm.log for inspection."""
    try:
        path = _llm_log_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(entry, ensure_ascii=False, default=str)
        with _LOG_LOCK:
            with path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
    except Exception:
        pass


def _max_tokens_budget(requested: int) -> int:
    """Output budget, honouring an optional minimum floor via PATCHPILOT_LLM_MAX_TOKENS.

    Reasoning models (e.g. deepseek-v4.1-flash) count reasoning tokens against max_tokens, so the
    agent calls use generous budgets; this env lets an operator raise the floor further.
    """
    try:
        floor = int(_env("PATCHPILOT_LLM_MAX_TOKENS", "0") or 0)
    except ValueError:
        floor = 0
    return max(int(requested), floor)


def _log_usage(purpose: str, ok: bool, provider: str, model: str, duration_ms: int, usage: Any = None,
               error: str | None = None, finding_id: str | None = None) -> None:
    try:
        db.event("system", finding_id or "llm", "llm-provider", "llm.usage",
                 {"purpose": purpose, "ok": ok, "provider": provider, "model": model, "durationMs": duration_ms,
                  "usage": usage, "error": error})
    except Exception:
        pass


def _extract_message(data: Any, provider: str) -> tuple[str, Any, str | None, str]:
    """Parse a chat response into (text, usage, finish_reason, reasoning_text)."""
    if not isinstance(data, dict):
        return "", None, None, ""
    usage_out: Any = None
    finish: str | None = None
    reasoning = ""
    if provider == "ollama":
        message = data.get("message") or {}
        text = str(message.get("content") or "").strip()
        reasoning = str(message.get("thinking") or message.get("reasoning") or "").strip()
        finish = data.get("done_reason")
        if data.get("prompt_eval_count") is not None:
            usage_out = {"prompt_tokens": data.get("prompt_eval_count"), "completion_tokens": data.get("eval_count")}
        return text, usage_out, finish, reasoning
    choices = data.get("choices") or [{}]
    choice = choices[0] or {}
    message = choice.get("message") or {}
    content = message.get("content", "")
    if isinstance(content, list):
        content = "".join(str(c.get("text", "")) for c in content if isinstance(c, dict))
    text = str(content or "").strip()
    reasoning = str(message.get("reasoning_content") or message.get("reasoning") or "").strip()
    finish = choice.get("finish_reason")
    if isinstance(data.get("usage"), dict):
        usage_out = data["usage"]
    return text, usage_out, finish, reasoning


def _extract_response(data: Any, provider: str) -> tuple[str, Any]:
    """Parse an OpenAI-compatible or Ollama chat response body into (text, usage)."""
    text, usage, _finish, _reasoning = _extract_message(data, provider)
    return text, usage


def complete(system: str, user: str, *, purpose: str = "narrative", max_tokens: int = 1200,
             temperature: float = 0.2, timeout: float | None = None, finding_id: str | None = None,
             max_chars: int = 120000) -> dict[str, Any]:
    """One real LLM completion. RAISES LLMError when unconfigured, on provider/transport errors or empty output.

    There is no mock and no fallback: callers let LLMError propagate (or surface it as an HTTP error).
    Every call's raw output (text, reasoning tail, finish_reason, usage or error) is appended to
    logs/llm.log (override with PATCHPILOT_LLM_LOG) for inspection. ``max_tokens`` is sized for
    reasoning models, which count reasoning tokens against the output budget.
    """
    s = settings()
    provider = s["provider"]
    if provider == "unconfigured":
        label = status()["label"]
        _log_usage(purpose, False, "unconfigured", "", 0, None, label, finding_id=finding_id)
        raise LLMError(label, kind="not_configured", configured=False)
    max_tokens = _max_tokens_budget(max_tokens)
    started = time.perf_counter()
    url = _endpoint(s["baseUrl"], provider)
    messages = [{"role": "system", "content": system}, {"role": "user", "content": user[:max_chars]}]
    if provider == "ollama":
        payload: dict[str, Any] = {"model": s["model"], "messages": messages, "stream": False,
                                   "options": {"temperature": temperature, "num_predict": max_tokens}}
    else:
        payload = {"model": s["model"], "messages": messages, "temperature": temperature, "max_tokens": max_tokens, "stream": False}
    error: str | None = None
    text = ""
    reasoning = ""
    usage_out: Any = None
    finish_reason: str | None = None
    status_code: int | None = None
    raw_error = ""
    try:
        headers = _request_headers(s, provider)
        resp = _post(url, payload, headers, float(timeout or s["timeout"]))
        if resp.status_code == 401 and provider == "vertex" and s.get("bearer") is not None:
            # Expired/revoked access token: mint a fresh one once and retry.
            s["bearer"].invalidate()
            headers = _request_headers(s, provider)
            resp = _post(url, payload, headers, float(timeout or s["timeout"]))
        status_code = resp.status_code
        if resp.status_code >= 400:
            raw_error = resp.text[:8000]
            error = f"LLM provider HTTP {resp.status_code}: {raw_error[:200]}"
        else:
            data = resp.json() if hasattr(resp, "json") else json.loads(resp.text)
            text, usage_out, finish_reason, reasoning = _extract_message(data, provider)
            if not text:
                details = []
                if finish_reason:
                    details.append(f"finish_reason={finish_reason}")
                if isinstance(usage_out, dict):
                    rt = (usage_out.get("completion_tokens_details") or {}).get("reasoning_tokens")
                    if rt is not None:
                        details.append(f"reasoning_tokens={rt}")
                details.append(f"max_tokens={max_tokens}")
                error = "LLM provider returned an empty response (" + "; ".join(details) + ")"
    except LLMError as exc:
        error = str(exc)
    except Exception as exc:
        error = f"LLM request failed: {type(exc).__name__}: {str(exc)[:200]}"
    duration = int((time.perf_counter() - started) * 1000)
    ok = error is None
    _log_llm_exchange({
        "ts": datetime.now(timezone.utc).isoformat(),
        "purpose": purpose, "findingId": finding_id, "provider": provider, "model": s["model"], "url": url,
        "ok": ok, "status": status_code, "finishReason": finish_reason, "maxTokens": max_tokens,
        "temperature": temperature, "durationMs": duration, "usage": usage_out, "error": error,
        "text": text[:100000], "reasoning": reasoning[-4000:], "reasoningChars": len(reasoning),
        "rawError": raw_error,
    })
    _log_usage(purpose, ok, provider, s["model"], duration, usage_out, error, finding_id=finding_id)
    if error:
        raise LLMError(error, kind="llm_error")
    return {"ok": True, "provider": provider, "model": s["model"], "text": text[:max_chars],
            "usage": usage_out, "durationMs": duration, "finishReason": finish_reason}


def _require_text(res: dict[str, Any], purpose: str) -> str:
    text = str(res.get("text") or "")
    if not res.get("ok") or not text:
        raise LLMError(f"LLM returned an empty response for {purpose}", kind="llm_error")
    return text


def _parse_json_required(res: dict[str, Any], purpose: str) -> dict[str, Any]:
    text = _require_text(res, purpose)
    parsed = _parse_json_text(text)
    if parsed is None:
        raise LLMError(f"LLM returned non-JSON output for {purpose}: {text[:180]}", kind="invalid_output")
    return parsed


def _validate_priorities(parsed: dict[str, Any], ids: list[str]) -> tuple[list[dict[str, Any]], str]:
    """Schema validation of the LLM risk-scout output (rejects invalid output — never repairs it)."""
    raw = parsed.get("items")
    if not isinstance(raw, list):
        raise LLMError("LLM risk-scout response is missing the 'items' list", kind="invalid_output")
    by_id: dict[str, dict[str, Any]] = {}
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        fid = str(entry.get("finding_id") or "")
        pr = str(entry.get("priority") or "").upper()
        if fid in ids and pr in PRIORITIES:
            by_id[fid] = {"finding_id": fid, "priority": pr,
                          "rationale": re.sub(r"\s+", " ", str(entry.get("rationale") or "")).strip()[:280]}
    missing = [fid for fid in ids if fid not in by_id]
    if missing:
        raise LLMError(f"LLM risk-scout omitted or invalidated findings: {', '.join(missing)}", kind="invalid_output")
    return [by_id[fid] for fid in ids], str(parsed.get("summary") or "")[:300]


def _validate_plan(parsed: dict[str, Any], known: list[str]) -> dict[str, Any]:
    """Schema validation of the LLM orchestration plan (ids, focus ≤4, waves covering all findings)."""
    strategy = str(parsed.get("strategy") or "").strip()
    if not strategy:
        raise LLMError("LLM orchestration plan is missing 'strategy'", kind="invalid_output")
    raw_order = parsed.get("order")
    if not isinstance(raw_order, list):
        raise LLMError("LLM orchestration plan is missing 'order'", kind="invalid_output")
    order = [str(x) for x in raw_order]
    unknown = [x for x in order if x not in known]
    if unknown:
        raise LLMError(f"LLM orchestration plan referenced unknown finding ids: {', '.join(unknown[:5])}", kind="invalid_output")
    if sorted(order) != sorted(known):
        missing = [x for x in known if x not in order]
        dupes = len(order) != len(set(order))
        raise LLMError(f"LLM orchestration plan order must list every finding exactly once (missing: {', '.join(missing) or 'none'}; duplicates: {dupes})", kind="invalid_output")
    raw_focus = parsed.get("focus", [])
    if not isinstance(raw_focus, list):
        raise LLMError("LLM orchestration plan 'focus' must be a list", kind="invalid_output")
    focus: list[dict[str, str]] = []
    for entry in raw_focus:
        if not isinstance(entry, dict):
            raise LLMError("LLM orchestration plan focus entries must be objects", kind="invalid_output")
        fid = str(entry.get("finding_id") or "")
        if fid not in known:
            raise LLMError(f"LLM orchestration plan focus references unknown finding: {fid}", kind="invalid_output")
        if all(f["finding_id"] != fid for f in focus):
            focus.append({"finding_id": fid, "reason": re.sub(r"\s+", " ", str(entry.get("reason") or "")).strip()[:220] or "LLM-selected focus finding"})
    if len(focus) > 4:
        raise LLMError("LLM orchestration plan returned more than 4 focus findings", kind="invalid_output")
    raw_waves = parsed.get("waves")
    if not isinstance(raw_waves, list) or not raw_waves:
        raise LLMError("LLM orchestration plan is missing 'waves'", kind="invalid_output")
    waves: list[dict[str, Any]] = []
    covered: list[str] = []
    for n, entry in enumerate(raw_waves):
        if not isinstance(entry, dict) or not isinstance(entry.get("finding_ids"), list):
            raise LLMError("LLM orchestration plan wave entries are invalid", kind="invalid_output")
        ids = [str(x) for x in entry["finding_ids"]]
        if any(x not in known for x in ids):
            raise LLMError("LLM orchestration plan wave references unknown finding ids", kind="invalid_output")
        covered.extend(ids)
        waves.append({"name": str(entry.get("name") or f"wave-{n + 1}")[:60], "finding_ids": ids,
                      "reason": re.sub(r"\s+", " ", str(entry.get("reason") or "")).strip()[:160]})
    if sorted(covered) != sorted(known):
        raise LLMError("LLM orchestration plan waves must cover every finding exactly once", kind="invalid_output")
    return {"strategy": strategy[:420], "order": order, "focus": focus, "waves": waves}


def _validate_threat_review(parsed: dict[str, Any]) -> dict[str, Any]:
    assessment = str(parsed.get("assessment") or "").strip()
    urgency = str(parsed.get("urgency") or "").strip().lower()
    if not assessment or urgency not in URGENCIES or not isinstance(parsed.get("exploited"), bool):
        raise LLMError("LLM threat-intel review response must contain assessment, urgency (immediate|high|normal) and exploited (bool)", kind="invalid_output")
    return {"assessment": assessment[:420], "urgency": urgency, "exploited": bool(parsed["exploited"])}


def _validate_exec_narrative(parsed: dict[str, Any]) -> list[str]:
    raw = parsed.get("narrative")
    if not isinstance(raw, list) or not raw:
        raise LLMError('LLM executive narrative must return {"narrative": ["paragraph", ...]}', kind="invalid_output")
    paragraphs = [str(p).strip() for p in raw if str(p).strip()]
    if not paragraphs:
        raise LLMError("LLM executive narrative returned no paragraphs", kind="invalid_output")
    return paragraphs[:8]


# --------------------------------------------------------------------------- LLM agents
def prioritize_batch(items: list[dict[str, Any]], *, timeout: float | None = None) -> dict[str, Any]:
    """LLM risk-scout agent: the LLM decides every finding's final priority (no clamp, no fallback)."""
    if not items:
        raise LLMError("prioritize_batch called with no findings")
    ids = [str(i["finding_id"]) for i in items]
    res = complete(PRIORITIZER_SYSTEM, "CONTEXT_JSON:\n" + json.dumps({"items": items}, ensure_ascii=False, sort_keys=True, default=str),
                   purpose="risk_prioritization", max_tokens=12000, timeout=timeout or 240)
    parsed = _parse_json_required(res, "risk prioritisation")
    ordered, summary = _validate_priorities(parsed, ids)
    return {"ok": True, "summary": summary, "items": ordered,
            "provider": res.get("provider"), "model": res.get("model"), "durationMs": res.get("durationMs"),
            "usage": res.get("usage")}


def plan_orchestration(context: dict[str, Any], *, timeout: float | None = None) -> dict[str, Any]:
    """LLM orchestration-planner agent: the LLM decides execution order, focus reviews and waves."""
    known = [str(f["finding_id"]) for f in (context.get("findings") or [])]
    res = complete(PLANNER_SYSTEM, "CONTEXT_JSON:\n" + json.dumps(context, ensure_ascii=False, sort_keys=True, default=str),
                   purpose="orchestration_plan", max_tokens=16000, timeout=timeout or 240)
    parsed = _parse_json_required(res, "orchestration planning")
    plan = _validate_plan(parsed, known)
    return {"ok": True, **plan, "provider": res.get("provider"), "model": res.get("model"),
            "durationMs": res.get("durationMs"), "usage": res.get("usage")}


def review_threat_intel(context: dict[str, Any], *, timeout: float | None = None) -> dict[str, Any]:
    """LLM threat-intel review agent for one focus finding (exploitation relevance)."""
    res = complete(INTEL_REVIEW_SYSTEM, "CONTEXT_JSON:\n" + json.dumps(context, ensure_ascii=False, sort_keys=True, default=str),
                   purpose="threat_intel_review", max_tokens=6000, timeout=timeout or 120,
                   finding_id=str(context.get("finding_id") or ""))
    parsed = _parse_json_required(res, "threat-intel review")
    review = _validate_threat_review(parsed)
    return {"ok": True, **review, "provider": res.get("provider"), "model": res.get("model"),
            "durationMs": res.get("durationMs"), "usage": res.get("usage")}


def analyst_brief(finding: dict[str, Any], asset: dict[str, Any], vuln: dict[str, Any], intel: dict[str, Any],
                  decision: dict[str, Any] | None, *, risk: dict[str, Any] | None = None) -> dict[str, Any]:
    """LLM analyst agent: explanation for one finding (required; raises LLMError on failure)."""
    context = {
        "finding_id": finding.get("id"), "cve": vuln.get("cve"), "title": vuln.get("title"),
        "cvss": vuln.get("cvss"), "severity": vuln.get("severity"), "epss": vuln.get("epss"),
        "kev": bool(vuln.get("kev")), "exploit_available": bool(vuln.get("exploit_available")),
        "threat_actor": vuln.get("threat_actor") or "",
        "hostname": asset.get("hostname"), "environment": asset.get("environment"), "criticality": asset.get("criticality"),
        "exposure": finding.get("exposure") or asset.get("exposure"),
        "package": finding.get("package"), "installed_version": finding.get("installed_version"),
        "fixed_version": intel.get("target_version"), "patch_available": intel.get("available"),
        "reboot_required": bool(intel.get("reboot_required")), "eol": bool(intel.get("eol")),
        "risk_score": finding.get("risk_score"), "priority": finding.get("priority"),
        "risk_reasons": (risk or {}).get("reasons") or [],
        "decision": (decision or {}).get("decision"), "decision_rationale": (decision or {}).get("rationale"),
        "policy": (decision or {}).get("policy_id"),
    }
    res = complete(ANALYST_SYSTEM, "CONTEXT_JSON:\n" + json.dumps(context, ensure_ascii=False, sort_keys=True, default=str),
                   purpose="analyst_brief", max_tokens=4000, timeout=120, finding_id=str(finding.get("id") or ""))
    text = _require_text(res, "analyst brief").strip()
    if len(text) < 20:
        raise LLMError("LLM analyst returned an empty/too-short brief", kind="invalid_output")
    return {"ok": True, "text": text, "source": f"llm:{res.get('model')}", "provider": res.get("provider"),
            "model": res.get("model"), "usage": res.get("usage"), "durationMs": res.get("durationMs")}


def executive_narrative(context: dict[str, Any]) -> dict[str, Any]:
    """LLM executive report narrative (required; raises LLMError on failure — no deterministic fallback)."""
    res = complete(EXEC_SYSTEM, "CONTEXT_JSON:\n" + json.dumps(context, ensure_ascii=False, sort_keys=True, default=str),
                   purpose="executive_report", max_tokens=10000, timeout=180)
    paragraphs = _validate_exec_narrative(_parse_json_required(res, "executive narrative"))
    return {"narrative": paragraphs, "source": f"llm:{res.get('model')}",
            "llm": {"provider": res.get("provider"), "model": res.get("model"), "ok": True,
                    "durationMs": res.get("durationMs"), "usage": res.get("usage"), "error": None}}


def save_note(finding_id: str, text: str, model: str, source: str) -> None:
    ts = db.now_iso()
    with db.locked_session() as conn:
        conn.execute("INSERT OR REPLACE INTO llm_notes (finding_id, note, model, source, created_at) VALUES (?,?,?,?,?)",
                     (finding_id, text, model or "", source or "", ts))


def get_note(finding_id: str) -> dict[str, Any] | None:
    row = db.one("SELECT * FROM llm_notes WHERE finding_id=?", (finding_id,))
    if not row:
        return None
    return {"note": row["note"], "model": row["model"], "source": row["source"], "createdAt": row["created_at"]}
