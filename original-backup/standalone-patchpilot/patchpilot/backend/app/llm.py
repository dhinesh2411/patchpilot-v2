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

Providers (``PATCHPILOT_LLM_PROVIDER`` — auto | openai | ollama):
  * ``openai``  any OpenAI-compatible ``/chat/completions`` endpoint (OpenAI, OpenCode API,
                OpenRouter, Groq, vLLM …): ``PATCHPILOT_LLM_BASE_URL``, ``PATCHPILOT_LLM_API_KEY``,
                ``PATCHPILOT_LLM_MODEL`` (base URL defaults to https://api.openai.com/v1 with a key).
  * ``ollama``  local Ollama ``/api/chat`` (auto-detected for ``…/api/chat`` URLs / port 11434).
  * anything else → ``unconfigured``: every LLM-dependent operation fails closed.
"""
from __future__ import annotations

import json
import os
import re
import time
from typing import Any

import httpx

from . import config, db

PRIORITIES = ("P0", "P1", "P2", "P3")
URGENCIES = ("immediate", "high", "normal")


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


def settings() -> dict[str, Any]:
    base = _env("PATCHPILOT_LLM_BASE_URL").rstrip("/")
    key = _env("PATCHPILOT_LLM_API_KEY")
    model = _env("PATCHPILOT_LLM_MODEL")
    explicit = (_env("PATCHPILOT_LLM_PROVIDER") or "auto").lower()
    try:
        timeout = float(_env("PATCHPILOT_LLM_TIMEOUT", "90") or 90)
    except ValueError:
        timeout = 90.0
    provider = _resolve_provider(explicit, base, key, model)
    if provider == "openai" and not base:
        base = "https://api.openai.com/v1"
    return {"provider": provider, "baseUrl": base if provider != "unconfigured" else "",
            "apiKey": key if provider == "openai" else "", "model": model if provider != "unconfigured" else "",
            "timeout": timeout, "explicit": explicit}


def _resolve_provider(explicit: str, base: str, key: str, model: str) -> str:
    if explicit in {"mock", "off", "none", "disabled", "false", "0"}:
        return "unconfigured"
    if explicit == "ollama":
        return "ollama" if base and model else "unconfigured"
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
    else:
        label = ("LLM NOT CONFIGURED — agent prioritisation/orchestration requires a live LLM; set "
                 "PATCHPILOT_LLM_BASE_URL, PATCHPILOT_LLM_API_KEY and PATCHPILOT_LLM_MODEL (or an Ollama URL) and restart")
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
    """Single HTTP call site (stubbed in unit tests with an OpenAI-compatible fake)."""
    with httpx.Client(timeout=timeout) as client:
        return client.post(url, json=payload, headers=headers)


def _endpoint(base: str, provider: str) -> str:
    base = base.rstrip("/")
    if base.endswith("/chat/completions") or base.endswith("/api/chat"):
        return base
    return base + ("/api/chat" if provider == "ollama" else "/chat/completions")


def _parse_json_text(text: str) -> dict[str, Any] | None:
    clean = re.sub(r"^```(?:json)?\s*|\s*```$", "", text.strip(), flags=re.I | re.S)
    try:
        data = json.loads(clean)
        return data if isinstance(data, dict) else None
    except Exception:
        pass
    start, end = clean.find("{"), clean.rfind("}")
    if start != -1 and end > start:
        try:
            data = json.loads(clean[start:end + 1])
            return data if isinstance(data, dict) else None
        except Exception:
            return None
    return None


def _log_usage(purpose: str, ok: bool, provider: str, model: str, duration_ms: int, usage: Any = None,
               error: str | None = None, finding_id: str | None = None) -> None:
    try:
        db.event("system", finding_id or "llm", "llm-provider", "llm.usage",
                 {"purpose": purpose, "ok": ok, "provider": provider, "model": model, "durationMs": duration_ms,
                  "usage": usage, "error": error})
    except Exception:
        pass


def _extract_response(data: Any, provider: str) -> tuple[str, Any]:
    """Parse an OpenAI-compatible or Ollama chat response body into (text, usage)."""
    if not isinstance(data, dict):
        return "", None
    usage_out: Any = None
    if provider == "ollama":
        text = str((data.get("message") or {}).get("content") or "").strip()
        if data.get("prompt_eval_count") is not None:
            usage_out = {"prompt_tokens": data.get("prompt_eval_count"), "completion_tokens": data.get("eval_count")}
        return text, usage_out
    choices = data.get("choices") or [{}]
    message = (choices[0] or {}).get("message") or {}
    content = message.get("content", "")
    if isinstance(content, list):
        content = "".join(str(c.get("text", "")) for c in content if isinstance(c, dict))
    text = str(content or "").strip()
    if isinstance(data.get("usage"), dict):
        usage_out = data["usage"]
    return text, usage_out


def complete(system: str, user: str, *, purpose: str = "narrative", max_tokens: int = 1200,
             temperature: float = 0.2, timeout: float | None = None, finding_id: str | None = None,
             max_chars: int = 120000) -> dict[str, Any]:
    """One real LLM completion. RAISES LLMError when unconfigured, on provider/transport errors or empty output.

    There is no mock and no fallback: callers let LLMError propagate (or surface it as an HTTP error).
    ``max_chars`` is deliberately generous: truncating a JSON context mid-object would make the LLM's
    structured output invalid.
    """
    s = settings()
    provider = s["provider"]
    if provider == "unconfigured":
        label = status()["label"]
        _log_usage(purpose, False, "unconfigured", "", 0, None, label, finding_id=finding_id)
        raise LLMError(label, kind="not_configured", configured=False)
    started = time.perf_counter()
    url = _endpoint(s["baseUrl"], provider)
    headers = {"Content-Type": "application/json", "User-Agent": "PatchPilot/1.0 llm-agents"}
    messages = [{"role": "system", "content": system}, {"role": "user", "content": user[:max_chars]}]
    if provider == "ollama":
        payload: dict[str, Any] = {"model": s["model"], "messages": messages, "stream": False,
                                   "options": {"temperature": temperature, "num_predict": max_tokens}}
    else:
        payload = {"model": s["model"], "messages": messages, "temperature": temperature, "max_tokens": max_tokens, "stream": False}
        if s["apiKey"]:
            headers["Authorization"] = f"Bearer {s['apiKey']}"
    error: str | None = None
    text = ""
    usage_out: Any = None
    try:
        resp = _post(url, payload, headers, float(timeout or s["timeout"]))
        if resp.status_code >= 400:
            error = f"LLM provider HTTP {resp.status_code}: {resp.text[:200]}"
        else:
            data = resp.json() if hasattr(resp, "json") else json.loads(resp.text)
            text, usage_out = _extract_response(data, provider)
            if not text:
                error = "LLM provider returned an empty response"
    except LLMError:
        raise
    except Exception as exc:
        error = f"LLM request failed: {type(exc).__name__}: {str(exc)[:200]}"
    duration = int((time.perf_counter() - started) * 1000)
    if error:
        _log_usage(purpose, False, provider, s["model"], duration, usage_out, error, finding_id=finding_id)
        raise LLMError(error, kind="llm_error")
    _log_usage(purpose, True, provider, s["model"], duration, usage_out, None, finding_id=finding_id)
    return {"ok": True, "provider": provider, "model": s["model"], "text": text[:max_chars],
            "usage": usage_out, "durationMs": duration}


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
                   purpose="risk_prioritization", max_tokens=2000, timeout=timeout or 90)
    parsed = _parse_json_required(res, "risk prioritisation")
    ordered, summary = _validate_priorities(parsed, ids)
    return {"ok": True, "summary": summary, "items": ordered,
            "provider": res.get("provider"), "model": res.get("model"), "durationMs": res.get("durationMs"),
            "usage": res.get("usage")}


def plan_orchestration(context: dict[str, Any], *, timeout: float | None = None) -> dict[str, Any]:
    """LLM orchestration-planner agent: the LLM decides execution order, focus reviews and waves."""
    known = [str(f["finding_id"]) for f in (context.get("findings") or [])]
    res = complete(PLANNER_SYSTEM, "CONTEXT_JSON:\n" + json.dumps(context, ensure_ascii=False, sort_keys=True, default=str),
                   purpose="orchestration_plan", max_tokens=2200, timeout=timeout or 90)
    parsed = _parse_json_required(res, "orchestration planning")
    plan = _validate_plan(parsed, known)
    return {"ok": True, **plan, "provider": res.get("provider"), "model": res.get("model"),
            "durationMs": res.get("durationMs"), "usage": res.get("usage")}


def review_threat_intel(context: dict[str, Any], *, timeout: float | None = None) -> dict[str, Any]:
    """LLM threat-intel review agent for one focus finding (exploitation relevance)."""
    res = complete(INTEL_REVIEW_SYSTEM, "CONTEXT_JSON:\n" + json.dumps(context, ensure_ascii=False, sort_keys=True, default=str),
                   purpose="threat_intel_review", max_tokens=320, timeout=timeout or 60,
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
                   purpose="analyst_brief", max_tokens=420, timeout=60, finding_id=str(finding.get("id") or ""))
    text = _require_text(res, "analyst brief").strip()
    if len(text) < 20:
        raise LLMError("LLM analyst returned an empty/too-short brief", kind="invalid_output")
    return {"ok": True, "text": text, "source": f"llm:{res.get('model')}", "provider": res.get("provider"),
            "model": res.get("model"), "usage": res.get("usage"), "durationMs": res.get("durationMs")}


def executive_narrative(context: dict[str, Any]) -> dict[str, Any]:
    """LLM executive report narrative (required; raises LLMError on failure — no deterministic fallback)."""
    res = complete(EXEC_SYSTEM, "CONTEXT_JSON:\n" + json.dumps(context, ensure_ascii=False, sort_keys=True, default=str),
                   purpose="executive_report", max_tokens=900, timeout=90)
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
