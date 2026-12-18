"""OpenAI-compatible chat client with tolerant tool-call normalisation and JSON-action fallback.

No mock/fallback provider exists here: production always calls the configured live endpoint.
If a model does not return native ``tool_calls``, the harness still understands a strict JSON
action envelope in the text (``{"tool": "...", "arguments": {...}}``).
"""
from __future__ import annotations

import json
import re
import time
import uuid
from typing import Any

import httpx

from .config import AppConfig, LLMConfig
from .models import AgentToolCall, LLMResponse


class LLMError(RuntimeError):
    def __init__(self, message: str, *, status: int | None = None, retryable: bool = False):
        super().__init__(message)
        self.status = status
        self.retryable = retryable


def _content_to_text(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for p in content:
            if isinstance(p, str):
                parts.append(p)
            elif isinstance(p, dict):
                if isinstance(p.get("text"), str):
                    parts.append(p["text"])
                elif isinstance(p.get("content"), str):
                    parts.append(p["content"])
        return "\n".join(x for x in parts if x).strip()
    if isinstance(content, dict):
        if isinstance(content.get("text"), str):
            return content["text"]
        return json.dumps(content, ensure_ascii=False)
    return str(content)


def _parse_arguments(raw: Any) -> tuple[dict[str, Any], str | None, str | None]:
    """Return (arguments_dict, raw_string, parse_error)."""
    if isinstance(raw, dict):
        return raw, None, None
    if raw is None:
        return {}, None, None
    if not isinstance(raw, str):
        try:
            return json.loads(json.dumps(raw)), None, None
        except Exception:
            return {}, str(raw), "arguments are not a JSON object"
    text = raw.strip()
    if text == "":
        return {}, raw, None
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed, raw, None
        return {}, raw, "arguments JSON is not an object"
    except Exception as exc:
        # tolerate fenced / embedded JSON
        m = re.search(r"\{[\s\S]*\}", text)
        if m:
            try:
                parsed = json.loads(m.group(0))
                if isinstance(parsed, dict):
                    return parsed, raw, None
            except Exception:
                pass
        return {}, raw, f"invalid JSON arguments: {exc}"


def _json_candidates(text: str) -> list[Any]:
    """Extract JSON objects/arrays from arbitrary model text (fenced or raw)."""
    out: list[Any] = []
    if not text:
        return out
    cleaned = text.strip()
    fences = re.findall(r"```(?:json)?\s*([\s\S]*?)```", cleaned, flags=re.I)
    candidates = [f.strip() for f in fences] + [cleaned]
    decoder = json.JSONDecoder()
    for cand in candidates:
        try:
            out.append(json.loads(cand))
            continue
        except Exception:
            pass
        for i, ch in enumerate(cand):
            if ch in "{[":
                try:
                    obj, _end = decoder.raw_decode(cand[i:])
                    out.append(obj)
                except Exception:
                    continue
    return out


def _tool_calls_from_json_obj(obj: Any, start_idx: int = 0) -> list[AgentToolCall]:
    calls: list[AgentToolCall] = []
    items: list[Any]
    if isinstance(obj, list):
        items = obj
    elif isinstance(obj, dict):
        for key in ("tool_calls", "actions", "calls"):
            if isinstance(obj.get(key), list):
                items = obj[key]
                break
        else:
            items = [obj]
    else:
        return calls
    for i, item in enumerate(items):
        if not isinstance(item, dict):
            continue
        name = item.get("tool") or item.get("name") or item.get("function")
        if isinstance(name, dict):
            name = name.get("name")
        args = item.get("arguments", item.get("args", item.get("parameters", item.get("input"))))
        if not isinstance(name, str) or not name.strip():
            continue
        if not any(k in item for k in ("arguments", "args", "parameters", "input")):
            # a plain JSON object like {"name": "foo"} in final text must not be mistaken for a tool call
            if not (item.get("tool") or isinstance(item.get("function"), dict)):
                continue
        args_dict, raw, err = _parse_arguments(args)
        calls.append(AgentToolCall(id=f"call_json_{start_idx + i}", name=name.strip()[:120],
                                   arguments=args_dict, parseError=err, rawArguments=raw))
    return calls


def parse_json_fallback(content: str) -> tuple[list[AgentToolCall], str]:
    """If the model answered with a JSON tool envelope instead of native tool_calls, parse it."""
    calls: list[AgentToolCall] = []
    final_text = content
    seen: set[str] = set()
    for obj in _json_candidates(content):
        try:
            sig = json.dumps(obj, sort_keys=True, default=str)
        except Exception:
            sig = repr(obj)
        if sig in seen:
            continue
        seen.add(sig)
        if isinstance(obj, dict):
            if "final" in obj or "final_answer" in obj or "answer" in obj:
                val = obj.get("final", obj.get("final_answer", obj.get("answer")))
                if isinstance(val, str) and val.strip():
                    return [], val.strip()
            found = _tool_calls_from_json_obj(obj)
            if found:
                calls.extend(found)
        elif isinstance(obj, list) and obj and all(isinstance(x, dict) and (x.get("tool") or x.get("name")) for x in obj):
            calls.extend(_tool_calls_from_json_obj(obj))
    return calls, final_text


class LLMClient:
    def __init__(self, cfg: LLMConfig, *, api_key: str, http_client: httpx.Client | None = None):
        self.cfg = cfg
        self.api_key = api_key
        self._client = http_client
        self.session_id = str(uuid.uuid4())

    @classmethod
    def from_config(cls, config: AppConfig, http_client: httpx.Client | None = None) -> "LLMClient":
        key = config.llm_api_key()
        if not key:
            raise LLMError(
                "LLM API key is not configured (set llm.apiKey / llm.apiKeyFile or the "
                f"environment variable named by llm.apiKeyEnv). Refusing to run without a live LLM."
            )
        return cls(config.llm, api_key=key, http_client=http_client)

    def _endpoint(self) -> str:
        base = self.cfg.baseUrl.rstrip("/")
        if base.endswith("/chat/completions"):
            return base
        return base + "/chat/completions"

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json", "Accept": "application/json",
                   "User-Agent": "PatchPilot-v2/2.0 agent-harness"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        if "opencode.ai" in self.cfg.baseUrl.lower():
            headers.setdefault("x-opencode-session", self.session_id)
        headers.update(self.cfg.extraHeaders or {})
        return headers

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None,
             timeout: float | None = None) -> LLMResponse:
        payload: dict[str, Any] = {
            "model": self.cfg.model,
            "messages": messages,
            "stream": False,
            "temperature": self.cfg.temperature,
        }
        if self.cfg.maxTokens:
            payload["max_tokens"] = self.cfg.maxTokens
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
        attempts = max(1, int(self.cfg.maxRetries) + 1)
        last_err: Exception | None = None
        timeout_s = float(timeout or self.cfg.timeoutSeconds)
        client = self._client or httpx.Client(timeout=timeout_s)
        owns_client = self._client is None
        param_adjusted = False
        try:
            for attempt in range(attempts):
                try:
                    resp = client.post(self._endpoint(), json=payload, headers=self._headers(), timeout=timeout_s)
                    status = resp.status_code
                    if status >= 400:
                        body = resp.text[:1200]
                        low = body.lower()
                        # Some OpenAI-compatible gateways reject optional params: retry once without them.
                        if status == 400 and not param_adjusted:
                            changed = False
                            if "tools" in payload and ("tool" in low or "function" in low):
                                payload.pop("tools", None)
                                payload.pop("tool_choice", None)
                                changed = True
                            if "temperature" in payload and "temperature" in low:
                                payload.pop("temperature", None)
                                changed = True
                            if changed:
                                param_adjusted = True
                                continue
                        retryable = status in {408, 409, 425, 429, 500, 502, 503, 504}
                        if retryable and attempt < attempts - 1:
                            retry_after = resp.headers.get("retry-after")
                            sleep_s = min(20.0, float(retry_after)) if (retry_after or "").replace(".", "", 1).isdigit() else min(15.0, 1.5 * (2 ** attempt))
                            time.sleep(max(0.1, sleep_s))
                            last_err = LLMError(f"LLM provider HTTP {status}: {body[:300]}", status=status, retryable=True)
                            continue
                        raise LLMError(f"LLM provider HTTP {status}: {body[:500]}", status=status, retryable=retryable)
                    try:
                        data = resp.json()
                    except Exception as exc:
                        raise LLMError(f"LLM provider returned non-JSON: {resp.text[:300]}") from exc
                    return self._normalise_response(data)
                except LLMError:
                    raise
                except Exception as exc:
                    last_err = exc
                    if attempt < attempts - 1:
                        time.sleep(min(10.0, 0.8 * (2 ** attempt)))
                        continue
                    raise LLMError(f"LLM request failed: {type(exc).__name__}: {str(exc)[:300]}") from None
            raise LLMError(f"LLM request failed after retries: {last_err}")
        finally:
            if owns_client:
                client.close()

    def _normalise_response(self, data: Any) -> LLMResponse:
        warnings: list[str] = []
        if not isinstance(data, dict):
            raise LLMError("LLM response is not a JSON object")
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices:
            # some gateways wrap error in 200
            err = data.get("error")
            if err:
                msg = err.get("message") if isinstance(err, dict) else str(err)
                raise LLMError(f"LLM provider error: {str(msg)[:400]}")
            raise LLMError(f"LLM response has no choices: {str(data)[:300]}")
        choice = choices[0] if isinstance(choices[0], dict) else {}
        message = choice.get("message") if isinstance(choice.get("message"), dict) else {}
        text = _content_to_text(message.get("content", choice.get("text", "")))
        raw_calls = message.get("tool_calls")
        calls: list[AgentToolCall] = []
        if isinstance(raw_calls, list):
            for i, tc in enumerate(raw_calls):
                if not isinstance(tc, dict):
                    warnings.append(f"skipped non-object tool_call #{i}")
                    continue
                fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
                name = fn.get("name") or tc.get("name")
                if not isinstance(name, str) or not name.strip():
                    warnings.append(f"tool_call #{i} missing function name")
                    continue
                args, raw, err = _parse_arguments(fn.get("arguments", tc.get("arguments")))
                calls.append(AgentToolCall(id=str(tc.get("id") or f"call_{i}"), name=name.strip()[:120],
                                           arguments=args, parseError=err, rawArguments=raw))
        fc = message.get("function_call")
        if isinstance(fc, dict) and not calls:
            name = fc.get("name")
            if isinstance(name, str) and name.strip():
                args, raw, err = _parse_arguments(fc.get("arguments"))
                calls.append(AgentToolCall(id="call_legacy_0", name=name.strip()[:120], arguments=args,
                                           parseError=err, rawArguments=raw))
        if not calls and text:
            fb_calls, fb_text = parse_json_fallback(text)
            if fb_calls or fb_text != text:
                calls = fb_calls
                text = fb_text
        usage = data.get("usage") if isinstance(data.get("usage"), dict) else None
        return LLMResponse(text=text, toolCalls=calls, finishReason=choice.get("finish_reason"),
                           usage=usage, model=data.get("model"), raw=data, parseWarnings=warnings)
