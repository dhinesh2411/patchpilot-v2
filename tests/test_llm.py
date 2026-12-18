from __future__ import annotations

import json

import httpx
import pytest

from app.config import LLMConfig, load_config
from app.llm import LLMClient, LLMError, parse_json_fallback


def _client(handler, **cfg_over):
    cfg = {"model": "test-model", "baseUrl": "https://llm.test/v1", "apiKey": "sk-test", "maxRetries": 1,
           "timeoutSeconds": 5, "baseUrl": "https://llm.test/v1"}
    cfg.update(cfg_over)
    llm_cfg = LLMConfig(**cfg)
    http = httpx.Client(transport=httpx.MockTransport(handler))
    return LLMClient(llm_cfg, api_key="sk-test", http_client=http)


def test_native_tool_calls_malformed_args_and_content_parts():
    def handler(req):
        body = json.loads(req.content)
        assert body["model"] == "test-model" and body["messages"]
        assert req.headers["Authorization"] == "Bearer sk-test"
        return httpx.Response(200, json={
            "model": "test-model",
            "choices": [{"finish_reason": "tool_calls", "message": {
                "role": "assistant", "content": None,
                "tool_calls": [
                    {"id": "call_1", "type": "function", "function": {"name": "echo", "arguments": '{"value":"hi"}'}},
                    {"id": "call_2", "type": "function", "function": {"name": "bad_args", "arguments": "{not json"}},
                ]}}],
            "usage": {"total_tokens": 5},
        })

    c = _client(handler)
    tools = [{"type": "function", "function": {"name": "echo", "description": "d", "parameters": {"type": "object"}}}]
    resp = c.chat([{"role": "user", "content": "hi"}], tools=tools)
    assert resp.text == ""
    assert len(resp.toolCalls) == 2
    assert resp.toolCalls[0].name == "echo" and resp.toolCalls[0].arguments == {"value": "hi"} and resp.toolCalls[0].parseError is None
    assert resp.toolCalls[1].name == "bad_args" and resp.toolCalls[1].parseError and resp.toolCalls[1].rawArguments == "{not json"
    assert resp.usage == {"total_tokens": 5}


def test_json_fallback_tool_envelope_and_final():
    c1 = _client(lambda req: httpx.Response(200, json={"choices": [{"message": {"content": '```json\n{"tool":"echo","arguments":{"value":"x"}}\n```'}}]}))
    r1 = c1.chat([{"role": "user", "content": "hi"}])
    assert len(r1.toolCalls) == 1 and r1.toolCalls[0].name == "echo" and r1.toolCalls[0].arguments == {"value": "x"}
    c2 = _client(lambda req: httpx.Response(200, json={"choices": [{"message": {"content": '{"final":"work complete"}'}}]}))
    r2 = c2.chat([{"role": "user", "content": "hi"}])
    assert r2.toolCalls == [] and r2.text == "work complete"
    c3 = _client(lambda req: httpx.Response(200, json={"choices": [{"message": {"content": "plain final answer"}}]}))
    r3 = c3.chat([{"role": "user", "content": "hi"}])
    assert r3.toolCalls == [] and r3.text == "plain final answer"
    calls, text = parse_json_fallback('{"tool_calls":[{"tool":"a","args":{"x":1}},{"name":"b","parameters":{}}]}')
    assert [c.name for c in calls] == ["a", "b"] and calls[0].arguments == {"x": 1}


def test_retries_errors_and_headers():
    attempts = {"n": 0}

    def flaky(req):
        attempts["n"] += 1
        if attempts["n"] < 2:
            return httpx.Response(503, json={"error": "try later"})
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    c = _client(flaky)
    r = c.chat([{"role": "user", "content": "hi"}])
    assert r.text == "ok" and attempts["n"] == 2

    bad = _client(lambda req: httpx.Response(401, json={"error": {"message": "bad key"}}))
    with pytest.raises(LLMError) as ei:
        bad.chat([{"role": "user", "content": "hi"}])
    assert ei.value.status == 401 and "bad key" in str(ei.value)

    err200 = _client(lambda req: httpx.Response(200, json={"error": {"message": "gateway fail"}}))
    with pytest.raises(LLMError):
        err200.chat([{"role": "user", "content": "hi"}])

    seen_headers = {}

    def capture(req):
        seen_headers.update(dict(req.headers))
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    oc = _client(capture, baseUrl="https://opencode.ai/inference/go/openai/v1")
    oc.chat([{"role": "user", "content": "hi"}])
    assert "x-opencode-session" in seen_headers
    assert seen_headers["authorization"] == "Bearer sk-test"


def test_gateway_rejecting_tools_param_falls_back_to_json_actions():
    seen = []

    def handler(req):
        body = json.loads(req.content)
        seen.append(body)
        if "tools" in body:
            return httpx.Response(400, json={"error": {"message": "tools are not supported by this model"}})
        return httpx.Response(200, json={"choices": [{"message": {"content": '{"tool":"echo","arguments":{"value":"x"}}'}}]})

    c = _client(handler)
    tools = [{"type": "function", "function": {"name": "echo", "parameters": {"type": "object"}}}]
    r = c.chat([{"role": "user", "content": "hi"}], tools=tools)
    assert len(seen) == 2 and "tools" in seen[0] and "tools" not in seen[1]
    assert len(r.toolCalls) == 1 and r.toolCalls[0].name == "echo" and r.toolCalls[0].arguments == {"value": "x"}


def test_missing_api_key_refuses_to_run(config_data, tmp_path):
    d = json.loads(json.dumps(config_data))
    d["llm"]["apiKey"] = None
    d["llm"]["apiKeyEnv"] = "NONEXISTENT_PP_V2_KEY"
    cfg = load_config(data=d, base_dir=tmp_path)
    with pytest.raises(LLMError) as ei:
        LLMClient.from_config(cfg)
    assert "API key is not configured" in str(ei.value)
