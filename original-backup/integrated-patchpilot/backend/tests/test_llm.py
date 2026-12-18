"""LLM agent-layer tests — this project has NO fake/mock LLM provider.

Unconfigured or failing LLM calls must raise ``LLMError`` (and surface as HTTP 503/502); invalid LLM
output is rejected by the schema validators (never repaired by a deterministic fallback); orchestrator
runs fail closed with nothing executed. Full-flow tests live in test_api / test_pipeline /
test_real_transport and are skipped unless a real provider is configured via ``PATCHPILOT_LLM_*``.
"""
from __future__ import annotations

import json
import os

import pytest

from app import db, llm, seed
from app.orchestrator import orchestrator as orch

LLM_ENV_KEYS = ("PATCHPILOT_LLM_PROVIDER", "PATCHPILOT_LLM_BASE_URL", "PATCHPILOT_LLM_API_KEY",
                "PATCHPILOT_LLM_MODEL", "PATCHPILOT_LLM_TIMEOUT",
                # shared aisocbench LLM config (repo-root .env)
                "SOC_AI_PROVIDER", "SOC_AI_MODEL", "SOC_AI_BASE_URL", "OPENAI_API_KEY", "OPENAI_API_KEY_FILE",
                "SOC_OLLAMA_URL", "GOOGLE_APPLICATION_CREDENTIALS", "SOC_VERTEX_CREDENTIALS_FILE",
                "SOC_VERTEX_PROJECT", "GOOGLE_CLOUD_PROJECT", "SOC_VERTEX_LOCATION", "GOOGLE_CLOUD_LOCATION")


def _clear_llm_env(monkeypatch):
    for key in LLM_ENV_KEYS:
        monkeypatch.delenv(key, raising=False)


def _set_unreachable_provider(monkeypatch):
    monkeypatch.setenv("PATCHPILOT_LLM_PROVIDER", "openai")
    monkeypatch.setenv("PATCHPILOT_LLM_BASE_URL", "http://127.0.0.1:1/v1")
    monkeypatch.setenv("PATCHPILOT_LLM_API_KEY", "test-key")
    monkeypatch.setenv("PATCHPILOT_LLM_MODEL", "unreachable-model")
    monkeypatch.setenv("PATCHPILOT_LLM_TIMEOUT", "1")


def _items():
    return [
        {"finding_id": "f-1", "cve": "CVE-0001", "base_priority": "P2", "cvss": 8.1, "epss": 0.5, "kev": True,
         "exploit_available": True, "exposure": "internal", "criticality": "high", "risk_score": 70},
        {"finding_id": "f-2", "cve": "CVE-0002", "base_priority": "P0", "cvss": 9.8, "epss": 0.2, "kev": True,
         "exploit_available": False, "exposure": "internal", "criticality": "critical", "risk_score": 90},
        {"finding_id": "f-3", "cve": "CVE-0003", "base_priority": "P3", "cvss": 5.0, "epss": 0.01, "kev": False,
         "exploit_available": False, "exposure": "internal", "criticality": "low", "risk_score": 40},
    ]


def _plan_ctx():
    return {
        "mode": "zero-HITL fully automatic", "policies": ["prod"],
        "limits": {"max_concurrent": 2, "max_parallel_agents": 8},
        "findings": [{"finding_id": i["finding_id"], "cve": i["cve"], "priority": i["base_priority"],
                      "risk_score": i["risk_score"], "kev": i["kev"], "exploit_available": i["exploit_available"],
                      "exposure": i["exposure"], "criticality": i["criticality"], "environment": "production",
                      "patch_available": True} for i in _items()],
    }


def _analyst_args():
    finding = {"id": "f-1", "priority": "P0", "risk_score": 70, "exposure": "internal", "package": "openssl",
               "installed_version": "1.0"}
    asset = {"hostname": "host-1", "environment": "production", "criticality": "high", "exposure": "internal"}
    vuln = {"cve": "CVE-0001", "title": "Test issue", "cvss": 8.1, "severity": "high", "epss": 0.5, "kev": True,
            "exploit_available": True, "threat_actor": "APT"}
    intel = {"target_version": "1.1", "available": True, "reboot_required": False, "eol": False}
    decision = {"decision": "auto_remediate", "rationale": "autonomous within policy", "policy_id": "pol-1"}
    return finding, asset, vuln, intel, decision, {"reasons": ["KEV-listed"]}


# --------------------------------------------------------------------------- configuration / errors
def test_unconfigured_and_legacy_modes_raise_llm_error(monkeypatch):
    _clear_llm_env(monkeypatch)
    assert llm.settings()["provider"] == "unconfigured"
    st = llm.status()
    assert st["provider"] == "unconfigured" and st["configured"] is False and st["live"] is False
    assert "LLM NOT CONFIGURED" in st["label"]

    with pytest.raises(llm.LLMError) as ei:
        llm.complete("system", "user")
    assert ei.value.kind == "not_configured" and ei.value.configured is False
    assert "LLM NOT CONFIGURED" in str(ei.value)

    f, a, v, i, d, risk = _analyst_args()
    for fn in (
        lambda: llm.prioritize_batch(_items()),
        lambda: llm.plan_orchestration(_plan_ctx()),
        lambda: llm.review_threat_intel({"finding_id": "f-1", "cve": "CVE-0001"}),
        lambda: llm.analyst_brief(f, a, v, i, d, risk=risk),
        lambda: llm.executive_narrative({"kpis": {}}),
    ):
        with pytest.raises(llm.LLMError) as ei:
            fn()
        assert ei.value.kind == "not_configured" and "LLM NOT CONFIGURED" in str(ei.value)

    # "mock"/"off" are not providers — they mean unconfigured (no simulator; calls raise)
    for legacy in ("mock", "off"):
        monkeypatch.setenv("PATCHPILOT_LLM_PROVIDER", legacy)
        assert llm.settings()["provider"] == "unconfigured"
        with pytest.raises(llm.LLMError) as ei:
            llm.complete("system", "user")
        assert ei.value.kind == "not_configured"

    # explicit openai with key + model and no base URL -> api.openai.com default
    monkeypatch.setenv("PATCHPILOT_LLM_PROVIDER", "openai")
    monkeypatch.setenv("PATCHPILOT_LLM_API_KEY", "sk-test")
    monkeypatch.setenv("PATCHPILOT_LLM_MODEL", "gpt-test")
    s = llm.settings()
    assert s["provider"] == "openai" and s["baseUrl"] == "https://api.openai.com/v1" and s["model"] == "gpt-test"

    # ollama needs base URL + model, no key
    monkeypatch.setenv("PATCHPILOT_LLM_PROVIDER", "ollama")
    monkeypatch.setenv("PATCHPILOT_LLM_BASE_URL", "http://127.0.0.1:11434")
    monkeypatch.delenv("PATCHPILOT_LLM_API_KEY", raising=False)
    s = llm.settings()
    assert s["provider"] == "ollama" and s["baseUrl"] == "http://127.0.0.1:11434" and s["apiKey"] == ""
    assert llm._endpoint(s["baseUrl"], "ollama") == "http://127.0.0.1:11434/api/chat"

    # auto: local ollama-looking URL vs OpenAI-compatible endpoint
    monkeypatch.setenv("PATCHPILOT_LLM_PROVIDER", "auto")
    monkeypatch.setenv("PATCHPILOT_LLM_BASE_URL", "http://127.0.0.1:11434")
    monkeypatch.setenv("PATCHPILOT_LLM_MODEL", "llama3.1")
    assert llm.settings()["provider"] == "ollama"
    monkeypatch.setenv("PATCHPILOT_LLM_BASE_URL", "http://127.0.0.1:8000/v1")
    monkeypatch.delenv("PATCHPILOT_LLM_API_KEY", raising=False)
    assert llm.settings()["provider"] == "openai"
    monkeypatch.setenv("PATCHPILOT_LLM_BASE_URL", "https://api.openai.com/v1")
    monkeypatch.setenv("PATCHPILOT_LLM_API_KEY", "sk-x")
    assert llm.settings()["provider"] == "openai"


def test_shared_aisoc_llm_config_and_overrides(monkeypatch, tmp_path):
    """PatchPilot reuses aisocbench's SOC_AI_* / OPENAI_API_KEY / SOC_OLLAMA_URL / Vertex config by default."""
    _clear_llm_env(monkeypatch)

    # OpenAI-compatible shared config from the repo-root .env
    monkeypatch.setenv("SOC_AI_PROVIDER", "openai")
    monkeypatch.setenv("SOC_AI_MODEL", "shared-model")
    monkeypatch.setenv("SOC_AI_BASE_URL", "https://shared.example/v1")
    monkeypatch.setenv("OPENAI_API_KEY", "shared-key")
    s = llm.settings()
    assert s["provider"] == "openai" and s["baseUrl"] == "https://shared.example/v1"
    assert s["apiKey"] == "shared-key" and s["model"] == "shared-model"
    assert "shared-model" in llm.status()["label"] and "shared.example" in llm.status()["label"]

    # OPENAI_API_KEY_FILE indirection is honoured
    keyf = tmp_path / "key.txt"
    keyf.write_text("file-key\n", encoding="utf-8")
    monkeypatch.delenv("OPENAI_API_KEY")
    monkeypatch.setenv("OPENAI_API_KEY_FILE", str(keyf))
    assert llm.settings()["apiKey"] == "file-key"

    # PatchPilot-specific override still wins over the shared config
    monkeypatch.setenv("PATCHPILOT_LLM_PROVIDER", "openai")
    monkeypatch.setenv("PATCHPILOT_LLM_BASE_URL", "https://override.example/v1")
    monkeypatch.setenv("PATCHPILOT_LLM_MODEL", "override-model")
    s = llm.settings()
    assert s["provider"] == "openai" and s["baseUrl"] == "https://override.example/v1" and s["model"] == "override-model"

    # Shared Ollama
    _clear_llm_env(monkeypatch)
    monkeypatch.setenv("SOC_OLLAMA_URL", "http://127.0.0.1:11434")
    monkeypatch.setenv("SOC_AI_MODEL", "llama3.1")
    s = llm.settings()
    assert s["provider"] == "ollama" and s["baseUrl"] == "http://127.0.0.1:11434"
    assert llm._endpoint(s["baseUrl"], s["provider"]) == "http://127.0.0.1:11434/api/chat"

    # Shared Vertex AI via service-account key (token minting mocked)
    _clear_llm_env(monkeypatch)
    monkeypatch.setenv("SOC_AI_PROVIDER", "vertex")
    monkeypatch.setenv("SOC_AI_MODEL", "google/gemini-3.5-flash")
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(tmp_path / "sa.json"))
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "example-project")
    monkeypatch.setenv("GOOGLE_CLOUD_LOCATION", "us-central1")

    class DummyToken:
        project = "from-key"

        def __call__(self):
            return "token-123"

        def invalidate(self):
            pass

    monkeypatch.setattr(llm, "ServiceAccountToken", lambda path: DummyToken())
    s = llm.settings()
    assert s["provider"] == "vertex" and s["bearer"] is not None and s["apiKey"] == ""
    assert s["baseUrl"] == ("https://us-central1-aiplatform.googleapis.com/v1/projects/example-project/"
                            "locations/us-central1/endpoints/openapi/chat/completions")
    assert llm._endpoint(s["baseUrl"], "vertex") == s["baseUrl"]
    assert "vertex" in llm.status()["label"] and llm.status()["configured"] is True
    assert llm._request_headers(s, "vertex")["Authorization"] == "Bearer token-123"

    # Vertex without credentials fails closed with an explanatory reason in the status label
    _clear_llm_env(monkeypatch)
    monkeypatch.setenv("SOC_AI_PROVIDER", "vertex")
    monkeypatch.setenv("SOC_AI_MODEL", "google/gemini-3.5-flash")
    s = llm.settings()
    assert s["provider"] == "unconfigured" and "reason" in s
    assert "LLM NOT CONFIGURED" in llm.status()["label"] and "Vertex" in llm.status()["label"]

    # Unsupported SOC_AI_PROVIDER fails closed as well
    _clear_llm_env(monkeypatch)
    monkeypatch.setenv("SOC_AI_PROVIDER", "bedrock")
    monkeypatch.setenv("SOC_AI_MODEL", "x")
    assert llm.settings()["provider"] == "unconfigured" and "unsupported" in llm.settings().get("reason", "")


def test_service_account_token_mints_and_caches_jwt(tmp_path, monkeypatch):
    """Vertex auth signs an RS256 service-account JWT and caches the OAuth access token."""
    import json as _json

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()).decode()
    sa = tmp_path / "sa.json"
    sa.write_text(_json.dumps({
        "type": "service_account", "client_email": "patchpilot@example.iam.gserviceaccount.com",
        "private_key": pem, "token_uri": "https://oauth2.googleapis.com/token", "project_id": "example-project",
    }), encoding="utf-8")

    calls = []

    class FakeResponse:
        status_code = 200
        text = ""

        def json(self):
            return {"access_token": "ya29.test-token", "expires_in": 3600}

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def post(self, url, data=None, **kwargs):
            calls.append((url, data))
            return FakeResponse()

    monkeypatch.setattr(llm.httpx, "Client", FakeClient)
    token = llm.ServiceAccountToken(str(sa))
    assert token.project == "example-project"
    assert token() == "ya29.test-token"
    assert token() == "ya29.test-token"          # cached
    assert len(calls) == 1
    url, data = calls[0]
    assert url == "https://oauth2.googleapis.com/token"
    assert data["grant_type"] == "urn:ietf:params:oauth:grant-type:jwt-bearer"
    header_b64, claims_b64, sig_b64 = data["assertion"].split(".")
    import base64

    def _decode(part):
        return _json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))

    assert _decode(header_b64) == {"alg": "RS256", "typ": "JWT"}
    claims = _decode(claims_b64)
    assert claims["iss"] == "patchpilot@example.iam.gserviceaccount.com"
    assert claims["aud"] == "https://oauth2.googleapis.com/token"
    assert claims["scope"] == "https://www.googleapis.com/auth/cloud-platform"
    assert sig_b64
    token.invalidate()
    assert token() == "ya29.test-token" and len(calls) == 2


def test_dotenv_loader_strips_inline_comments(tmp_path, monkeypatch):
    from app import config

    envf = tmp_path / ".env.test"
    envf.write_text(
        "# comment line\n"
        "PATCHPILOT_LLM_PROVIDER=openai        # inline comment\n"
        "PATCHPILOT_LLM_MODEL='model#1'   # quoted hash kept, trailing comment stripped\n"
        'PATCHPILOT_LLM_API_KEY="sk-a#b"\n'
        "PATCHPILOT_LLM_TIMEOUT= 45   # seconds\n"
        "PATCHPILOT_LLM_SESSION_ID=\n"
        "PATCHPILOT_DB=            # comment-only value is treated as unset\n",
        encoding="utf-8",
    )
    keys = ("PATCHPILOT_LLM_PROVIDER", "PATCHPILOT_LLM_MODEL", "PATCHPILOT_LLM_API_KEY",
            "PATCHPILOT_LLM_TIMEOUT", "PATCHPILOT_LLM_SESSION_ID", "PATCHPILOT_DB")
    for k in keys:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("PATCHPILOT_ENV_FILE", str(envf))
    config._load_dotenv()
    assert os.environ["PATCHPILOT_LLM_PROVIDER"] == "openai"
    assert os.environ["PATCHPILOT_LLM_MODEL"] == "model#1"
    assert os.environ["PATCHPILOT_LLM_API_KEY"] == "sk-a#b"
    assert os.environ["PATCHPILOT_LLM_TIMEOUT"] == "45"
    # blank .env values mean "unset" (so defaults like DB path still apply instead of an empty string)
    assert os.environ.get("PATCHPILOT_LLM_SESSION_ID", "") == ""
    assert "PATCHPILOT_LLM_SESSION_ID" not in os.environ
    assert "PATCHPILOT_DB" not in os.environ
    assert config._parse_dotenv_value("./data   # runtime dir") == "./data"
    assert config._parse_dotenv_value("    # just a comment") == ""


def test_opencode_go_request_headers_include_session_and_bearer(monkeypatch):
    monkeypatch.delenv("PATCHPILOT_LLM_SESSION_ID", raising=False)
    base = "https://opencode.ai/inference/go/openai/v1"
    s = {"baseUrl": base, "apiKey": "oc_test_key"}
    assert llm._endpoint(base, "openai") == base + "/chat/completions"
    h = llm._request_headers(s, "openai")
    assert h["Authorization"] == "Bearer oc_test_key"
    assert h["User-Agent"].startswith("PatchPilot/")
    assert h["x-opencode-session"]
    # stable across calls (prompt-cache affinity)
    assert h["x-opencode-session"] == llm._request_headers(s, "openai")["x-opencode-session"]
    monkeypatch.setenv("PATCHPILOT_LLM_SESSION_ID", "11111111-1111-4111-8111-111111111111")
    assert llm._request_headers(s, "openai")["x-opencode-session"] == "11111111-1111-4111-8111-111111111111"
    # other providers do not get the OpenCode-specific session header
    h2 = llm._request_headers({"baseUrl": "https://api.openai.com/v1", "apiKey": "sk-test"}, "openai")
    assert h2["Authorization"] == "Bearer sk-test" and "x-opencode-session" not in h2
    # ollama: no Authorization header, endpoint /api/chat
    assert llm._endpoint("http://127.0.0.1:11434", "ollama") == "http://127.0.0.1:11434/api/chat"
    assert "Authorization" not in llm._request_headers({"baseUrl": "http://127.0.0.1:11434", "apiKey": ""}, "ollama")


def test_provider_transport_error_raises_llm_error(monkeypatch):
    seed.reset()
    _clear_llm_env(monkeypatch)
    _set_unreachable_provider(monkeypatch)
    with pytest.raises(llm.LLMError) as ei:
        llm.complete("system", "user", purpose="unit_test")
    assert ei.value.kind == "llm_error" and "LLM request failed" in str(ei.value)
    events = [e for e in db.rows("SELECT detail FROM events WHERE action='llm.usage'")]
    parsed = [json.loads(e["detail"]) for e in events]
    unit = [e for e in parsed if e.get("purpose") == "unit_test"]
    assert unit and unit[-1]["ok"] is False and "LLM request failed" in unit[-1]["error"]
    assert unit[-1]["provider"] == "openai" and unit[-1]["model"] == "unreachable-model"

    with pytest.raises(llm.LLMError) as ei:
        llm.prioritize_batch(_items())
    assert ei.value.kind == "llm_error" and "LLM request failed" in str(ei.value)


# --------------------------------------------------------------------------- schema validation (pure)
def test_llm_output_schema_validators_reject_invalid_output():
    # JSON extraction from plain, fenced and prose-wrapped outputs
    assert llm._parse_json_text('{"a": 1}') == {"a": 1}
    assert llm._parse_json_text('```json\n{"a": 2}\n```') == {"a": 2}
    assert llm._parse_json_text('Here you go: {"a": 3} thanks') == {"a": 3}
    assert llm._parse_json_text("not json at all") is None
    # reasoning-model style: prose/fences around the object, braces in prose, trailing commentary
    assert llm._parse_json_text('Let me think {not json} then:\n```json\n{"a": 4, "b": [1, 2]}\n```\nDone.') == {"a": 4, "b": [1, 2]}
    assert llm._parse_json_text('reasoning... {"summary": "s", "items": []} trailing {brace') == {"summary": "s", "items": []}
    assert llm._parse_json_text('{"summary": "truncated') is None  # truncated JSON is still rejected

    # --- priorities: LLM decides freely (raise AND lower accepted), invalid ids/priorities rejected ---
    parsed = {"summary": "scout summary", "items": [
        {"finding_id": "f-1", "priority": "p0", "rationale": "KEV + exploit"},
        {"finding_id": "f-2", "priority": "P3", "rationale": "LLM lowers it"},
        {"finding_id": "f-3", "priority": "P1", "rationale": "LLM raises it"},
        {"finding_id": "ghost", "priority": "P0", "rationale": "unknown id ignored"},
    ]}
    ordered, summary = llm._validate_priorities(parsed, ["f-1", "f-2", "f-3"])
    assert summary == "scout summary"
    assert [(i["finding_id"], i["priority"]) for i in ordered] == [("f-1", "P0"), ("f-2", "P3"), ("f-3", "P1")]
    assert all(i["rationale"] for i in ordered)

    with pytest.raises(llm.LLMError) as ei:
        llm._validate_priorities({"items": "nope"}, ["f-1"])
    assert ei.value.kind == "invalid_output"
    with pytest.raises(llm.LLMError) as ei:
        llm._validate_priorities({"items": [{"finding_id": "f-1", "priority": "PX", "rationale": "x"},
                                            {"finding_id": "f-2", "priority": "P1", "rationale": "x"}]}, ["f-1", "f-2"])
    assert ei.value.kind == "invalid_output" and "f-1" in str(ei.value)
    with pytest.raises(llm.LLMError):
        llm._validate_priorities({"items": [{"finding_id": "f-1", "priority": "P0", "rationale": "x"}]}, ["f-1", "f-2"])

    # --- orchestration plan: order/waves must cover every finding exactly once; focus ≤ 4 ---
    known = ["f-1", "f-2", "f-3"]
    good = {"strategy": "LLM strategy", "order": ["f-2", "f-1", "f-3"],
            "focus": [{"finding_id": "f-2", "reason": "KEV"}],
            "waves": [{"name": "wave-1", "finding_ids": ["f-2", "f-1"], "reason": "urgent"},
                      {"name": "wave-2", "finding_ids": ["f-3"], "reason": "rest"}]}
    plan = llm._validate_plan(good, known)
    assert plan["order"] == ["f-2", "f-1", "f-3"] and plan["focus"][0]["finding_id"] == "f-2"
    assert [w["finding_ids"] for w in plan["waves"]] == [["f-2", "f-1"], ["f-3"]]

    bad_plans = [
        {**good, "strategy": ""},
        {**good, "order": ["f-2", "f-1", "ghost"]},
        {**good, "order": ["f-2", "f-1"]},
        {**good, "order": ["f-2", "f-1", "f-1"]},
        {**good, "focus": [{"finding_id": "ghost", "reason": "x"}]},
        {**good, "waves": []},
        {**good, "waves": [{"name": "w", "finding_ids": ["f-2", "f-1", "f-3", "ghost"]}]},
        {**good, "waves": [{"name": "w", "finding_ids": ["f-2", "f-1"]}]},
        {**good, "waves": [{"name": "w1", "finding_ids": ["f-2"]}, {"name": "w2", "finding_ids": ["f-2", "f-1", "f-3"]}]},
    ]
    for bad in bad_plans:
        with pytest.raises(llm.LLMError) as ei:
            llm._validate_plan(bad, known)
        assert ei.value.kind == "invalid_output"
    five = ["a", "b", "c", "d", "e"]
    too_many_focus = {"strategy": "s", "order": five, "waves": [{"name": "w", "finding_ids": five}],
                      "focus": [{"finding_id": x, "reason": "r"} for x in five]}
    with pytest.raises(llm.LLMError) as ei:
        llm._validate_plan(too_many_focus, five)
    assert "more than 4" in str(ei.value)

    # --- threat-intel review schema ---
    rev = llm._validate_threat_review({"assessment": "KEV exploited", "urgency": "HIGH", "exploited": True})
    assert rev == {"assessment": "KEV exploited", "urgency": "high", "exploited": True}
    for bad in ({"assessment": "", "urgency": "high", "exploited": True},
                {"assessment": "x", "urgency": "urgent", "exploited": True},
                {"assessment": "x", "urgency": "high", "exploited": "yes"}):
        with pytest.raises(llm.LLMError) as ei:
            llm._validate_threat_review(bad)
        assert ei.value.kind == "invalid_output"

    # --- executive narrative schema ---
    assert llm._validate_exec_narrative({"narrative": [" p1 ", "p2", "  "]}) == ["p1", "p2"]
    for bad in ({}, {"narrative": []}, {"narrative": ["  "]}, {"narrative": "p1"}):
        with pytest.raises(llm.LLMError) as ei:
            llm._validate_exec_narrative(bad)
        assert ei.value.kind == "invalid_output"

    # --- provider response extraction (OpenAI-compatible + Ollama shapes) ---
    text, usage = llm._extract_response(
        {"choices": [{"message": {"content": "  hello  "}}], "usage": {"prompt_tokens": 3, "completion_tokens": 2}},
        "openai")
    assert text == "hello" and usage == {"prompt_tokens": 3, "completion_tokens": 2}
    text, usage = llm._extract_response(
        {"choices": [{"message": {"content": [{"type": "text", "text": "a"}, {"type": "text", "text": "b"}]}}]}, "openai")
    assert text == "ab"
    text, usage = llm._extract_response(
        {"message": {"content": " ollama reply "}, "prompt_eval_count": 5, "eval_count": 7}, "ollama")
    assert text == "ollama reply" and usage == {"prompt_tokens": 5, "completion_tokens": 7}
    assert llm._extract_response({}, "openai") == ("", None)

    # reasoning model response: content + reasoning_content + finish_reason + reasoning token usage
    text, usage, finish, reasoning = llm._extract_message(
        {"choices": [{"message": {"content": "  final  ", "reasoning_content": "thinking hard"}, "finish_reason": "stop"}],
         "usage": {"completion_tokens_details": {"reasoning_tokens": 123}}}, "openai")
    assert text == "final" and finish == "stop" and reasoning == "thinking hard"
    assert usage["completion_tokens_details"]["reasoning_tokens"] == 123
    text2, usage2, finish2, reasoning2 = llm._extract_message(
        {"choices": [{"message": {"content": "", "reasoning_content": "still thinking"}, "finish_reason": "length"}],
         "usage": {"completion_tokens_details": {"reasoning_tokens": 2001}}}, "openai")
    assert text2 == "" and finish2 == "length" and reasoning2 == "still thinking"

    # generous token budgets + configurable floor for reasoning models
    assert llm._max_tokens_budget(4000) == 4000
    import os
    os.environ["PATCHPILOT_LLM_MAX_TOKENS"] = "20000"
    try:
        assert llm._max_tokens_budget(4000) == 20000
        assert llm._max_tokens_budget(30000) == 30000
    finally:
        os.environ.pop("PATCHPILOT_LLM_MAX_TOKENS", None)

    # raw LLM output logger writes inspectable JSONL to the configured file
    import json as _json
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        p = llm.Path(td) / "llm.log"
        os.environ["PATCHPILOT_LLM_LOG"] = str(p)
        try:
            llm._log_llm_exchange({"ts": "t", "purpose": "risk_prioritization", "ok": True, "text": '{"summary":"x"}',
                                   "reasoning": "because", "finishReason": "stop"})
            llm._log_llm_exchange({"ts": "t2", "purpose": "analyst_brief", "ok": False, "error": "non-JSON", "text": "hello"})
        finally:
            os.environ.pop("PATCHPILOT_LLM_LOG", None)
        lines = [_json.loads(x) for x in p.read_text(encoding="utf-8").splitlines()]
        assert len(lines) == 2 and lines[0]["text"] == '{"summary":"x"}' and lines[1]["error"] == "non-JSON"


# --------------------------------------------------------------------------- fail-closed behaviour
def test_orchestrator_fails_closed_when_llm_unconfigured_or_unreachable(monkeypatch):
    _clear_llm_env(monkeypatch)
    seed.reset()
    res = orch.run(kind="manual")
    assert res["status"] == "failed" and res["errorKind"] == "not_configured"
    assert "LLM NOT CONFIGURED" in res["error"]
    run_row = db.one("SELECT * FROM runs WHERE id=?", (res["run_id"],))
    assert run_row["status"] == "failed" and run_row["findings_processed"] == 0
    assert db.one("SELECT COUNT(*) AS n FROM findings WHERE status='open'")["n"] == 25
    assert db.one("SELECT COUNT(*) AS n FROM jobs")["n"] == 0
    assert db.one("SELECT COUNT(*) AS n FROM llm_notes")["n"] == 0
    assert db.rows("SELECT * FROM agents WHERE role='manager'") == []  # planner/recruiter never reached
    assert any(a["status"] == "failed" for a in db.rows("SELECT status FROM agents WHERE role='risk-scout'"))
    actions = [e["action"] for e in db.rows("SELECT action FROM events")]
    assert "run.failed" in actions and "llm.error" in actions
    summary = json.loads(run_row["summary"])
    assert summary["status"] == "failed" and summary["errorKind"] == "not_configured"

    # Provider reachable=false / HTTP/transport error -> also fails closed, nothing executed.
    seed.reset()
    _set_unreachable_provider(monkeypatch)
    res2 = orch.run(kind="manual")
    assert res2["status"] == "failed" and res2["errorKind"] == "llm_error"
    assert "LLM request failed" in res2["error"]
    assert db.one("SELECT status FROM runs WHERE id=?", (res2["run_id"],))["status"] == "failed"
    assert db.one("SELECT COUNT(*) AS n FROM findings WHERE status='open'")["n"] == 25
    assert db.one("SELECT COUNT(*) AS n FROM jobs")["n"] == 0
    assert db.one("SELECT COUNT(*) AS n FROM llm_notes")["n"] == 0


def test_api_returns_errors_when_llm_unconfigured_or_unreachable(monkeypatch):
    from fastapi.testclient import TestClient
    from app.main import app

    _clear_llm_env(monkeypatch)
    with TestClient(app) as c:
        assert c.post("/api/lab/reset").json()["ok"] is True
        meta = c.get("/api/meta").json()
        assert meta["mode"]["llmProvider"] == "unconfigured" and meta["mode"]["llmLive"] is False
        assert "LLM NOT CONFIGURED" in meta["mode"]["llm"]
        integ = c.get("/api/integrations").json()
        assert next(i for i in integ["items"] if i["id"] == "llm")["status"] == "not configured"

        r = c.post("/api/runs", json={})
        assert r.status_code == 503 and "LLM NOT CONFIGURED" in r.json()["detail"]
        runs = c.get("/api/runs").json()["items"]
        assert runs and runs[0]["status"] == "failed"
        assert c.get("/api/findings/f-002").json()["status"] == "open"

        r = c.post("/api/findings/f-002/advance", json={"actor": "tester"})
        assert r.status_code == 503 and "LLM NOT CONFIGURED" in r.json()["detail"]
        assert c.get("/api/findings/f-002").json()["status"] == "open"

        r = c.get("/api/reports/executive")
        assert r.status_code == 503 and "LLM NOT CONFIGURED" in r.json()["detail"]
        r = c.post("/api/findings/f-002/explain", json={"actor": "tester"})
        assert r.status_code == 503 and "LLM NOT CONFIGURED" in r.json()["detail"]
        assert db.one("SELECT COUNT(*) AS n FROM llm_notes")["n"] == 0

        # configured provider that cannot be reached -> HTTP 502 with the provider error
        _set_unreachable_provider(monkeypatch)
        r = c.post("/api/runs", json={"findingIds": ["f-002"]})
        assert r.status_code == 502 and "LLM request failed" in r.json()["detail"]
        r = c.get("/api/reports/executive")
        assert r.status_code == 502 and "LLM request failed" in r.json()["detail"]
        r = c.post("/api/findings/f-002/explain", json={})
        assert r.status_code == 502 and "LLM request failed" in r.json()["detail"]
        assert c.get("/api/findings/f-002").json()["status"] == "open"
        assert db.one("SELECT COUNT(*) AS n FROM llm_notes")["n"] == 0
        assert db.one("SELECT COUNT(*) AS n FROM jobs")["n"] == 0
