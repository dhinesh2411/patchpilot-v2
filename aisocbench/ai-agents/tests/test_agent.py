import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from analyst import Problem, Settings, _extract_json, analyze, as_snapshot, provider

_prev_model = os.environ.pop("SOC_AI_MODEL", None)
try:
    from service import application
finally:
    if _prev_model is not None:
        os.environ["SOC_AI_MODEL"] = _prev_model

TOKEN = "test-credential-for-local-service-contract"
CONFIG = Settings.load({"SOC_AGENT_TOKEN": TOKEN, "SOC_AI_MODEL": "model", "SOC_OLLAMA_URL": "http://127.0.0.1:11434"})
BODY = {"model": "model", "role": "triage", "context": {"partial": True, "records": [
    {"seq": 1, "title": "Repeated sign-in failures", "kind": "alert", "detail": "Bearer sensitive-value"},
    {"seq": 2, "title": "Sign-in succeeded", "kind": "log", "detail": "Previous failures followed by success."}]}}
ANSWER = {"type": "observation", "assessment": "A sign-in succeeded after repeated failures.",
          "records": [1, 2], "uncertainty": "Device ownership is unknown."}


class AgentTests(unittest.TestCase):
    def test_all_roles_produce_cited_assessment(self):
        for role in ("triage", "deep", "advanced", "intel", "assistant"):
            with self.subTest(role=role):
                result = analyze(CONFIG, {**BODY, "role": role}, lambda *args: (ANSWER, (20, 9)))
                self.assertEqual(result["findings"][0]["recordIds"], [1, 2])
                self.assertEqual(result["usage"], {"inputTokens": 20, "outputTokens": 9})
                self.assertTrue(result["partialRecords"])
                self.assertEqual(result["recommendations"], [])
                self.assertIsNone(result["investigation"])

        with self.assertRaisesRegex(Problem, "invalid_role"):
            analyze(CONFIG, {**BODY, "role": "verification"}, lambda *args: (ANSWER, (1, 1)))

    def test_invalid_or_out_of_scope_citations(self):
        for values in ([], [True], [3], [1, 2, 3]):
            with self.subTest(values=values), self.assertRaisesRegex(Problem, "invalid_analysis"):
                analyze(CONFIG, BODY, lambda *args: ({**ANSWER, "records": values}, (None, None)))

    def test_redacts_incoming_credentials(self):
        self.assertEqual(as_snapshot(BODY["context"])["records"][0]["detail"], "[redacted]")

    def test_model_allowlist(self):
        with self.assertRaisesRegex(Problem, "model_disabled"):
            analyze(CONFIG, {**BODY, "model": "unlisted"})

    def test_local_provider_boundary(self):
        for url in ("http://remote.example", "http://user:pass@127.0.0.1", "http://localhost/?secret"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                Settings.load({"SOC_OLLAMA_URL": url})

    def call(self, path, method="GET", body=BODY, token=TOKEN, extra=None, config=CONFIG):
        raw = json.dumps(body).encode()
        env: dict[str, Any] = {"REQUEST_METHOD": method, "PATH_INFO": path, "HTTP_AUTHORIZATION": "Bearer " + token,
            "CONTENT_LENGTH": str(len(raw)), "CONTENT_TYPE": "application/json", "wsgi.input": io.BytesIO(raw)}
        env.update(extra or {})
        status = []
        def respond(line, headers):
            status.append(line.split(" ")[0])
        def fake(settings, data):
            return analyze(settings, data, lambda *args: (ANSWER, (None, None)))
        payload = application(config, fake)(env, respond)[0]
        return int(status[0]), json.loads(payload)

    def test_service_contract(self):
        code, result = self.call("/v1/analyze", "POST")
        self.assertEqual(code, 200)
        self.assertEqual(result["summary"], ANSWER["assessment"])
        self.assertIsNone(result["usage"])

    def test_rejects_invalid_service_token_and_oversized_request(self):
        self.assertEqual(self.call("/v1/analyze", "POST", token="wrong")[0], 401)
        self.assertEqual(self.call("/v1/analyze", "POST", extra={"CONTENT_LENGTH": "999999"})[0], 413)
        self.assertEqual(self.call("/v1/analyze", "POST", extra={"CONTENT_TYPE": "text/plain"})[0], 415)

    def test_unconfigured_agent_is_live_and_reports_readiness_separately(self):
        idle = Settings.load({})
        self.assertEqual(self.call("/health", config=idle)[0], 200)
        self.assertEqual(self.call("/ready", config=idle)[0], 503)
        self.assertEqual(self.call("/v1/analyze", "POST", token="", config=idle)[0], 401)

    def test_env_only_openai_compatible_settings(self):
        cfg = Settings.load({
            "SOC_AGENT_TOKEN": TOKEN,
            "SOC_AI_MODEL": "  provider/generic-model:free  ",
            "SOC_AI_BASE_URL": "https://api.provider.example/v1/",
            "OPENAI_API_KEY": "example-provider-key",
        })
        self.assertTrue(cfg.configured)
        self.assertFalse(cfg.ollama)
        self.assertEqual(cfg.endpoint, "https://api.provider.example/v1/chat/completions")
        self.assertIn("provider/generic-model:free", cfg.models)

        full_url_cfg = Settings.load({
            "SOC_AGENT_TOKEN": TOKEN,
            "SOC_AI_MODEL": "custom-model@v2+fast",
            "SOC_OLLAMA_URL": "   ",
            "SOC_AI_BASE_URL": " https://api.provider.example/v1/chat/completions ",
            "OPENAI_API_KEY": "example-provider-key",
        })
        self.assertFalse(full_url_cfg.ollama)
        self.assertEqual(full_url_cfg.endpoint, "https://api.provider.example/v1/chat/completions")
        self.assertIn("custom-model@v2+fast", full_url_cfg.models)

    def test_extract_json_handles_fences_think_blocks_and_content_parts(self):
        raw = json.dumps(ANSWER)
        self.assertEqual(_extract_json(raw), ANSWER)
        self.assertEqual(_extract_json(f"```json\n{raw}\n```"), ANSWER)
        self.assertEqual(_extract_json(f"<think>internal reasoning</think>\n```\n{raw}\n```"), ANSWER)
        self.assertEqual(_extract_json(f"reasoning {{\"ignore\": 1}}\n</think>\n{raw}"), ANSWER)
        self.assertEqual(_extract_json(f"Here is the finding:\n{raw}\nDone."), ANSWER)
        self.assertEqual(_extract_json([{"type": "thinking", "text": None}, {"type": "text", "text": raw}]), ANSWER)
        with self.assertRaises(ValueError):
            _extract_json("not json at all")

    def test_provider_falls_back_on_unsupported_schema_or_token_param(self):
        cfg = Settings.load({
            "SOC_AGENT_TOKEN": TOKEN,
            "SOC_AI_MODEL": "generic-model",
            "SOC_AI_BASE_URL": "https://api.provider.example/v1",
            "OPENAI_API_KEY": "example-key",
        })
        snap = as_snapshot(BODY["context"])
        seen = []

        class FakeResp:
            def __init__(self, body):
                self._body = json.dumps(body).encode()
            def read(self, _n):
                return self._body
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False

        class FakeOpener:
            def open(self, req, timeout=None):
                payload = json.loads(req.data.decode())
                seen.append(payload)
                if len(seen) < 3:
                    raise HTTPError(req.full_url, 400, "Bad Request", {}, None)
                return FakeResp({"choices": [{"message": {"content": f"```json\n{json.dumps(ANSWER)}\n```"}}],
                                 "usage": {"prompt_tokens": 12, "completion_tokens": 8}})

        with patch("analyst.build_opener", return_value=FakeOpener()):
            ans, usage = provider(cfg, "generic-model", "triage", snap)
        self.assertEqual(ans, ANSWER)
        self.assertEqual(usage, (12, 8))
        self.assertIn("max_completion_tokens", seen[0])
        self.assertEqual(seen[0]["response_format"]["type"], "json_schema")
        self.assertIn("max_tokens", seen[1])
        self.assertEqual(seen[1]["response_format"]["type"], "json_object")
        self.assertIn("max_tokens", seen[2])
        self.assertNotIn("response_format", seen[2])

        class AuthFailOpener:
            def open(self, req, timeout=None):
                raise HTTPError(req.full_url, 401, "Unauthorized", {}, None)

        with patch("analyst.build_opener", return_value=AuthFailOpener()):
            with self.assertRaisesRegex(Problem, "provider_credentials"):
                provider(cfg, "generic-model", "triage", snap)

    def test_provider_falls_back_to_bare_payload_when_token_caps_rejected(self):
        cfg = Settings.load({
            "SOC_AGENT_TOKEN": TOKEN,
            "SOC_AI_MODEL": "generic-model",
            "SOC_AI_BASE_URL": "https://api.provider.example/v1",
            "OPENAI_API_KEY": "example-key",
        })
        snap = as_snapshot(BODY["context"])
        seen = []

        class FakeResp:
            def __init__(self, body):
                self._body = json.dumps(body).encode()
            def read(self, _n):
                return self._body
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False

        class FakeOpener:
            def open(self, req, timeout=None):
                payload = json.loads(req.data.decode())
                seen.append(payload)
                if "max_tokens" in payload or "max_completion_tokens" in payload or "response_format" in payload:
                    raise HTTPError(req.full_url, 422, "Unprocessable Entity", {}, None)
                return FakeResp({"choices": [{"message": {"content": json.dumps(ANSWER)}}]})

        with patch("analyst.build_opener", return_value=FakeOpener()):
            ans, usage = provider(cfg, "generic-model", "triage", snap)
        self.assertEqual(ans, ANSWER)
        self.assertEqual(usage, (None, None))
        self.assertEqual(len(seen), 5)
        self.assertEqual(set(seen[-1]), {"model", "messages"})

    def test_redacts_api_keys_in_snapshot_and_output(self):
        secrets = [
            "nvapi-testKeyValue1234567890abcd",
            "sk-proj-testKeyValue1234567890abcd",
            "ghp_testKeyValue1234567890abcd",
            "AIzaSyTestKeyValue1234567890abcdef",
            "AKIAIOSFODNN7EXAMPLE",
        ]
        for secret in secrets:
            with self.subTest(secret=secret):
                snap = as_snapshot({"records": [{"seq": 1, "kind": "alert", "title": "Leak", "detail": f"key={secret}"}],
                                    "prompt": f"check {secret}"})
                self.assertEqual(snap["records"][0]["detail"], "key=[redacted]")
                self.assertEqual(snap["request"], "check [redacted]")
                result = analyze(CONFIG, BODY, lambda *args: (
                    {"type": "observation", "assessment": f"Observed {secret}", "records": [1], "uncertainty": f"Gap {secret}"},
                    (10, 5),
                ))
                self.assertNotIn(secret, result["summary"])
                self.assertNotIn(secret, result["findings"][0]["text"])
                self.assertNotIn(secret, result["gaps"][0])

    def test_rejects_api_key_as_model_identifier(self):
        for bad_model in ("nvapi-testKeyValue1234567890abcd", "sk-proj-testKeyValue1234567890abcd"):
            with self.subTest(bad_model=bad_model), self.assertRaisesRegex(ValueError, "Invalid model identifier"):
                Settings.load({"SOC_AGENT_TOKEN": TOKEN, "SOC_AI_MODEL": bad_model})

    def test_trims_env_tokens_and_rejects_simultaneous_token_sources(self):
        cfg = Settings.load({
            "SOC_AGENT_TOKEN": f"  {TOKEN}  ",
            "SOC_AI_MODEL": "generic-model",
            "SOC_AI_BASE_URL": "https://api.provider.example/v1",
            "OPENAI_API_KEY": "  sk-example-key-1234567890  ",
        })
        self.assertEqual(cfg.token, TOKEN)
        self.assertEqual(cfg.key, "sk-example-key-1234567890")
        with self.assertRaisesRegex(ValueError, "Configure one source for SOC_AGENT_TOKEN"):
            Settings.load({"SOC_AGENT_TOKEN": TOKEN, "SOC_AGENT_TOKEN_FILE": "/tmp/token"})

    def test_akia_redaction_is_case_sensitive(self):
        snap = as_snapshot({"records": [
            {"seq": 1, "kind": "alert", "title": "AWS", "detail": "real=AKIAIOSFODNN7EXAMPLE lower=AKIAiosfodnn7example prefix=akiaIOSFODNN7EXAMPLE"},
        ]})
        self.assertEqual(
            snap["records"][0]["detail"],
            "real=[redacted] lower=AKIAiosfodnn7example prefix=akiaIOSFODNN7EXAMPLE",
        )

    def test_provider_bounds_slow_drip_response_to_deadline(self):
        cfg = Settings.load({
            "SOC_AGENT_TOKEN": TOKEN,
            "SOC_AI_MODEL": "generic-model",
            "SOC_AI_BASE_URL": "https://api.provider.example/v1",
            "OPENAI_API_KEY": "example-key",
        })
        snap = as_snapshot(BODY["context"])

        class SlowSock:
            def __init__(self):
                self.timeouts = []
            def settimeout(self, t):
                self.timeouts.append(t)

        class SlowResp:
            def __init__(self):
                self.fp = type("FP", (), {"raw": type("Raw", (), {"_sock": SlowSock()})()})()
                self.calls = 0
            def read1(self, _n):
                self.calls += 1
                return b"{"
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False

        class SlowOpener:
            def open(self, req, timeout=None):
                return SlowResp()

        times = iter([0.0, 1.0, 2.0, 81.0])
        with patch("analyst.build_opener", return_value=SlowOpener()), patch("analyst.time.monotonic", side_effect=lambda: next(times, 81.0)):
            with self.assertRaisesRegex(Problem, "provider_unavailable"):
                provider(cfg, "generic-model", "triage", snap)

    def test_threading_wsgi_server_handles_concurrent_requests(self):
        import threading
        import urllib.request
        from wsgiref.simple_server import make_server
        from service import ThreadingWSGIServer, application

        started = threading.Event()
        release = threading.Event()

        def slow_execute(_settings, _body):
            started.set()
            release.wait(timeout=5)
            return {"summary": "ok", "findings": [], "gaps": []}

        app = application(CONFIG, execute=slow_execute)
        server = make_server("127.0.0.1", 0, app, server_class=ThreadingWSGIServer)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            def post_analyze():
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/v1/analyze",
                    data=json.dumps(BODY).encode(),
                    headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    return resp.status

            holder = {}
            worker = threading.Thread(target=lambda: holder.setdefault("status", post_analyze()))
            worker.start()
            self.assertTrue(started.wait(timeout=2))
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1) as health:
                self.assertEqual(health.status, 200)
            release.set()
            worker.join(timeout=2)
            self.assertEqual(holder.get("status"), 200)
        finally:
            server.shutdown()
            server.server_close()

    def test_registry_endpoint_requires_auth_and_reports_configuration(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(self.call("/v1/registry", "GET", token="wrong")[0], 401)
            code, payload = self.call("/v1/registry", "GET")
        self.assertEqual(code, 200)
        roles = {r["key"]: r for r in payload["roles"]}
        self.assertEqual(roles["triage"]["capability"], "model_configured")
        self.assertNotIn("remediation", roles)
        logs = [json.loads(line) for line in buf.getvalue().splitlines() if line.strip()]
        self.assertEqual([entry["route"] for entry in logs], ["/v1/registry", "/v1/registry"])

    def test_settings_rejects_short_token_and_non_root_ollama_path(self):
        with self.assertRaisesRegex(ValueError, "Invalid service credential"):
            Settings.load({"SOC_AGENT_TOKEN": "too-short-token"})
        with self.assertRaisesRegex(ValueError, "Use a loopback Ollama origin"):
            Settings.load({"SOC_OLLAMA_URL": "http://127.0.0.1:11434/api"})

    def test_snapshot_and_analysis_output_boundaries(self):
        for bad_records in ([], [{"seq": 0, "kind": "k", "title": "t", "detail": "d"}],
                            [{"seq": 1, "kind": "k", "title": "t", "detail": "d"}, {"seq": 1, "kind": "k", "title": "t", "detail": "d"}],
                            [{"seq": i + 1, "kind": "k", "title": "t", "detail": "d"} for i in range(21)]):
            with self.subTest(count=len(bad_records)), self.assertRaisesRegex(Problem, "invalid_snapshot"):
                as_snapshot({"records": bad_records})

        for bad_answer in (
            {**ANSWER, "type": "unknown"},
            {**ANSWER, "assessment": "   "},
            {**ANSWER, "uncertainty": ""},
            {**ANSWER, "records": [1, 1, 1, 1, 1, 1, 1]},
        ):
            with self.subTest(bad_answer=bad_answer), self.assertRaisesRegex(Problem, "invalid_analysis"):
                analyze(CONFIG, BODY, lambda *args: (bad_answer, (1, 1)))

        out = analyze(CONFIG, BODY, lambda *args: ({**ANSWER, "records": [1, 1, 2]}, (-1, 5)))
        self.assertEqual(out["findings"][0]["recordIds"], [1, 2])
        self.assertIsNone(out["usage"])

    def test_service_rejects_malformed_json_and_zero_content_length(self):
        raw = b"{not-json"
        env = {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/v1/analyze",
            "HTTP_AUTHORIZATION": "Bearer " + TOKEN,
            "CONTENT_LENGTH": str(len(raw)),
            "CONTENT_TYPE": "application/json",
            "wsgi.input": io.BytesIO(raw),
        }
        status = []
        payload = application(CONFIG, lambda s, b: {})(env, lambda line, _h: status.append(int(line.split(" ")[0])))[0]
        self.assertEqual(status[0], 400)
        self.assertEqual(json.loads(payload)["error"], "invalid_json")
        self.assertEqual(self.call("/v1/analyze", "POST", extra={"CONTENT_LENGTH": "0"})[0], 413)

    def test_prioritizes_and_sanitizes_defense_recommendations(self):
        secret = "sk-proj-testKeyValue1234567890abcd"
        recs = [
            {"priority": "low", "category": "hardening", "actionType": "harden_tls", "target": "web-01", "rationale": "Disable legacy ciphers.", "highImpactContainment": False},
            {"priority": "critical", "category": "containment", "action_type": "isolate_workload", "target": "app-prod-2", "rationale": f"Active C2 beacon using {secret}.", "high_impact_containment": False},
            {"priority": "unknown", "category": "", "actionType": "rate_limit", "target": "203.0.113.10", "rationale": "Throttle login burst."},
            {"priority": "high", "category": "blocking", "actionType": "block_source", "target": f"ip=203.0.113.10 {secret}", "rationale": "Block brute-force source.", "highImpactContainment": False},
            "not-a-dict",
            {"priority": "high", "actionType": "   ", "target": "x", "rationale": "Missing actionType should be dropped."},
        ]
        result = analyze(CONFIG, BODY, lambda *args: ({**ANSWER, "recommendations": recs}, (10, 5)))
        out = result["recommendations"]
        self.assertEqual([r["priority"] for r in out], ["critical", "high", "medium", "low"])
        self.assertEqual(out[0]["actionType"], "isolate_workload")
        self.assertTrue(out[0]["highImpactContainment"])
        self.assertNotIn(secret, out[0]["rationale"])
        self.assertEqual(out[1]["actionType"], "block_source")
        self.assertFalse(out[1]["highImpactContainment"])
        self.assertNotIn(secret, out[1]["target"])
        self.assertEqual(out[2]["category"], "defense")

        many = [{"priority": "medium", "actionType": f"act_{i}", "target": "host", "rationale": "reason"} for i in range(10)]
        capped = analyze(CONFIG, BODY, lambda *args: ({**ANSWER, "recommendations": many}, (1, 1)))
        self.assertEqual(len(capped["recommendations"]), 8)

        fallback = analyze(CONFIG, BODY, lambda *args: ({**ANSWER, "recommendations": "none"}, (1, 1)))
        self.assertEqual(fallback["recommendations"], [])

    def test_extracts_and_redacts_investigation_answers(self):
        secret = "ghp_testKeyValue1234567890abcd"
        inv = {
            "what_happened": f"Credential stuffing succeeded using {secret}.",
            "targeted_asset": "auth-api-01",
            "technique": "T1110.004 Credential Stuffing",
            "success_impact": "Unauthorized session established.",
            "affected_assets": ["auth-api-01", "auth-api-01", f"user:{secret}", "  ", 123] + [f"host-{i}" for i in range(12)],
        }
        result = analyze(CONFIG, BODY, lambda *args: ({**ANSWER, "investigation": inv}, (5, 5)))
        out = result["investigation"]
        self.assertIsNotNone(out)
        self.assertNotIn(secret, out["whatHappened"])
        self.assertEqual(out["targetedAsset"], "auth-api-01")
        self.assertEqual(out["technique"], "T1110.004 Credential Stuffing")
        self.assertEqual(out["impact"], "Unauthorized session established.")
        self.assertEqual(len(out["affectedAssets"]), 10)
        self.assertEqual(out["affectedAssets"][0], "auth-api-01")
        self.assertNotIn(secret, out["affectedAssets"][1])

        empty_inv = analyze(CONFIG, BODY, lambda *args: ({**ANSWER, "investigation": {"whatHappened": "  ", "affectedAssets": []}}, (1, 1)))
        self.assertIsNone(empty_inv["investigation"])

    def test_provider_assistant_role_and_generic_fallback(self):
        cfg = Settings.load({
            "SOC_AGENT_TOKEN": TOKEN,
            "SOC_AI_MODEL": "generic-model",
            "SOC_AI_BASE_URL": "https://api.provider.example/v1",
            "OPENAI_API_KEY": "example-key",
        })
        snap = as_snapshot({**BODY["context"], "prompt": "Which host was targeted?"})
        seen = []

        class FakeResp:
            def __init__(self, body):
                self._body = json.dumps(body).encode()
            def read(self, _n):
                return self._body
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False

        class FakeOpener:
            def open(self, req, timeout=None):
                payload = json.loads(req.data.decode())
                seen.append(payload)
                if "response_format" in payload:
                    raise HTTPError(req.full_url, 400, "Bad Request", {}, None)
                return FakeResp({"choices": [{"message": {"content": json.dumps(ANSWER)}}]})

        with patch("analyst.build_opener", return_value=FakeOpener()):
            ans, _ = provider(cfg, "generic-model", "assistant", snap)
        self.assertEqual(ans, ANSWER)
        system_msg = seen[0]["messages"][0]["content"]
        self.assertIn("advisory only", system_msg)
        self.assertIn("Answer the analyst's question directly", system_msg)
        self.assertIn('"type"', system_msg)
        schema = seen[0]["response_format"]["json_schema"]["schema"]
        self.assertIn("investigation", schema["properties"])
        self.assertIn("recommendations", schema["properties"])

    def test_recommendation_edge_cases_and_ollama_assistant_fallback(self):
        recs = [
            {"priority": " HIGH ", "category": "", "actionType": "block_source", "target": "t" * 250, "rationale": "r" * 700, "highImpactContainment": "false"},
            {"priority": "critical", "category": "", "actionType": "isolate workload", "target": "node-1", "rationale": "Isolate compromised node", "highImpactContainment": None, "high_impact_containment": False},
            {"priority": "medium", "actionType": "segment-network", "target": "vlan-4", "rationale": "Segment lateral path"},
            {"priority": "low", "actionType": "a" * 80, "category": "c" * 80, "target": "host", "rationale": "Valid", "highImpactContainment": "true"},
            {"priority": "high", "actionType": "block_source", "target": "1.2.3.4", "rationale": "   "},
        ]
        result = analyze(CONFIG, BODY, lambda *args: ({**ANSWER, "recommendations": recs, "investigation": "not-a-dict"}, None))
        out = result["recommendations"]
        self.assertIsNone(result["usage"])
        self.assertIsNone(result["investigation"])
        self.assertEqual([r["priority"] for r in out], ["critical", "high", "medium", "low"])
        self.assertTrue(out[0]["highImpactContainment"])
        self.assertEqual(out[0]["category"], "containment")
        self.assertFalse(out[1]["highImpactContainment"])
        self.assertEqual(out[1]["category"], "defense")
        self.assertEqual(len(out[1]["target"]), 180)
        self.assertEqual(len(out[1]["rationale"]), 600)
        self.assertTrue(out[2]["highImpactContainment"])
        self.assertTrue(out[3]["highImpactContainment"])
        self.assertEqual(len(out[3]["actionType"]), 60)
        self.assertEqual(len(out[3]["category"]), 60)

        inv_long = {
            "whatHappened": "w" * 500,
            "targetedAsset": "t" * 200,
            "technique": "k" * 200,
            "successImpact": "s" * 400,
            "affectedAssets": ["x" * 150],
        }
        inv_out = analyze(CONFIG, BODY, lambda *args: ({**ANSWER, "investigation": inv_long}, (1, 1)))["investigation"]
        self.assertEqual(len(inv_out["whatHappened"]), 450)
        self.assertEqual(len(inv_out["targetedAsset"]), 180)
        self.assertEqual(len(inv_out["technique"]), 180)
        self.assertEqual(len(inv_out["impact"]), 360)
        self.assertEqual(len(inv_out["affectedAssets"][0]), 120)

        snap = as_snapshot({**BODY["context"], "prompt": "What happened?"})
        seen = []

        class FakeResp:
            def __init__(self, body):
                self._body = json.dumps(body).encode()
            def read(self, _n):
                return self._body
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False

        class OllamaFallbackOpener:
            def open(self, req, timeout=None):
                payload = json.loads(req.data.decode())
                seen.append(payload)
                if isinstance(payload.get("format"), dict):
                    raise HTTPError(req.full_url, 400, "Bad Request", {}, None)
                return FakeResp({"message": {"content": json.dumps(ANSWER)}, "prompt_eval_count": 15, "eval_count": 9})

        with patch("analyst.build_opener", return_value=OllamaFallbackOpener()):
            ans, usage = provider(CONFIG, "model", "assistant", snap)
        self.assertEqual(ans, ANSWER)
        self.assertEqual(usage, (15, 9))
        self.assertEqual(seen[0]["options"]["num_predict"], 1536)
        self.assertEqual(seen[0]["options"]["num_ctx"], 4096)
        self.assertEqual(seen[1]["format"], "json")

    def test_redacts_basic_jwt_pem_url_creds_and_kv_secrets(self):
        pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----"
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.sig_12345678"
        cases = [
            ("Basic dXNlcjpwYXNz", "[redacted]"),
            ("Authorization: Basic dXNlcjpwYXNz", "Authorization:[redacted]"),
            (f"token={jwt}", "token=[redacted]"),
            (f"key:\n{pem}\nend", "key:\n[redacted]\nend"),
            ("fetch https://alice:s3cr3t@example.com/v1/data", "fetch https://[redacted]@example.com/v1/data"),
            ('password=hunter2 secret="top-secret" api_key: mykey123 token=\'tok123\'',
             'password=[redacted] secret="[redacted]" api_key:[redacted] token=\'[redacted]\''),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                snap = as_snapshot({"records": [{"seq": 1, "kind": "alert", "title": "Secret", "detail": raw}]})
                self.assertEqual(snap["records"][0]["detail"], expected)
        with self.assertRaisesRegex(ValueError, "Invalid model identifier"):
            Settings.load({"SOC_AGENT_TOKEN": TOKEN, "SOC_AI_MODEL": jwt})

    @staticmethod
    def _synthetic_sa_pem():
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption()).decode()

    def test_google_service_account_settings_and_validation(self):
        pem = self._synthetic_sa_pem()
        with tempfile.TemporaryDirectory() as tmp:
            sa_path = Path(tmp) / "sa.json"
            sa_path.write_text(json.dumps({
                "type": "service_account",
                "project_id": "demo-proj",
                "private_key_id": "key-1",
                "private_key": pem,
                "client_email": "sa@demo-proj.iam.gserviceaccount.com",
                "token_uri": "https://oauth2.googleapis.com/token",
            }), encoding="utf8")

            s_global = Settings.load({
                "SOC_AGENT_TOKEN": TOKEN,
                "SOC_AI_MODEL": "google/gemini-3.5-flash",
                "GOOGLE_APPLICATION_CREDENTIALS": str(sa_path),
            })
            self.assertTrue(s_global.configured)
            self.assertEqual(
                s_global.endpoint,
                "https://aiplatform.googleapis.com/v1/projects/demo-proj/locations/global/endpoints/openapi/chat/completions",
            )

            s_regional = Settings.load({
                "SOC_AGENT_TOKEN": TOKEN,
                "SOC_AI_MODEL": "google/gemini-3.5-flash",
                "GOOGLE_APPLICATION_CREDENTIALS": str(sa_path),
                "GOOGLE_CLOUD_PROJECT": "override-proj",
                "GOOGLE_CLOUD_LOCATION": "us-central1",
            })
            self.assertEqual(
                s_regional.endpoint,
                "https://us-central1-aiplatform.googleapis.com/v1/projects/override-proj/locations/us-central1/endpoints/openapi/chat/completions",
            )

            with self.assertRaisesRegex(ValueError, "Configure one model provider"):
                Settings.load({
                    "SOC_AGENT_TOKEN": TOKEN,
                    "SOC_AI_MODEL": "google/gemini-3.5-flash",
                    "GOOGLE_APPLICATION_CREDENTIALS": str(sa_path),
                    "OPENAI_API_KEY": "sk-conflict-123456",
                })
            with self.assertRaisesRegex(ValueError, "Invalid Vertex AI project or location"):
                Settings.load({
                    "SOC_AGENT_TOKEN": TOKEN,
                    "SOC_AI_MODEL": "google/gemini-3.5-flash",
                    "GOOGLE_APPLICATION_CREDENTIALS": str(sa_path),
                    "GOOGLE_CLOUD_LOCATION": "us-central1/../../evil",
                })
            with self.assertRaisesRegex(ValueError, "not found"):
                Settings.load({
                    "SOC_AGENT_TOKEN": TOKEN,
                    "SOC_AI_MODEL": "google/gemini-3.5-flash",
                    "GOOGLE_APPLICATION_CREDENTIALS": str(Path(tmp) / "missing.json"),
                })
