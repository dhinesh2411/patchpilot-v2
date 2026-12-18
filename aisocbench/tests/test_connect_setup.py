import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "integrations"))
import configure  # noqa: E402
import notifications  # noqa: E402
import notify_test  # noqa: E402

SLACK = "https://hooks.slack.com/services/T0/B0/secretpart"
TEAMS = "https://prod-01.westus.logic.azure.com/workflows/abc"


class ConfigureTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.root = Path(self.dir.name)
        patcher = mock.patch.object(configure, "ROOT", self.root)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.dir.cleanup)

    def run_local(self, env):
        out = StringIO()
        with redirect_stdout(out):
            configure.local({"SOC_DB": str(self.root / "missing.db"), **env})
        text = out.getvalue()
        sets = dict(line[4:].split("=", 1) for line in text.splitlines() if line.startswith("SET "))
        return text, sets

    def test_crowdstrike_credentials_generate_token_and_worker_source(self):
        text, sets = self.run_local({"CS_CLIENT_ID": "id", "CS_CLIENT_SECRET": "Zq9-client-secret-value", "SOC_INGEST_TENANT": "acme"})
        token = Path(sets["CS_MCP_TOKEN_FILE"])
        self.assertGreaterEqual(len(token.read_text()), 32)
        sources = json.loads(Path(sets["SOC_WORKER_SOURCES_FILE"]).read_text())
        self.assertEqual(sources, [{"tenant": "acme", "source": "crowdstrike", "telemetry": "crowdstrike",
                                    "endpoint": "http://127.0.0.1:4181/mcp", "tool": "crowdstrike_alerts",
                                    "tokenFile": str(token.resolve()), "pollSeconds": 60}])
        self.assertEqual(sets["CROWDSTRIKE_CONNECTOR"], "1")
        self.assertNotIn("Zq9-client-secret-value", text)
        first = token.read_text()
        self.run_local({"CS_CLIENT_ID": "id", "CS_CLIENT_SECRET": "secret"})
        self.assertEqual(token.read_text(), first, "an existing token is kept across restarts")

    def worker_accepts(self, module, fn, path):
        """Run the generated file through the worker's own validator."""
        node = shutil.which("node")
        if not node:
            self.skipTest("node not available")
        url = (Path(__file__).resolve().parents[1] / "workers" / module).as_uri()
        js = (f"const m=await import({json.dumps(url)});const fs=await import('node:fs');"
              f"const v=m.{fn}({'JSON.parse(fs.readFileSync(process.argv[1],\"utf8\"))' if fn == 'validateSources' else 'process.argv[1]'});"
              "console.log(v.length)")
        proc = subprocess.run([node, "--input-type=module", "-e", js, str(path)], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "1")

    def test_verifier_and_voice_from_env_are_accepted_by_worker(self):
        env = {"CS_CLIENT_ID": "id", "CS_CLIENT_SECRET": "secret", "SOC_INGEST_TENANT": "acme",
               "SOC_VERIFY_MCP_URL": "https://change.example.com/mcp", "SOC_VERIFY_TOOL": "change_lookup",
               "SOC_VERIFY_TOKEN": "Zq9-verify-token", "SOC_VERIFY_CLOSURE_RULES": "rule-1, rule-2",
               "SOC_VAPI_API_KEY": "Zq9-vapi-key", "SOC_VAPI_ASSISTANT_ID": "asst_1", "SOC_VAPI_PHONE_NUMBER_ID": "ph_1",
               "SOC_ONCALL_NUMBER": "+14155550123"}
        text, sets = self.run_local(env)
        self.assertNotIn("Zq9-", text)
        source = json.loads(Path(sets["SOC_WORKER_SOURCES_FILE"]).read_text())[0]
        self.assertEqual(source["verify"]["tool"], "change_lookup")
        self.assertEqual(source["allowClosureFor"], ["rule-1", "rule-2"])
        self.assertEqual(Path(source["verify"]["tokenFile"]).read_text(), "Zq9-verify-token")
        route = json.loads(Path(sets["SOC_VOICE_ROUTES_FILE"]).read_text())[0]
        self.assertEqual((route["tenant"], route["fromEvent"], route["onCall"][0]["number"]), ("acme", 1, "+14155550123"))
        self.assertEqual(Path(route["apiKeyFile"]).read_text(), "Zq9-vapi-key")
        self.worker_accepts("source.mjs", "validateSources", sets["SOC_WORKER_SOURCES_FILE"])
        self.worker_accepts("voice/delivery.mjs", "routes", sets["SOC_VOICE_ROUTES_FILE"])
        # removing the key removes the route
        _, sets = self.run_local({k: v for k, v in env.items() if not k.startswith("SOC_VAPI")})
        self.assertNotIn("SOC_VOICE_ROUTES_FILE", sets)
        self.assertFalse((self.root / "secrets" / "local" / "voice-routes.auto.json").exists())

    def test_verifier_and_voice_reject_bad_values(self):
        base = {"CS_CLIENT_ID": "id", "CS_CLIENT_SECRET": "secret", "SOC_VERIFY_TOOL": "change_lookup"}
        for bad in ({"SOC_VERIFY_MCP_URL": "http://127.0.0.1:4181/mcp"},
                    {"SOC_VERIFY_MCP_URL": "http://remote.example/mcp"},
                    {"SOC_VERIFY_MCP_URL": "https://c.example/mcp", "SOC_VERIFY_TOOL": "falcon_x"},
                    {"SOC_VAPI_API_KEY": "k", "SOC_VAPI_ASSISTANT_ID": "a", "SOC_VAPI_PHONE_NUMBER_ID": "p",
                     "SOC_ONCALL_NUMBER": "555-0123"},
                    {"SOC_VAPI_API_KEY": "k", "SOC_ONCALL_NUMBER": "+14155550123"}):
            with self.subTest(bad=bad), self.assertRaises(SystemExit):
                self.run_local({**base, **bad})

    def test_falcon_names_and_managed_mcp_context(self):
        env = {"FALCON_CLIENT_ID": "id", "FALCON_CLIENT_SECRET": "Zq9-client-secret-value", "CROWDSTRIKE_ENABLED": "true",
               "CROWDSTRIKE_MCP_ENABLED": "true", "CROWDSTRIKE_EVENT_STREAM_ENABLED": "true"}
        text, sets = self.run_local(env)
        [source] = json.loads(Path(sets["SOC_WORKER_SOURCES_FILE"]).read_text())
        self.assertEqual(source["pollSeconds"], 5, "event streams let the worker poll the local connector quickly")
        self.assertEqual(source["context"]["endpoint"], "http://127.0.0.1:4182/mcp")
        key = Path(source["context"]["apiKeyFile"])
        self.assertGreaterEqual(len(key.read_text()), 32)
        self.assertEqual(sets["CROWDSTRIKE_MCP_MANAGED"], "1")
        self.assertNotIn("Zq9-client-secret-value", text)

    def test_external_mcp_url_and_token(self):
        env = {"FALCON_CLIENT_ID": "id", "FALCON_CLIENT_SECRET": "s", "CROWDSTRIKE_MCP_ENABLED": "true",
               "CROWDSTRIKE_MCP_URL": "https://falcon-mcp.internal.example/mcp", "CROWDSTRIKE_MCP_AUTH_TOKEN": "operator-key"}
        _, sets = self.run_local(env)
        [source] = json.loads(Path(sets["SOC_WORKER_SOURCES_FILE"]).read_text())
        self.assertEqual(source["context"]["endpoint"], "https://falcon-mcp.internal.example/mcp")
        self.assertEqual(Path(source["context"]["apiKeyFile"]).read_text(), "operator-key")
        self.assertNotIn("CROWDSTRIKE_MCP_MANAGED", sets)
        with self.assertRaises(SystemExit):
            self.run_local({**env, "CROWDSTRIKE_MCP_URL": "http://falcon-mcp.example/mcp"})

    def test_disabled_stdio_and_writable_are_refused_or_off(self):
        creds = {"FALCON_CLIENT_ID": "id", "FALCON_CLIENT_SECRET": "s"}
        _, sets = self.run_local({**creds, "CROWDSTRIKE_ENABLED": "false"})
        self.assertNotIn("CROWDSTRIKE_CONNECTOR", sets)
        with self.assertRaises(SystemExit):
            self.run_local({**creds, "CROWDSTRIKE_MCP_ENABLED": "true", "CROWDSTRIKE_MCP_TRANSPORT": "stdio"})
        with self.assertRaises(SystemExit):
            self.run_local({**creds, "CROWDSTRIKE_READ_ONLY": "false"})

    def test_no_credentials_means_no_files(self):
        _, sets = self.run_local({})
        self.assertEqual(sets, {})

    def test_operator_files_are_never_replaced(self):
        _, sets = self.run_local({"CS_CLIENT_ID": "id", "CS_CLIENT_SECRET": "s", "SOC_WORKER_SOURCES_FILE": "mine.json",
                                  "SOC_SLACK_WEBHOOK_URL": SLACK, "SOC_NOTIFICATION_ROUTES_FILE": "routes.json"})
        self.assertNotIn("SOC_WORKER_SOURCES_FILE", sets)
        self.assertNotIn("SOC_NOTIFICATION_ROUTES_FILE", sets)

    def test_webhooks_generate_valid_full_report_routes_and_keep_start_point(self):
        env = {"SOC_SLACK_WEBHOOK_URL": SLACK, "SOC_TEAMS_WEBHOOK_URL": TEAMS, "SOC_PUBLIC_ORIGIN": "http://127.0.0.1:4190"}
        text, sets = self.run_local(env)
        self.assertNotIn("secretpart", text)
        path = sets["SOC_NOTIFICATION_ROUTES_FILE"]
        routes = notifications.routes(path)
        self.assertEqual([(r["channel"], r["detail"], r["events"]) for r in routes],
                         [("slack", "full", ["investigation_report"]), ("teams", "full", ["investigation_report"])])
        data = json.loads(Path(path).read_text())
        data[0]["fromEvent"] = 41
        Path(path).write_text(json.dumps(data))
        self.run_local(env)
        self.assertEqual(json.loads(Path(path).read_text())[0]["fromEvent"], 41)
        self.run_local({})
        self.assertFalse(Path(path).exists(), "removing the webhooks removes the generated routes")

    def test_rejects_non_https_and_flags_placeholders(self):
        with self.assertRaises(SystemExit):
            self.run_local({"SOC_SLACK_WEBHOOK_URL": "http://hooks.slack.com/x"})
        text, _ = self.run_local({"SOC_TEAMS_WEBHOOK_URL": "https://REPLACE-ME.example/x"})
        self.assertIn("WARN", text)

    def test_compose_target_writes_container_paths(self):
        out = StringIO()
        with redirect_stdout(out):
            configure.compose({"CS_CLIENT_ID": "id", "CS_CLIENT_SECRET": "sec", "SOC_SLACK_WEBHOOK_URL": SLACK,
                               "SOC_PUBLIC_ORIGIN": "https://soc.example.com"})
        sources = json.loads((self.root / "secrets/worker/sources.json").read_text())
        self.assertEqual(sources[0]["tokenFile"], "/run/shared/cs-mcp.token")
        self.assertEqual((self.root / "secrets/crowdstrike/client-secret").read_text(), "sec")
        routes = notifications.routes(str(self.root / "secrets/notifications/routes.json"))
        self.assertEqual(routes[0]["console"], "https://soc.example.com")

    def test_compose_falcon_mcp_uses_container_key_path(self):
        with redirect_stdout(StringIO()):
            configure.compose({"FALCON_CLIENT_ID": "id", "FALCON_CLIENT_SECRET": "sec", "CROWDSTRIKE_MCP_ENABLED": "true"})
        [source] = json.loads((self.root / "secrets/worker/sources.json").read_text())
        self.assertEqual(source["context"], {"endpoint": "http://127.0.0.1:4182/mcp", "telemetry": "crowdstrike",
                                             "apiKeyFile": "/run/shared/falcon-mcp.key"})
        self.assertGreaterEqual(len((self.root / "secrets/shared/falcon-mcp.key").read_text()), 32)
        self.assertEqual((self.root / "secrets/crowdstrike/client-id").read_text(), "id")

    def test_falcon_mcp_launcher_is_read_only_and_loopback(self):
        import run_falcon_mcp as launcher
        args = launcher.server_args()
        self.assertIn("--read-only", args)
        self.assertEqual(args[args.index("--host") + 1], "127.0.0.1")
        self.assertEqual(args[args.index("--tools") + 1], configure.FALCON_MCP_TOOLS)
        key = self.root / "k"
        key.write_text("api-key")
        env = launcher.server_env({"CS_CLIENT_ID": "id", "CS_CLIENT_SECRET": "s", "CROWDSTRIKE_MCP_KEY_FILE": str(key),
                                   "FALCON_MCP_EXCLUDE_TOOLS": "x", "FALCON_MEMBER_CID": "c" * 32})
        self.assertEqual((env["FALCON_CLIENT_ID"], env["FALCON_MCP_API_KEY"], env["FALCON_MCP_READ_ONLY"]), ("id", "api-key", "true"))
        self.assertEqual(env["FALCON_MCP_EXCLUDE_TOOLS"], "")
        self.assertEqual(env["FALCON_MEMBER_CID"], "c" * 32)


class NotifyTestScript(unittest.TestCase):
    def test_dry_run_renders_without_sending(self):
        out = StringIO()
        with mock.patch.object(notifications, "deliver", side_effect=AssertionError("must not send")), redirect_stdout(out):
            code = notify_test.main(["--dry-run"], {"SOC_SLACK_WEBHOOK_URL": SLACK, "SOC_TEAMS_WEBHOOK_URL": TEAMS})
        self.assertEqual(code, 0)
        self.assertIn("[dry-run] slack", out.getvalue())
        self.assertIn("[dry-run] teams", out.getvalue())
        self.assertNotIn("secretpart", out.getvalue())

    def test_send_reports_status_per_channel(self):
        out = StringIO()
        with mock.patch.object(notifications, "deliver", return_value=200) as sent, redirect_stdout(out):
            code = notify_test.main([], {"SOC_SLACK_WEBHOOK_URL": SLACK})
        self.assertEqual(code, 0)
        self.assertEqual(sent.call_args[0][1]["report"]["title"][:6], "[TEST]")

    def test_nothing_configured(self):
        with redirect_stdout(StringIO()):
            self.assertEqual(notify_test.main(["--dry-run"], {}), 1)


if __name__ == "__main__":
    unittest.main()
