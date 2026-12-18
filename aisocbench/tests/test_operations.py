import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"backend"))
sys.path.insert(0,str(ROOT/"integrations"))
from app.db import connect, migrate
from app.research import Query, collect
from notifications import tick, publish_inventory
from email_route import send as email_send
from app.inventory import inventory
sys.path.insert(0,str(ROOT/"scripts"))
from backup import backup
from app.metrics import metrics


class OperationalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)/"test.sqlite"
        migrate(self.path)
        self.now = int(time.time())
        with connect(self.path) as db:
            for tenant in ("alpha","beta"):
                db.execute("INSERT INTO tenants VALUES (?,?)",(tenant,tenant))
                db.execute("INSERT INTO cases(tenant_id,id,title,severity,status,verdict,summary,entity,source,created_at,updated_at,closed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                           (tenant,"one","Authentication review","high","escalated","inconclusive","","host","source",1,1,None))
                db.execute("INSERT INTO evidence VALUES (?,?,?,?,?,?,?)",
                           (tenant,"event","one","sensor","login",tenant+" sign-in",self.now))
                db.execute("INSERT INTO events(tenant_id,case_id,kind,message,created_at) VALUES (?,?,?,?,?)",
                           (tenant,"one","case_escalated","Sensitive raw data",self.now))

    def test_research_tenant_and_window(self):
        with connect(self.path) as db:
            report=collect(db,"alpha",Query(kind="intel",prompt="Find suspicious authentication activity during the last seven days"),self.now)
            self.assertEqual([x["detail"] for x in report["items"]],["alpha sign-in"])
            self.assertEqual(collect(db,"alpha",Query(kind="intel",prompt="unknown.example"),self.now)["items"],[])

    def test_operator_inventory_hides_destinations_and_other_tenants(self):
        with connect(self.path) as db:
            publish_inventory(db,[{"tenant":"alpha","channel":"email","to":"hidden@example.test"}],self.now)
            view=inventory(db,"beta",self.now)
            self.assertEqual(len(view["agents"]),13)
            self.assertNotIn("hidden@",json.dumps(view))
            self.assertEqual(next(c["state"] for c in view["connectors"] if c["name"]=="Email"),"unconfigured")
        with connect(self.path) as db:
            self.assertEqual(next(c["state"] for c in inventory(db,"alpha",self.now)["connectors"] if c["name"]=="Email"),"configured")

    def test_smtp_acceptance_excludes_raw_case_evidence(self):
        messages=[]
        class Relay:
            def __init__(self,*args,**kwargs): pass
            def __enter__(self): return self
            def __exit__(self,*args): pass
            def send_message(self,msg):
                messages.append(msg)
                return {}
        status=email_send({"from":"soc@example.test","to":"oncall@example.test","smtpHost":"relay.example.test"},
                          {"id":5,"severity":"high","message":"raw secret"},"Case 5",transport=Relay)
        self.assertEqual(status,202)
        self.assertNotIn("raw secret",messages[0].as_string())

    def test_backup_restore_and_metrics(self):
        dest=self.path.with_name("backup.sqlite")
        backup(self.path,dest)
        with self.assertRaises(FileExistsError): backup(self.path,dest)
        with connect(dest) as restored:
            self.assertEqual(metrics(restored,"alpha",7)["activeCases"],1)
            self.assertEqual(metrics(restored,"empty",7)["activeCases"],0)
            self.assertEqual(len(metrics(restored,"empty",30)["trend"]),30)

    def test_delivery_retries_and_persists_acceptance(self):
        cfg={"tenant":"alpha","channel":"slack","fromEvent":0,"events":["case_escalated"]}
        calls=[]
        def send(_,event):
            calls.append(event["tenant_id"])
            return 503 if len(calls)==1 else 202
        for offset in [0,1,10,60]:
            with connect(self.path) as db:
                tick(db,cfg,self.now+offset,send)
        with connect(self.path) as db:
            self.assertEqual(tuple(db.execute("SELECT attempts,state,last_code FROM notification_deliveries").fetchone()),(2,"accepted",202))
        self.assertEqual(calls,["alpha","alpha"])

    def test_compose_and_agent_dockerfile_timeouts_and_secret_mounts(self):
        import re
        dockerfile = (ROOT / "ai-agents" / "Dockerfile").read_text(encoding="utf8")
        match = re.search(r'"--timeout=(\d+)"', dockerfile)
        self.assertIsNotNone(match)
        self.assertGreaterEqual(int(match.group(1)), 50)

        compose = (ROOT / "compose.yaml").read_text(encoding="utf8")
        backend_block = compose.split("  backend:")[1].split("  frontend:")[0]
        self.assertIn("./secrets/shared:/run/shared:ro", backend_block)
        self.assertNotIn("SOC_AGENT_TOKEN_FILE: ${SOC_AGENT_TOKEN_FILE:-}", backend_block)
        agent_block = compose.split("  agent:")[1].split("  worker:")[0]
        self.assertIn("./secrets/agent:/run/agent:ro", agent_block)
        self.assertIn("SOC_AGENT_TOKEN_FILE: ${SOC_AGENT_TOKEN_FILE:-}", agent_block)

    def test_ps1_and_sh_env_loaders_validate_keys_and_preserve_caller_env(self):
        import shutil
        import subprocess
        for name in ("start_dashboard.ps1", "first_time.ps1"):
            text = (ROOT / name).read_text(encoding="utf8")
            self.assertIn("^[A-Za-z_][A-Za-z0-9_]*$", text)
            self.assertIn("GetEnvironmentVariable($key, 'Process')", text)
        sh_text = (ROOT / "start_dashboard.sh").read_text(encoding="utf8")
        self.assertIn('if [ -z "${!key+x}" ]; then', sh_text)

        ps = shutil.which("powershell")
        if ps:
            with tempfile.TemporaryDirectory() as tmp:
                env_path = Path(tmp) / ".env"
                env_path.write_text(
                    "VALID_FROM_ENV=\"loaded\"\n"
                    "CALLER_OVERRIDE='from_env'\n"
                    "BAD-KEY=nope\n"
                    "123INVALID=nope\n"
                    "=emptykey\n",
                    encoding="utf8",
                )
                for name in ("start_dashboard.ps1", "first_time.ps1"):
                    lines = (ROOT / name).read_text(encoding="utf8").splitlines()
                    start_i = next(i for i, l in enumerate(lines) if l.startswith("$envCandidates = @()"))
                    end_i = next(
                        i for i, l in enumerate(lines[start_i:], start_i)
                        if l.startswith(("if ($loadedAnyEnv)", "$portableNode ="))
                    )
                    loader = "\n".join(lines[start_i:end_i])
                    script = (
                        f"$RootDir = '{tmp}'\n"
                        "[Environment]::SetEnvironmentVariable('CALLER_OVERRIDE', 'from_caller', 'Process')\n"
                        f"{loader}\n"
                        "Write-Output \"VALID=$env:VALID_FROM_ENV;OVERRIDE=$env:CALLER_OVERRIDE;BAD=$([Environment]::GetEnvironmentVariable('BAD-KEY','Process'))\"\n"
                    )
                    res = subprocess.run([ps, "-NoProfile", "-Command", script], capture_output=True, text=True, check=True)
                    self.assertEqual(res.stdout.strip(), "VALID=loaded;OVERRIDE=from_caller;BAD=")

    def test_start_dashboard_model_from_env_and_neon_fallback(self):
        import shutil
        import subprocess
        ps = shutil.which("powershell")
        if ps:
            lines = (ROOT / "start_dashboard.ps1").read_text(encoding="utf8").splitlines()
            start_i = next(i for i, l in enumerate(lines) if l.startswith("$envCandidates = @()"))
            end_i = next(i for i, l in enumerate(lines[start_i:], start_i) if l.startswith("$env:SOC_AUTONOMOUS_RESOLUTION"))
            loader = "\n".join(lines[start_i:end_i])
            with tempfile.TemporaryDirectory() as tmp:
                (Path(tmp) / ".env").write_text("SOC_AI_MODEL=google/gemini-4-carbon\n", encoding="utf8")
                res = subprocess.run(
                    [ps, "-NoProfile", "-Command", f"$RootDir = '{tmp}'; $env:SOC_AI_MODEL = 'google/gemini-3.5-flash'\n{loader}\nWrite-Output $env:SOC_AI_MODEL"],
                    capture_output=True, text=True, check=True,
                )
                self.assertEqual(res.stdout.strip(), "google/gemini-4-carbon")
                (Path(tmp) / ".env").write_text("# SOC_AI_MODEL=\n", encoding="utf8")
                res = subprocess.run(
                    [ps, "-NoProfile", "-Command", f"$RootDir = '{tmp}'; Remove-Item Env:SOC_AI_MODEL -ErrorAction SilentlyContinue\n{loader}\nWrite-Output $env:SOC_AI_MODEL"],
                    capture_output=True, text=True, check=True,
                )
                self.assertEqual(res.stdout.strip(), "neon")
                for empty_env in ("# SOC_AI_MODEL=\n", "SOC_AI_MODEL=\n", 'SOC_AI_MODEL=""\n'):
                    (Path(tmp) / ".env").write_text(empty_env, encoding="utf8")
                    res = subprocess.run(
                        [ps, "-NoProfile", "-Command", f"$RootDir = '{tmp}'; $env:SOC_AI_MODEL = 'google/gemini-3.5-flash'\n{loader}\nWrite-Output $env:SOC_AI_MODEL"],
                        capture_output=True, text=True, check=True,
                    )
                    self.assertEqual(res.stdout.strip(), "neon")

        bash = shutil.which("bash") or (r"C:\Program Files\Git\bin\bash.exe" if Path(r"C:\Program Files\Git\bin\bash.exe").is_file() else None)
        if bash:
            sh_lines = (ROOT / "start_dashboard.sh").read_text(encoding="utf8").splitlines()
            sh_start = next(i for i, l in enumerate(sh_lines) if l.startswith("ENV_CANDIDATES=()"))
            sh_end = next(i for i, l in enumerate(sh_lines[sh_start:], sh_start) if l.startswith("export SOC_AUTONOMOUS_RESOLUTION"))
            sh_loader = "\n".join(sh_lines[sh_start:sh_end])
            with tempfile.TemporaryDirectory() as tmp:
                (Path(tmp) / ".env").write_text("SOC_AI_MODEL=google/gemini-4-carbon\n", encoding="utf8")
                res = subprocess.run(
                    [bash, "-c", f'ROOT_DIR="{Path(tmp).as_posix()}"; export SOC_AI_MODEL="google/gemini-3.5-flash"\n{sh_loader}\nprintf "%s" "$SOC_AI_MODEL"'],
                    capture_output=True, text=True, check=True,
                )
                self.assertEqual(res.stdout.strip(), "google/gemini-4-carbon")
                (Path(tmp) / ".env").write_text("# SOC_AI_MODEL=\n", encoding="utf8")
                res = subprocess.run(
                    [bash, "-c", f'ROOT_DIR="{Path(tmp).as_posix()}"; unset SOC_AI_MODEL\n{sh_loader}\nprintf "%s" "$SOC_AI_MODEL"'],
                    capture_output=True, text=True, check=True,
                )
                self.assertEqual(res.stdout.strip(), "neon")
                for empty_env in ("# SOC_AI_MODEL=\n", "SOC_AI_MODEL=\n", 'SOC_AI_MODEL=""\n'):
                    (Path(tmp) / ".env").write_text(empty_env, encoding="utf8")
                    res = subprocess.run(
                        [bash, "-c", f'ROOT_DIR="{Path(tmp).as_posix()}"; export SOC_AI_MODEL="google/gemini-3.5-flash"\n{sh_loader}\nprintf "%s" "$SOC_AI_MODEL"'],
                        capture_output=True, text=True, check=True,
                    )
                    self.assertEqual(res.stdout.strip(), "neon")

    def test_start_dashboard_ps1_frees_occupied_ports(self):
        import shutil
        import socket
        import subprocess
        import sys

        text = (ROOT / "start_dashboard.ps1").read_text(encoding="utf8")
        self.assertIn("Stop-Process -Id $ownerPid -Force", text)

        ps = shutil.which("powershell")
        if not ps:
            return

        subprocess.run(
            [ps, "-NoProfile", "-Command", f"[void][System.Management.Automation.Language.Parser]::ParseFile('{(ROOT / 'start_dashboard.ps1')}', [ref]$null, [ref]$null)"],
            check=True,
        )

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]

        proc = subprocess.Popen(
            [sys.executable, "-c", f"import socket, time; s=socket.socket(); s.bind(('127.0.0.1', {port})); s.listen(1); time.sleep(30)"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            for _ in range(30):
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                    if probe.connect_ex(("127.0.0.1", port)) == 0:
                        break
                import time
                time.sleep(0.1)

            lines = text.splitlines()
            start_idx = next(i for i, line in enumerate(lines) if line.startswith("$ports = @("))
            end_idx = next(i for i, line in enumerate(lines[start_idx:], start_idx) if line == "}") + 1
            port_block = "\n".join(lines[start_idx:end_idx]).replace("@(8000, 8081, 4174, 4190)", f"@({port})")

            res = subprocess.run([ps, "-NoProfile", "-Command", port_block], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIsNotNone(proc.poll(), "Expected dummy listener process to be terminated")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
