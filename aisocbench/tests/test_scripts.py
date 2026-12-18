import os
import shutil
import sys
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SH_SCRIPTS = [
    ROOT / "clear_cache.sh",
    ROOT / "first_time.sh",
    ROOT / "start_dashboard.sh",
    ROOT / "infrastructure" / "promote.sh",
]
PS1_SCRIPTS = [
    ROOT / "clear_cache.ps1",
    ROOT / "first_time.ps1",
    ROOT / "start_dashboard.ps1",
]


def find_bash() -> str | None:
    for candidate in (
        shutil.which("bash"),
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files\Git\usr\bin\bash.exe",
    ):
        if candidate and Path(candidate).is_file():
            return candidate
    return None


class ShellScriptTests(unittest.TestCase):
    def setUp(self):
        self.bash = find_bash()
        if not self.bash:
            self.skipTest("bash executable not available")

    def test_sh_scripts_have_lf_and_valid_syntax(self):
        for script in SH_SCRIPTS:
            with self.subTest(script=script.name):
                raw = script.read_bytes().replace(b"\r\n", b"\n")
                self.assertTrue(raw.startswith(b"#!/usr/bin/env bash\n"))
                proc = subprocess.run(
                    [self.bash, "-n", str(script)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_start_dashboard_sh_has_settings_preflight(self):
        script = ROOT / "start_dashboard.sh"
        content = script.read_text(encoding="utf-8")
        preflight = "from analyst import Settings; Settings.load()"
        self.assertIn(preflight, content)
        self.assertLess(content.index(preflight), content.index('for port in "${PORTS[@]}"; do'))
        # the interpreter running the tests has the backend deps; a bare PATH python may not
        # blank provider keys so a real .env cannot satisfy the preflight and launch the stack
        env = {**os.environ, "PYTHON_BIN": sys.executable, "SOC_OLLAMA_URL": "http://remote.example",
               "SOC_AI_PROVIDER": "", "GOOGLE_APPLICATION_CREDENTIALS": ""}
        proc = subprocess.run(
            [self.bash, str(script)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Inference configuration is invalid", proc.stderr)


class PowerShellScriptTests(unittest.TestCase):
    def setUp(self):
        self.ps = shutil.which("powershell")
        if not self.ps:
            self.skipTest("powershell executable not available")

    def test_ps1_scripts_have_valid_ast(self):
        for script in PS1_SCRIPTS:
            with self.subTest(script=script.name):
                proc = subprocess.run(
                    [
                        self.ps,
                        "-NoProfile",
                        "-Command",
                        f"$err = $null; [void][System.Management.Automation.Language.Parser]::ParseFile('{script}', [ref]$null, [ref]$err); if ($err.Count -gt 0) {{ throw $err[0].Message }}",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_first_time_ps1_python_version_snippet_in_powershell(self):
        python_exe = shutil.which("python")
        if not python_exe:
            self.skipTest("python executable not available")
        content = (ROOT / "first_time.ps1").read_text(encoding="utf-8")
        line = next(
            l for l in content.splitlines() if l.strip().startswith("$pythonVersion = & $PythonBin -c ")
        )
        cmd = f"$PythonBin = '{python_exe}'; {line}; Write-Output $pythonVersion"
        proc = subprocess.run(
            [self.ps, "-NoProfile", "-Command", cmd],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        parts = proc.stdout.strip().split(".")
        self.assertEqual(len(parts), 2, proc.stdout)
        self.assertTrue(all(p.isdigit() for p in parts), proc.stdout)
