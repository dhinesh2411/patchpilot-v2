import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "clear_cache.sh"


def find_bash() -> str | None:
    for candidate in (
        shutil.which("bash"),
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files\Git\usr\bin\bash.exe",
    ):
        if candidate and Path(candidate).is_file():
            return candidate
    return None


def make_file(path: Path, content: str = "x") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


class ClearCacheScriptTests(unittest.TestCase):
    def setUp(self):
        self.bash = find_bash()
        if not self.bash:
            self.skipTest("bash executable not available")

    def _run_script(self, script_path: Path, *args: str, cwd: Path | None = None):
        return subprocess.run(
            [self.bash, str(script_path), *args],
            cwd=str(cwd or script_path.parent),
            capture_output=True,
            text=True,
            check=False,
        )

    def test_script_has_valid_shebang_and_syntax(self):
        raw = SCRIPT.read_bytes().replace(b"\r\n", b"\n")
        self.assertTrue(raw.startswith(b"#!/usr/bin/env bash\n"))

        proc = subprocess.run(
            [self.bash, "-n", str(SCRIPT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_help_and_unknown_option(self):
        help_res = self._run_script(SCRIPT, "--help")
        self.assertEqual(help_res.returncode, 0, help_res.stderr)
        self.assertIn("Usage:", help_res.stdout)

        bad_res = self._run_script(SCRIPT, "--unknown-flag")
        self.assertNotEqual(bad_res.returncode, 0)
        self.assertIn("unknown option", bad_res.stderr)

    def test_dry_run_and_clean_preserves_deps_env_and_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "repo"
            ws.mkdir()
            script_copy = ws / "clear_cache.sh"
            script_copy.write_bytes(SCRIPT.read_bytes())

            targets = [
                make_file(ws / "data" / "local" / "investigations.db"),
                make_file(ws / "data" / "local" / "investigations.db-wal"),
                make_file(ws / "data" / "local" / "investigations.db-journal"),
                make_file(ws / "data" / "local" / "logs" / "backend.out.log"),
                make_file(ws / "secrets" / "local" / "login.json"),
                make_file(ws / "backend" / "app" / "__pycache__" / "main.cpython-311.pyc"),
                make_file(ws / ".pytest_cache" / "README.md"),
                make_file(ws / "backend" / ".pytest_cache" / "v" / "cache" / "nodeids"),
                make_file(ws / ".ruff_cache" / "0.1.0" / "lock"),
                make_file(ws / "frontend" / "dist" / "index.html"),
                make_file(ws / "frontend" / ".vite" / "deps" / "pkg.js"),
                make_file(ws / "frontend" / ".vitest" / "results.json"),
                make_file(ws / ".cache" / "tmp.bin"),
                make_file(ws / "frontend" / "tsconfig.tsbuildinfo"),
                make_file(ws / "frontend" / ".eslintcache"),
                make_file(ws / "coverage" / "lcov.info"),
                make_file(ws / "htmlcov" / "index.html"),
                make_file(ws / ".coverage", "cov"),
                make_file(ws / "backend" / "app.egg-info" / "PKG-INFO"),
                make_file(ws / "artifacts" / "report.json"),
                make_file(ws / "playwright-report" / "index.html"),
                make_file(ws / "test-results" / "res.xml"),
                make_file(ws / "backend" / "stray.sqlite3"),
                make_file(ws / "backend" / "stray.sqlite3-journal"),
                make_file(ws / "backend" / "stray.pyc"),
                make_file(ws / "dir with spaces" / "__pycache__" / "x.pyc"),
            ]

            preserved = [
                make_file(ws / ".venv" / "pyvenv.cfg", "home = /usr/bin"),
                make_file(ws / ".venv" / "lib" / "pkg" / "__pycache__" / "keep.pyc"),
                make_file(ws / "frontend" / "node_modules" / "vite" / "dist" / "index.js"),
                make_file(ws / "workers" / "node_modules" / ".vite" / "dep.js"),
                make_file(ws / ".git" / "HEAD", "ref: refs/heads/main"),
                make_file(ws / ".worktrees" / "other" / "data" / "keep.db"),
                make_file(ws / ".env", "SOC_AI_MODEL=test"),
                make_file(ws / ".env.local", "SECRET=keep"),
                make_file(ws / ".env.example", "SOC_AI_MODEL="),
                make_file(ws / "backend" / "app" / "main.py", "print('ok')"),
                make_file(ws / "frontend" / "src" / "App.tsx", "export default function App() {}"),
                make_file(ws / "README.md", "# Project"),
            ]

            dry_res = self._run_script(script_copy, "--dry-run", cwd=Path(tmp))
            self.assertEqual(dry_res.returncode, 0, dry_res.stderr)
            self.assertIn("Dry run complete", dry_res.stdout)
            for p in targets + preserved:
                self.assertTrue(p.exists(), f"dry-run deleted {p}")

            run_res = self._run_script(script_copy, cwd=Path(tmp))
            self.assertEqual(run_res.returncode, 0, run_res.stderr)
            self.assertIn("Fresh start clean complete", run_res.stdout)

            for p in targets:
                self.assertFalse(p.exists(), f"expected removal of {p}")
            self.assertFalse((ws / "data").exists())
            self.assertFalse((ws / "secrets").exists())

            for p in preserved:
                self.assertTrue(p.exists(), f"expected preservation of {p}")

            second_res = self._run_script(script_copy)
            self.assertEqual(second_res.returncode, 0, second_res.stderr)
            self.assertIn("0 item(s) removed", second_res.stdout)

    def test_root_dir_with_glob_metacharacters_prunes_data_and_secrets_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "repo [1]"
            ws.mkdir()
            script_copy = ws / "clear_cache.sh"
            script_copy.write_bytes(SCRIPT.read_bytes())

            db = make_file(ws / "data" / "local" / "investigations.db")
            login = make_file(ws / "secrets" / "local" / "login.json")
            keep = make_file(ws / ".venv" / "pyvenv.cfg")

            dry_res = self._run_script(script_copy, "--dry-run")
            self.assertEqual(dry_res.returncode, 0, dry_res.stderr)
            self.assertIn("2 item(s) would be removed", dry_res.stdout)
            self.assertNotIn("investigations.db", dry_res.stdout)

            run_res = self._run_script(script_copy)
            self.assertEqual(run_res.returncode, 0, run_res.stderr)
            self.assertFalse(db.exists())
            self.assertFalse(login.exists())
            self.assertTrue(keep.exists())


PS1_SCRIPT = ROOT / "clear_cache.ps1"


class ClearCachePs1Tests(unittest.TestCase):
    def setUp(self):
        self.ps = shutil.which("powershell")
        if not self.ps:
            self.skipTest("powershell executable not available")

    def _run_ps1(self, script_path: Path, *args: str, cwd: Path | None = None):
        return subprocess.run(
            [self.ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script_path), *args],
            cwd=str(cwd or script_path.parent),
            capture_output=True,
            text=True,
            check=False,
        )

    def test_ps1_has_valid_ast(self):
        subprocess.run(
            [
                self.ps,
                "-NoProfile",
                "-Command",
                f"$err = $null; [void][System.Management.Automation.Language.Parser]::ParseFile('{PS1_SCRIPT}', [ref]$null, [ref]$err); if ($err.Count -gt 0) {{ throw $err[0].Message }}",
            ],
            check=True,
        )

    def test_ps1_help_and_unknown_option(self):
        for flag in ("-Help", "--help"):
            res = self._run_ps1(PS1_SCRIPT, flag)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("Usage:", res.stdout)

        bad_res = self._run_ps1(PS1_SCRIPT, "--unknown-flag")
        self.assertNotEqual(bad_res.returncode, 0)
        self.assertIn("unknown option", bad_res.stderr)

    def test_ps1_dry_run_and_clean_preserves_deps_env_and_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "repo"
            ws.mkdir()
            script_copy = ws / "clear_cache.ps1"
            script_copy.write_bytes(PS1_SCRIPT.read_bytes())

            targets = [
                make_file(ws / "data" / "local" / "investigations.db"),
                make_file(ws / "data" / "local" / "investigations.db-wal"),
                make_file(ws / "data" / "local" / "investigations.db-journal"),
                make_file(ws / "secrets" / "local" / "login.json"),
                make_file(ws / "backend" / "app" / "__pycache__" / "main.cpython-311.pyc"),
                make_file(ws / ".pytest_cache" / "README.md"),
                make_file(ws / "frontend" / "dist" / "index.html"),
                make_file(ws / "frontend" / ".vitest" / "results.json"),
                make_file(ws / ".cache" / "tmp.bin"),
                make_file(ws / "htmlcov" / "index.html"),
                make_file(ws / ".coverage", "cov"),
                make_file(ws / "backend" / "app.egg-info" / "PKG-INFO"),
                make_file(ws / "backend" / "stray.sqlite3-journal"),
                make_file(ws / "dir with spaces" / "__pycache__" / "x.pyc"),
            ]
            preserved = [
                make_file(ws / ".venv" / "pyvenv.cfg", "home = /usr/bin"),
                make_file(ws / ".venv" / "lib" / "pkg" / "__pycache__" / "keep.pyc"),
                make_file(ws / "frontend" / "node_modules" / "vite" / "dist" / "index.js"),
                make_file(ws / ".git" / "HEAD", "ref: refs/heads/main"),
                make_file(ws / ".worktrees" / "other" / "data" / "keep.db"),
                make_file(ws / ".env", "SOC_AI_MODEL=test"),
                make_file(ws / "backend" / "app" / "main.py", "print('ok')"),
            ]

            dry_res = self._run_ps1(script_copy, "-DryRun", cwd=Path(tmp))
            self.assertEqual(dry_res.returncode, 0, dry_res.stderr)
            self.assertIn("Dry run complete", dry_res.stdout)
            for p in targets + preserved:
                self.assertTrue(p.exists(), f"dry-run deleted {p}")

            run_res = self._run_ps1(script_copy, cwd=Path(tmp))
            self.assertEqual(run_res.returncode, 0, run_res.stderr)
            self.assertIn("Fresh start clean complete", run_res.stdout)
            for p in targets:
                self.assertFalse(p.exists(), f"expected removal of {p}")
            self.assertFalse((ws / "data").exists())
            self.assertFalse((ws / "secrets").exists())
            for p in preserved:
                self.assertTrue(p.exists(), f"expected preservation of {p}")

            second_res = self._run_ps1(script_copy)
            self.assertEqual(second_res.returncode, 0, second_res.stderr)
            self.assertIn("0 item(s) removed", second_res.stdout)

    def test_ps1_root_dir_with_glob_metacharacters(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "repo [1]"
            ws.mkdir()
            script_copy = ws / "clear_cache.ps1"
            script_copy.write_bytes(PS1_SCRIPT.read_bytes())

            db = make_file(ws / "data" / "local" / "investigations.db")
            login = make_file(ws / "secrets" / "local" / "login.json")
            keep = make_file(ws / ".venv" / "pyvenv.cfg")

            dry_res = self._run_ps1(script_copy, "--dry-run")
            self.assertEqual(dry_res.returncode, 0, dry_res.stderr)
            self.assertIn("2 item(s) would be removed", dry_res.stdout)
            self.assertNotIn("investigations.db", dry_res.stdout)

            run_res = self._run_ps1(script_copy)
            self.assertEqual(run_res.returncode, 0, run_res.stderr)
            self.assertFalse(db.exists())
            self.assertFalse(login.exists())
            self.assertTrue(keep.exists())
