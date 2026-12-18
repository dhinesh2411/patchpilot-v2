"""Connectivity / configuration doctor for any environment (lab or production-like).

Checks real target access (SSH / WinRM / Docker / Kubernetes / HTTP services), CI tokens/repos,
LLM configuration and scanner availability; optional ``fix`` adds missing SSH host keys to the
configured known_hosts file. Environment-agnostic: nothing here assumes a lab.
"""
from __future__ import annotations

import shutil
import time
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

import httpx

from .config import AppConfig, ConfigError, TargetConfig
from .models import ToolResult
from .tools.ssh import SSHTransport, known_hosts_entry_present, scan_host_key
from .tools.winrm import WinRMTransport
from .tools.ci import GitHubClient, GitLabClient
from .tools.platforms import CrowdStrikeClient, QualysClient, Rapid7Client, TenableClient
from .tools.base import ToolFailure


def _add(checks: list[dict[str, Any]], name: str, ok: bool, detail: str, *, required: bool = True,
         target_id: str | None = None, hint: str | None = None, kind: str = "config") -> None:
    checks.append({"name": name, "targetId": target_id, "ok": bool(ok), "required": bool(required),
                   "detail": detail, "hint": hint, "kind": kind})


def _join(base: str, path: str) -> str:
    if not base:
        return path
    if not path:
        return base
    return base.rstrip("/") + "/" + path.lstrip("/")


def _probe_http(url: str, expect: list[int] | None, timeout: float = 10.0) -> tuple[bool, str]:
    try:
        with httpx.Client(timeout=timeout, follow_redirects=True) as client:
            r = client.get(url)
        ok = (r.status_code in expect) if expect else (200 <= r.status_code < 400)
        return ok, f"HTTP {r.status_code} in {int(r.elapsed.total_seconds() * 1000)}ms ({url})"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {str(exc)[:220]} ({url})"


def _check_ssh_target(config: AppConfig, target: TargetConfig, checks: list[dict[str, Any]], *, fix: bool,
                      check_network: bool) -> None:
    tid = target.id
    try:
        auth = config.ssh_auth(target)
    except ConfigError as exc:
        hint = f"generate a key: python run.py init-keys -c <config> --target {tid}"
        _add(checks, "target.auth", False, str(exc), target_id=tid, hint=hint)
        return
    _add(checks, "target.auth", True, f"SSH credentials resolved for {auth['username']}@{auth['host']}:{auth['port']}",
         target_id=tid, kind="access")
    ssh = target.ssh
    assert ssh is not None
    kh_path = config.resolve_path(ssh.knownHostsFile) if ssh.knownHostsFile else None
    if not ssh.insecureIgnoreHostKey:
        if kh_path is not None:
            present = known_hosts_entry_present(kh_path, auth["host"], int(auth["port"]))
            if not present and fix:
                try:
                    line = scan_host_key(target)
                    kh_path.parent.mkdir(parents=True, exist_ok=True)
                    existing = kh_path.read_text(encoding="utf-8").splitlines(keepends=True) if kh_path.is_file() else []
                    # avoid duplicate host entries from older keys
                    hostpart = line.split()[0]
                    existing = [ln for ln in existing if not ln.strip() or ln.strip().startswith("#") or ln.split()[0] != hostpart]
                    existing.append(line)
                    kh_path.write_text("".join(existing), encoding="utf-8")
                    present = True
                    _add(checks, "target.knownHosts", True, f"fetched host key and wrote {kh_path}", target_id=tid, kind="access")
                except ToolFailure as exc:
                    _add(checks, "target.knownHosts", False, str(exc), target_id=tid, kind="access",
                         hint="ensure the host is reachable on the SSH port, or set insecureIgnoreHostKey for non-critical hosts")
                    return
            else:
                _add(checks, "target.knownHosts", present,
                     f"host key entry {'found' if present else 'missing'} in {kh_path}", target_id=tid, kind="access",
                     hint=None if present else f"re-run doctor with --fix (or: ssh-keyscan -H {auth['host']} >> {kh_path})")
                if not present:
                    return
        else:
            _add(checks, "target.knownHosts", True, "using system known_hosts (no knownHostsFile configured)", target_id=tid,
                 kind="access", required=False)
    if not check_network:
        _add(checks, "target.connectivity", True, "skipped (network checks disabled)", target_id=tid, kind="access", required=False)
        return
    transport = SSHTransport(config)
    try:
        res = transport.exec(target, "hostname; echo '---'; (cat /etc/os-release 2>/dev/null | head -n 2) || true", timeout=min(float(auth["timeout"]), 15.0))
        ok = int(res.get("exitCode", 1)) == 0
        out = (res.get("stdout") or "").strip().replace("\r", "")
        detail = "SSH ok: " + " | ".join(x for x in out.splitlines() if x.strip())[:240]
        _add(checks, "target.connectivity", ok, detail, target_id=tid, kind="access",
             hint=None if ok else "verify sshd, firewall, key authorization on the target")
        if not ok:
            return
        # remote tool inventory
        tools_res = transport.exec(target, "for c in apt-get dnf yum apk zypper trivy grype osv-scanner nuclei docker podman kubectl; do command -v $c 2>/dev/null || true; done", timeout=20)
        tools = {}
        for ln in (tools_res.get("stdout") or "").splitlines():
            ln = ln.strip()
            if ln:
                tools[ln.replace("\\", "/").rsplit("/", 1)[-1]] = ln
        _add(checks, "target.tools", bool(tools), "available: " + (", ".join(sorted(tools)) or "none"),
             target_id=tid, kind="tools", required=False,
             hint="install package manager / scanners / docker / kubectl as needed (see LAB_SETUP.md)")
        if target.kind == "docker-host":
            r = transport.exec(target, "docker ps --format '{{.Names}}' 2>&1 | head -n 20", timeout=30)
            ok = int(r.get("exitCode", 1)) == 0
            names = [x for x in (r.get("stdout") or "").splitlines() if x.strip()]
            _add(checks, "target.docker", ok, f"docker daemon reachable; containers: {', '.join(names[:10]) or '(none)'}",
                 target_id=tid, kind="access", hint=None if ok else "ensure docker is installed/running and the SSH user can use it (docker group)")
        if target.kind == "kubernetes":
            kc = target.kubernetes.kubeconfigFile if target.kubernetes else None
            prefix = f"KUBECONFIG={kc} " if kc else ""
            r = transport.exec(target, f"{prefix}kubectl get nodes --request-timeout=15s -o name 2>&1 | head -n 20", timeout=30)
            ok = int(r.get("exitCode", 1)) == 0
            out = (r.get("stdout") or "").strip().splitlines()
            _add(checks, "target.kubernetes", ok, f"kubectl nodes: {', '.join(out[:10]) or (r.get('stderr') or '')[:180]}",
                 target_id=tid, kind="access",
                 hint=None if ok else "ensure kubectl is installed and kubeconfigFile is readable by the SSH user (e.g. /home/patchpilot/.kube/config)")
    except Exception as exc:
        _add(checks, "target.connectivity", False, f"{type(exc).__name__}: {str(exc)[:300]}", target_id=tid, kind="access",
             hint="verify host/port/credentials/known_hosts; test with ssh -i <key> -o UserKnownHostsFile=<known_hosts> <user>@<host> hostname")


def _check_windows_target(config: AppConfig, target: TargetConfig, checks: list[dict[str, Any]], *, check_network: bool) -> None:
    tid = target.id
    try:
        auth = config.winrm_auth(target)
    except ConfigError as exc:
        _add(checks, "target.auth", False, str(exc), target_id=tid, kind="access",
             hint="set winrm.passwordFile / passwordEnv / password")
        return
    _add(checks, "target.auth", True, f"WinRM credentials resolved for {auth['username']}@{auth['endpoint']}", target_id=tid, kind="access")
    if not check_network:
        _add(checks, "target.connectivity", True, "skipped (network checks disabled)", target_id=tid, kind="access", required=False)
        return
    try:
        transport = WinRMTransport(config)
        res = transport.run_ps_retry(target, "$h = hostname; $o = (Get-CimInstance Win32_OperatingSystem).Caption; Write-Output \"$h | $o\"", retries=0)
        ok = int(res.get("exitCode", 1)) == 0 and bool((res.get("stdout") or "").strip())
        detail = "WinRM ok: " + (res.get("stdout") or "").strip().replace("\r", "").replace("\n", " ")[:220]
        _add(checks, "target.connectivity", ok, detail, target_id=tid, kind="access",
             hint=None if ok else "verify WinRM HTTPS listener on 5986, firewall, trusted cert/insecureTls for lab, and admin rights")
    except Exception as exc:
        _add(checks, "target.connectivity", False, f"{type(exc).__name__}: {str(exc)[:300]}", target_id=tid, kind="access",
             hint="Test-WSMan -ComputerName <host> -UseSSL -Port 5986 -Authentication Negotiate; allow 5986 inbound")


def _check_services(config: AppConfig, checks: list[dict[str, Any]], *, check_network: bool,
                    target_id: str | None = None) -> None:
    for t in config.targets:
        if target_id and t.id != target_id:
            continue
        for svc in t.services:
            if not svc.url:
                continue
            url = _join(svc.url, svc.healthPath or "/")
            if not check_network:
                _add(checks, f"service.{svc.name}", True, f"skipped probe for {url} (network checks disabled)",
                     target_id=t.id, kind="service", required=False)
                continue
            ok, detail = _probe_http(url, svc.expectStatus)
            _add(checks, f"service.{svc.name}", ok, detail, target_id=t.id, kind="service", required=False,
                 hint=None if ok else "verify the service is running and URL/healthPath are correct")


def _check_ci(config: AppConfig, checks: list[dict[str, Any]], *, check_network: bool) -> None:
    for pname, prov, cls, default_url in (
        ("github", config.ci.github, GitHubClient, "https://api.github.com"),
        ("gitlab", config.ci.gitlab, GitLabClient, "https://gitlab.com/api/v4"),
    ):
        if not prov.enabled:
            continue
        for repo in prov.repositories:
            ok_tok, err = config.ci_token_status(pname, repo.id)
            if not ok_tok:
                _add(checks, f"ci.{repo.id}.token", False, err or f"{pname} token not configured", kind="ci",
                     hint=("set token/tokenFile/tokenEnv scopes: Contents R/W, Pull requests R/W, Workflows R/W, Actions R/W"
                           if pname == "github" else "set token/tokenFile/tokenEnv scopes: api, read_repository, write_repository"))
                continue
            _add(checks, f"ci.{repo.id}.token", True, f"{pname} token resolved for repo '{repo.id}' ({pname}.{repo.id})", kind="ci", required=True)
            if not check_network:
                _add(checks, f"ci.{repo.id}.repo", True, "skipped repository check (network checks disabled)",
                     kind="ci", required=False)
                continue
            try:
                token = config.ci_token(pname, repo.id) or ""
                client = cls(repo, prov, token, prov.apiUrl or default_url)
                sha = client.get_branch_sha(repo.defaultBranch)
                _add(checks, f"ci.{repo.id}.repo", True, f"{pname} repo '{repo.id}' reachable; {repo.defaultBranch}@{sha[:12]}",
                     kind="ci")
            except Exception as exc:
                _add(checks, f"ci.{repo.id}.repo", False, f"{type(exc).__name__}: {str(exc)[:280]}", kind="ci",
                     hint="verify owner/name (GitHub) or projectPath/projectId (GitLab), defaultBranch, apiUrl and token scopes")


def _check_platforms(config: AppConfig, checks: list[dict[str, Any]], *, check_network: bool) -> None:
    plats = config.platforms
    specs = [
        ("crowdstrike", plats.crowdstrike, lambda: bool(plats.crowdstrike.clientId and config.platform_secret("crowdstrike", plats.crowdstrike.clientSecret, file=plats.crowdstrike.clientSecretFile, env=plats.crowdstrike.clientSecretEnv))),
        ("tenable", plats.tenable, lambda: bool(config.platform_secret("tenable", plats.tenable.accessKey, file=plats.tenable.accessKeyFile, env=plats.tenable.accessKeyEnv)
                                                and config.platform_secret("tenable", plats.tenable.secretKey, file=plats.tenable.secretKeyFile, env=plats.tenable.secretKeyEnv))),
        ("rapid7", plats.rapid7, lambda: bool(plats.rapid7.username and config.platform_secret("rapid7", plats.rapid7.password, file=plats.rapid7.passwordFile, env=plats.rapid7.passwordEnv))),
        ("qualys", plats.qualys, lambda: bool(plats.qualys.username and config.platform_secret("qualys", plats.qualys.password, file=plats.qualys.passwordFile, env=plats.qualys.passwordEnv))),
    ]
    for name, section, ready_fn in specs:
        if not section.enabled:
            continue
        try:
            ready = bool(ready_fn())
            err = None
        except Exception as exc:
            ready, err = False, f"{type(exc).__name__}: {str(exc)[:200]}"
        _add(checks, f"platform.{name}.config", ready,
             err or (f"{name} credentials configured" if ready else f"{name} is enabled but credentials are incomplete"),
             kind="platform", required=True,
             hint=None if ready else "configure credentials in Settings (write-only secret fields)")
        if not ready or not check_network:
            continue
        try:
            if name == "crowdstrike":
                secret = config.platform_secret("crowdstrike", section.clientSecret, file=section.clientSecretFile, env=section.clientSecretEnv) or ""
                CrowdStrikeClient(section.baseUrl, section.clientId or "", secret).fetch()
            elif name == "tenable":
                client = TenableClient(section.baseUrl,
                                       config.platform_secret("tenable", section.accessKey, file=section.accessKeyFile, env=section.accessKeyEnv) or "",
                                       config.platform_secret("tenable", section.secretKey, file=section.secretKeyFile, env=section.secretKeyEnv) or "")
                r = client._request("GET", "/users/me")
                if r.status_code >= 400:
                    raise ToolFailure(f"Tenable /users/me HTTP {r.status_code}")
            elif name == "rapid7":
                client = Rapid7Client(section.baseUrl, section.username or "",
                                      config.platform_secret("rapid7", section.password, file=section.passwordFile, env=section.passwordEnv) or "")
                r = client.http.get("/api/3/assets", params={"size": 1}, auth=client.auth)
                if r.status_code >= 400:
                    raise ToolFailure(f"Rapid7 assets HTTP {r.status_code}")
            else:  # qualys
                client = QualysClient(section.baseUrl, section.username or "",
                                      config.platform_secret("qualys", section.password, file=section.passwordFile, env=section.passwordEnv) or "")
                r = client.http.get("/api/2/vm/detection/", params={"action": "list", "page": 1}, auth=client.auth)
                if r.status_code >= 400:
                    raise ToolFailure(f"Qualys VMDR HTTP {r.status_code}")
            _add(checks, f"platform.{name}.connectivity", True, f"{name} API reachable", kind="platform", required=False)
        except Exception as exc:
            _add(checks, f"platform.{name}.connectivity", False, f"{type(exc).__name__}: {str(exc)[:240]}", kind="platform", required=False,
                 hint="verify base URL, credentials and network access to the platform API")


def _check_scanners(config: AppConfig, checks: list[dict[str, Any]]) -> None:
    sc = config.scanner
    paths = {"trivy": sc.trivyPath, "grype": sc.grypePath, "osv": sc.osvPath, "nuclei": sc.nucleiPath}
    for engine in sc.enabled:
        if engine == "generic":
            _add(checks, f"scanner.{engine}", True, "generic import enabled (run.py import-scan)", kind="scanner", required=False)
            continue
        binary = paths.get(engine, engine)
        found = shutil.which(binary) or (binary if Path(binary).is_file() else None)
        _add(checks, f"scanner.{engine}", bool(found), f"local binary: {found or binary + ' (not found locally)'}", kind="scanner", required=False,
             hint=None if found else "install the scanner locally (Lab Guide has commands) or set target.scannerPaths so agents run it on the target over SSH")


def _format_hint(result: dict[str, Any]) -> None:
    pass


def run_doctor(config: AppConfig, *, fix: bool = False, check_network: bool = True, llm_ping: bool = False) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    # mode info
    _add(checks, "config.mode", True, f"mode={config.mode} dryRun={config.dryRun} targets={len(config.targets)} "
         f"ciRepos={len(config.ci.github.repositories) + len(config.ci.gitlab.repositories)}",
         kind="info", required=False)
    # LLM
    ok_key, err = config.llm_api_key_status()
    if not ok_key:
        _add(checks, "llm.config", False, err or "LLM API key not configured", kind="llm", required=True,
             hint=f"set llm.apiKey / llm.apiKeyFile or env {config.llm.apiKeyEnv}")
    else:
        _add(checks, "llm.config", True, f"LLM key configured — {config.llm.model} @ {config.llm.baseUrl}", kind="llm")
        if llm_ping:
            try:
                from .llm import LLMClient
                started = time.perf_counter()
                resp = LLMClient.from_config(config).chat([{"role": "user", "content": "Reply with the single word OK."}])
                ok = bool(resp.text.strip() or resp.toolCalls)
                _add(checks, "llm.ping", ok, f"LLM responded in {int((time.perf_counter() - started) * 1000)}ms: {(resp.text or '').strip()[:80]}",
                     kind="llm", hint=None if ok else "provider returned empty response")
            except Exception as exc:
                _add(checks, "llm.ping", False, f"{type(exc).__name__}: {str(exc)[:300]}", kind="llm",
                     hint="verify baseUrl/model/apiKey and network access to the LLM endpoint")
    # Targets
    if not config.targets:
        _add(checks, "targets.configured", False, "no targets configured in config.yaml", kind="config", required=True,
             hint="add linux/windows/docker-host/kubernetes targets (see LAB_SETUP.md and config.example.yaml)")
    for t in config.targets:
        if t.kind == "windows":
            _check_windows_target(config, t, checks, check_network=check_network)
        else:
            _check_ssh_target(config, t, checks, fix=fix, check_network=check_network)
    _check_services(config, checks, check_network=check_network)
    _check_ci(config, checks, check_network=check_network)
    _check_platforms(config, checks, check_network=check_network)
    _check_scanners(config, checks)
    exec_modes = config.scanner.execution or {}
    if exec_modes:
        _add(checks, "scanner.execution", True,
             "execution locations: " + ", ".join(f"{k}={v}" for k, v in sorted(exec_modes.items())),
             kind="scanner", required=False)
    required_failed = [c for c in checks if c["required"] and not c["ok"]]
    warnings = [c for c in checks if not c["required"] and not c["ok"]]
    return {"ok": not required_failed, "checks": checks, "summary": {
        "total": len(checks), "passed": sum(1 for c in checks if c["ok"]),
        "failed": sum(1 for c in checks if not c["ok"]), "requiredFailed": len(required_failed),
        "warnings": len(warnings), "fixed": fix, "networkChecked": check_network,
    }}


def test_target(config: AppConfig, target_id: str, *, fix: bool = False, check_network: bool = True) -> dict[str, Any]:
    """Run real connectivity checks for a single configured target (used by the Settings page)."""
    t = config.target(target_id)
    if t is None:
        return {"ok": False, "targetId": target_id, "error": f"unknown target '{target_id}'", "checks": []}
    checks: list[dict[str, Any]] = []
    if t.kind == "windows":
        _check_windows_target(config, t, checks, check_network=check_network)
    else:
        _check_ssh_target(config, t, checks, fix=fix, check_network=check_network)
    _check_services(config, checks, check_network=check_network, target_id=t.id)
    failed = [c for c in checks if c["required"] and not c["ok"]]
    return {"ok": not failed, "targetId": t.id, "checks": checks,
            "summary": {"total": len(checks), "passed": sum(1 for c in checks if c["ok"]),
                        "failed": sum(1 for c in checks if not c["ok"]), "requiredFailed": len(failed)}}


def format_doctor_text(result: dict[str, Any]) -> str:
    lines = []
    for c in result["checks"]:
        tag = "OK  " if c["ok"] else ("FAIL" if c["required"] else "WARN")
        prefix = f"[{tag}] {c['name']}" + (f" ({c['targetId']})" if c.get("targetId") else "")
        lines.append(f"{prefix}: {c['detail']}")
        if not c["ok"] and c.get("hint"):
            lines.append(f"       hint: {c['hint']}")
    s = result["summary"]
    lines.append("")
    lines.append(f"Summary: {'OK' if result['ok'] else 'ACTION NEEDED'} - {s['passed']}/{s['total']} checks passed, "
                 f"{s['requiredFailed']} required failed, {s['warnings']} warnings")
    return "\n".join(lines)
