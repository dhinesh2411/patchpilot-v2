"""Real remediation transport: SSH (Linux package managers) and WinRM (Windows Update KBs).

Mode selection (``PATCHPILOT_TRANSPORT``):
  * ``auto`` (default) — real transport for assets that have an entry in ``PATCHPILOT_TARGETS_FILE``
    (looked up by hostname, asset id or IP); the simulated sandbox transport is used for everything
    else, so the built-in demo estate keeps working.
  * ``real`` — every asset is patched for real; assets without a target entry fail precheck.
  * ``simulated`` — force the demo sandbox for all assets (no real host is ever contacted).

Targets file (default ``<project>/secrets/targets.json``), keyed by hostname / asset id / IP::

    {
      "web-prod-02": {
        "protocol": "ssh", "host": "10.20.1.12", "port": 22, "username": "patchpilot",
        "privateKeyFile": "C:/patchpilot/secrets/web-prod-02_ed25519", "useSudo": true
      },
      "win-app-01": {
        "protocol": "winrm", "host": "10.20.3.41", "port": 5986, "useHttps": true,
        "username": "CORP\\\\patchpilot", "passwordFile": "C:/patchpilot/secrets/win-app-01.pw",
        "transport": "ntlm", "insecureTls": false
      }
    }

SSH notes
  * Non-interactive sudo by default (``sudo -n``) and only for privileged commands (package manager,
    systemctl restart). Grant the account NOPASSWD for the package manager + systemctl + ``id``
    (used by the read-only probe), and the SETENV tag for apt-get so ``DEBIAN_FRONTEND=noninteractive``
    is accepted, e.g.::

        patchpilot ALL=(root) NOPASSWD: SETENV: /usr/bin/apt-get
        patchpilot ALL=(root) NOPASSWD: /usr/bin/dpkg-query, /usr/bin/systemctl, /bin/systemctl, /usr/bin/dnf, /usr/bin/yum, /usr/bin/rpm, /usr/bin/apk, /usr/bin/id

    Alternatively configure ``sudoPasswordFile`` (uses ``sudo -S``). Read-only probes (hostname,
    dpkg-query/rpm -q version checks, df, systemctl is-active) run without sudo.
  * Host keys are verified strictly against ``knownHostsFile`` / ``PATCHPILOT_KNOWN_HOSTS`` /
    ``~/.ssh/known_hosts`` unless the target sets ``"insecureIgnoreHostKey": true``.
  * Patching = ``apt-get update`` + ``apt-get install --only-upgrade`` (or ``dnf upgrade`` /
    ``yum update`` / ``apk upgrade``), optional service restart, real verification of the installed
    version (dpkg/rpm version comparison) and service state, and rollback by reinstalling the
    recorded pre-patch version (``--allow-downgrades`` / ``dnf downgrade``). Reboots are never
    performed automatically; the job records ``reboot_required``.

WinRM notes
  * Uses the built-in Windows Update COM API (``Microsoft.Update.Session``) to find, download and
    install the target KB, ``Win32_QuickFixEngineering`` / ``Get-HotFix`` to verify, and
    ``wusa /uninstall`` for rollback. WinRM needs HTTPS or HTTP with NTLM/Kerberos as configured in
    ``transport`` (default ``ntlm``; certificate validation on unless ``insecureTls`` is true).
  * Application components (``lang-pkgs`` / npm / pip / jar) are never touched by the real
    transport: precheck fails with ``unsupported_component`` so they go through your deployment
    pipeline instead.

Only this transport executes commands on real hosts. Everything it does is logged to the audit
chain like the simulated path, and package/service/version/KB values are strictly validated before
being placed in a command line.
"""
from __future__ import annotations

import json
import os
import re
import shlex
from pathlib import Path
from typing import Any

from . import config

MODES = ("auto", "real", "simulated")
_PKG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}$")
_VER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+~:_-]{0,127}$")
_SVC_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._-]{0,127}$")
_KB_RE = re.compile(r"^(?:KB)?(\d{4,8})$", re.I)
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


class RemoteFailure(Exception):
    def __init__(self, failure_class: str, detail: str, retryable: bool = False):
        super().__init__(detail)
        self.failure_class = failure_class
        self.detail = detail
        self.retryable = retryable


# --------------------------------------------------------------------------- helpers
def _clean(text: Any, limit: int = 400) -> str:
    s = _ANSI_RE.sub("", str(text or ""))
    s = re.sub(r"\s+", " ", s).strip()
    return s[:limit]


def _tail(text: Any, limit: int = 1200) -> str:
    s = _ANSI_RE.sub("", str(text or "")).strip()
    return s[-limit:]


def targets_file() -> Path:
    raw = (os.getenv("PATCHPILOT_TARGETS_FILE") or "").strip()
    return Path(raw).expanduser() if raw else (config.ROOT / "secrets" / "targets.json")


def _load_targets() -> dict[str, dict[str, Any]]:
    path = targets_file()
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:
        return {}
    raw = data.get("targets") if isinstance(data, dict) and isinstance(data.get("targets"), dict) else data
    out: dict[str, dict[str, Any]] = {}
    if isinstance(raw, dict):
        for key, value in raw.items():
            if isinstance(value, dict):
                out[str(key).strip().lower()] = value
    return out


def target_for(asset: dict[str, Any]) -> dict[str, Any] | None:
    targets = _load_targets()
    for key in (asset.get("hostname"), asset.get("id"), asset.get("ip")):
        if key is not None and str(key).strip().lower() in targets:
            return targets[str(key).strip().lower()]
    return None


def has_target(asset: dict[str, Any]) -> bool:
    return target_for(asset) is not None


def transport_mode() -> str:
    mode = (os.getenv("PATCHPILOT_TRANSPORT") or "auto").strip().lower()
    return mode if mode in MODES else "auto"


def resolve_mode(asset: dict[str, Any]) -> str:
    mode = transport_mode()
    if mode == "simulated":
        return "simulated"
    if mode == "real":
        return "real"
    return "real" if has_target(asset) else "simulated"


def target_summary() -> dict[str, Any]:
    targets = _load_targets()
    entries: list[dict[str, Any]] = []
    for key, cfg in targets.items():
        protocol = str(cfg.get("protocol") or ("winrm" if str(cfg.get("osFamily") or "").lower() == "windows" else "ssh")).lower()
        missing: list[str] = []
        try:
            if protocol == "ssh":
                if not cfg.get("privateKeyFile") and not (cfg.get("password") or cfg.get("passwordFile")):
                    missing.append("privateKeyFile or password/passwordFile")
                for fk in ("privateKeyFile", "passwordFile", "privateKeyPassphraseFile", "sudoPasswordFile", "knownHostsFile"):
                    if cfg.get(fk) and not Path(os.path.expanduser(os.path.expandvars(str(cfg[fk])))).is_file():
                        missing.append(f"{fk} not found")
            else:
                if not (cfg.get("password") or cfg.get("passwordFile")):
                    missing.append("password or passwordFile")
                if cfg.get("passwordFile") and not Path(os.path.expanduser(os.path.expandvars(str(cfg["passwordFile"])))).is_file():
                    missing.append("passwordFile not found")
        except Exception:
            missing.append("invalid path")
        entries.append({"key": key, "protocol": protocol, "host": cfg.get("host"), "port": cfg.get("port") or (22 if protocol == "ssh" else (5986 if cfg.get("useHttps", True) else 5985)),
                        "username": cfg.get("username"), "osFamily": cfg.get("osFamily") or ("windows" if protocol == "winrm" else "linux"),
                        "secretsReady": not missing, "missing": missing})
    mode = transport_mode()
    if mode == "simulated":
        desc = "simulated SSH/WinRM (sandbox only — no real host contacted)"
    elif mode == "real":
        desc = "real execution (SSH/WinRM) for every asset"
    elif entries:
        desc = f"real SSH/WinRM for {len(entries)} configured target(s); simulated for all other (demo) assets"
    else:
        desc = "simulated (no real targets configured)"
    return {"mode": mode, "description": desc, "targetsFile": str(targets_file()), "targetsFileExists": targets_file().is_file(),
            "knownHosts": os.getenv("PATCHPILOT_KNOWN_HOSTS", ""), "targets": entries}


def execution_mode() -> str:
    mode = transport_mode()
    if mode == "simulated":
        return "simulated"
    if mode == "real" or _load_targets():
        return "real"
    return "simulated"


# --------------------------------------------------------------------------- version comparison
def _dpkg_order(ch: str) -> int:
    if ch == "~":
        return -1
    if not ch:
        return 0
    if ch.isdigit():
        return 0
    if ch.isalpha():
        return ord(ch)
    return ord(ch) + 256


def _dpkg_verrevcmp(a: str, b: str) -> int:
    i = j = 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        first_diff = 0
        while (i < la and not a[i].isdigit()) or (j < lb and not b[j].isdigit()):
            ac = _dpkg_order(a[i]) if i < la and not a[i].isdigit() else 0
            bc = _dpkg_order(b[j]) if j < lb and not b[j].isdigit() else 0
            if ac != bc:
                return -1 if ac < bc else 1
            i += 1
            j += 1
        while i < la and a[i] == "0":
            i += 1
        while j < lb and b[j] == "0":
            j += 1
        while i < la and a[i].isdigit() and j < lb and b[j].isdigit():
            if not first_diff:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < la and a[i].isdigit():
            return 1
        if j < lb and b[j].isdigit():
            return -1
        if first_diff:
            return -1 if first_diff < 0 else 1
    return 0


def dpkg_compare(a: str, b: str) -> int:
    def split(v: str) -> tuple[int, str, str]:
        epoch = 0
        if ":" in v:
            e, rest = v.split(":", 1)
            if e.isdigit():
                epoch, v = int(e), rest
        if "-" in v:
            upstream, revision = v.rsplit("-", 1)
        else:
            upstream, revision = v, ""
        return epoch, upstream, revision

    ea, ua, ra = split(a.strip())
    eb, ub, rb = split(b.strip())
    if ea != eb:
        return -1 if ea < eb else 1
    c = _dpkg_verrevcmp(ua, ub)
    return c if c else _dpkg_verrevcmp(ra, rb)


def rpm_compare(a: str, b: str) -> int:
    def split(v: str) -> tuple[int, str, str]:
        epoch = 0
        if ":" in v:
            e, rest = v.split(":", 1)
            if e.isdigit():
                epoch, v = int(e), rest
        if "-" in v:
            ver, rel = v.rsplit("-", 1)
        else:
            ver, rel = v, ""
        return epoch, ver, rel

    def vercmp(x: str, y: str) -> int:
        if x == y:
            return 0
        i = j = 0
        lx, ly = len(x), len(y)
        while i < lx or j < ly:
            while i < lx and not x[i].isalnum() and x[i] not in "~^":
                i += 1
            while j < ly and not y[j].isalnum() and y[j] not in "~^":
                j += 1
            if (i < lx and x[i] == "~") or (j < ly and y[j] == "~"):
                if not (i < lx and x[i] == "~"):
                    return 1
                if not (j < ly and y[j] == "~"):
                    return -1
                i += 1
                j += 1
                continue
            if (i < lx and x[i] == "^") or (j < ly and y[j] == "^"):
                if i >= lx:
                    return -1
                if j >= ly:
                    return 1
                if x[i] != "^":
                    return 1
                if y[j] != "^":
                    return -1
                i += 1
                j += 1
                continue
            if i >= lx or j >= ly:
                break
            if x[i].isdigit():
                si = i
                while i < lx and x[i].isdigit():
                    i += 1
                sj = j
                while j < ly and y[j].isdigit():
                    j += 1
                if sj == j:
                    return 1
                na = x[si:i].lstrip("0") or "0"
                nb = y[sj:j].lstrip("0") or "0"
                if len(na) != len(nb):
                    return 1 if len(na) > len(nb) else -1
                if na != nb:
                    return 1 if na > nb else -1
            else:
                si = i
                while i < lx and x[i].isalpha():
                    i += 1
                sj = j
                while j < ly and y[j].isalpha():
                    j += 1
                if sj == j:
                    return -1
                if x[si:i] != y[sj:j]:
                    return 1 if x[si:i] > y[sj:j] else -1
        if i >= lx and j >= ly:
            return 0
        return -1 if i >= lx else 1

    ea, va, ra = split(a.strip())
    eb, vb, rb = split(b.strip())
    if ea != eb:
        return 1 if ea > eb else -1
    c = vercmp(va, vb)
    return c if c else vercmp(ra, rb)


def version_satisfies(installed: str | None, target: str | None, manager: str) -> bool:
    if not installed or not target:
        return False
    m = (manager or "").lower()
    if m == "apt":
        return dpkg_compare(installed, target) >= 0
    if m in {"dnf", "yum", "rpm", "zypper"}:
        return rpm_compare(installed, target) >= 0
    if m == "windows":
        a, b = _KB_RE.match(installed.strip()), _KB_RE.match(target.strip())
        if a and b:
            return int(a.group(1)) >= int(b.group(1))
        return installed.strip().lower() == target.strip().lower()
    return installed.strip() == target.strip()


# --------------------------------------------------------------------------- SSH backend
def _file_or_value(cfg: dict[str, Any], value_key: str, file_key: str | None = None) -> str | None:
    if file_key and cfg.get(file_key):
        p = Path(os.path.expanduser(os.path.expandvars(str(cfg[file_key]))))
        if not p.is_file():
            raise RemoteFailure("target_secret_missing", f"{file_key} not found: {p}")
        return p.read_text(encoding="utf-8").rstrip("\r\n")
    val = cfg.get(value_key)
    return str(val) if val not in (None, "") else None


def _open_ssh(cfg: dict[str, Any]):
    """Open an SSH connection (paramiko). Monkeypatched in tests."""
    try:
        import paramiko
    except Exception:
        raise RemoteFailure("transport_dependency_missing", "paramiko is not installed; run: pip install -r backend/requirements.txt")
    host = str(cfg.get("host") or "").strip()
    username = str(cfg.get("username") or "").strip()
    if not host or not username:
        raise RemoteFailure("target_config_invalid", "SSH target requires 'host' and 'username'.")
    port = int(cfg.get("port") or 22)
    password = _file_or_value(cfg, "password", "passwordFile")
    key_file = cfg.get("privateKeyFile")
    if key_file:
        kp = Path(os.path.expanduser(os.path.expandvars(str(key_file))))
        if not kp.is_file():
            raise RemoteFailure("target_secret_missing", f"privateKeyFile not found: {kp}")
        key_file = str(kp)
    if not password and not key_file:
        raise RemoteFailure("target_auth_missing", "SSH target needs 'privateKeyFile' or 'password'/'passwordFile'.")
    passphrase = _file_or_value(cfg, "privateKeyPassphrase", "privateKeyPassphraseFile")
    strict = os.getenv("PATCHPILOT_STRICT_HOST_KEY", "1") != "0" and not bool(cfg.get("insecureIgnoreHostKey"))
    client = paramiko.SSHClient()
    if strict:
        known = cfg.get("knownHostsFile") or os.getenv("PATCHPILOT_KNOWN_HOSTS") or "~/.ssh/known_hosts"
        known_path = Path(os.path.expanduser(os.path.expandvars(str(known))))
        if not known_path.is_file():
            raise RemoteFailure("host_key_unverified",
                                f"No known_hosts for strict host-key verification ({known_path}). Run 'ssh-keyscan -H {host} >> known_hosts', set knownHostsFile / PATCHPILOT_KNOWN_HOSTS, or opt in per target with insecureIgnoreHostKey.")
        client.load_system_host_keys(str(known_path))
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
    else:
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    timeout = float(os.getenv("PATCHPILOT_REAL_CONNECT_TIMEOUT", "15"))
    try:
        client.connect(host, port=port, username=username, password=password or None, key_filename=key_file,
                       passphrase=passphrase or None, timeout=timeout, banner_timeout=timeout, auth_timeout=timeout,
                       look_for_keys=False, allow_agent=False)
    except Exception as exc:
        try:
            client.close()
        except Exception:
            pass
        text = _clean(exc or exc.__class__.__name__)
        low = text.lower()
        if any(k in low for k in ("authentication", "auth failed", "password", "private key", "publickey", "unable to connect to authenticate")):
            raise RemoteFailure("auth_failed", f"SSH authentication failed for {username}@{host}:{port}: {text}")
        if "host key" in low or "known_hosts" in low or "reject" in low:
            raise RemoteFailure("host_key_unverified", f"SSH host key rejected for {host}: {text}")
        raise RemoteFailure("connection_failed", f"SSH connection to {host}:{port} failed: {text}")
    return client


def _ssh_exec(client: Any, cfg: dict[str, Any], sudo_pw: str | None, command: str, timeout: float | None = None,
              privileged: bool = False) -> tuple[int, str, str]:
    """Run one command over SSH. Only ``privileged=True`` commands are wrapped with sudo
    (``sudo -n``; requires NOPASSWD in sudoers, plus the SETENV tag for apt-get). Read-only
    probes (hostname, version queries, disk, systemctl status) always run unprivileged."""
    want_sudo = bool(cfg.get("useSudo", str(cfg.get("username") or "") != "root"))
    use_sudo = privileged and want_sudo
    timeout = float(timeout or os.getenv("PATCHPILOT_REAL_COMMAND_TIMEOUT", "900"))
    full = command
    if use_sudo:
        full = (f"sudo -S -p '' -v && sudo -n {command}") if sudo_pw else f"sudo -n {command}"
    try:
        stdin, stdout, stderr = client.exec_command(full, timeout=timeout)
    except Exception as exc:
        raise RemoteFailure("connection_failed", f"SSH exec failed: {_clean(exc)}")
    if use_sudo and sudo_pw:
        try:
            stdin.write(sudo_pw + "\n")
            stdin.flush()
            ch = getattr(stdin, "channel", None)
            if ch is not None:
                ch.shutdown_write()
        except Exception:
            pass
    out = stdout.read()
    err = stderr.read()
    out_s = out.decode("utf-8", "replace") if isinstance(out, (bytes, bytearray)) else str(out or "")
    err_s = err.decode("utf-8", "replace") if isinstance(err, (bytes, bytearray)) else str(err or "")
    channel = getattr(stdout, "channel", None)
    code = int(channel.recv_exit_status()) if channel is not None else 0
    return code, out_s, err_s


def _ssh_connect(cfg: dict[str, Any]) -> tuple[Any, str | None]:
    client = _open_ssh(cfg)
    try:
        sudo_pw = _file_or_value(cfg, "sudoPassword", "sudoPasswordFile")
    except RemoteFailure:
        try:
            client.close()
        except Exception:
            pass
        raise
    return client, sudo_pw


def _has_cmd(client: Any, cfg: dict[str, Any], pw: str | None, cmd: str) -> bool:
    code, _, _ = _ssh_exec(client, cfg, pw, f"command -v {shlex.quote(cmd)} >/dev/null 2>&1", 20)
    return code == 0


def _unit_exists(client: Any, cfg: dict[str, Any], pw: str | None, svc: str) -> bool:
    code, _, _ = _ssh_exec(client, cfg, pw, f"systemctl cat {shlex.quote(svc)}.service >/dev/null 2>&1", 20)
    return code == 0


_PKG_BINARY = {"apt": "apt-get", "dnf": "dnf", "yum": "yum", "apk": "apk"}


def _ssh_query_version(client: Any, cfg: dict[str, Any], pw: str | None, manager: str, pkg: str) -> tuple[str | None, int, str, str]:
    q = shlex.quote(pkg)
    if manager == "apt":
        code, out, err = _ssh_exec(client, cfg, pw, f"dpkg-query -W -f='${{Version}}' {q}", 30)
        return (out.strip() if code == 0 and out.strip() else None), code, out, err
    if manager in {"dnf", "yum", "rpm", "zypper"}:
        code, out, err = _ssh_exec(client, cfg, pw, f"rpm -q --qf '%{{VERSION}}-%{{RELEASE}}' {q}", 30)
        return (out.strip() if code == 0 and out.strip() else None), code, out, err
    if manager == "apk":
        code, out, err = _ssh_exec(client, cfg, pw, f"apk info -e {q}", 30)
        if code == 0 and out.strip():
            token = out.strip().splitlines()[0]
            prefix = pkg + "-"
            return (token[len(prefix):] if token.startswith(prefix) else token), code, out, err
        return None, code, out, err
    return None, 1, "", f"unsupported package manager {manager!r}"


def _transient_info(text: str) -> tuple[str, bool]:
    low = text.lower()
    if any(k in low for k in ("could not get lock", "unable to lock", "waiting for cache lock", "holding the dpkg frontend lock", "another process is holding", "waiting for process with pid")):
        return "package_manager_locked", True
    if any(k in low for k in ("temporary failure resolving", "failed to fetch", "could not connect", "connection failed", "connection timed out", "503", "502 service unavailable", "cannot download", "no more mirrors to try", "timeout", "network is unreachable")):
        return "repository_unreachable", True
    return "package_manager_error", False


def _fail(failure_class: str, detail: str, transport: str, retryable: bool = False, **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"status": "failed", "transport": transport, "failure_class": failure_class, "detail": detail, "retryable": retryable}
    out.update(extra)
    return out


# --------------------------------------------------------------------------- SSH stages
def _ssh_precheck(cfg: dict[str, Any], finding: dict[str, Any], intel: dict[str, Any], pkg: str, manager: str, target: str | None, svc: str) -> dict[str, Any]:
    client, pw = _ssh_connect(cfg)
    checks: list[dict[str, Any]] = []
    try:
        if not _PKG_RE.match(pkg):
            return _fail("invalid_package_name", f"Refusing unsafe package name: {pkg!r}", "ssh", checks=checks)
        if target and not _VER_RE.match(target):
            return _fail("invalid_target_version", f"Unsafe target version string: {target!r}", "ssh", checks=checks)
        code, out, err = _ssh_exec(client, cfg, pw, "hostname", 20)
        host_seen = out.strip().splitlines()[0] if out.strip() else "unknown"
        checks.append({"name": "connectivity", "ok": True, "detail": f"SSH session established; remote hostname '{host_seen}'."})
        binary = _PKG_BINARY.get(manager)
        if not binary:
            return _fail("package_manager_unavailable", f"Package manager '{manager}' is not supported by the SSH transport.", "ssh", checks=checks)
        if not _has_cmd(client, cfg, pw, binary):
            return _fail("package_manager_unavailable", f"'{binary}' not found on {host_seen}; expected package manager '{manager}'.", "ssh", checks=checks)
        checks.append({"name": "package_manager", "ok": True, "detail": f"{binary} available on host."})
        installed, _, qout, qerr = _ssh_query_version(client, cfg, pw, manager, pkg)
        if installed is None:
            checks.append({"name": "installed_version", "ok": False, "detail": f"{pkg} is not installed on {host_seen} ({_clean(qerr or qout)}); finding may be stale — rescan the host."})
            return _fail("package_not_installed", f"Package {pkg} is not installed on {host_seen}; finding may be stale — rescan the host.", "ssh", checks=checks)
        checks.append({"name": "installed_version", "ok": True, "detail": f"{pkg} {installed} is installed."})
        already = bool(target) and version_satisfies(installed, target, manager)
        if already:
            checks.append({"name": "fixed_version", "ok": True, "detail": f"Installed {installed} already satisfies fixed version {target}; execution will be an idempotent no-op."})
        else:
            if manager == "apt":
                code, out, err = _ssh_exec(client, cfg, pw, f"apt-get -s -o Debug::NoLocking=1 --only-upgrade install {shlex.quote(pkg)}", 120, privileged=True)
                m = re.search(r"^Inst\s+(\S+)\s+(?:\[[^\]]*\]\s+)?\((\S+)", out, re.M)
                candidate = m.group(2) if m else None
                if code != 0 or not candidate:
                    tail = _clean((err or out).strip().splitlines()[-1]) if (err or out).strip() else "no upgrade candidate"
                    checks.append({"name": "candidate_version", "ok": False, "detail": f"apt reports no installable upgrade for {pkg}: {tail}"})
                    return _fail("no_upgrade_available", f"apt reports no installable upgrade for {pkg} ({tail}). Check 'apt-get update' / repository access on the host.", "ssh", checks=checks)
                checks.append({"name": "candidate_version", "ok": True, "detail": f"apt candidate {candidate} is available for upgrade."})
                if target and not version_satisfies(candidate, target, manager):
                    checks.append({"name": "fixed_version", "ok": False, "detail": f"Candidate {candidate} does not reach fixed version {target}."})
                    return _fail("fixed_version_not_available", f"Candidate {candidate} does not reach fixed version {target}; the configured repository does not yet carry the fix.", "ssh", checks=checks)
            elif manager in {"dnf", "yum"}:
                code, out, err = _ssh_exec(client, cfg, pw, f"{binary} -q check-update {shlex.quote(pkg)}", 180, privileged=True)
                cand = None
                for line in out.splitlines():
                    parts = line.split()
                    if len(parts) >= 2 and parts[0].split(".")[0] == pkg and re.match(r"^[0-9]", parts[1]):
                        cand = parts[1]
                if code not in (100,) or not cand:
                    checks.append({"name": "candidate_version", "ok": False, "detail": f"{binary} reports no available update for {pkg}."})
                    return _fail("no_upgrade_available", f"{binary} reports no available update for {pkg}.", "ssh", checks=checks)
                checks.append({"name": "candidate_version", "ok": True, "detail": f"{binary} candidate {cand} is available."})
                if target and not version_satisfies(cand, target, manager):
                    checks.append({"name": "fixed_version", "ok": False, "detail": f"Candidate {cand} does not reach fixed version {target}."})
                    return _fail("fixed_version_not_available", f"Candidate {cand} does not reach fixed version {target}.", "ssh", checks=checks)
            else:
                checks.append({"name": "candidate_version", "ok": True, "detail": "apk upgrade availability is evaluated during execution."})
        patch = intel.get("patch") if isinstance(intel.get("patch"), dict) else {}
        need_kb = int(float(patch.get("size_mb") or 0) * 1024) + 256 * 1024
        code, out, err = _ssh_exec(client, cfg, pw, "df -Pk /var /boot / 2>/dev/null | awk 'NR>1 {print $4}'", 20)
        vals = [int(x) for x in out.split() if x.isdigit()]
        avail_kb = min(vals) if vals else 0
        if avail_kb and avail_kb < need_kb:
            checks.append({"name": "disk_space", "ok": False, "detail": f"Only {avail_kb // 1024} MB free on a required mount; need {need_kb // 1024} MB."})
            return _fail("insufficient_disk", f"Only {avail_kb // 1024} MB free on a required mount; need {need_kb // 1024} MB.", "ssh", checks=checks)
        checks.append({"name": "disk_space", "ok": True, "detail": f"{avail_kb // 1024 if avail_kb else 'unknown'} MB available on smallest required mount (need {need_kb // 1024} MB)."})
        effective_svc = ""
        if svc:
            if _unit_exists(client, cfg, pw, svc):
                effective_svc = svc
                checks.append({"name": "service_unit", "ok": True, "detail": f"Service unit '{svc}' found — will be restarted and health-checked."})
            else:
                checks.append({"name": "service_unit", "ok": True, "detail": f"Service unit '{svc}' not present on host — restart skipped."})
        else:
            checks.append({"name": "service_unit", "ok": True, "detail": "No restartable service configured for this patch."})
        code, out, err = _ssh_exec(client, cfg, pw, "systemctl is-system-running 2>/dev/null || true", 20)
        checks.append({"name": "system_health", "ok": True, "detail": f"systemd state: {out.strip() or 'unknown'}."})
        checks.append({"name": "rollback_basis", "ok": True, "detail": f"Installed version {installed} recorded for downgrade-based rollback."})
        return {"status": "ok", "transport": "ssh", "checks": checks, "snapshot_id": f"ver-{finding['id']}-{installed}",
                "installed_version": installed, "already_satisfied": already, "effective_restart_service": effective_svc,
                "detail": f"Precheck passed on {host_seen}: {pkg} {installed} → {target or 'latest candidate'}."}
    finally:
        try:
            client.close()
        except Exception:
            pass


def _ssh_execute(cfg: dict[str, Any], finding: dict[str, Any], intel: dict[str, Any], pkg: str, manager: str, target: str | None, svc: str, kind: str) -> dict[str, Any]:
    client, pw = _ssh_connect(cfg)
    commands: list[str] = []
    try:
        installed, _, _, _ = _ssh_query_version(client, cfg, pw, manager, pkg)
        if installed is None:
            return _fail("package_not_installed", f"Package {pkg} is not installed on the host.", "ssh")
        if target and version_satisfies(installed, target, manager):
            return {"status": "ok", "transport": "ssh", "already_satisfied": True,
                    "detail": f"{pkg} already at {installed} (satisfies {target}); no change needed.",
                    "commands": [], "from_version": installed, "to_version": installed, "restart_service": "", "reboot_required": False}
        if manager == "apt":
            if os.getenv("PATCHPILOT_APT_UPDATE_BEFORE", "1") != "0":
                cmd = "apt-get update -qq"
                commands.append(cmd)
                code, out, err = _ssh_exec(client, cfg, pw, cmd, 300, privileged=True)
                if code != 0:
                    fclass, retry = _transient_info(out + err)
                    if fclass == "package_manager_error":
                        fclass = "repository_update_failed"
                    return _fail(fclass, f"apt-get update failed (exit {code}): {_tail(err or out)}", "ssh", retry, commands=commands, from_version=installed)
            cmd = ("DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade "
                   "-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold " + shlex.quote(pkg))
            commands.append(cmd)
            code, out, err = _ssh_exec(client, cfg, pw, cmd, 1800, privileged=True)
            if code != 0:
                fclass, retry = _transient_info(out + err)
                return _fail(fclass, f"apt-get install failed (exit {code}): {_tail(err or out)}", "ssh", retry, commands=commands, from_version=installed)
        elif manager in {"dnf", "yum"}:
            cmd = f"dnf -y upgrade {shlex.quote(pkg)}" if manager == "dnf" else f"yum -y update {shlex.quote(pkg)}"
            commands.append(cmd)
            code, out, err = _ssh_exec(client, cfg, pw, cmd, 1800, privileged=True)
            if code != 0:
                fclass, retry = _transient_info(out + err)
                return _fail(fclass, f"{cmd.split()[0]} failed (exit {code}): {_tail(err or out)}", "ssh", retry, commands=commands, from_version=installed)
        elif manager == "apk":
            cmd = f"apk upgrade {shlex.quote(pkg)}"
            commands.append(cmd)
            code, out, err = _ssh_exec(client, cfg, pw, cmd, 900, privileged=True)
            if code != 0:
                fclass, retry = _transient_info(out + err)
                return _fail(fclass, f"apk upgrade failed (exit {code}): {_tail(err or out)}", "ssh", retry, commands=commands, from_version=installed)
        else:
            return _fail("package_manager_unavailable", f"Unsupported package manager {manager!r}.", "ssh", commands=commands)
        new_version, _, _, _ = _ssh_query_version(client, cfg, pw, manager, pkg)
        restarted = ""
        if svc and _unit_exists(client, cfg, pw, svc):
            rcmd = f"systemctl restart {shlex.quote(svc)}"
            commands.append(rcmd)
            code, out, err = _ssh_exec(client, cfg, pw, rcmd, 120, privileged=True)
            if code != 0:
                return {**_fail("service_restart_failed", f"Package upgraded to {new_version} but restart of {svc} failed (exit {code}): {_tail(err or out)}", "ssh"),
                        "commands": commands, "from_version": installed, "to_version": new_version}
            restarted = svc
        code, out, _ = _ssh_exec(client, cfg, pw, "test -f /var/run/reboot-required && echo yes || echo no", 20)
        reboot_req = out.strip() == "yes" or (kind == "kernel" and new_version != installed)
        detail = f"Upgraded {pkg} {installed} → {new_version} on host." + (f" Restarted {restarted}." if restarted else "")
        return {"status": "ok", "transport": "ssh", "detail": detail, "commands": commands, "from_version": installed,
                "to_version": new_version, "restart_service": restarted, "reboot_required": bool(reboot_req)}
    finally:
        try:
            client.close()
        except Exception:
            pass


def _ssh_verify(cfg: dict[str, Any], finding: dict[str, Any], intel: dict[str, Any], pkg: str, manager: str, target: str | None, svc: str, kind: str) -> dict[str, Any]:
    client, pw = _ssh_connect(cfg)
    checks: list[dict[str, Any]] = []
    try:
        old = str(finding.get("installed_version") or "")
        installed, _, qout, qerr = _ssh_query_version(client, cfg, pw, manager, pkg)
        checks.append({"name": "installed_version", "ok": installed is not None,
                       "detail": f"{pkg} reports {installed}." if installed is not None else f"Version query failed: {_clean(qerr or qout)}"})
        if target and installed:
            sat = version_satisfies(installed, target, manager)
            detail = f"Installed {installed} {'meets/exceeds' if sat else 'is below'} fixed version {target} (version threshold; next scanner run confirms CVE absence)."
        else:
            sat = bool(installed) and installed != old
            detail = f"Installed {installed or 'unknown'} (was {old}); no fixed version to compare (empty FixedVersion)."
        checks.append({"name": "cve_remediated", "ok": bool(sat), "detail": detail})
        if manager == "apt":
            code, out, err = _ssh_exec(client, cfg, pw, f"dpkg-query -W -f='${{Status}}' {shlex.quote(pkg)}", 20)
            state_ok = code == 0 and out.strip() == "install ok installed"
            checks.append({"name": "package_state", "ok": state_ok, "detail": f"dpkg status: {out.strip() or _clean(err) or 'unknown'}"})
        elif manager in {"dnf", "yum", "rpm", "zypper"}:
            code, out, err = _ssh_exec(client, cfg, pw, f"rpm -q {shlex.quote(pkg)}", 20)
            checks.append({"name": "package_state", "ok": code == 0, "detail": f"rpm query: {out.strip() or _clean(err) or 'failed'}"})
        else:
            code, out, err = _ssh_exec(client, cfg, pw, f"apk info -e {shlex.quote(pkg)}", 20)
            checks.append({"name": "package_state", "ok": code == 0, "detail": f"apk info: {out.strip() or _clean(err) or 'failed'}"})
        effective_svc = svc if (svc and _unit_exists(client, cfg, pw, svc)) else ""
        if effective_svc:
            code, out, err = _ssh_exec(client, cfg, pw, f"systemctl is-active {shlex.quote(effective_svc)}", 20)
            active = out.strip()
            checks.append({"name": "service_health", "ok": code == 0 and active == "active",
                           "detail": f"{effective_svc} is {active or 'unknown'} (systemctl exit {code})."})
        else:
            checks.append({"name": "service_health", "ok": True, "skipped": True, "detail": "No restartable service unit on host; nothing to health-check."})
        code, out, err = _ssh_exec(client, cfg, pw, "systemctl is-system-running 2>/dev/null || true", 20)
        sysstate = out.strip() or "unknown"
        checks.append({"name": "system_stability", "ok": sysstate in {"running", "degraded", "unknown"}, "detail": f"systemd is-system-running: {sysstate}."})
        code, out, err = _ssh_exec(client, cfg, pw, "test -f /var/run/reboot-required && echo yes || echo no", 20)
        reboot_req = out.strip() == "yes" or (kind == "kernel" and installed is not None and installed != old)
        checks.append({"name": "reboot_status", "ok": True, "reboot_required": bool(reboot_req),
                       "detail": "Reboot pending to activate the update (not performed automatically)." if reboot_req else "No reboot pending/required."})
        checks.append({"name": "post_scan", "ok": True, "skipped": True, "detail": "Post-patch vulnerability scan is delegated to the next scanner push."})
        checks.append({"name": "posture", "ok": True, "skipped": True, "detail": "CrowdStrike posture check is not part of the real transport."})
        failed = [c for c in checks if not c.get("ok") and not c.get("skipped")]
        if failed:
            names = {c["name"] for c in failed}
            fclass = ("service_health_regression" if "service_health" in names
                      else "version_not_applied" if names & {"installed_version", "cve_remediated", "package_state"} else "verification_failed")
            return {"status": "failed", "transport": "ssh", "failure_class": fclass,
                    "detail": "; ".join(f"{c['name']}: {c['detail']}" for c in failed)[:700], "verification": checks}
        return {"status": "ok", "transport": "ssh", "verification": checks, "reboot_required": bool(reboot_req),
                "detail": "All real host checks passed; closure evidence captured (post-scan delegated to next scanner run)."}
    finally:
        try:
            client.close()
        except Exception:
            pass


def _ssh_rollback(cfg: dict[str, Any], finding: dict[str, Any], intel: dict[str, Any], pkg: str, manager: str, svc: str) -> dict[str, Any]:
    old = str(finding.get("installed_version") or "")
    if not _VER_RE.match(old):
        return _fail("rollback_unavailable", f"Recorded pre-patch version {old!r} is not usable for downgrade.", "ssh")
    client, pw = _ssh_connect(cfg)
    commands: list[str] = []
    try:
        current, _, _, _ = _ssh_query_version(client, cfg, pw, manager, pkg)
        if current is None:
            return _fail("rollback_failed", f"Cannot query installed version of {pkg} during rollback.", "ssh")
        if current == old:
            return {"status": "ok", "transport": "ssh", "commands": [], "restored_version": current,
                    "detail": f"Host already at pre-patch version {old}; no downgrade action needed."}
        if manager == "apt":
            cmd = f"DEBIAN_FRONTEND=noninteractive apt-get install -y --allow-downgrades {shlex.quote(pkg)}={shlex.quote(old)}"
        elif manager in {"dnf", "yum"}:
            binary = "dnf" if manager == "dnf" else "yum"
            cmd = f"{binary} -y downgrade {shlex.quote(pkg)}-{shlex.quote(old)}"
        elif manager == "apk":
            cmd = f"apk add {shlex.quote(pkg + '=' + old)}"
        else:
            return _fail("rollback_failed", f"No rollback command template for package manager {manager!r}.", "ssh")
        commands.append(cmd)
        code, out, err = _ssh_exec(client, cfg, pw, cmd, 900, privileged=True)
        if code != 0:
            return _fail("rollback_failed", f"Downgrade to {old} failed (exit {code}): {_tail(err or out)}", "ssh", commands=commands, restored_version=current)
        if svc and _unit_exists(client, cfg, pw, svc):
            rcmd = f"systemctl restart {shlex.quote(svc)}"
            commands.append(rcmd)
            _ssh_exec(client, cfg, pw, rcmd, 120, privileged=True)
        after, _, _, _ = _ssh_query_version(client, cfg, pw, manager, pkg)
        if after != old:
            return _fail("rollback_failed", f"Downgrade command succeeded but host reports {after} instead of {old}.", "ssh", commands=commands, restored_version=after)
        return {"status": "ok", "transport": "ssh", "commands": commands, "restored_version": after,
                "detail": f"Downgraded {pkg} {current} → {after} from the recorded pre-patch version." + (f" Restarted {svc}." if svc else "")}
    finally:
        try:
            client.close()
        except Exception:
            pass


def _ssh_stage(stage: str, attempt: int, cfg: dict[str, Any], finding: dict[str, Any], intel: dict[str, Any],
               pkg: str, manager: str, target: str | None, svc: str, kind: str) -> dict[str, Any]:
    if manager not in _PKG_BINARY:
        return _fail("package_manager_unavailable", f"Package manager '{manager}' is not supported by the SSH transport.", "ssh")
    if stage == "precheck":
        return _ssh_precheck(cfg, finding, intel, pkg, manager, target, svc)
    if stage == "execute":
        return _ssh_execute(cfg, finding, intel, pkg, manager, target, svc, kind)
    if stage == "verify":
        return _ssh_verify(cfg, finding, intel, pkg, manager, target, svc, kind)
    if stage == "rollback":
        return _ssh_rollback(cfg, finding, intel, pkg, manager, svc)
    return _fail("invalid_stage", f"Unknown stage {stage!r}", "ssh")


# --------------------------------------------------------------------------- WinRM backend
def _open_winrm(cfg: dict[str, Any], password: str):
    """Create a WinRM session (pywinrm). Monkeypatched in tests."""
    try:
        import winrm
    except Exception:
        raise RemoteFailure("transport_dependency_missing", "pywinrm is not installed; run: pip install -r backend/requirements.txt")
    host = str(cfg.get("host") or "").strip()
    username = str(cfg.get("username") or "").strip()
    if not host or not username:
        raise RemoteFailure("target_config_invalid", "WinRM target requires 'host' and 'username'.")
    use_https = cfg.get("useHttps", True) is not False
    port = int(cfg.get("port") or (5986 if use_https else 5985))
    endpoint = f"{'https' if use_https else 'http'}://{host}:{port}/wsman"
    cert = "ignore" if cfg.get("insecureTls") else "validate"
    timeout = float(os.getenv("PATCHPILOT_REAL_COMMAND_TIMEOUT", "900"))
    try:
        return winrm.Session(endpoint, auth=(username, password), transport=str(cfg.get("transport") or "ntlm"),
                             server_cert_validation=cert, read_timeout_sec=timeout + 60, operation_timeout_sec=timeout)
    except Exception as exc:
        raise RemoteFailure("connection_failed", f"WinRM session setup failed for {host}: {_clean(exc)}")


def _winrm_connect(cfg: dict[str, Any]):
    pw = _file_or_value(cfg, "password", "passwordFile")
    if not pw:
        raise RemoteFailure("target_auth_missing", "WinRM target needs 'password' or 'passwordFile'.")
    return _open_winrm(cfg, pw)


def _winrm_ps(session: Any, script: str) -> tuple[int, str, str]:
    try:
        res = session.run_ps(script)
    except Exception as exc:
        text = _clean(exc)
        low = text.lower()
        if any(k in low for k in ("auth", "401", "unauthorized", "credential", "logon", "access is denied", "403")):
            raise RemoteFailure("auth_failed", f"WinRM authentication/authorisation failed: {text}")
        if any(k in low for k in ("timed out", "timeout", "connection refused", "max retries", "name or service not known", "getaddrinfo")):
            raise RemoteFailure("connection_failed", f"WinRM connection failed: {text}")
        raise RemoteFailure("connection_failed", f"WinRM request failed: {text}")
    out = res.std_out.decode("utf-8", "replace") if isinstance(res.std_out, (bytes, bytearray)) else str(res.std_out or "")
    err = res.std_err.decode("utf-8", "replace") if isinstance(res.std_err, (bytes, bytearray)) else str(res.std_err or "")
    return int(res.status_code or 0), out, err


def _marker(out: str, key: str) -> str | None:
    m = re.search(rf"^{re.escape(key)}=(.*)$", out, re.M)
    return m.group(1).strip() if m else None


def _kb_parts(target: str | None) -> tuple[str, str] | None:
    if not target:
        return None
    m = _KB_RE.match(str(target).strip())
    return (f"KB{m.group(1)}", m.group(1)) if m else None


_PS_PRE = """$ErrorActionPreference = 'Stop'
Write-Output "PP_HOSTNAME=$env:COMPUTERNAME"
Write-Output "PP_OS=$((Get-CimInstance Win32_OperatingSystem).Caption)"
$hf = Get-HotFix -Id '__KB__' -ErrorAction SilentlyContinue
Write-Output "PP_KB_INSTALLED=$(if ($hf) { 'yes' } else { 'no' })"
$drive = Get-PSDrive C
Write-Output "PP_FREE_MB=$([math]::Round($drive.Free/1MB))"
$wu = Get-Service wuauserv -ErrorAction SilentlyContinue
Write-Output "PP_WU=$(if ($wu) { $wu.Name } else { 'missing' })"
$pending = (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending') -or (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired')
Write-Output "PP_REBOOT_PENDING=$(if ($pending) { 'yes' } else { 'no' })"
Write-Output 'PP_OK=1'
"""

_PS_INSTALL = """$ErrorActionPreference = 'Stop'
$kbDigits = '__DIGITS__'
$kbId = "KB$kbDigits"
$session = New-Object -ComObject Microsoft.Update.Session
$searcher = $session.CreateUpdateSearcher()
$result = $searcher.Search("IsInstalled=0 and Type='Software'")
$matches = @($result.Updates | Where-Object { ($_.KBArticleIDs -contains $kbDigits) -or ($_.Title -like "*$kbId*") })
if ($matches.Count -eq 0) { Write-Output 'PP_RESULT=NOT_OFFERED'; Write-Output 'PP_OK=1'; exit 0 }
$dl = $session.CreateUpdateDownloader(); $dl.Updates = $matches
$null = $dl.Download()
$inst = $session.CreateUpdateInstaller(); $inst.Updates = $matches
$r = $inst.Install()
Write-Output 'PP_RESULT=ATTEMPTED'
Write-Output "PP_RESULT_CODE=$($r.ResultCode)"
Write-Output "PP_REBOOT_REQUIRED=$($r.RebootRequired)"
Write-Output 'PP_OK=1'
"""

_PS_PENDING = """$pending = (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending') -or (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired')
Write-Output "PP_REBOOT_PENDING=$(if ($pending) { 'yes' } else { 'no' })"
"""

_PS_VERIFY = """$ErrorActionPreference = 'Stop'
$kb = '__KB__'
$q = @(Get-CimInstance -ClassName Win32_QuickFixEngineering -Filter "HotFixID='$kb'" -ErrorAction SilentlyContinue)
if ($q.Count -eq 0) { $q = @(Get-HotFix -Id $kb -ErrorAction SilentlyContinue) }
Write-Output "PP_KB_INSTALLED=$(if ($q.Count -gt 0) { 'yes' } else { 'no' })"
__PENDING__
__SERVICE__
Write-Output 'PP_OK=1'
"""

_PS_ROLLBACK = """$ErrorActionPreference = 'Stop'
$kbDigits = '__DIGITS__'
$kbId = "KB$kbDigits"
$q = @(Get-CimInstance -ClassName Win32_QuickFixEngineering -Filter "HotFixID='$kbId'" -ErrorAction SilentlyContinue)
if ($q.Count -eq 0) { $q = @(Get-HotFix -Id $kbId -ErrorAction SilentlyContinue) }
if ($q.Count -eq 0) { Write-Output 'PP_KB_INSTALLED=no'; Write-Output 'PP_UNINSTALL_EXIT=0'; Write-Output 'PP_OK=1'; exit 0 }
$p = Start-Process -FilePath 'wusa.exe' -ArgumentList "/uninstall /kb:$kbDigits /quiet /norestart" -Wait -PassThru
Write-Output "PP_UNINSTALL_EXIT=$($p.ExitCode)"
$q2 = @(Get-CimInstance -ClassName Win32_QuickFixEngineering -Filter "HotFixID='$kbId'" -ErrorAction SilentlyContinue)
if ($q2.Count -eq 0) { $q2 = @(Get-HotFix -Id $kbId -ErrorAction SilentlyContinue) }
Write-Output "PP_KB_INSTALLED=$(if ($q2.Count -gt 0) { 'yes' } else { 'no' })"
Write-Output 'PP_OK=1'
"""


def _winrm_precheck(cfg: dict[str, Any], finding: dict[str, Any], intel: dict[str, Any], target: str | None) -> dict[str, Any]:
    kp = _kb_parts(target)
    if not kp:
        return _fail("invalid_target_version", f"Windows patches need a KB target such as KB5041585 (got {target!r}).", "winrm")
    kb_id, _digits = kp
    session = _winrm_connect(cfg)
    code, out, err = _winrm_ps(session, _PS_PRE.replace("__KB__", kb_id))
    if code != 0 or _marker(out, "PP_OK") != "1":
        return _fail("powershell_error", f"WinRM precheck script failed (exit {code}): {_clean(err or out)}", "winrm")
    host = _marker(out, "PP_HOSTNAME") or "unknown"
    os_name = _marker(out, "PP_OS") or "Windows"
    checks: list[dict[str, Any]] = [{"name": "connectivity", "ok": True, "detail": f"WinRM session established; remote host '{host}' ({os_name})."}]
    already = _marker(out, "PP_KB_INSTALLED") == "yes"
    if already:
        checks.append({"name": "fixed_version", "ok": True, "detail": f"{kb_id} is already installed; execution will be an idempotent no-op."})
    else:
        checks.append({"name": "kb_state", "ok": True, "detail": f"{kb_id} is not installed yet."})
    if _marker(out, "PP_WU") != "wuauserv":
        return _fail("windows_update_unavailable", "Windows Update service (wuauserv) not found on the host.", "winrm", checks=checks)
    checks.append({"name": "windows_update", "ok": True, "detail": "Windows Update service (wuauserv) present."})
    patch = intel.get("patch") if isinstance(intel.get("patch"), dict) else {}
    need_mb = int(float(patch.get("size_mb") or 0)) + 1024
    free = _marker(out, "PP_FREE_MB") or "0"
    free_mb = int(float(free)) if re.match(r"^\d+(\.\d+)?$", free) else 0
    if free_mb and free_mb < need_mb:
        return _fail("insufficient_disk", f"Only {free_mb} MB free on C:; need {need_mb} MB.", "winrm", checks=checks)
    checks.append({"name": "disk_space", "ok": True, "detail": f"{free_mb} MB free on C: (need {need_mb} MB)."})
    checks.append({"name": "pending_reboot", "ok": True, "detail": f"Pending reboot before patch: {_marker(out, 'PP_REBOOT_PENDING')}."})
    checks.append({"name": "rollback_basis", "ok": True, "detail": f"{kb_id} uninstall via wusa recorded for rollback."})
    return {"status": "ok", "transport": "winrm", "checks": checks, "snapshot_id": f"{kb_id}-{host}", "installed_version": kb_id,
            "already_satisfied": already, "detail": f"WinRM precheck passed on {host}: target {kb_id}."}


def _winrm_execute(cfg: dict[str, Any], finding: dict[str, Any], intel: dict[str, Any], target: str | None, svc: str) -> dict[str, Any]:
    kp = _kb_parts(target)
    if not kp:
        return _fail("invalid_target_version", f"Windows patches need a KB target such as KB5041585 (got {target!r}).", "winrm")
    kb_id, digits = kp
    session = _winrm_connect(cfg)
    code, out, err = _winrm_ps(session, _PS_INSTALL.replace("__DIGITS__", digits))
    if code != 0 or _marker(out, "PP_OK") != "1":
        joined = out + err
        low = joined.lower()
        if "0x8024" in low or "0x80240" in low or "0x800f" in low:
            return _fail("windows_update_failed", f"Windows Update reported error during {kb_id}: {_tail(joined)}", "winrm", True)
        return _fail("windows_update_failed", f"Windows Update install script failed (exit {code}): {_tail(err or out)}", "winrm")
    if _marker(out, "PP_RESULT") == "NOT_OFFERED":
        return _fail("update_not_offered", f"{kb_id} is not offered by Windows Update for this host (not applicable, not approved on WSUS, or catalog not synced).", "winrm", True)
    rc = _marker(out, "PP_RESULT_CODE") or ""
    if rc not in {"2", "3"}:
        return _fail("windows_update_failed", f"Windows Update install returned result code {rc} for {kb_id} (4 = failed, 5 = aborted).", "winrm")
    reboot_req = (_marker(out, "PP_REBOOT_REQUIRED") or "").lower() == "true"
    restarted = ""
    if svc:
        svc_script = ("$s = Get-Service -Name '" + svc + "' -ErrorAction SilentlyContinue\n"
                      "if ($s) { Restart-Service -Name '" + svc + "' -Force; Start-Sleep -Seconds 2; Write-Output \"PP_SVC=$(Get-Service -Name '" + svc + "').Status\" } else { Write-Output 'PP_SVC=missing' }\n")
        scode, sout, serr = _winrm_ps(session, svc_script)
        state = _marker(sout, "PP_SVC") or "unknown"
        if state not in {"missing"} and state != "Running":
            return _fail("service_restart_failed", f"{kb_id} installed but service {svc} is {state} after restart.", "winrm")
        if state == "Running":
            restarted = svc
    detail = f"Installed {kb_id} via Windows Update (result code {rc})." + (f" Restarted {restarted}." if restarted else "")
    return {"status": "ok", "transport": "winrm", "commands": [f"Windows Update COM: search IsInstalled=0 → download → install {kb_id}"] + ([f"Restart-Service {svc}"] if svc else []),
            "from_version": finding.get("installed_version"), "to_version": kb_id, "restart_service": restarted, "reboot_required": bool(reboot_req), "detail": detail}


def _winrm_verify(cfg: dict[str, Any], finding: dict[str, Any], intel: dict[str, Any], target: str | None, svc: str) -> dict[str, Any]:
    kp = _kb_parts(target)
    if not kp:
        return _fail("invalid_target_version", f"Windows verification needs a KB target (got {target!r}).", "winrm")
    kb_id, _digits = kp
    session = _winrm_connect(cfg)
    pending_block = _PS_PENDING
    service_block = ""
    if svc:
        service_block = ("$s = Get-Service -Name '" + svc + "' -ErrorAction SilentlyContinue\n"
                         "if ($s) { [void]$s.Refresh(); Write-Output \"PP_SERVICE_STATE=$($s.Status)\" } else { Write-Output 'PP_SERVICE_STATE=absent' }\n")
    script = _PS_VERIFY.replace("__KB__", kb_id).replace("__PENDING__", pending_block).replace("__SERVICE__", service_block)
    code, out, err = _winrm_ps(session, script)
    if code != 0 or _marker(out, "PP_OK") != "1":
        return _fail("powershell_error", f"WinRM verification script failed (exit {code}): {_clean(err or out)}", "winrm",
                     verification=[{"name": "powershell_verify", "ok": False, "detail": _clean(err or out)}])
    checks: list[dict[str, Any]] = []
    installed = _marker(out, "PP_KB_INSTALLED") == "yes"
    old = str(finding.get("installed_version") or "")
    checks.append({"name": "installed_kb", "ok": installed,
                   "detail": f"{kb_id} is {'reported installed' if installed else 'not found in Win32_QuickFixEngineering / Get-HotFix'}."})
    sat = installed and (version_satisfies(old, target, "windows") or installed)
    checks.append({"name": "cve_remediated", "ok": bool(sat), "detail": f"Target {kb_id} installed={installed} (was {old}); next scanner run confirms CVE absence."})
    if svc:
        state = _marker(out, "PP_SERVICE_STATE")
        if state == "absent":
            checks.append({"name": "service_health", "ok": True, "skipped": True, "detail": f"Service {svc} not present on host; nothing to health-check."})
        else:
            checks.append({"name": "service_health", "ok": state == "Running", "detail": f"Service {svc} state: {state or 'unknown'}."})
    else:
        checks.append({"name": "service_health", "ok": True, "skipped": True, "detail": "No restartable service configured for this patch."})
    pending = _marker(out, "PP_REBOOT_PENDING") == "yes"
    checks.append({"name": "reboot_status", "ok": True, "reboot_required": pending,
                   "detail": "Reboot pending to finish the update (not performed automatically)." if pending else "No reboot pending."})
    checks.append({"name": "system_stability", "ok": True, "detail": f"WinRM/PowerShell session healthy; reboot pending={pending}."})
    checks.append({"name": "post_scan", "ok": True, "skipped": True, "detail": "Post-patch vulnerability scan is delegated to the next scanner push."})
    failed = [c for c in checks if not c.get("ok") and not c.get("skipped")]
    if failed:
        names = {c["name"] for c in failed}
        fclass = "service_health_regression" if "service_health" in names else "version_not_applied"
        return {"status": "failed", "transport": "winrm", "failure_class": fclass,
                "detail": "; ".join(f"{c['name']}: {c['detail']}" for c in failed)[:700], "verification": checks}
    return {"status": "ok", "transport": "winrm", "verification": checks, "reboot_required": pending,
            "detail": "All real Windows checks passed; closure evidence captured (post-scan delegated to next scanner run)."}


def _winrm_rollback(cfg: dict[str, Any], finding: dict[str, Any], intel: dict[str, Any], target: str | None) -> dict[str, Any]:
    kp = _kb_parts(target)
    if not kp:
        return _fail("rollback_unavailable", "No KB target to uninstall for rollback.", "winrm")
    _kb_id, digits = kp
    session = _winrm_connect(cfg)
    code, out, err = _winrm_ps(session, _PS_ROLLBACK.replace("__DIGITS__", digits))
    if code != 0 or _marker(out, "PP_OK") != "1":
        return _fail("rollback_failed", f"wusa uninstall script failed (exit {code}): {_clean(err or out)}", "winrm")
    exit_code = _marker(out, "PP_UNINSTALL_EXIT") or ""
    installed = _marker(out, "PP_KB_INSTALLED") == "yes"
    if installed:
        return _fail("rollback_failed", f"wusa uninstall did not remove the KB (exit {exit_code}); KB still reported installed.", "winrm")
    return {"status": "ok", "transport": "winrm", "commands": [f"wusa.exe /uninstall /kb:{digits} /quiet /norestart"],
            "restored_version": finding.get("installed_version"),
            "detail": f"Uninstalled {kp[0]} via wusa (exit {exit_code or '0'}); host restored to pre-patch state."}


def _winrm_stage(stage: str, attempt: int, cfg: dict[str, Any], finding: dict[str, Any], intel: dict[str, Any],
                 target: str | None, svc: str) -> dict[str, Any]:
    if stage == "precheck":
        return _winrm_precheck(cfg, finding, intel, target)
    if stage == "execute":
        return _winrm_execute(cfg, finding, intel, target, svc)
    if stage == "verify":
        return _winrm_verify(cfg, finding, intel, target, svc)
    if stage == "rollback":
        return _winrm_rollback(cfg, finding, intel, target)
    return _fail("invalid_stage", f"Unknown stage {stage!r}", "winrm")


# --------------------------------------------------------------------------- public entry points
def run_stage(stage: str, attempt: int, finding: dict[str, Any], intel: dict[str, Any], asset: dict[str, Any]) -> dict[str, Any]:
    cfg = target_for(asset)
    if not cfg:
        msg = (f"No real target configured for '{asset.get('hostname')}' in {targets_file()}. Add an entry "
               f"(see secrets/targets.example.json) or set PATCHPILOT_TRANSPORT=auto/simulated.")
        return _fail("target_not_configured", msg, "real")
    family = str(cfg.get("osFamily") or asset.get("os_family") or "linux").lower()
    protocol = str(cfg.get("protocol") or ("winrm" if family == "windows" else "ssh")).lower()
    pkg = str(finding.get("package") or "")
    manager = str(intel.get("package_manager") or finding.get("package_manager") or asset.get("package_manager") or "").lower()
    target = intel.get("target_version")
    kind = str(intel.get("kind") or "package").lower()
    svc = str(intel.get("restart_service") or "").strip()
    if kind == "application" or manager == "app":
        return _fail("unsupported_component",
                     f"{pkg} is an application component ({manager}); the real transport patches OS packages only. Deploy it through your application pipeline.",
                     protocol)
    if protocol == "ssh" and not _PKG_RE.match(pkg):
        return _fail("invalid_package_name", f"Refusing unsafe package name: {pkg!r}", protocol)
    if svc and not _SVC_RE.match(svc):
        return _fail("invalid_service_name", f"Refusing unsafe service name: {svc!r}", protocol)
    if protocol == "winrm" and svc and not re.match(r"^[A-Za-z0-9][A-Za-z0-9 ._()-]{0,127}$", svc):
        return _fail("invalid_service_name", f"Refusing unsafe service name: {svc!r}", protocol)
    try:
        if protocol == "winrm":
            return _winrm_stage(stage, attempt, cfg, finding, intel, target, svc)
        if protocol == "ssh":
            return _ssh_stage(stage, attempt, cfg, finding, intel, pkg, manager, target, svc, kind)
        return _fail("target_config_invalid", f"Unsupported protocol '{protocol}' (use ssh or winrm).", protocol)
    except RemoteFailure as exc:
        out = {"status": "failed", "transport": protocol, "failure_class": exc.failure_class, "retryable": exc.retryable, "detail": exc.detail}
        if stage == "verify":
            out["verification"] = [{"name": exc.failure_class, "ok": False, "detail": exc.detail}]
        return out


def probe_target(key: str) -> dict[str, Any]:
    """Read-only connectivity/inventory probe for one configured target (no changes made)."""
    cfg = _load_targets().get(key.strip().lower())
    if not cfg:
        raise RemoteFailure("target_not_configured", f"No target '{key}' in {targets_file()}")
    protocol = str(cfg.get("protocol") or ("winrm" if str(cfg.get("osFamily") or "").lower() == "windows" else "ssh")).lower()
    if protocol == "winrm":
        session = _winrm_connect(cfg)
        code, out, err = _winrm_ps(session, "Write-Output \"PP_HOST=$env:COMPUTERNAME\"\nWrite-Output \"PP_OS=$((Get-CimInstance Win32_OperatingSystem).Caption)\"\nWrite-Output \"PP_PS=$($PSVersionTable.PSVersion)\"")
        if code != 0 or not _marker(out, "PP_HOST"):
            raise RemoteFailure("probe_failed", f"WinRM probe failed: {_clean(err or out)}")
        return {"key": key, "protocol": "winrm", "ok": True, "facts": {"host": _marker(out, "PP_HOST"), "os": _marker(out, "PP_OS"), "powershell": _marker(out, "PP_PS")}}
    client, pw = _ssh_connect(cfg)
    try:
        code, out, err = _ssh_exec(client, cfg, pw, "hostname; id -un; (command -v apt-get dnf yum apk 2>/dev/null || true); (grep -E '^PRETTY_NAME=' /etc/os-release 2>/dev/null || true); uptime", 45)
        if code != 0:
            raise RemoteFailure("probe_failed", f"SSH read-only probe failed: {_clean(err or out)}")
        code2, out2, _ = _ssh_exec(client, cfg, pw, "id -un", 20, privileged=True)
        return {"key": key, "protocol": "ssh", "ok": True, "sudoWorks": out2.strip() == "root", "facts": [line for line in out.strip().splitlines() if line.strip()]}
    finally:
        try:
            client.close()
        except Exception:
            pass
