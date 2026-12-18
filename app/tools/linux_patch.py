"""Real Linux package-manager tools over SSH (apt, dnf/yum, apk, zypper) with before/after evidence."""
from __future__ import annotations

import re
import shlex
from typing import Any

from ..config import AppConfig, TargetConfig
from ..models import ToolResult
from .base import ToolContext, ToolFailure, ToolSpec
from .ssh import SSHTransport

_PKG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_:-]{0,127}$")
_VER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+~:_-]{0,127}$")
_SVC_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._:-]{0,127}$")


def _validate_pkg(name: str) -> str:
    n = str(name or "").strip()
    if not _PKG_RE.match(n):
        raise ToolFailure(f"invalid package name: {name!r}")
    return n


def _validate_ver(ver: str) -> str:
    v = str(ver or "").strip()
    if not _VER_RE.match(v):
        raise ToolFailure(f"invalid version string: {ver!r}")
    return v


class LinuxPatchService:
    def __init__(self, config: AppConfig, ssh: SSHTransport):
        self.config = config
        self.ssh = ssh

    def _target(self, ctx: ToolContext, target_id: str) -> TargetConfig:
        t = ctx.target(target_id)
        if t.kind == "windows" or t.ssh is None:
            raise ToolFailure(f"target '{t.id}' is not a Linux SSH target")
        return t

    def detect_manager(self, t: TargetConfig) -> str:
        res = self.ssh.exec(t, "for c in apt-get dnf yum apk zypper; do command -v $c >/dev/null 2>&1 && echo $c; done")
        found = [ln.strip() for ln in (res.get("stdout") or "").splitlines() if ln.strip()]
        for pref in ("apt-get", "dnf", "yum", "apk", "zypper"):
            if pref in found:
                return "apt" if pref == "apt-get" else pref
        raise ToolFailure(f"no supported package manager found on target '{t.id}' (looked for apt-get/dnf/yum/apk/zypper)")

    def query_version(self, t: TargetConfig, manager: str, pkg: str) -> str | None:
        q = shlex.quote(pkg)
        if manager == "apt":
            cmd = f"dpkg-query -W -f='${{Version}}' {q} 2>/dev/null"
        elif manager in {"dnf", "yum"}:
            cmd = f"rpm -q --qf '%{{VERSION}}-%{{RELEASE}}' {q} 2>/dev/null"
        elif manager == "apk":
            cmd = f"apk info -e {q} >/dev/null 2>&1 && apk info -v {q} 2>/dev/null | head -n 1"
        elif manager == "zypper":
            cmd = f"rpm -q --qf '%{{VERSION}}-%{{RELEASE}}' {q} 2>/dev/null"
        else:
            raise ToolFailure(f"unsupported package manager: {manager}")
        res = self.ssh.exec(t, cmd, timeout=30)
        out = (res.get("stdout") or "").strip().splitlines()
        if res.get("exitCode") == 0 and out:
            line = out[0].strip()
            if manager == "apk":
                # e.g. "nginx-1.24.0-r15" -> 1.24.0-r15
                parts = pkg.split("-")
                if line.startswith(pkg + "-"):
                    return line[len(pkg) + 1:]
                if "-" in line:
                    return line.split("-", 1)[1]
            return line or None
        return None

    def candidate_version(self, t: TargetConfig, manager: str, pkg: str) -> str | None:
        q = shlex.quote(pkg)
        try:
            if manager == "apt":
                res = self.ssh.exec(t, f"apt-cache policy {q} 2>/dev/null | awk '/Candidate:/ {{print $2; exit}}'", timeout=30)
            elif manager in {"dnf", "yum"}:
                res = self.ssh.exec(t, f"{manager} -q list --available {q} 2>/dev/null | awk 'NR>1 {{print $2; exit}}'", timeout=60)
            elif manager == "apk":
                res = self.ssh.exec(t, f"apk policy {q} 2>/dev/null | sed -n '2p'", timeout=30)
            else:
                res = self.ssh.exec(t, f"zypper --non-interactive --xmlout list-updates 2>/dev/null | grep -o '<version[^>]*>[^<]*' | head -n 1", timeout=60)
            val = (res.get("stdout") or "").strip().splitlines()
            if not val:
                return None
            line = val[0].strip()
            if "Candidate:" in line:
                line = line.split("Candidate:", 1)[1].strip()
            return line if line and line not in {"(none)", ""} else None
        except Exception:
            return None

    def _run(self, t: TargetConfig, cmd: str, *, sudo: bool = True, timeout: float = 600.0) -> dict[str, Any]:
        res = self.ssh.exec(t, cmd, sudo=sudo, timeout=timeout)
        return {"command": cmd, "exitCode": res.get("exitCode"), "stdout": (res.get("stdout") or "")[-4000:],
                "stderr": (res.get("stderr") or "")[-2000:]}

    def apply_upgrade(self, ctx: ToolContext, target_id: str, packages: list[str], *, manager: str = "auto",
                      versions: dict[str, str] | None = None, restart_services: list[str] | None = None,
                      apt_update: bool = True, sudo: bool = True) -> dict[str, Any]:
        t = self._target(ctx, target_id)
        pkgs = [_validate_pkg(p) for p in (packages or [])]
        if not pkgs:
            raise ToolFailure("packages list is required (one or more package names)")
        versions = {str(k): _validate_ver(v) for k, v in (versions or {}).items()}
        mgr = self.detect_manager(t) if manager in {"", "auto"} else manager.lower()
        if mgr == "apt-get":
            mgr = "apt"
        before = {p: self.query_version(t, mgr, p) for p in pkgs}
        commands: list[dict[str, Any]] = []
        specs = [f"{p}={versions[p]}" if p in versions else p for p in pkgs]
        if mgr == "apt":
            env = "DEBIAN_FRONTEND=noninteractive "
            if apt_update:
                commands.append(self._run(t, "apt-get update -o Acquire::Retries=2", sudo=sudo, timeout=300))
            commands.append(self._run(t, f"{env}apt-get install --only-upgrade -y {shlex.join(specs)}", sudo=sudo, timeout=900))
        elif mgr in {"dnf", "yum"}:
            specs2 = [f"{p}-{versions[p]}" if p in versions else p for p in pkgs]
            commands.append(self._run(t, f"{mgr} -y upgrade {shlex.join(specs2)}", sudo=sudo, timeout=900))
        elif mgr == "apk":
            commands.append(self._run(t, "apk update", sudo=sudo, timeout=300))
            specs2 = [f"{p}={versions[p]}" if p in versions else p for p in pkgs]
            commands.append(self._run(t, f"apk upgrade {shlex.join(specs2)}", sudo=sudo, timeout=900))
        elif mgr == "zypper":
            commands.append(self._run(t, f"zypper --non-interactive update {shlex.join(pkgs)}", sudo=sudo, timeout=900))
        else:
            raise ToolFailure(f"unsupported package manager: {mgr}")
        after = {p: self.query_version(t, mgr, p) for p in pkgs}
        restarted: list[dict[str, Any]] = []
        for svc in (restart_services or []):
            svc = str(svc or "").strip()
            if not _SVC_RE.match(svc):
                raise ToolFailure(f"invalid service name: {svc!r}")
            r = self._run(t, f"systemctl restart {shlex.quote(svc)}", sudo=sudo, timeout=120)
            state = self._run(t, f"systemctl is-active {shlex.quote(svc)}", sudo=False, timeout=30)
            r["service"] = svc
            r["activeState"] = (state.get("stdout") or "").strip()
            restarted.append(r)
        changed = [p for p in pkgs if before.get(p) != after.get(p)]
        success = all(c.get("exitCode") == 0 for c in commands)
        return {"targetId": t.id, "manager": mgr, "packages": pkgs, "before": before, "after": after,
                "changed": changed, "commands": commands, "restartedServices": restarted,
                "success": success, "verificationHint": "confirm versions and run application health/HTTP checks, then re-scan"}

    def rollback(self, ctx: ToolContext, target_id: str, versions: dict[str, str], *, manager: str = "auto",
                 sudo: bool = True) -> dict[str, Any]:
        t = self._target(ctx, target_id)
        if not isinstance(versions, dict) or not versions:
            raise ToolFailure("versions mapping {package: version} is required for rollback")
        vers = {_validate_pkg(k): _validate_ver(v) for k, v in versions.items()}
        mgr = self.detect_manager(t) if manager in {"", "auto"} else manager.lower()
        if mgr == "apt-get":
            mgr = "apt"
        before = {p: self.query_version(t, mgr, p) for p in vers}
        commands: list[dict[str, Any]] = []
        if mgr == "apt":
            specs = [f"{p}={v}" for p, v in vers.items()]
            commands.append(self._run(t, f"DEBIAN_FRONTEND=noninteractive apt-get install --allow-downgrades -y {shlex.join(specs)}",
                                      sudo=sudo, timeout=900))
        elif mgr in {"dnf", "yum"}:
            specs = [f"{p}-{v}" for p, v in vers.items()]
            commands.append(self._run(t, f"{mgr} -y downgrade {shlex.join(specs)}", sudo=sudo, timeout=900))
        elif mgr == "apk":
            specs = [f"{p}={v}" for p, v in vers.items()]
            commands.append(self._run(t, f"apk add {shlex.join(specs)}", sudo=sudo, timeout=900))
        elif mgr == "zypper":
            specs = [f"--oldpackage {p}-{v}" for p, v in vers.items()]
            commands.append(self._run(t, f"zypper --non-interactive install {' '.join(specs)}", sudo=sudo, timeout=900))
        else:
            raise ToolFailure(f"unsupported package manager: {mgr}")
        after = {p: self.query_version(t, mgr, p) for p in vers}
        return {"targetId": t.id, "manager": mgr, "requested": vers, "before": before, "after": after,
                "restored": [p for p in vers if after.get(p) == vers[p]],
                "commands": commands, "success": all(c.get("exitCode") == 0 for c in commands)}


def build_linux_tools(config: AppConfig, ssh_transport: SSHTransport) -> list[ToolSpec]:
    svc = LinuxPatchService(config, ssh_transport)

    def linux_get_package(ctx: ToolContext, target_id: str = "", package: str = "", manager: str = "auto") -> ToolResult:
        t = svc._target(ctx, target_id)
        pkg = _validate_pkg(package)
        mgr = svc.detect_manager(t) if manager in {"", "auto"} else manager.lower()
        if mgr == "apt-get":
            mgr = "apt"
        return ToolResult(ok=True, data={"targetId": t.id, "manager": mgr, "package": pkg,
                                         "installedVersion": svc.query_version(t, mgr, pkg),
                                         "candidateVersion": svc.candidate_version(t, mgr, pkg)})

    def linux_check_updates(ctx: ToolContext, target_id: str = "", manager: str = "auto") -> ToolResult:
        t = svc._target(ctx, target_id)
        mgr = svc.detect_manager(t) if manager in {"", "auto"} else manager.lower()
        if mgr == "apt-get":
            mgr = "apt"
        if mgr == "apt":
            res = svc.ssh.exec(t, "apt list --upgradable 2>/dev/null | tail -n +2 | head -n 300", timeout=120)
        elif mgr in {"dnf", "yum"}:
            res = svc.ssh.exec(t, f"{mgr} -q check-update 2>/dev/null | head -n 300", timeout=180)
        elif mgr == "apk":
            res = svc.ssh.exec(t, "apk version -l '<' 2>/dev/null | head -n 300", timeout=120)
        else:
            res = svc.ssh.exec(t, "zypper --non-interactive list-updates 2>/dev/null | head -n 300", timeout=180)
        lines = [ln.strip() for ln in (res.get("stdout") or "").splitlines() if ln.strip()]
        return ToolResult(ok=True, data={"targetId": t.id, "manager": mgr, "exitCode": res.get("exitCode"),
                                         "updates": lines[:200], "rawTail": (res.get("stdout") or "")[-4000:]})

    def linux_apply_upgrade(ctx: ToolContext, target_id: str = "", packages: list[str] | None = None,
                            manager: str = "auto", versions: dict[str, str] | None = None,
                            restart_services: list[str] | None = None, apt_update: bool = True,
                            sudo: bool = True, **extra: Any) -> ToolResult:
        # tolerate comma-separated string or single package
        if isinstance(packages, str):
            packages = [p.strip() for p in packages.split(",") if p.strip()]
        res = svc.apply_upgrade(ctx, target_id, list(packages or []), manager=manager, versions=versions,
                                restart_services=restart_services, apt_update=apt_update, sudo=sudo)
        snap = ctx.snapshot(target_id, "linux_upgrade", res, res)
        res["snapshotId"] = snap
        return ToolResult(ok=True, data=res)

    def linux_rollback_packages(ctx: ToolContext, target_id: str = "", versions: dict[str, str] | None = None,
                                manager: str = "auto", sudo: bool = True, **extra: Any) -> ToolResult:
        res = svc.rollback(ctx, target_id, versions or {}, manager=manager, sudo=sudo)
        snap = ctx.snapshot(target_id, "linux_rollback", res, res)
        res["snapshotId"] = snap
        return ToolResult(ok=True, data=res)

    def linux_restart_services(ctx: ToolContext, target_id: str = "", services: list[str] | None = None,
                               sudo: bool = True, **extra: Any) -> ToolResult:
        t = svc._target(ctx, target_id)
        out = []
        for svc_name in (services or []):
            s = str(svc_name or "").strip()
            if not _SVC_RE.match(s):
                raise ToolFailure(f"invalid service name: {s!r}")
            r = svc._run(t, f"systemctl restart {shlex.quote(s)}", sudo=sudo, timeout=120)
            st = svc._run(t, f"systemctl is-active {shlex.quote(s)}", sudo=False, timeout=30)
            out.append({"service": s, "exitCode": r.get("exitCode"), "stderr": r.get("stderr"), "activeState": (st.get("stdout") or "").strip()})
        return ToolResult(ok=True, data={"targetId": t.id, "services": out})

    return [
        ToolSpec(name="linux_get_package",
                 description="Query a Linux target for the installed and candidate (available) version of a package.",
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "package": {"type": "string"}, "manager": {"type": "string"}},
                     "required": ["target_id", "package"]},
                 fn=linux_get_package, mutating=False, tags=["linux"]),
        ToolSpec(name="linux_check_updates",
                 description="List available package updates on a Linux target using its real package manager.",
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "manager": {"type": "string"}}, "required": ["target_id"]},
                 fn=linux_check_updates, mutating=False, tags=["linux"]),
        ToolSpec(name="linux_apply_upgrade",
                 description=("Apply real package upgrade(s) over SSH using apt/dnf/yum/apk/zypper. Records before/after versions and command outputs. "
                              "Optionally pins versions and restarts explicitly listed services."),
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"},
                     "packages": {"type": "array", "items": {"type": "string"}},
                     "manager": {"type": "string", "description": "auto|apt|dnf|yum|apk|zypper"},
                     "versions": {"type": "object", "additionalProperties": {"type": "string"}},
                     "restart_services": {"type": "array", "items": {"type": "string"}},
                     "apt_update": {"type": "boolean"}, "sudo": {"type": "boolean"}},
                     "required": ["target_id", "packages"]},
                 fn=linux_apply_upgrade, mutating=True, tags=["linux"]),
        ToolSpec(name="linux_rollback_packages",
                 description="Roll back Linux packages to the given versions (apt --allow-downgrades / dnf downgrade / apk add).",
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"},
                     "versions": {"type": "object", "additionalProperties": {"type": "string"}},
                     "manager": {"type": "string"}, "sudo": {"type": "boolean"}},
                     "required": ["target_id", "versions"]},
                 fn=linux_rollback_packages, mutating=True, tags=["linux"]),
        ToolSpec(name="linux_restart_services",
                 description="Restart one or more systemd services on a Linux target and report their active state.",
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "services": {"type": "array", "items": {"type": "string"}},
                     "sudo": {"type": "boolean"}}, "required": ["target_id", "services"]},
                 fn=linux_restart_services, mutating=True, tags=["linux"]),
    ]
