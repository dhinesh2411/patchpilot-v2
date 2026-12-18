"""Real transport tests (SSH + WinRM) using fake backends — no network, no real host touched.

They exercise the real command/script generation, output parsing, version comparison, verification,
rollback and the orchestrator integration (real target configured vs simulated demo assets).
"""
from __future__ import annotations

import json
import re
from types import SimpleNamespace

import pytest

from app import collector, db, remote, seed, transport
from app.orchestrator import orchestrator as orch


# --------------------------------------------------------------------------- fakes
class _FakeChannel:
    def __init__(self, code: int):
        self.code = code

    def recv_exit_status(self) -> int:
        return self.code

    def shutdown_write(self) -> None:
        pass


class _FakeStream:
    def __init__(self, data: bytes, code: int):
        self._data = data
        self.channel = _FakeChannel(code)

    def read(self) -> bytes:
        return self._data


class _FakeStdin:
    def __init__(self):
        self.channel = _FakeChannel(0)

    def write(self, _data):
        return len(_data)

    def flush(self):
        pass


class FakeSSH:
    """Minimal Ubuntu host simulator for the commands the real SSH transport runs."""

    def __init__(self, state: dict):
        self.state = state
        self.closed = False
        self.commands: list[str] = []

    def close(self):
        self.closed = True

    def exec_command(self, cmd: str, timeout=None):
        self.commands.append(cmd)
        if cmd.startswith("sudo -n "):
            cmd = cmd[len("sudo -n "):]
        code, out, err = self._run(cmd)
        return _FakeStdin(), _FakeStream(out.encode(), code), _FakeStream(err.encode(), code)

    def _run(self, cmd: str):
        s = self.state
        if cmd.startswith("hostname;"):
            return 0, "web-real-01\nroot\n/usr/bin/apt-get\nPRETTY_NAME=\"Ubuntu 22.04.3 LTS\"\n 07:00:00 up 12 days, load average: 0.10, 0.12, 0.09\n", ""
        if cmd == "hostname":
            return 0, "web-real-01\n", ""
        if cmd == "id -un":
            return 0, "root\n", ""
        if cmd == "command -v apt-get >/dev/null 2>&1":
            return 0, "", ""
        if cmd.startswith("dpkg-query -W -f='${Version}'"):
            return 0, s["version"] + "\n", ""
        if cmd.startswith("dpkg-query -W -f='${Status}'"):
            return 0, "install ok installed\n", ""
        if cmd.startswith("apt-get -s -o Debug::NoLocking=1"):
            if s.get("no_candidate"):
                return 0, "openssh-server is already the newest version (1:8.9p1-3ubuntu0.6).\n0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n", ""
            return 0, "Inst openssh-server [1:8.9p1-3ubuntu0.6] (1:9.6p1-3ubuntu1 Ubuntu:22.04/jammy-updates [amd64])\nConf openssh-server (1:9.6p1-3ubuntu1 Ubuntu:22.04/jammy-updates [amd64])\n", ""
        if cmd.startswith("df -Pk"):
            return 0, "5242880\n6291456\n8000000\n", ""
        if cmd.startswith("systemctl cat ssh.service"):
            return (1 if s.get("no_unit") else 0), "", ""
        if cmd == "systemctl is-system-running 2>/dev/null || true":
            return 0, "running\n", ""
        if cmd.startswith("test -f /var/run/reboot-required"):
            return 0, ("yes\n" if s.get("reboot_required") else "no\n"), ""
        if cmd == "apt-get update -qq":
            return 0, "", ""
        if "apt-get install -y --only-upgrade" in cmd:
            if s.get("transient", 0) > 0:
                s["transient"] -= 1
                return 100, "", "E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 4321 (unattended-upgr)\n"
            m = re.search(r"openssh-server", cmd)
            assert m
            s["version"] = s.get("upgrade_to", "1:9.6p1-3ubuntu1")
            if s.get("fail_verify"):
                s["service_active"] = False
            return 0, "Setting up openssh-server (1:9.6p1-3ubuntu1) ...\n", ""
        if cmd == "systemctl restart ssh":
            if not s.get("fail_verify"):
                s["service_active"] = True
            return 0, "", ""
        if cmd == "systemctl is-active ssh":
            if s.get("service_active", True):
                return 0, "active\n", ""
            return 3, "inactive\n", ""
        if "apt-get install -y --allow-downgrades" in cmd:
            m = re.search(r"openssh-server='?([^'\s]+)'?", cmd)
            assert m, cmd
            s["version"] = m.group(1)
            s["service_active"] = True
            return 0, "Downgraded openssh-server\n", ""
        return 1, "", f"unexpected command in fake ssh: {cmd[:120]}"


class FakeWinRM:
    def __init__(self):
        self.scripts: list[str] = []

    def run_ps(self, script: str):
        self.scripts.append(script)
        if "PP_HOSTNAME" in script:
            out = ("PP_HOSTNAME=WIN-REAL-01\nPP_OS=Microsoft Windows Server 2022 Standard\nPP_KB_INSTALLED=no\n"
                   "PP_FREE_MB=204800\nPP_WU=wuauserv\nPP_REBOOT_PENDING=no\nPP_OK=1\n")
        elif "Microsoft.Update.Session" in script:
            out = "PP_RESULT=ATTEMPTED\nPP_RESULT_CODE=2\nPP_REBOOT_REQUIRED=True\nPP_OK=1\n"
        elif "PP_UNINSTALL_EXIT" in script:
            out = "PP_UNINSTALL_EXIT=0\nPP_KB_INSTALLED=no\nPP_OK=1\n"
        elif "PP_KB_INSTALLED" in script:
            out = "PP_KB_INSTALLED=yes\nPP_REBOOT_PENDING=yes\nPP_SERVICE_STATE=Running\nPP_OK=1\n"
        else:
            out = "PP_OK=1\n"
        return SimpleNamespace(status_code=0, std_out=out.encode(), std_err=b"")


def _ssh_cfg():
    return {"protocol": "ssh", "host": "10.0.0.50", "username": "patchpilot", "useSudo": True}


def _asset():
    return {"id": "asset-real", "hostname": "web-real-01", "os_family": "linux", "os": "Ubuntu 22.04 LTS",
            "package_manager": "apt", "environment": "production", "criticality": "high"}


def _finding(version="1:8.9p1-3ubuntu0.6"):
    return {"id": "f-real", "cve": "CVE-2024-6387", "package": "openssh-server", "installed_version": version,
            "package_manager": "apt"}


def _intel():
    return {"kind": "package", "package_manager": "apt", "target_version": "1:9.6p1-3ubuntu1", "restart_service": "ssh",
            "patch": {"size_mb": 12}}


# --------------------------------------------------------------------------- version comparison
def test_version_comparators_dpkg_rpm_windows():
    assert remote.dpkg_compare("1:9.6p1-3ubuntu1", "1:9.6p1-3ubuntu0.10") > 0
    assert remote.dpkg_compare("2.35-0ubuntu3.8", "2.35-0ubuntu3") > 0
    assert remote.dpkg_compare("1:8.9p1-3ubuntu0.6", "1:9.6p1-3ubuntu1") < 0
    assert remote.dpkg_compare("1:9.6p1-3ubuntu1", "1:9.6p1-3ubuntu1") == 0
    assert remote.dpkg_compare("10.0-1", "9.9-9") > 0
    assert remote.rpm_compare("6.5.0-35.35", "6.5.0-27.28") > 0
    assert remote.rpm_compare("9.6p1-1.el9", "8.7p1-38.el9") > 0
    assert remote.rpm_compare("1.0~rc1", "1.0") < 0
    assert remote.rpm_compare("1.0", "1.0") == 0
    assert remote.version_satisfies("1:9.6p1-3ubuntu13.5", "1:9.6p1-3ubuntu1", "apt")
    assert not remote.version_satisfies("1:8.9p1-3ubuntu0.6", "1:9.6p1-3ubuntu1", "apt")
    assert remote.version_satisfies("6.5.0-35.35", "6.5.0-27.28", "dnf")
    assert remote.version_satisfies("KB5041585", "KB5039212", "windows")
    assert not remote.version_satisfies("KB5039212", "KB5041585", "windows")


# --------------------------------------------------------------------------- configuration / modes
def test_transport_modes_and_target_summary(tmp_path, monkeypatch):
    tf = tmp_path / "targets.json"
    tf.write_text(json.dumps({
        "web-real-01": {"protocol": "ssh", "host": "10.0.0.50", "username": "patchpilot", "password": "super-secret-pw"},
        "win-real-01": {"protocol": "winrm", "host": "10.0.0.60", "username": "CORP\\patchpilot", "passwordFile": str(tmp_path / "missing.pw")},
    }), encoding="utf-8")
    monkeypatch.setenv("PATCHPILOT_TARGETS_FILE", str(tf))
    monkeypatch.setenv("PATCHPILOT_TRANSPORT", "auto")
    assert remote.resolve_mode({"hostname": "web-real-01"}) == "real"
    assert remote.resolve_mode({"hostname": "WEB-REAL-01"}) == "real"  # lookup is case-insensitive
    assert remote.resolve_mode({"hostname": "demo-host"}) == "simulated"
    assert remote.execution_mode() == "real"
    summary = remote.target_summary()
    dump = json.dumps(summary)
    assert "super-secret-pw" not in dump  # secrets are never exposed
    by_key = {t["key"]: t for t in summary["targets"]}
    assert by_key["web-real-01"]["protocol"] == "ssh" and by_key["web-real-01"]["secretsReady"] is True
    assert by_key["win-real-01"]["protocol"] == "winrm" and by_key["win-real-01"]["secretsReady"] is False
    assert "passwordFile not found" in by_key["win-real-01"]["missing"]
    monkeypatch.setenv("PATCHPILOT_TRANSPORT", "simulated")
    assert remote.resolve_mode({"hostname": "web-real-01"}) == "simulated"
    assert remote.execution_mode() == "simulated"
    monkeypatch.setenv("PATCHPILOT_TRANSPORT", "real")
    assert remote.resolve_mode({"hostname": "demo-host"}) == "real"
    assert remote.execution_mode() == "real"


# --------------------------------------------------------------------------- SSH lifecycle
def test_ssh_real_precheck_execute_verify(monkeypatch):
    state = {"version": "1:8.9p1-3ubuntu0.6", "service_active": True, "transient": 0, "fail_verify": False}
    monkeypatch.setattr(remote, "_open_ssh", lambda cfg: FakeSSH(state))
    monkeypatch.setattr(remote, "target_for", lambda asset: _ssh_cfg())
    asset, finding, intel = _asset(), _finding(), _intel()

    pre = remote.run_stage("precheck", 1, finding, intel, asset)
    assert pre["status"] == "ok" and pre["transport"] == "ssh"
    checks = {c["name"]: c for c in pre["checks"]}
    assert checks["connectivity"]["ok"] and checks["candidate_version"]["ok"]
    assert "1:9.6p1-3ubuntu1" in checks["candidate_version"]["detail"]
    assert checks["service_unit"]["ok"] and checks["disk_space"]["ok"]
    assert pre["effective_restart_service"] == "ssh" and pre["snapshot_id"].startswith("ver-f-real-")

    ex = remote.run_stage("execute", 1, finding, intel, asset)
    assert ex["status"] == "ok"
    assert ex["from_version"] == "1:8.9p1-3ubuntu0.6" and ex["to_version"] == "1:9.6p1-3ubuntu1"
    assert any("apt-get update -qq" in c for c in ex["commands"])
    assert any("apt-get install -y --only-upgrade" in c for c in ex["commands"])
    assert "systemctl restart ssh" in ex["commands"] and ex["restart_service"] == "ssh"
    assert state["version"] == "1:9.6p1-3ubuntu1"

    ver = remote.run_stage("verify", 1, finding, intel, asset)
    assert ver["status"] == "ok"
    vchecks = {c["name"]: c for c in ver["verification"]}
    assert vchecks["installed_version"]["ok"] and vchecks["cve_remediated"]["ok"]
    assert vchecks["package_state"]["ok"] and vchecks["service_health"]["ok"]
    assert vchecks["post_scan"].get("skipped") is True  # external scan delegated, reported honestly

    # idempotent re-run: already at fixed version -> no-op
    ex2 = remote.run_stage("execute", 1, finding, intel, asset)
    assert ex2["status"] == "ok" and ex2.get("already_satisfied") is True and ex2["commands"] == []
    pre2 = remote.run_stage("precheck", 1, finding, intel, asset)
    assert pre2["status"] == "ok" and pre2.get("already_satisfied") is True


def test_ssh_verification_failure_and_rollback(monkeypatch):
    state = {"version": "1:8.9p1-3ubuntu0.6", "service_active": True, "transient": 0, "fail_verify": True}
    monkeypatch.setattr(remote, "_open_ssh", lambda cfg: FakeSSH(state))
    monkeypatch.setattr(remote, "target_for", lambda asset: _ssh_cfg())
    asset, finding, intel = _asset(), _finding(), _intel()
    assert remote.run_stage("precheck", 1, finding, intel, asset)["status"] == "ok"
    assert remote.run_stage("execute", 1, finding, intel, asset)["status"] == "ok"
    assert state["version"] == "1:9.6p1-3ubuntu1" and state["service_active"] is False
    ver = remote.run_stage("verify", 1, finding, intel, asset)
    assert ver["status"] == "failed" and ver["failure_class"] == "service_health_regression"
    vchecks = {c["name"]: c for c in ver["verification"]}
    assert vchecks["service_health"]["ok"] is False
    rb = remote.run_stage("rollback", 1, finding, intel, asset)
    assert rb["status"] == "ok" and rb["restored_version"] == "1:8.9p1-3ubuntu0.6"
    assert state["version"] == "1:8.9p1-3ubuntu0.6" and state["service_active"] is True
    assert any("--allow-downgrades" in c for c in rb["commands"])
    # rollback when nothing changed is a safe no-op
    again = remote.run_stage("rollback", 1, finding, intel, asset)
    assert again["status"] == "ok" and again["commands"] == []


def test_ssh_transient_lock_error_is_retryable(monkeypatch):
    state = {"version": "1:8.9p1-3ubuntu0.6", "service_active": True, "transient": 1, "fail_verify": False}
    monkeypatch.setattr(remote, "_open_ssh", lambda cfg: FakeSSH(state))
    monkeypatch.setattr(remote, "target_for", lambda asset: _ssh_cfg())
    asset, finding, intel = _asset(), _finding(), _intel()
    first = remote.run_stage("execute", 1, finding, intel, asset)
    assert first["status"] == "failed" and first["failure_class"] == "package_manager_locked" and first["retryable"] is True
    second = remote.run_stage("execute", 2, finding, intel, asset)
    assert second["status"] == "ok" and state["version"] == "1:9.6p1-3ubuntu1"


def test_ssh_guards_unsupported_and_auth_failures(monkeypatch):
    state = {"version": "1:8.9p1-3ubuntu0.6", "service_active": True}
    monkeypatch.setattr(remote, "_open_ssh", lambda cfg: FakeSSH(state))
    monkeypatch.setattr(remote, "target_for", lambda asset: _ssh_cfg())
    asset, intel = _asset(), _intel()

    bad = _finding()
    bad["package"] = "openssh-server; rm -rf /"
    res = remote.run_stage("precheck", 1, bad, intel, asset)
    assert res["status"] == "failed" and res["failure_class"] == "invalid_package_name"

    app_intel = {**_intel(), "kind": "application", "package_manager": "app", "restart_service": ""}
    app_finding = {**_finding(), "package": "express", "package_manager": "app"}
    res = remote.run_stage("precheck", 1, app_finding, app_intel, asset)
    assert res["status"] == "failed" and res["failure_class"] == "unsupported_component"

    good_intel = {**_intel(), "restart_service": "ssh; reboot"}
    res = remote.run_stage("precheck", 1, _finding(), good_intel, asset)
    assert res["status"] == "failed" and res["failure_class"] == "invalid_service_name"

    state["no_candidate"] = True
    res = remote.run_stage("precheck", 1, _finding(), _intel(), asset)
    assert res["status"] == "failed" and res["failure_class"] == "no_upgrade_available"

    def _auth_fail(cfg):
        raise remote.RemoteFailure("auth_failed", "SSH authentication failed for patchpilot@10.0.0.50:22: Authentication failed.")

    monkeypatch.setattr(remote, "_open_ssh", _auth_fail)
    res = remote.run_stage("precheck", 1, _finding(), _intel(), asset)
    assert res["status"] == "failed" and res["failure_class"] == "auth_failed" and res["retryable"] is False


def test_ssh_uses_sudo_only_for_privileged_commands(monkeypatch):
    state = {"version": "1:8.9p1-3ubuntu0.6", "service_active": True, "transient": 0, "fail_verify": False}
    fake = FakeSSH(state)
    monkeypatch.setattr(remote, "_open_ssh", lambda cfg: fake)
    monkeypatch.setattr(remote, "target_for", lambda asset: _ssh_cfg())
    asset, finding, intel = _asset(), _finding(), _intel()
    assert remote.run_stage("precheck", 1, finding, intel, asset)["status"] == "ok"
    pre_cmds = list(fake.commands)
    assert "hostname" in pre_cmds and "sudo -n hostname" not in pre_cmds
    assert "dpkg-query -W -f='${Version}' openssh-server" in pre_cmds
    assert not any(c.startswith("sudo -n dpkg-query") for c in pre_cmds)
    assert any(c.startswith("sudo -n apt-get -s ") for c in pre_cmds)  # candidate check runs privileged
    assert not any(c.startswith("sudo -n df ") for c in pre_cmds)
    assert sum(1 for c in pre_cmds if c.startswith("sudo -n ")) == 1  # only the package-manager query

    fake.commands.clear()
    assert remote.run_stage("execute", 1, finding, intel, asset)["status"] == "ok"
    exec_cmds = list(fake.commands)
    assert any(c.startswith("sudo -n DEBIAN_FRONTEND=noninteractive apt-get install") for c in exec_cmds)
    assert "sudo -n apt-get update -qq" in exec_cmds
    assert "sudo -n systemctl restart ssh" in exec_cmds
    assert "test -f /var/run/reboot-required && echo yes || echo no" in exec_cmds  # unprivileged probe
    assert not any("systemctl cat" in c and c.startswith("sudo") for c in exec_cmds)
    assert any(c == "dpkg-query -W -f='${Version}' openssh-server" for c in exec_cmds)  # version query unprivileged

    fake.commands.clear()
    assert remote.run_stage("verify", 1, finding, intel, asset)["status"] == "ok"
    assert not any(c.startswith("sudo -n ") for c in fake.commands), "verification checks must be read-only / unprivileged"


def test_ssh_probe_target_read_only(monkeypatch, tmp_path):
    tf = tmp_path / "targets.json"
    tf.write_text(json.dumps({"web-real-01": {"protocol": "ssh", "host": "10.0.0.50", "username": "patchpilot", "password": "pw"}}), encoding="utf-8")
    monkeypatch.setenv("PATCHPILOT_TARGETS_FILE", str(tf))
    fake = FakeSSH({"version": "1:8.9p1-3ubuntu0.6"})
    monkeypatch.setattr(remote, "_open_ssh", lambda cfg: fake)
    res = remote.probe_target("web-real-01")
    assert res["ok"] is True and res["protocol"] == "ssh" and res["sudoWorks"] is True
    assert fake.closed is True
    assert all("hostname;" in c or c.endswith("id -un") for c in fake.commands)  # read-only commands only


# --------------------------------------------------------------------------- WinRM lifecycle
def test_winrm_real_precheck_execute_verify_rollback(monkeypatch):
    fake = FakeWinRM()
    monkeypatch.setattr(remote, "_open_winrm", lambda cfg, pw: fake)
    target = {"protocol": "winrm", "host": "10.0.0.60", "username": "CORP\\patchpilot", "password": "pw", "useHttps": True}
    monkeypatch.setattr(remote, "target_for", lambda asset: target)
    asset = {"id": "asset-win", "hostname": "win-real-01", "os_family": "windows", "package_manager": "windows"}
    finding = {"id": "f-win", "cve": "CVE-2024-38063", "package": "windows-cumulative", "installed_version": "KB5039212", "package_manager": "windows"}
    intel = {"kind": "os", "package_manager": "windows", "target_version": "KB5041585", "restart_service": "", "patch": {"size_mb": 420}}

    pre = remote.run_stage("precheck", 1, finding, intel, asset)
    assert pre["status"] == "ok" and pre["transport"] == "winrm"
    assert any("WIN-REAL-01" in c["detail"] for c in pre["checks"])
    assert fake.scripts and "Get-HotFix -Id 'KB5041585'" in fake.scripts[0]

    ex = remote.run_stage("execute", 1, finding, intel, asset)
    assert ex["status"] == "ok" and ex["to_version"] == "KB5041585" and ex["reboot_required"] is True
    assert any("Microsoft.Update.Session" in s for s in fake.scripts)

    ver = remote.run_stage("verify", 1, finding, intel, asset)
    assert ver["status"] == "ok"
    vchecks = {c["name"]: c for c in ver["verification"]}
    assert vchecks["installed_kb"]["ok"] and vchecks["cve_remediated"]["ok"] and vchecks["reboot_status"]["reboot_required"] is True

    rb = remote.run_stage("rollback", 1, finding, intel, asset)
    assert rb["status"] == "ok" and any("wusa" in c for c in rb["commands"])

    bad = {**intel, "target_version": "not-a-kb"}
    res = remote.run_stage("precheck", 1, finding, bad, asset)
    assert res["status"] == "failed" and res["failure_class"] == "invalid_target_version"


# --------------------------------------------------------------------------- orchestrator integration
REAL_TRIVY_PAYLOAD = {
    "asset": {"hostname": "web-real-01", "os": "Ubuntu 22.04 LTS", "environment": "production", "criticality": "high", "exposure": "internet"},
    "report": {"ArtifactName": "web-real-01", "Results": [{
        "Target": "ubuntu 22.04", "Class": "os-pkgs", "Type": "ubuntu",
        "Vulnerabilities": [{
            "VulnerabilityID": "CVE-2024-6387", "PkgName": "openssh-server", "InstalledVersion": "1:8.9p1-3ubuntu0.6",
            "FixedVersion": "1:9.6p1-3ubuntu1", "Severity": "HIGH", "Title": "regreSSHion",
            "CVSS": {"nvd": {"V3Score": 8.1}},
        }],
    }]},
}


@pytest.mark.requires_llm
def test_real_transport_end_to_end_pipeline(monkeypatch, tmp_path):
    seed.reset()
    tf = tmp_path / "targets.json"
    tf.write_text(json.dumps({"web-real-01": {"protocol": "ssh", "host": "10.0.0.50", "username": "patchpilot", "password": "pw-value-should-not-leak"}}), encoding="utf-8")
    monkeypatch.setenv("PATCHPILOT_TARGETS_FILE", str(tf))
    monkeypatch.setenv("PATCHPILOT_TRANSPORT", "auto")
    state = {"version": "1:8.9p1-3ubuntu0.6", "service_active": True, "transient": 0, "fail_verify": False}
    fake = FakeSSH(state)
    monkeypatch.setattr(remote, "_open_ssh", lambda cfg: fake)

    summary = collector.ingest_scanner("trivy", REAL_TRIVY_PAYLOAD)
    assert summary["created"] == 1 and summary["assets_created"] == 1
    fid = summary["finding_ids"][0]
    run = orch.run(kind="manual", finding_ids=[fid])
    assert run["verified"] == 1 and run["failed"] == 0

    row = db.one("SELECT * FROM findings WHERE id=?", (fid,))
    assert row["status"] == "verified"
    job = db.one("SELECT * FROM jobs WHERE finding_id=?", (fid,))
    assert job["execution_mode"] == "real" and job["status"] == "succeeded"
    assert "apt-get install" in (job["output"] or "")
    assert "openssh-server" in (job["postcheck"] or "")
    assert state["version"] == "1:9.6p1-3ubuntu1"

    # the simulated demo asset stays simulated in auto mode (no target config)
    demo_asset = db.one("SELECT * FROM assets WHERE id='asset-001'")
    assert transport.resolve_mode(demo_asset) == "simulated"
    # real transport ran real commands through the fake SSH host
    assert any("apt-get install -y --only-upgrade" in c for c in fake.commands)
    # secrets never reach the audit trail or job rows
    blob = json.dumps(db.rows("SELECT * FROM events")) + json.dumps(db.rows("SELECT * FROM jobs"))
    assert "pw-value-should-not-leak" not in blob


@pytest.mark.requires_llm
def test_real_transport_rollback_in_pipeline(monkeypatch, tmp_path):
    seed.reset()
    tf = tmp_path / "targets.json"
    tf.write_text(json.dumps({"web-real-01": {"protocol": "ssh", "host": "10.0.0.50", "username": "patchpilot", "password": "pw"}}), encoding="utf-8")
    monkeypatch.setenv("PATCHPILOT_TARGETS_FILE", str(tf))
    state = {"version": "1:8.9p1-3ubuntu0.6", "service_active": True, "transient": 0, "fail_verify": True}
    monkeypatch.setattr(remote, "_open_ssh", lambda cfg: FakeSSH(state))
    summary = collector.ingest_scanner("trivy", REAL_TRIVY_PAYLOAD)
    fid = summary["finding_ids"][0]
    run = orch.run(kind="manual", finding_ids=[fid])
    assert run["rolled_back"] == 1 and run["verified"] == 0
    row = db.one("SELECT * FROM findings WHERE id=?", (fid,))
    assert row["status"] == "rolled_back"
    assert state["version"] == "1:8.9p1-3ubuntu0.6" and state["service_active"] is True
    job = db.one("SELECT * FROM jobs WHERE finding_id=?", (fid,))
    assert job["execution_mode"] == "real" and job["status"] == "rolled_back"
    assert job["rollback"] and "restored_version" in job["rollback"]
    actions = [e["action"] for e in db.rows("SELECT action FROM events")]
    assert "job.rollback" in actions and "incident.created" in actions


@pytest.mark.requires_llm
def test_forced_real_mode_blocks_unconfigured_target(monkeypatch, tmp_path):
    seed.reset()
    monkeypatch.setenv("PATCHPILOT_TARGETS_FILE", str(tmp_path / "none.json"))
    monkeypatch.setenv("PATCHPILOT_TRANSPORT", "real")
    summary = orch.run(kind="manual", finding_ids=["f-002"])
    assert summary["failed"] == 1 and summary["verified"] == 0
    row = db.one("SELECT status, evidence FROM findings WHERE id='f-002'")
    assert row["status"] == "failed"
    evidence = json.loads(row["evidence"])
    assert evidence["failure_class"] == "target_not_configured" and evidence["stage"] == "precheck"
    job = db.one("SELECT * FROM jobs WHERE finding_id='f-002'")
    assert job["execution_mode"] == "real" and job["status"] == "failed" and "precheck failed" in job["error"]
    actions = [e["action"] for e in db.rows("SELECT action FROM events")]
    assert "incident.created" in actions and "job.rollback" not in actions

    # auto mode + no targets -> the same finding follows the simulated demo path
    monkeypatch.setenv("PATCHPILOT_TRANSPORT", "auto")
    summary2 = orch.run(kind="manual", finding_ids=["f-002"])
    assert summary2["verified"] == 1
    assert db.one("SELECT execution_mode FROM jobs WHERE finding_id='f-002' ORDER BY rowid DESC LIMIT 1")["execution_mode"] == "simulated"


def test_transport_api_and_script_download():
    from fastapi.testclient import TestClient
    from app.main import app

    with TestClient(app) as c:
        c.post("/api/lab/reset")
        t = c.get("/api/transport").json()
        assert t["mode"] in {"auto", "real", "simulated"} and "targets" in t and "targetsFile" in t
        meta = c.get("/api/meta").json()
        assert meta["mode"]["execution"] == "simulated"  # no targets configured in tests
        integ = c.get("/api/integrations").json()
        ids = {i["id"] for i in integ["items"]}
        assert "transport" in ids
        script = c.get("/api/scripts/trivy_push.py")
        assert script.status_code == 200 and "def main()" in script.text and "source" in script.text
        assert "attachment" in script.headers.get("content-disposition", "")
        setup = c.get("/api/scripts/linux_setup.sh")
        assert setup.status_code == 200 and "sudoers.d/patchpilot" in setup.text and "SETENV" in setup.text
        assert "trivy_push.py" in setup.text and "attachment" in setup.headers.get("content-disposition", "")
        ps1 = c.get("/api/scripts/add_linux_target.ps1")
        assert ps1.status_code == 200 and "targets.json" in ps1.text and "known_hosts" in ps1.text

