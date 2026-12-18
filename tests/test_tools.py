from __future__ import annotations

import json
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from app.db import Database
from app.kg import KnowledgeGraph
from app.tools import build_registry
from app.tools.base import ToolContext, ToolFailure

from conftest import FakeSSHTransport, FakeWinRMTransport


def make_ctx(cfg, tmp_path, ssh=None, winrm=None, dry_run=False):
    db = Database(tmp_path / "data" / "tools.db")
    kg = KnowledgeGraph(db)
    reg = build_registry(cfg, ssh_transport=ssh or FakeSSHTransport(lambda c, k: {}),
                         winrm_transport=winrm or FakeWinRMTransport(lambda s, k: {}))
    run_id = db.create_run("test", mode=cfg.mode, dry_run=dry_run)
    ctx = ToolContext(run_id=run_id, agent_id=None, config=cfg, db=db, kg=kg, dry_run=dry_run)
    return reg, ctx, db, kg


def call(reg, ctx, tool_name, **args):
    return reg.call(tool_name, ctx, args)


# --------------------------------------------------------------------------- discovery
def _linux_handler(command: str, info: dict):
    if command.startswith("hostname; echo '---'"):
        return {"stdout": "lab-infra-01\n---\nLinux 5.15.0-91-generic x86_64\n---\nNAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 22.04.3 LTS\"\nID=ubuntu\n"}
    if "nproc" in command and "free -m" in command:
        return {"stdout": "4\n---\nMem:           7936        1200        5000        100 2000 6100\n---\n/dev/sda1 50000000 10000000 38000000 21% /\n"}
    if command.startswith("for c in apt-get"):
        return {"stdout": "/usr/bin/apt-get\n/usr/bin/dpkg-query\n/usr/bin/systemctl\n"}
    if command.startswith("dpkg-query"):
        return {"stdout": "openssl\t3.0.2-0ubuntu1.10\nnginx\t1.18.0-6ubuntu14.4\npostgresql\t14.9-0ubuntu0.22.04.1\n"}
    if "systemctl list-units" in command:
        return {"stdout": "nginx.service loaded active running A high performance web server\npostgresql.service loaded active running PostgreSQL RDBMS\n"}
    if command.startswith("ss -ltnH"):
        return {"stdout": "LISTEN 0 511 0.0.0.0:80 0.0.0.0:*\nLISTEN 0 244 127.0.0.1:5432 0.0.0.0:*\n"}
    if "reboot-required" in command:
        return {"stdout": "no\n"}
    return {"stdout": ""}


def test_discover_target_linux_with_fake_ssh(cfg, tmp_path):
    ssh = FakeSSHTransport(_linux_handler)
    reg, ctx, db, kg = make_ctx(cfg, tmp_path, ssh=ssh)
    res = call(reg, ctx, "discover_target", target_id="lab-linux")
    assert res.ok, res.error
    d = res.data
    assert d["hostname"] == "lab-infra-01" and d["packageManager"] == "apt"
    assert d["packageCount"] == 3 and d["os"] == "Ubuntu 22.04.3 LTS"
    assert [s["name"] for s in d["services"]] == ["nginx", "postgresql"]
    assert {p["port"] for p in d["listeningPorts"]} == {80, 5432}
    assert d["rebootRequired"] is False and d["snapshotId"]
    # inventory read tool
    inv = call(reg, ctx, "read_inventory", target_id="lab-linux", section="packages", search="nginx")
    assert inv.ok and len(inv.data["packages"]) == 1 and inv.data["packages"][0]["version"] == "1.18.0-6ubuntu14.4"
    inv_all = call(reg, ctx, "read_inventory", target_id="lab-linux", section="all")
    assert inv_all.ok and inv_all.data["inventory"]["packagesCount"] == 3
    bad = call(reg, ctx, "read_inventory", target_id="lab-linux", section="nonsense")
    assert not bad.ok
    # graph populated
    stats = kg.stats()
    assert stats["byKind"]["target"] == 1 and stats["byKind"]["package"] == 3
    assert stats["byKind"]["service"] == 2


def _docker_handler(command: str, info: dict):
    if command.startswith("for c in apt-get"):
        return {"stdout": "/usr/bin/apt-get\n/usr/bin/dpkg-query\n/usr/bin/systemctl\n/usr/bin/docker\n"}
    if "docker ps -a" in command:
        return {"stdout": '{"Names":"juice-shop","Image":"bkimminich/juice-shop:old","State":"running","Status":"Up 2 hours","Ports":"0.0.0.0:3000->3000/tcp","ID":"abc123"}\n'}
    if "docker images" in command:
        return {"stdout": '{"Repository":"bkimminich/juice-shop","Tag":"old","ID":"sha256:img1","Size":"300MB","Digest":"<none>"}\n'}
    return _linux_handler(command, info)


def test_discover_docker_host_populates_containers(cfg, tmp_path):
    ssh = FakeSSHTransport(_docker_handler)
    reg, ctx, db, kg = make_ctx(cfg, tmp_path, ssh=ssh)
    res = call(reg, ctx, "discover_target", target_id="lab-docker")
    assert res.ok, res.error
    assert len(res.data["containers"]) == 1
    c = res.data["containers"][0]
    assert c["name"] == "juice-shop" and c["image"] == "bkimminich/juice-shop:old"
    assert len(res.data["images"]) == 1
    assert kg.stats()["byKind"]["container"] == 1
    # target key in graph has docker kind
    node = kg.get_node("target", "lab-docker")
    assert node and node["properties"]["kind"] == "docker-host"


def _k8s_handler(command: str, info: dict):
    if "kubectl" in command and "get deployments,statefulsets,daemonsets" in command:
        return {"stdout": json.dumps({"items": [{
            "kind": "Deployment", "metadata": {"name": "juice-shop", "namespace": "lab"},
            "spec": {"replicas": 1, "template": {"spec": {"containers": [{"name": "juice-shop", "image": "bkimminich/juice-shop:old"}]}}},
            "status": {"readyReplicas": 1}}]})}
    if "kubectl" in command and "get pods" in command:
        return {"stdout": json.dumps({"items": [{
            "metadata": {"name": "juice-shop-abc", "namespace": "lab"},
            "status": {"phase": "Running", "containerStatuses": [{"name": "juice-shop", "image": "bkimminich/juice-shop:old", "ready": True, "restartCount": 0}]}}]})}
    return _docker_handler(command, info)


def test_discover_kubernetes_workloads(cfg, tmp_path):
    ssh = FakeSSHTransport(_k8s_handler)
    reg, ctx, db, kg = make_ctx(cfg, tmp_path, ssh=ssh)
    res = call(reg, ctx, "discover_target", target_id="lab-k8s")
    assert res.ok, res.error
    assert res.data["workloads"][0]["name"] == "juice-shop"
    assert res.data["workloads"][0]["containers"][0]["image"] == "bkimminich/juice-shop:old"
    assert res.data["pods"][0]["phase"] == "Running"
    assert any("KUBECONFIG=/etc/rancher/k3s/k3s.yaml" in c["command"] for c in ssh.calls)
    assert kg.stats()["byKind"]["k8s_workload"] == 1


def test_discover_windows_with_fake_winrm(cfg, tmp_path):
    payload = {
        "hostname": "LAB-WIN-01",
        "os": {"caption": "Microsoft Windows Server 2022 Datacenter", "version": "10.0.20348", "build": "20348", "lastBoot": "2026-12-01"},
        "cpuCount": 2, "memoryMb": 4096,
        "hotfixes": [{"HotFixID": "KB5041585", "Description": "Security Update", "InstalledOn": "/Date(1700000000000)/"}],
        "pendingUpdates": [{"Title": "2026-12 Cumulative Update", "KB": "KB5049999", "Severity": "Critical", "SizeBytes": 123456}],
        "services": [{"Name": "W3SVC", "DisplayName": "World Wide Web Publishing Service"}],
        "listeningPorts": [{"LocalAddress": "0.0.0.0", "LocalPort": 5986, "OwningProcess": 4}],
        "psVersion": "5.1",
    }
    winrm = FakeWinRMTransport(lambda script, info: {"stdout": "WARNING x\n" + json.dumps(payload)})
    reg, ctx, db, kg = make_ctx(cfg, tmp_path, winrm=winrm)
    res = call(reg, ctx, "discover_target", target_id="lab-win")
    assert res.ok, res.error
    d = res.data
    assert d["hostname"] == "LAB-WIN-01" and d["osBuild"] == "20348"
    assert d["hotfixes"][0]["id"] == "KB5041585"
    assert d["pendingUpdates"][0]["kbs"] == ["KB5049999"]
    assert d["services"][0]["name"] == "W3SVC"
    assert kg.get_node("target", "lab-win") is not None


# --------------------------------------------------------------------------- linux patching
class LinuxPatchHandler:
    def __init__(self):
        self.installed = {"openssl": "3.0.2-0ubuntu1.10"}
        self.commands = []

    def __call__(self, command: str, info: dict):
        self.commands.append((command, info.get("sudo", False)))
        if command.startswith("for c in apt-get"):
            return {"stdout": "apt-get\n"}
        if command.startswith("dpkg-query -W -f='${Version}'"):
            pkg = command.split("'")[-1].split()[0].strip("'")
            pkg = command.replace("2>/dev/null", "").strip().split()[-1].strip("'")
            # simpler parse last quoted token
            tokens = [tok for tok in command.split("'") if tok.strip()]
            pkg = tokens[-1].split()[0] if tokens else ""
            return {"exitCode": 0 if pkg in self.installed else 1, "stdout": self.installed.get(pkg, "")}
        if command.startswith("apt-cache policy"):
            return {"stdout": "  Candidate: 3.0.2-0ubuntu1.15\n"}
        if "apt-get update" in command:
            return {"stdout": "Hit:1 http://archive.ubuntu.com/ubuntu jammy InRelease\n"}
        if "apt-get install" in command:
            if "openssl=3.0.2-0ubuntu1.15" in command or "openssl" in command:
                self.installed["openssl"] = "3.0.2-0ubuntu1.15"
                return {"stdout": "Setting up openssl (3.0.2-0ubuntu1.15) ...\n"}
            return {"exitCode": 100, "stderr": "E: Unable to locate package"}
        if "systemctl restart nginx" in command:
            return {"stdout": ""}
        if "systemctl is-active nginx" in command:
            return {"stdout": "active\n"}
        return {"stdout": ""}


def test_linux_package_tools_upgrade_and_rollback(cfg, tmp_path):
    handler = LinuxPatchHandler()
    ssh = FakeSSHTransport(handler)
    reg, ctx, db, kg = make_ctx(cfg, tmp_path, ssh=ssh)
    info = call(reg, ctx, "linux_get_package", target_id="lab-linux", package="openssl")
    assert info.ok and info.data["installedVersion"] == "3.0.2-0ubuntu1.10" and info.data["candidateVersion"] == "3.0.2-0ubuntu1.15"
    res = call(reg, ctx, "linux_apply_upgrade", target_id="lab-linux", packages=["openssl"],
               versions={"openssl": "3.0.2-0ubuntu1.15"}, restart_services=["nginx"])
    assert res.ok, res.error
    assert res.data["success"] is True and res.data["manager"] == "apt"
    assert res.data["before"]["openssl"] == "3.0.2-0ubuntu1.10"
    assert res.data["after"]["openssl"] == "3.0.2-0ubuntu1.15"
    assert res.data["changed"] == ["openssl"]
    assert res.data["restartedServices"][0]["activeState"] == "active"
    assert res.data["snapshotId"]
    assert any(sudo for _, sudo in handler.commands)
    # command validation
    bad = call(reg, ctx, "linux_apply_upgrade", target_id="lab-linux", packages=["openssl; rm -rf /"])
    assert not bad.ok and "invalid package" in bad.error
    # rollback
    rb = call(reg, ctx, "linux_rollback_packages", target_id="lab-linux", versions={"openssl": "3.0.2-0ubuntu1.10"})
    assert rb.ok and rb.data["success"] is True
    assert "apt-get install --allow-downgrades" in rb.data["commands"][0]["command"]
    # dry-run blocks mutating upgrade
    reg_dry, ctx_dry, _, _ = make_ctx(cfg, tmp_path / "dry", ssh=FakeSSHTransport(handler), dry_run=True)
    dry = call(reg_dry, ctx_dry, "linux_apply_upgrade", target_id="lab-linux", packages=["openssl"])
    assert dry.ok and dry.meta.get("blocked") is True and dry.data["wouldCall"] == "linux_apply_upgrade"


# --------------------------------------------------------------------------- windows patching
def test_windows_update_tools(cfg, tmp_path):
    calls = []

    def handler(script, info):
        calls.append(script)
        if "toInstall.Count -eq 0" in script:
            return {"stdout": json.dumps({"matched": [{"title": "Cumulative", "kbs": ["KB5049999"]}],
                                          "downloadResultCode": 2, "installResultCode": 2, "rebootRequired": True,
                                          "installed": [{"title": "Cumulative", "kbs": ["KB5049999"], "resultCode": 2, "hResult": 0}],
                                          "failed": []})}
        if "Get-HotFix -Id $kb" in script:
            return {"stdout": json.dumps({"kb": "KB5049999", "installed": True, "hotfix": {"HotFixID": "KB5049999"}, "rebootPending": True})}
        if "wusa.exe" in script:
            return {"stdout": json.dumps({"kb": "KB5049999", "exitCode": 3010, "rebootPending": True})}
        if "CreateUpdateSearcher" in script:
            return {"stdout": json.dumps({"updates": [{"title": "Cumulative", "kb": ["KB5049999"], "severity": "Critical",
                                                       "sizeBytes": 12345, "rebootBehavior": 1, "canRequestUserInput": False,
                                                       "eulaAccepted": True}],
                                          "hotfixes": [{"HotFixID": "KB5041585"}], "updateCount": 1, "resultCode": 2,
                                          "rebootPending": False})}
        return {"stdout": "{}"}

    winrm = FakeWinRMTransport(handler)
    reg, ctx, db, kg = make_ctx(cfg, tmp_path, winrm=winrm)
    lst = call(reg, ctx, "windows_list_updates", target_id="lab-win")
    assert lst.ok and lst.data["updateCount"] == 1 and lst.data["updates"][0]["kbs"] == ["KB5049999"]
    inst = call(reg, ctx, "windows_install_updates", target_id="lab-win", kb_articles=["kb-5049999"])
    assert inst.ok, inst.error
    assert inst.data["requestedKbs"] == ["KB5049999"]
    assert inst.data["installed"][0]["kbs"] == ["KB5049999"] and inst.data["rebootRequired"] is True
    ver = call(reg, ctx, "windows_verify_kb", target_id="lab-win", kb="5049999")
    assert ver.ok and ver.data["installed"] is True
    un = call(reg, ctx, "windows_uninstall_kb", target_id="lab-win", kb="KB5049999")
    assert un.ok and un.data["exitCode"] == 3010
    bad = call(reg, ctx, "windows_install_updates", target_id="lab-win", kb_articles=None, all_updates=False)
    assert not bad.ok
    badkb = call(reg, ctx, "windows_verify_kb", target_id="lab-win", kb="KB; rm -rf")
    assert not badkb.ok and "invalid KB" in badkb.error


# --------------------------------------------------------------------------- docker
class DockerHandler:
    def __init__(self, fail_run=False):
        self.fail_run = fail_run
        self.state = "old"
        self.commands = []
        self.inspect_json = [{
            "Id": "old-container-id", "Name": "/juice-shop",
            "Config": {"Image": "bkimminich/juice-shop:old", "Env": ["NODE_ENV=production", "PORT=3000"],
                       "Cmd": None, "Entrypoint": None},
            "HostConfig": {"PortBindings": {"3000/tcp": [{"HostIp": "", "HostPort": "3000"}]}, "Binds": [],
                           "RestartPolicy": {"Name": "unless-stopped"}, "NetworkMode": "bridge"},
            "NetworkSettings": {"Networks": {"bridge": {}}},
            "State": {"Status": "running", "Running": True, "ExitCode": 0, "StartedAt": "2026-01-01T00:00:00Z"},
        }]

    def __call__(self, command: str, info: dict):
        self.commands.append(command)
        if command.startswith("docker inspect --format"):
            if self.state == "new-running":
                return {"stdout": "running|healthy|0\n"}
            if self.state == "old-running":
                return {"stdout": "running||0\n"}
            return {"stdout": "running||0\n"}
        if command.strip() == "docker inspect juice-shop":
            return {"stdout": json.dumps(self.inspect_json)}
        if command.startswith("docker image inspect"):
            return {"stdout": json.dumps({"Id": "sha256:imgdigest", "RepoDigests": ["bkimminich/juice-shop@sha256:abc"]})}
        if command.startswith("docker pull"):
            return {"stdout": "Pull complete\n"}
        if command.startswith("docker stop juice-shop"):
            return {"stdout": "juice-shop\n"}
        if command.startswith("docker rename juice-shop juice-shop-patchpilot-prev"):
            self.state = "no-container"
            return {"stdout": ""}
        if command.startswith("docker run -d --name juice-shop"):
            if self.fail_run:
                return {"exitCode": 125, "stderr": "docker: Error response from daemon: port already allocated"}
            self.state = "new-running"
            return {"stdout": "newcontainerid123\n"}
        if command.startswith("docker rm -f juice-shop"):
            return {"stdout": "juice-shop\n"}
        if command.startswith("docker rename juice-shop-patchpilot-prev") and command.endswith(" juice-shop"):
            self.state = "old-running"
            return {"stdout": ""}
        if command.startswith("docker start juice-shop"):
            self.state = "old-running"
            return {"stdout": "juice-shop\n"}
        if command.startswith("docker ps -a"):
            return {"stdout": '{"Names":"juice-shop","Image":"bkimminich/juice-shop:old","State":"running"}\n'}
        if command.startswith("docker logs"):
            return {"stdout": "listening on 3000\n"}
        return {"stdout": ""}


def test_docker_tools_update_restore_and_failure(cfg, tmp_path):
    h = DockerHandler()
    ssh = FakeSSHTransport(h)
    reg, ctx, db, kg = make_ctx(cfg, tmp_path, ssh=ssh)
    lst = call(reg, ctx, "docker_list", target_id="lab-docker")
    assert lst.ok and len(lst.data["containers"]) == 1
    ins = call(reg, ctx, "docker_inspect", target_id="lab-docker", container="juice-shop")
    assert ins.ok and ins.data["image"] == "bkimminich/juice-shop:old" and ins.data["ports"]["3000/tcp"][0]["HostPort"] == "3000"
    logs = call(reg, ctx, "docker_logs", target_id="lab-docker", container="juice-shop")
    assert logs.ok and "listening" in logs.data["logsTail"]
    upd = call(reg, ctx, "docker_update_container_image", target_id="lab-docker", container="juice-shop",
               new_image="bkimminich/juice-shop:new", wait_seconds=1)
    assert upd.ok, upd.error
    assert upd.data["rollback"]["previousContainer"].startswith("juice-shop-patchpilot-prev-")
    assert upd.data["rollback"]["previousImage"] == "bkimminich/juice-shop:old"
    assert upd.data["state"]["status"] == "running" and upd.data["state"]["health"] == "healthy"
    run_cmd = next(c for c in h.commands if c.startswith("docker run"))
    assert "-p 3000:3000" in run_cmd and "-e NODE_ENV=production" in run_cmd and "bkimminich/juice-shop:new" in run_cmd
    # restore
    h.state = "new-running"
    rb = call(reg, ctx, "docker_restore_container", target_id="lab-docker", container="juice-shop",
              previous_container=upd.data["rollback"]["previousContainer"])
    assert rb.ok and rb.data["ok"] is True and h.state == "old-running"

    # failure of new container auto-restores previous
    h2 = DockerHandler(fail_run=True)
    reg2, ctx2, _, _ = make_ctx(cfg, tmp_path / "fail", ssh=FakeSSHTransport(h2))
    fail = call(reg2, ctx2, "docker_update_container_image", target_id="lab-docker", container="juice-shop",
                new_image="bkimminich/juice-shop:broken", wait_seconds=1)
    assert fail.ok is False and "restored previous container: True" in fail.error
    assert h2.state == "old-running"
    assert any(c.startswith("docker rename juice-shop-patchpilot-prev") for c in h2.commands)
    # dry run never executes
    regd, ctxd, _, _ = make_ctx(cfg, tmp_path / "dry", ssh=FakeSSHTransport(h), dry_run=True)
    dry = call(regd, ctxd, "docker_update_container_image", target_id="lab-docker", container="juice-shop", new_image="x:2")
    assert dry.meta.get("blocked") is True


# --------------------------------------------------------------------------- k8s
class K8sHandler:
    def __init__(self):
        self.image = "bkimminich/juice-shop:old"
        self.commands = []

    def __call__(self, command: str, info: dict):
        self.commands.append(command)
        if "get deployment juice-shop" in command and "-o json" in command:
            return {"stdout": json.dumps({
                "kind": "Deployment", "metadata": {"name": "juice-shop", "namespace": "lab"},
                "spec": {"replicas": 1, "selector": {"matchLabels": {"app": "juice-shop"}},
                         "template": {"spec": {"containers": [{"name": "juice-shop", "image": self.image}]}}},
                "status": {"readyReplicas": 1}})}
        if "kubectl" in command and "set image deployment/juice-shop juice-shop=" in command:
            self.image = command.split("juice-shop=")[1].split()[0]
            return {"stdout": "deployment.apps/juice-shop image updated\n"}
        if "rollout status deployment/juice-shop" in command:
            return {"stdout": 'deployment "juice-shop" successfully rolled out\n'}
        if "rollout undo deployment/juice-shop" in command:
            self.image = "bkimminich/juice-shop:old"
            return {"stdout": "deployment.apps/juice-shop rolled back\n"}
        if "get pods" in command and "-o json" in command:
            return {"stdout": json.dumps({"items": [{
                "metadata": {"name": "juice-shop-xyz", "namespace": "lab"},
                "status": {"phase": "Running", "containerStatuses": [{"name": "juice-shop", "image": self.image, "ready": True, "restartCount": 0}]}}]})}
        if "get deployments,statefulsets,daemonsets" in command:
            return {"stdout": json.dumps({"items": [{
                "kind": "Deployment", "metadata": {"name": "juice-shop", "namespace": "lab"},
                "spec": {"replicas": 1, "template": {"spec": {"containers": [{"name": "juice-shop", "image": self.image}]}}},
                "status": {"readyReplicas": 1}}]})}
        if "logs" in command:
            return {"stdout": "server started on 3000\n"}
        return {"stdout": ""}


def test_k8s_tools_rollout_undo_and_list(cfg, tmp_path):
    h = K8sHandler()
    reg, ctx, db, kg = make_ctx(cfg, tmp_path, ssh=FakeSSHTransport(h))
    lst = call(reg, ctx, "k8s_list_workloads", target_id="lab-k8s")
    assert lst.ok and lst.data["workloads"][0]["name"] == "juice-shop"
    assert lst.data["pods"][0]["phase"] == "Running"
    upd = call(reg, ctx, "k8s_set_image", target_id="lab-k8s", namespace="lab", kind="deployment",
               name="juice-shop", container="juice-shop", image="bkimminich/juice-shop:new", timeout_seconds=5)
    assert upd.ok, upd.error
    assert upd.data["previousImage"] == "bkimminich/juice-shop:old"
    assert upd.data["newImage"] == "bkimminich/juice-shop:new"
    assert upd.data["rolloutOk"] is True and h.image == "bkimminich/juice-shop:new"
    assert upd.data["rollback"]["previousImage"] == "bkimminich/juice-shop:old"
    assert all("KUBECONFIG=/etc/rancher/k3s/k3s.yaml" in c for c in h.commands)
    undo = call(reg, ctx, "k8s_rollout_undo", target_id="lab-k8s", namespace="lab", kind="deployment", name="juice-shop")
    assert undo.ok and undo.data["rolloutOk"] is True and h.image == "bkimminich/juice-shop:old"
    logs = call(reg, ctx, "k8s_logs", target_id="lab-k8s", namespace="lab", kind="deployment", workload="juice-shop", tail=50)
    assert logs.ok and "server started" in logs.data["logsTail"]
    bad = call(reg, ctx, "k8s_set_image", target_id="lab-k8s", name="juice-shop;rm", container="c", image="i:1")
    assert not bad.ok and "invalid" in bad.error
    ps = call(reg, ctx, "k8s_rollout_status", target_id="lab-k8s", namespace="lab", name="juice-shop")
    assert ps.ok and ps.data["rolloutOk"] is True


# --------------------------------------------------------------------------- scanner
def _sample_trivy(artifact="bkimminich/juice-shop:old"):
    return {
        "SchemaVersion": 2, "ArtifactName": artifact, "ArtifactType": "container_image",
        "Results": [{"Target": "app/package-lock.json", "Class": "lang-pkgs", "Type": "npm", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2024-9999", "PkgName": "lodash", "InstalledVersion": "4.17.15",
             "FixedVersion": "4.17.21", "Severity": "CRITICAL", "Title": "prototype pollution",
             "CVSS": {"nvd": {"V3Score": 9.8}}}]}],
    }


def test_scanner_local_image_scan_and_persistence(cfg, tmp_path, monkeypatch):
    class Completed:
        def __init__(self, out, err="", code=0):
            self.returncode, self.stdout, self.stderr = code, out, err

    calls = []

    def fake_run(args, **kwargs):
        calls.append(args)
        return Completed(json.dumps(_sample_trivy()))

    import app.tools.scanner as scanner_mod
    monkeypatch.setattr(scanner_mod.subprocess, "run", fake_run)
    reg, ctx, db, kg = make_ctx(cfg, tmp_path)
    res = call(reg, ctx, "trivy_scan_image", image="bkimminich/juice-shop:old")
    assert res.ok, res.error
    assert res.data["total"] == 1 and res.data["bySeverity"] == {"critical": 1}
    assert res.data["rawRef"] and res.data["findings"][0]["cveIds"] == ["CVE-2024-9999"]
    assert calls[0][:2] == ["trivy", "image"] and calls[0][-1] == "bkimminich/juice-shop:old"
    rows = db.list_findings()
    assert len(rows) == 1 and rows[0]["severity"] == "critical" and rows[0]["package_name"] == "lodash"
    assert kg.stats()["byKind"]["finding"] == 1
    lf = call(reg, ctx, "list_findings", severity="critical")
    assert lf.ok and lf.data["count"] == 1
    gf = call(reg, ctx, "get_finding", finding_id=rows[0]["id"])
    assert gf.ok and gf.data["fixedVersions"] == ["4.17.21"]
    upd = call(reg, ctx, "update_finding_status", finding_id=rows[0]["id"], status="fixed", note="updated image")
    assert upd.ok and db.get_finding(rows[0]["id"])["status"] == "fixed"


def test_scanner_remote_rootfs_and_errors(cfg, tmp_path):
    ssh = FakeSSHTransport(lambda cmd, info: {"stdout": json.dumps(_sample_trivy("lab-linux"))})
    reg, ctx, db, kg = make_ctx(cfg, tmp_path, ssh=ssh)
    res = call(reg, ctx, "trivy_scan_host", target_id="lab-linux")
    assert res.ok, res.error and res.data["total"] == 1
    assert "rootfs" in ssh.calls[0]["command"] and "trivy rootfs" in ssh.calls[0]["command"]
    assert res.data["findings"][0]["target"]["targetId"] == "lab-linux"
    # malformed trivy output -> explicit tool error, not crash
    ssh_bad = FakeSSHTransport(lambda cmd, info: {"stdout": "FATAL failed to download DB", "stderr": "network error", "exitCode": 1})
    reg2, ctx2, _, _ = make_ctx(cfg, tmp_path / "bad", ssh=ssh_bad)
    bad = call(reg2, ctx2, "trivy_scan_host", target_id="lab-linux")
    assert bad.ok is False and "did not return valid JSON" in bad.error


# --------------------------------------------------------------------------- http probes
def test_http_probe_and_service_probe(cfg, tmp_path):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/health":
                body = b'{"status":"ok"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(503)
                self.end_headers()
                self.wfile.write(b"down")

        def log_message(self, *args):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        reg, ctx, _, _ = make_ctx(cfg, tmp_path)
        ok = call(reg, ctx, "http_probe", url=f"http://127.0.0.1:{port}/health", expect_status=200)
        assert ok.ok and ok.data["statusCode"] == 200 and ok.data["statusMatches"] is True and ok.data["json"]["status"] == "ok"
        bad = call(reg, ctx, "http_probe", url=f"http://127.0.0.1:{port}/other", expect_status=[200, 204])
        assert bad.ok and bad.data["statusCode"] == 503 and bad.data["statusMatches"] is False
        refused = call(reg, ctx, "http_probe", url="http://127.0.0.1:1/none", timeout=2)
        assert refused.ok is False and "HTTP probe failed" in refused.error
        svc = call(reg, ctx, "probe_service", target_id="lab-linux", service_name="nginx",
                   url_override=f"http://127.0.0.1:{port}", method="GET")
        # healthPath defaults "/" -> handler returns 503; request itself succeeded
        assert svc.ok and svc.data["statusCode"] == 503
        missing = call(reg, ctx, "probe_service", target_id="lab-linux", service_name="nope")
        assert not missing.ok
        tcp = call(reg, ctx, "tcp_probe", host="127.0.0.1", port=port)
        assert tcp.ok and tcp.data["reachable"] is True
    finally:
        srv.shutdown()
        srv.server_close()


# --------------------------------------------------------------------------- graph tools
def test_graph_tools_record_query_neighbors(cfg, tmp_path):
    reg, ctx, db, kg = make_ctx(cfg, tmp_path)
    rec = call(reg, ctx, "kg_record", kind="repo", key="github:lab-gh", name="lab repo",
               properties={"branch": "main"},
               edges=[{"dst_kind": "manifest", "dst_key": "github:lab-gh:package.json", "relation": "has_manifest"}])
    assert rec.ok and rec.data["nodeId"]
    q = call(reg, ctx, "kg_query", kind="repo")
    assert q.ok and q.data["count"] == 1
    nb = call(reg, ctx, "kg_neighbors", kind="repo", key="github:lab-gh", depth=1)
    assert nb.ok and any(n["kind"] == "manifest" for n in nb.data["nodes"])
    st = call(reg, ctx, "kg_stats")
    assert st.ok and st.data["nodes"] == 2 and st.data["edges"] == 1
    missing = call(reg, ctx, "kg_neighbors", kind="repo", key="missing")
    assert missing.ok is False
    br = call(reg, ctx, "kg_blast_radius", component_key="npm:lodash@4.17.15")
    assert br.ok and br.data["findings"] == []
