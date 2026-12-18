"""Real target discovery: host/service/package/container/kubernetes probes and CI repo discovery."""
from __future__ import annotations

import json
import re
from typing import Any

from ..config import AppConfig, TargetConfig
from ..models import ToolResult
from ..normalize import (parse_apk_info, parse_docker_json_lines, parse_dpkg_query, parse_json_tolerant,
                         parse_rpm_query)
from .base import ToolContext, ToolFailure, ToolSpec
from .ssh import SSHTransport
from .winrm import WinRMTransport

_VERSION_RE = re.compile(r"\d+(?:\.\d+)+")


def _safe_json(text: Any) -> Any:
    return parse_json_tolerant(text)


class DiscoveryService:
    def __init__(self, config: AppConfig, ssh_transport: SSHTransport, winrm_transport: WinRMTransport):
        self.config = config
        self.ssh = ssh_transport
        self.winrm = winrm_transport

    # ------------------------------------------------------------------ linux/docker/k8s
    def discover_linux(self, ctx: ToolContext, target: TargetConfig) -> dict[str, Any]:
        def run(cmd: str, timeout: float = 45.0) -> dict[str, Any]:
            try:
                return self.ssh.exec(target, cmd, timeout=timeout)
            except Exception as exc:
                return {"exitCode": -1, "stdout": "", "stderr": f"{type(exc).__name__}: {str(exc)[:300]}", "command": cmd}

        basics = run("hostname; echo '---'; uname -srm; echo '---'; cat /etc/os-release 2>/dev/null || true")
        hostname = (basics.get("stdout") or "unknown").splitlines()[0].strip() if basics.get("stdout") else target.host
        uname = ""
        os_release: dict[str, str] = {}
        lines = [ln for ln in (basics.get("stdout") or "").splitlines()]
        if "---" in lines:
            idx = [i for i, l in enumerate(lines) if l.strip() == "---"]
            if len(idx) >= 2:
                uname = " ".join(lines[idx[0] + 1:idx[1]]).strip()
                for ln in lines[idx[1] + 1:]:
                    if "=" in ln:
                        k, v = ln.split("=", 1)
                        os_release[k.strip()] = v.strip().strip('"')
        os_pretty = os_release.get("PRETTY_NAME") or os_release.get("NAME") or hostname
        resources = run("nproc 2>/dev/null; echo '---'; free -m 2>/dev/null | sed -n '2p'; echo '---'; df -Pk / 2>/dev/null | tail -n 1")
        res_lines = (resources.get("stdout") or "").splitlines()
        cpu = None
        memory_mb = None
        disk_root_kb = None
        try:
            if res_lines and res_lines[0].strip().isdigit():
                cpu = int(res_lines[0].strip())
            for ln in res_lines:
                parts = ln.split()
                if len(parts) >= 2 and parts[0] == "Mem:":
                    memory_mb = int(parts[1])
                if len(parts) >= 4 and parts[0].startswith("/"):
                    disk_root_kb = int(parts[3])
        except Exception:
            pass

        # tools present
        tools_out = run("for c in apt-get dnf yum apk zypper dpkg-query rpm docker podman kubectl trivy systemctl; do command -v $c 2>/dev/null || true; done")
        tools = {}
        for ln in (tools_out.get("stdout") or "").splitlines():
            ln = ln.strip()
            if ln:
                name = ln.replace("\\", "/").rsplit("/", 1)[-1]
                tools[name] = ln

        # packages
        pm = None
        packages: dict[str, str] = {}
        if "apt-get" in tools or "dpkg-query" in tools:
            pm = "apt"
            out = run("dpkg-query -W -f='${Package}\\t${Version}\\n' 2>/dev/null || true", 60)
            packages = parse_dpkg_query(out.get("stdout"))
        elif "rpm" in tools or "dnf" in tools or "yum" in tools:
            pm = "dnf" if "dnf" in tools else "yum" if "yum" in tools else "rpm"
            out = run("rpm -qa --qf '%{NAME}\\t%{VERSION}-%{RELEASE}\\n' 2>/dev/null || true", 60)
            packages = parse_rpm_query(out.get("stdout"))
        elif "apk" in tools:
            pm = "apk"
            out = run("apk info -v 2>/dev/null || true", 60)
            packages = parse_apk_info(out.get("stdout"))
        elif "zypper" in tools:
            pm = "zypper"
            out = run("rpm -qa --qf '%{NAME}\\t%{VERSION}-%{RELEASE}\\n' 2>/dev/null || true", 60)
            packages = parse_rpm_query(out.get("stdout"))

        # services
        svc_out = run("systemctl list-units --type=service --state=running --no-legend --plain 2>/dev/null | head -n 200 || service --status-all 2>/dev/null | head -n 200 || true")
        services = []
        for ln in (svc_out.get("stdout") or "").splitlines():
            s = ln.strip()
            if not s:
                continue
            parts = s.split()
            if len(parts) >= 4 and parts[0].endswith(".service"):
                services.append({"name": parts[0].removesuffix(".service"), "state": "running",
                                 "description": " ".join(parts[4:])[:200]})
            elif len(parts) >= 2 and parts[0].startswith("[") and parts[1] == "+":
                services.append({"name": parts[-1], "state": "running", "description": ""})
        # listening ports
        port_out = run("ss -ltnH 2>/dev/null || netstat -ltn 2>/dev/null || true")
        ports = []
        for ln in (port_out.get("stdout") or "").splitlines()[:200]:
            parts = ln.split()
            if not parts:
                continue
            for part in parts:
                m = re.match(r"^(.+):(\d+)$", part)
                if m and not part.endswith(":*"):
                    port_num = int(m.group(2))
                    if 0 < port_num < 65536:
                        ports.append({"address": m.group(1), "port": port_num})
                    break
        # reboot flag
        reboot_out = run("test -f /var/run/reboot-required && echo yes || echo no")
        reboot_required = (reboot_out.get("stdout") or "").strip() == "yes"

        containers: list[dict[str, Any]] = []
        images: list[dict[str, Any]] = []
        if "docker" in tools and target.kind in {"docker-host", "linux"}:
            ps_out = run("docker ps -a --format '{{json .}}' 2>/dev/null || true")
            for row in parse_docker_json_lines(ps_out.get("stdout")):
                containers.append({
                    "name": row.get("Names") or row.get("Name") or "",
                    "id": row.get("ID") or row.get("Id") or "",
                    "image": row.get("Image") or "",
                    "state": row.get("State") or row.get("Status") or "",
                    "status": row.get("Status") or "",
                    "ports": row.get("Ports") or "",
                    "labels": row.get("Labels") or "",
                })
            img_out = run("docker images --format '{{json .}}' 2>/dev/null || true")
            for row in parse_docker_json_lines(img_out.get("stdout")):
                images.append({"repository": row.get("Repository") or "", "tag": row.get("Tag") or "",
                               "id": row.get("ID") or "", "size": row.get("Size") or "",
                               "digest": row.get("Digest") or ""})
        workloads: list[dict[str, Any]] = []
        if target.kind == "kubernetes":
            kcfg = target.kubernetes.kubeconfigFile if target.kubernetes else None
            prefix = f"KUBECONFIG={kcfg} " if kcfg else ""
            ctxflag = f" --context {target.kubernetes.context}" if target.kubernetes and target.kubernetes.context else ""
            wl_out = run(f"{prefix}kubectl{ctxflag} get deployments,statefulsets,daemonsets -A -o json 2>/dev/null || true", 60)
            data = _safe_json(wl_out.get("stdout"))
            if isinstance(data, dict):
                for item in data.get("items") or []:
                    if not isinstance(item, dict):
                        continue
                    meta = item.get("metadata") or {}
                    spec = item.get("spec") or {}
                    status = item.get("status") or {}
                    tpl = ((spec.get("template") or {}).get("spec") or {})
                    workloads.append({
                        "kind": item.get("kind"), "name": meta.get("name"), "namespace": meta.get("namespace"),
                        "replicas": spec.get("replicas"), "readyReplicas": status.get("readyReplicas"),
                        "containers": [{"name": c.get("name"), "image": c.get("image")} for c in (tpl.get("containers") or []) if isinstance(c, dict)],
                    })
            pods_out = run(f"{prefix}kubectl{ctxflag} get pods -A -o json 2>/dev/null || true", 60)
            pdata = _safe_json(pods_out.get("stdout"))
            pods = []
            if isinstance(pdata, dict):
                for item in pdata.get("items") or []:
                    if not isinstance(item, dict):
                        continue
                    meta = item.get("metadata") or {}
                    st = item.get("status") or {}
                    pods.append({"name": meta.get("name"), "namespace": meta.get("namespace"),
                                 "phase": st.get("phase"),
                                 "containers": [{"name": c.get("name"), "image": c.get("image"), "ready": c.get("ready")}
                                                for c in (st.get("containerStatuses") or []) if isinstance(c, dict)]})
        else:
            pods = []

        inventory = {
            "targetId": target.id, "kind": target.kind, "host": target.host, "hostname": hostname,
            "os": os_pretty, "osRelease": os_release, "kernel": uname, "cpuCount": cpu, "memoryMb": memory_mb,
            "diskRootKb": disk_root_kb, "packageManager": pm, "packageCount": len(packages),
            "packages": [{"name": k, "version": v} for k, v in sorted(packages.items())],
            "services": services[:200], "listeningPorts": ports[:200],
            "containers": containers, "images": images, "workloads": workloads, "pods": pods[:300],
            "tools": tools, "rebootRequired": reboot_required,
            "errors": [e for e in [basics.get("stderr"), svc_out.get("stderr")] if e and e.strip()][:5],
        }
        return inventory

    # ------------------------------------------------------------------ windows
    def discover_windows(self, ctx: ToolContext, target: TargetConfig) -> dict[str, Any]:
        script = r"""
$ErrorActionPreference = 'SilentlyContinue'
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$hotfix = @(Get-HotFix | Select-Object HotFixID, Description, InstalledOn)
$pending = @()
try {
  $s = New-Object -ComObject Microsoft.Update.Session
  $searcher = $s.CreateUpdateSearcher()
  $res = $searcher.Search("IsInstalled=0 and Type='Software'")
  foreach ($u in $res.Updates) {
    $pending += [pscustomobject]@{ Title = $u.Title; KB = @($u.KBArticleIDs); Severity = $u.MsrcSeverity; SizeBytes = $u.MaxDownloadSize }
  }
} catch {}
$svc = @(Get-Service | Where-Object { $_.Status -eq 'Running' } | Select-Object -First 200 Name, DisplayName)
$ports = @(Get-NetTCPConnection -State Listen | Select-Object -First 200 LocalAddress, LocalPort, OwningProcess)
$obj = [pscustomobject]@{
  hostname = $env:COMPUTERNAME
  os = [pscustomobject]@{ caption = $os.Caption; version = $os.Version; build = $os.BuildNumber; lastBoot = "$($os.LastBootUpTime)" }
  cpuCount = $cs.NumberOfLogicalProcessors
  memoryMb = [math]::Round($cs.TotalPhysicalMemory / 1MB)
  hotfixes = $hotfix
  pendingUpdates = $pending
  services = $svc
  listeningPorts = $ports
  psVersion = "$($PSVersionTable.PSVersion)"
}
$obj | ConvertTo-Json -Depth 6 -Compress
"""
        res = self.winrm.run_ps_retry(target, script, retries=1)
        data = _safe_json(res.get("stdout"))
        if not isinstance(data, dict):
            raise ToolFailure(f"Windows discovery returned non-JSON output (exit {res.get('exitCode')}): {str(res.get('stdout'))[:300]} {str(res.get('stderr'))[:200]}")
        def _list(value: Any) -> list[Any]:
            if value is None:
                return []
            return value if isinstance(value, list) else [value]
        pending = []
        for u in _list(data.get("pendingUpdates")):
            if not isinstance(u, dict):
                continue
            kb = u.get("KB")
            kb_list = kb if isinstance(kb, list) else ([kb] if kb else [])
            pending.append({"title": u.get("Title"), "kbs": [str(k) for k in kb_list if k],
                            "severity": u.get("Severity"), "sizeBytes": u.get("SizeBytes")})
        services = [{"name": s.get("Name"), "displayName": s.get("DisplayName"), "state": "running"}
                    for s in _list(data.get("services")) if isinstance(s, dict)]
        hotfixes = [{"id": h.get("HotFixID"), "description": h.get("Description"), "installedOn": str(h.get("InstalledOn") or "")}
                    for h in _list(data.get("hotfixes")) if isinstance(h, dict)]
        ports = []
        for p in _list(data.get("listeningPorts")):
            if isinstance(p, dict) and p.get("LocalPort") is not None:
                ports.append({"address": p.get("LocalAddress"), "port": p.get("LocalPort"), "pid": p.get("OwningProcess")})
        inventory = {
            "targetId": target.id, "kind": target.kind, "host": target.host,
            "hostname": data.get("hostname"), "os": (data.get("os") or {}).get("caption"),
            "osVersion": (data.get("os") or {}).get("version"), "osBuild": (data.get("os") or {}).get("build"),
            "lastBoot": (data.get("os") or {}).get("lastBoot"),
            "cpuCount": data.get("cpuCount"), "memoryMb": data.get("memoryMb"),
            "hotfixes": hotfixes, "pendingUpdates": pending, "services": services,
            "listeningPorts": ports, "psVersion": data.get("psVersion"), "packageManager": "windows",
        }
        return inventory

    def discover(self, ctx: ToolContext, target: TargetConfig) -> dict[str, Any]:
        if target.kind == "windows":
            return self.discover_windows(ctx, target)
        return self.discover_linux(ctx, target)


def _record_inventory_graph(ctx: ToolContext, target: TargetConfig, inv: dict[str, Any]) -> None:
    kg = ctx.kg
    tid = kg.upsert_node("target", target.id, name=target.host, target_id=target.id,
                         properties={"kind": target.kind, "host": target.host, "description": target.description,
                                     "tags": target.tags})
    host_key = inv.get("hostname") or target.host
    hid = kg.upsert_node("host", host_key, name=host_key, target_id=target.id,
                         properties={"hostname": host_key, "os": inv.get("os"), "kernel": inv.get("kernel"),
                                     "address": target.host, "cpuCount": inv.get("cpuCount"),
                                     "memoryMb": inv.get("memoryMb")})
    kg.add_edges_from_node(tid, "host", host_key, "resolves_to")
    if inv.get("packageManager") and isinstance(inv.get("packages"), list):
        pm = inv["packageManager"]
        for p in inv["packages"][:4000]:
            if not isinstance(p, dict) or not p.get("name"):
                continue
            pkg_key = f"{pm}:{p['name']}@{p.get('version') or '?'}"
            kg.add_edges_from_node(tid, "package", pkg_key, "installed_package",
                                   {"manager": pm, "name": p["name"], "version": p.get("version")})
    for s in inv.get("services") or []:
        if isinstance(s, dict) and s.get("name"):
            kg.add_edges_from_node(tid, "service", f"{target.id}:{s['name']}", "runs_service",
                                   {"name": s["name"], "state": s.get("state")})
    for c in inv.get("containers") or []:
        if isinstance(c, dict) and c.get("name"):
            cname = str(c["name"])
            ckey = f"{target.id}:{cname}"
            cid = kg.upsert_node("container", ckey, name=cname, target_id=target.id,
                                 properties={"image": c.get("image"), "state": c.get("state"), "id": c.get("id"),
                                             "status": c.get("status"), "ports": c.get("ports")})
            kg.add_edges_from_node(tid, "container", ckey, "runs_container")
            img_refs = kg.image_aliases(c.get("image"))
            for img_ref in img_refs:
                kg.add_edges_from_node(cid, "image", img_ref, "uses_image")
            # Every container-backed workload is also a service-graph root (its own per-service knowledge graph).
            skeys = f"{target.id}:{cname}"
            sid = kg.upsert_node("service", skeys, name=cname, target_id=target.id,
                                 properties={"serviceName": cname, "source": "docker-container", "container": cname,
                                             "image": c.get("image"), "state": c.get("state"), "ports": c.get("ports")})
            kg.add_edges_from_node(tid, "service", skeys, "runs_service", {"container": cname})
            kg.add_edges_from_node(sid, "container", ckey, "runs_in")
            for img_ref in img_refs:
                kg.add_edges_from_node(sid, "image", img_ref, "uses_image", {"container": cname})
    for w in inv.get("workloads") or []:
        if isinstance(w, dict) and w.get("name"):
            key = f"{target.id}:{w.get('namespace') or 'default'}/{w.get('kind') or 'workload'}/{w['name']}"
            wid = kg.upsert_node("k8s_workload", key, name=w["name"], target_id=target.id,
                                 properties={"namespace": w.get("namespace"), "kind": w.get("kind"),
                                             "replicas": w.get("replicas"), "readyReplicas": w.get("readyReplicas"),
                                             "containers": w.get("containers")})
            kg.add_edges_from_node(tid, "k8s_workload", key, "runs_workload")
            for c in w.get("containers") or []:
                if isinstance(c, dict) and c.get("image"):
                    kg.add_edges_from_node(wid, "image", c["image"], "uses_image", {"container": c.get("name")})
    if inv.get("pendingUpdates"):
        kg.upsert_node("target", target.id, properties={"pendingUpdates": len(inv["pendingUpdates"])})


def build_discovery_tools(config: AppConfig, ssh_transport: SSHTransport, winrm_transport: WinRMTransport) -> list[ToolSpec]:
    svc = DiscoveryService(config, ssh_transport, winrm_transport)

    def list_targets(ctx: ToolContext) -> ToolResult:
        out = []
        for t in config.targets:
            out.append({"id": t.id, "kind": t.kind, "host": t.host, "description": t.description, "tags": t.tags,
                        "services": [s.model_dump() for s in t.services]})
        repos = []
        for pname, prov in (("github", config.ci.github), ("gitlab", config.ci.gitlab)):
            if prov.enabled:
                for r in prov.repositories:
                    repos.append({"provider": pname, "id": r.id, "owner": r.owner, "name": r.name,
                                  "projectPath": r.projectPath, "projectId": r.projectId, "defaultBranch": r.defaultBranch})
        return ToolResult(ok=True, data={"targets": out, "ciRepositories": repos, "mode": config.mode,
                                         "dryRun": config.dryRun})

    def discover_target(ctx: ToolContext, target_id: str = "") -> ToolResult:
        t = ctx.target(target_id)
        inv = svc.discover(ctx, t)
        snap = ctx.snapshot(t.id, "inventory", inv, inv)
        _record_inventory_graph(ctx, t, inv)
        summary = {k: v for k, v in inv.items() if k not in {"packages"}}
        summary["packageSample"] = (inv.get("packages") or [])[:120]
        summary["packageCount"] = inv.get("packageCount", len(inv.get("packages") or []))
        summary["snapshotId"] = snap
        summary["truncated"] = {"packages": len(inv.get("packages") or []) > 120,
                                "hint": "use read_inventory(target_id, section='packages', search=..., limit=...) for more"}
        return ToolResult(ok=True, data=summary)

    def read_inventory(ctx: ToolContext, target_id: str = "", section: str = "all", search: str = "",
                       limit: int = 200) -> ToolResult:
        t = ctx.target(target_id)
        snap = ctx.db.latest_snapshot(t.id, "inventory")
        if snap is None:
            return ToolResult(ok=False, error=f"no inventory for target '{t.id}' yet; run discover_target first")
        inv = snap.get("parsed") or {}
        section = (section or "all").lower()
        limit = max(1, min(int(limit or 200), 5000))
        if section == "packages":
            pkgs = inv.get("packages") or []
            if search:
                q = search.lower()
                pkgs = [p for p in pkgs if q in str(p.get("name", "")).lower()]
            return ToolResult(ok=True, data={"targetId": t.id, "packageManager": inv.get("packageManager"),
                                             "total": len(inv.get("packages") or []), "returned": len(pkgs[:limit]),
                                             "packages": pkgs[:limit]})
        if section in inv:
            val = inv[section]
            if isinstance(val, list):
                return ToolResult(ok=True, data={"targetId": t.id, "section": section, "total": len(val),
                                                 "returned": len(val[:limit]), "items": val[:limit]})
            return ToolResult(ok=True, data={"targetId": t.id, "section": section, "value": val})
        if section != "all":
            return ToolResult(ok=False, error=f"unknown inventory section '{section}'. Available: {', '.join(sorted(inv.keys()))}")
        summary = {k: (len(v) if isinstance(v, list) else v) for k, v in inv.items() if k != "packages"}
        summary["packagesCount"] = len(inv.get("packages") or [])
        return ToolResult(ok=True, data={"targetId": t.id, "snapshotId": snap["id"], "inventory": summary})

    def discover_ci(ctx: ToolContext, repo_id: str | None = None) -> ToolResult:
        from .ci import build_ci_clients
        clients = build_ci_clients(config)
        if not clients:
            return ToolResult(ok=False, error="no CI providers/repositories enabled in config")
        targets = [c for c in clients if repo_id is None or c.repo.id == repo_id]
        if not targets:
            return ToolResult(ok=False, error=f"unknown or disabled ci repository '{repo_id}'")
        reports = []
        for client in targets:
            r = client.repo
            base_ref = r.defaultBranch
            try:
                tree = client.list_tree(base_ref)
                paths = [t.get("path", "") for t in tree if isinstance(t, dict)]
                manifests = [p for p in paths if re.search(r"(^|/)(package\.json|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|requirements[^/]*\.txt|pyproject\.toml|poetry\.lock|uv\.lock|go\.mod|go\.sum|pom\.xml|build\.gradle(?:\.kts)?|gradle\.lockfile|Gemfile(?:\.lock)?|composer\.(?:json|lock)|Cargo\.(?:toml|lock)|.*\.csproj)$", p, re.I)]
                ci_files = [p for p in paths if re.search(r"(^|/)(\.github/workflows/[^/]+|\.gitlab-ci\.yml|Jenkinsfile|azure-pipelines\.yml|bitbucket-pipelines\.yml)$", p, re.I)]
                dockerfiles = [p for p in paths if re.search(r"(^|/)(Dockerfile[^/]*|docker-compose[^/]*\.ya?ml|compose\.ya?ml)$", p, re.I)]
                readme = [p for p in paths if re.match(r"(^|/)README(\.md)?$", p, re.I)]
                entry = {"provider": client.provider, "repo": r.id, "defaultBranch": base_ref, "fileCount": len(paths),
                         "manifests": manifests[:100], "ciFiles": ci_files[:50], "dockerfiles": dockerfiles[:50],
                         "readme": readme[:3], "samplePaths": paths[:80]}
                # fetch CI/manifests content snippets (bounded)
                manifest_contents = {}
                for p in manifests[:8] + ci_files[:6] + dockerfiles[:4]:
                    try:
                        content = client.get_file(p, base_ref)
                        manifest_contents[p] = content[:20000]
                    except Exception as exc:
                        manifest_contents[p] = f"<error reading: {type(exc).__name__}: {str(exc)[:120]}>"
                entry["contents"] = manifest_contents
                snap = ctx.snapshot(None, "ci_discovery", {"tree": tree, "contents": manifest_contents},
                                    {"provider": client.provider, "repo": r.id})
                entry["snapshotId"] = snap
                # graph
                rk = f"{client.provider}:{r.id}"
                rid = ctx.kg.upsert_node("repository", rk, name=f"{client.provider}:{r.id}",
                                         properties={"provider": client.provider, "owner": r.owner, "name": r.name,
                                                     "projectPath": r.projectPath, "defaultBranch": base_ref})
                for p in ci_files[:50]:
                    path_key = p.rsplit("/", 1)[-1]
                    ctx.kg.add_edges_from_node(rid, "ci_workflow", f"{rk}:{p}", "has_ci_workflow", {"path": p})
                for p in dockerfiles[:50]:
                    ctx.kg.add_edges_from_node(rid, "dockerfile", f"{rk}:{p}", "has_dockerfile", {"path": p})
                for p in manifests[:100]:
                    ctx.kg.add_edges_from_node(rid, "manifest", f"{rk}:{p}", "has_manifest", {"path": p})
                reports.append(entry)
            except Exception as exc:
                reports.append({"provider": client.provider, "repo": r.id, "error": f"{type(exc).__name__}: {str(exc)[:400]}"})
        return ToolResult(ok=True, data={"repositories": reports})

    return [
        ToolSpec(name="list_targets",
                 description="List registered targets (hosts, services) and configured GitHub/GitLab repositories, plus current mode/dryRun.",
                 parameters={"type": "object", "properties": {}}, fn=list_targets, mutating=False, tags=["discovery"]),
        ToolSpec(name="discover_target",
                 description=("Run real discovery on a target: OS/host info, installed packages, running services, listening ports, "
                              "Docker containers/images, Kubernetes workloads/pods, pending Windows updates. Saves inventory snapshot and updates the knowledge graph."),
                 parameters={"type": "object", "properties": {"target_id": {"type": "string"}}, "required": ["target_id"]},
                 fn=discover_target, mutating=False, tags=["discovery"]),
        ToolSpec(name="read_inventory",
                 description=("Read the latest saved inventory snapshot for a target. Sections: all, packages, services, listeningPorts, "
                              "containers, images, workloads, pods, hotfixes, pendingUpdates, tools. Supports package search and limit."),
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "section": {"type": "string"}, "search": {"type": "string"},
                     "limit": {"type": "integer"}}, "required": ["target_id"]},
                 fn=read_inventory, mutating=False, tags=["discovery"]),
        ToolSpec(name="discover_ci",
                 description="Discover GitHub/GitLab repositories: file tree, dependency manifests, Dockerfiles, CI workflow files and their contents; updates the knowledge graph.",
                 parameters={"type": "object", "properties": {"repo_id": {"type": "string"}}},
                 fn=discover_ci, mutating=False, tags=["discovery", "ci"]),
    ]
