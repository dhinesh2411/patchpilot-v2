"""Real Docker tools over SSH: inspect, pull, redeploy with rollback handle, restore, logs."""
from __future__ import annotations

import json
import re
import shlex
import time
from typing import Any

from ..config import AppConfig, TargetConfig
from ..models import ToolResult
from ..normalize import parse_docker_json_lines, parse_json_tolerant
from .base import ToolContext, ToolFailure, ToolSpec
from .ssh import SSHTransport

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_./:@-]{0,300}$")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_PORT_RE = re.compile(r"^\d{1,5}:\d{1,5}(?:/(?:tcp|udp))?$")


def _check_name(v: str, what: str = "container name") -> str:
    s = str(v or "").strip()
    if not _NAME_RE.match(s):
        raise ToolFailure(f"invalid {what}: {v!r}")
    return s


def _check_image(v: str) -> str:
    s = str(v or "").strip()
    if not _IMAGE_RE.match(s) or ".." in s:
        raise ToolFailure(f"invalid image reference: {v!r}")
    return s


class DockerService:
    def __init__(self, config: AppConfig, ssh: SSHTransport):
        self.config = config
        self.ssh = ssh

    def _target(self, ctx: ToolContext, target_id: str) -> TargetConfig:
        t = ctx.target(target_id)
        if t.kind == "windows" or t.ssh is None:
            raise ToolFailure(f"target '{t.id}' is not a Linux/Docker SSH target")
        return t

    def run(self, t: TargetConfig, command: str, timeout: float = 120.0) -> dict[str, Any]:
        res = self.ssh.exec(t, command, timeout=timeout)
        return res

    def inspect(self, t: TargetConfig, container: str) -> dict[str, Any]:
        c = shlex.quote(container)
        res = self.run(t, f"docker inspect {c}", timeout=30)
        out = res.get("stdout") or ""
        data = parse_json_tolerant(out)
        if res.get("exitCode") != 0 or not isinstance(data, list) or not data or not isinstance(data[0], dict):
            raise ToolFailure(f"docker inspect failed for '{container}' on '{t.id}': {(res.get('stderr') or out)[:400]}")
        return data[0]

    def image_ref_id(self, t: TargetConfig, image: str) -> dict[str, Any]:
        res = self.run(t, f"docker image inspect {shlex.quote(image)} --format '{{{{json .}}}}'", timeout=30)
        data = parse_json_tolerant(res.get("stdout"))
        if not isinstance(data, dict):
            return {"id": None, "repoDigests": [], "raw": (res.get("stdout") or "")[:300]}
        return {"id": data.get("Id"), "repoDigests": data.get("RepoDigests") or []}

    @staticmethod
    def _summarize_inspect(data: dict[str, Any]) -> dict[str, Any]:
        cfg = data.get("Config") or {}
        hc = data.get("HostConfig") or {}
        state = data.get("State") or {}
        nets = list(((data.get("NetworkSettings") or {}).get("Networks") or {}).keys())
        return {
            "id": data.get("Id"), "name": (data.get("Name") or "").lstrip("/"),
            "image": cfg.get("Image") or data.get("Image"), "imageId": data.get("Image"),
            "state": {k: state.get(k) for k in ("Status", "Running", "Restarting", "Paused", "Dead", "ExitCode", "StartedAt", "FinishedAt")},
            "health": ((state.get("Health") or {}).get("Status") if isinstance(state.get("Health"), dict) else None),
            "env": cfg.get("Env") or [], "cmd": cfg.get("Cmd"), "entrypoint": cfg.get("Entrypoint"),
            "ports": (hc.get("PortBindings") or {}), "binds": hc.get("Binds") or [],
            "restartPolicy": (hc.get("RestartPolicy") or {}).get("Name"),
            "networkMode": hc.get("NetworkMode"), "networks": nets,
        }

    def run_container(self, t: TargetConfig, image: str, name: str, *, ports: list[str] | None = None,
                      env: dict[str, str] | list[str] | None = None, volumes: list[str] | None = None,
                      restart_policy: str | None = "unless-stopped", network: str | None = None,
                      command: str | None = None, timeout: float = 300.0) -> dict[str, Any]:
        cmd = ["docker", "run", "-d", "--name", name]
        if restart_policy:
            cmd += ["--restart", restart_policy]
        if network:
            cmd += ["--network", network]
        for p in ports or []:
            if not _PORT_RE.match(str(p)):
                raise ToolFailure(f"invalid port mapping: {p!r} (expected host:container[/tcp|udp])")
            cmd += ["-p", str(p)]
        env_items: list[str] = []
        if isinstance(env, dict):
            env_items = [f"{k}={v}" for k, v in env.items()]
        elif isinstance(env, list):
            env_items = [str(x) for x in env]
        for item in env_items:
            key = item.split("=", 1)[0]
            if not _ENV_KEY_RE.match(key):
                raise ToolFailure(f"invalid environment variable name: {key!r}")
            cmd += ["-e", item]
        for v in volumes or []:
            cmd += ["-v", str(v)]
        cmd.append(image)
        if command:
            cmd += shlex.split(str(command))
        shell_cmd = " ".join(shlex.quote(x) for x in cmd)
        return self.run(t, shell_cmd, timeout=timeout)

    def wait_state(self, t: TargetConfig, container: str, wait_seconds: float = 30.0) -> dict[str, Any]:
        c = shlex.quote(container)
        deadline = time.monotonic() + max(0.0, float(wait_seconds))
        last: dict[str, Any] = {}
        while True:
            res = self.run(t, f"docker inspect --format '{{{{.State.Status}}}}|{{{{if .State.Health}}}}{{{{.State.Health.Status}}}}{{{{end}}}}|{{{{.State.ExitCode}}}}' {c}", timeout=20)
            line = (res.get("stdout") or "").strip()
            parts = line.split("|")
            last = {"status": parts[0] if parts else "", "health": parts[1] if len(parts) > 1 else "",
                    "exitCode": parts[2] if len(parts) > 2 else ""}
            if last["status"] == "running" and last["health"] in {"", "healthy"}:
                return last
            if last["status"] in {"exited", "dead"}:
                return last
            if time.monotonic() >= deadline:
                return last
            time.sleep(1.0)

    def update_image(self, ctx: ToolContext, target_id: str, container: str, new_image: str,
                     wait_seconds: float = 30.0) -> ToolResult:
        t = self._target(ctx, target_id)
        cname = _check_name(container)
        img = _check_image(new_image)
        old = self.inspect(t, cname)
        old_sum = self._summarize_inspect(old)
        old_name = old_sum["name"]
        old_image = old_sum["image"]
        prev_name = f"{old_name}-patchpilot-prev-{int(time.time())}"
        steps: list[dict[str, Any]] = []
        # pull new image first (no service interruption yet)
        pull = self.run(t, f"docker pull {shlex.quote(img)}", timeout=600)
        steps.append({"step": "pull", "exitCode": pull.get("exitCode"), "stdoutTail": (pull.get("stdout") or "")[-800:],
                      "stderrTail": (pull.get("stderr") or "")[-800:]})
        if pull.get("exitCode") != 0:
            return ToolResult(ok=False, error=f"docker pull failed for {img}: {(pull.get('stderr') or pull.get('stdout'))[:400]}",
                              data={"targetId": t.id, "container": old_name, "steps": steps, "oldImage": old_image,
                                    "rollback": None})
        new_meta = self.image_ref_id(t, img)
        # build port list from HostConfig.PortBindings
        ports: list[str] = []
        for cport, bindings in (old_sum.get("ports") or {}).items():
            container_port = str(cport).split("/")[0]
            proto = str(cport).split("/")[1] if "/" in str(cport) else "tcp"
            if not bindings:
                continue
            for b in bindings:
                if isinstance(b, dict) and b.get("HostPort"):
                    suffix = "" if proto == "tcp" else f"/{proto}"
                    ports.append(f"{b['HostPort']}:{container_port}{suffix}")
        # restart policy: preserve unless none/empty -> use original or 'no'
        rp_raw = (old_sum.get("restartPolicy") or "").strip()
        restart_policy = rp_raw if rp_raw and rp_raw != "no" else None
        # network: preserve first user network if custom
        networks = old_sum.get("networks") or []
        network = networks[0] if len(networks) == 1 and networks[0] not in {"bridge", "host", "none"} else None
        # stop + rename old
        stop = self.run(t, f"docker stop {shlex.quote(old_name)}", timeout=120)
        steps.append({"step": "stop_old", "exitCode": stop.get("exitCode"), "stderrTail": (stop.get("stderr") or "")[-500:]})
        ren = self.run(t, f"docker rename {shlex.quote(old_name)} {shlex.quote(prev_name)}", timeout=60)
        steps.append({"step": "rename_old", "exitCode": ren.get("exitCode"), "stderrTail": (ren.get("stderr") or "")[-500:]})
        rollback = {"targetId": t.id, "container": old_name, "previousContainer": prev_name,
                    "previousImage": old_image, "previousImageId": old_sum.get("imageId"),
                    "previousImageDigests": self.image_ref_id(t, str(old_image)) if old_image else None}
        if ren.get("exitCode") != 0:
            # try to start old again; cannot safely replace
            self.run(t, f"docker start {shlex.quote(old_name)}", timeout=120)
            return ToolResult(ok=False, error=f"could not rename old container '{old_name}': {(ren.get('stderr') or '')[:300]}",
                              data={"targetId": t.id, "steps": steps, "rollback": rollback})
        # start new container
        run_res = self.run_container(t, img, old_name, ports=ports, env=old_sum.get("env") or [],
                                     volumes=old_sum.get("binds") or [], restart_policy=restart_policy,
                                     network=network, timeout=300)
        steps.append({"step": "run_new", "exitCode": run_res.get("exitCode"), "stdoutTail": (run_res.get("stdout") or "")[-500:],
                      "stderrTail": (run_res.get("stderr") or "")[-800:]})
        if run_res.get("exitCode") != 0:
            # best-effort automatic restore of the previous container so the service is not left down
            rb = self._restore(t, prev_name, old_name)
            return ToolResult(ok=False, error=f"docker run of new image failed: {(run_res.get('stderr') or run_res.get('stdout'))[:500]}; restored previous container: {rb.get('ok')}",
                              data={"targetId": t.id, "container": old_name, "oldImage": old_image, "newImage": img,
                                    "steps": steps, "rollback": rollback, "restore": rb})
        state = self.wait_state(t, old_name, wait_seconds=wait_seconds)
        steps.append({"step": "wait", "state": state})
        new_cid = (run_res.get("stdout") or "").strip().splitlines()[-1][:64] if run_res.get("stdout") else None
        return ToolResult(ok=True, data={
            "targetId": t.id, "container": old_name, "oldImage": old_image, "newImage": img,
            "newImageMeta": new_meta, "newContainerId": new_cid, "state": state, "steps": steps,
            "rollback": rollback, "ports": ports,
        })

    def _restore(self, t: TargetConfig, previous: str, container: str) -> dict[str, Any]:
        out = []
        rm = self.run(t, f"docker rm -f {shlex.quote(container)}", timeout=60)
        out.append({"step": "rm_failed_new", "exitCode": rm.get("exitCode"), "stderr": (rm.get("stderr") or "")[-300:]})
        ren = self.run(t, f"docker rename {shlex.quote(previous)} {shlex.quote(container)}", timeout=60)
        out.append({"step": "rename_prev", "exitCode": ren.get("exitCode"), "stderr": (ren.get("stderr") or "")[-300:]})
        st = self.run(t, f"docker start {shlex.quote(container)}", timeout=120)
        out.append({"step": "start_prev", "exitCode": st.get("exitCode"), "stderr": (st.get("stderr") or "")[-300:]})
        state = self.wait_state(t, container, wait_seconds=20) if ren.get("exitCode") == 0 else {}
        ok = ren.get("exitCode") == 0 and st.get("exitCode") == 0
        return {"ok": ok, "steps": out, "state": state}


def build_docker_tools(config: AppConfig, ssh_transport: SSHTransport) -> list[ToolSpec]:
    svc = DockerService(config, ssh_transport)

    def docker_list(ctx: ToolContext, target_id: str = "") -> ToolResult:
        t = svc._target(ctx, target_id)
        ps = svc.run(t, "docker ps -a --format '{{json .}}'", timeout=60)
        imgs = svc.run(t, "docker images --format '{{json .}}'", timeout=60)
        if ps.get("exitCode") != 0 and "not found" in ((ps.get("stderr") or "") + (ps.get("stdout") or "")).lower():
            raise ToolFailure(f"docker CLI not available on target '{t.id}': {(ps.get('stderr') or '')[:200]}")
        containers = parse_docker_json_lines(ps.get("stdout"))
        images = parse_docker_json_lines(imgs.get("stdout"))
        return ToolResult(ok=True, data={"targetId": t.id, "containers": containers, "images": images,
                                         "psExitCode": ps.get("exitCode"), "imagesExitCode": imgs.get("exitCode")})

    def docker_inspect(ctx: ToolContext, target_id: str = "", container: str = "") -> ToolResult:
        t = svc._target(ctx, target_id)
        data = svc.inspect(t, _check_name(container))
        return ToolResult(ok=True, data=svc._summarize_inspect(data))

    def docker_logs(ctx: ToolContext, target_id: str = "", container: str = "", tail: int = 200) -> ToolResult:
        t = svc._target(ctx, target_id)
        c = _check_name(container)
        tail = max(1, min(int(tail or 200), 5000))
        res = svc.run(t, f"docker logs --tail {tail} {shlex.quote(c)} 2>&1", timeout=60)
        out = res.get("stdout") or ""
        snap = ctx.snapshot(t.id, "docker_logs", out, {"container": c, "exitCode": res.get("exitCode")})
        return ToolResult(ok=True, data={"targetId": t.id, "container": c, "exitCode": res.get("exitCode"),
                                         "logsTail": out[-12000:], "snapshotId": snap})

    def docker_pull(ctx: ToolContext, target_id: str = "", image: str = "") -> ToolResult:
        t = svc._target(ctx, target_id)
        img = _check_image(image)
        res = svc.run(t, f"docker pull {shlex.quote(img)}", timeout=600)
        meta = svc.image_ref_id(t, img)
        if res.get("exitCode") != 0:
            return ToolResult(ok=False, error=f"docker pull failed: {(res.get('stderr') or res.get('stdout'))[:500]}",
                              data={"targetId": t.id, "image": img, "meta": meta})
        return ToolResult(ok=True, data={"targetId": t.id, "image": img, "meta": meta,
                                         "stdoutTail": (res.get("stdout") or "")[-1200:]})

    def docker_update_container_image(ctx: ToolContext, target_id: str = "", container: str = "",
                                      new_image: str = "", wait_seconds: float = 30.0, **extra: Any) -> ToolResult:
        res = svc.update_image(ctx, target_id, container, new_image, wait_seconds=wait_seconds)
        ctx.db.add_event(ctx.run_id, ctx.agent_id, "docker.update_image",
                         {"targetId": target_id, "container": container, "newImage": new_image, "ok": res.ok,
                          "rollback": (res.data or {}).get("rollback") if isinstance(res.data, dict) else None})
        return res

    def docker_restore_container(ctx: ToolContext, target_id: str = "", container: str = "",
                                 previous_container: str = "", **extra: Any) -> ToolResult:
        t = svc._target(ctx, target_id)
        c = _check_name(container)
        prev = _check_name(previous_container, "previous container name")
        rb = svc._restore(t, prev, c)
        snap = ctx.snapshot(t.id, "docker_restore", rb, rb)
        return ToolResult(ok=bool(rb.get("ok")), data={**rb, "targetId": t.id, "container": c, "snapshotId": snap},
                          error=None if rb.get("ok") else f"docker restore did not complete cleanly; see steps")

    def docker_run(ctx: ToolContext, target_id: str = "", image: str = "", name: str = "",
                   ports: list[str] | None = None, env: dict[str, str] | None = None,
                   volumes: list[str] | None = None, restart_policy: str | None = "unless-stopped",
                   network: str | None = None, command: str | None = None, wait_seconds: float = 20.0,
                   **extra: Any) -> ToolResult:
        t = svc._target(ctx, target_id)
        img = _check_image(image)
        cname = _check_name(name)
        res = svc.run_container(t, img, cname, ports=ports, env=env or {}, volumes=volumes or [],
                                restart_policy=restart_policy, network=network, command=command)
        if res.get("exitCode") != 0:
            return ToolResult(ok=False, error=f"docker run failed: {(res.get('stderr') or res.get('stdout'))[:500]}",
                              data={"targetId": t.id, "container": cname, "image": img,
                                    "stderrTail": (res.get("stderr") or "")[-1200:]})
        state = svc.wait_state(t, cname, wait_seconds=wait_seconds)
        return ToolResult(ok=True, data={"targetId": t.id, "container": cname, "image": img,
                                         "containerId": (res.get("stdout") or "").strip()[-64:], "state": state})

    return [
        ToolSpec(name="docker_list",
                 description="List Docker containers and images on a docker-host target over SSH.",
                 parameters={"type": "object", "properties": {"target_id": {"type": "string"}}, "required": ["target_id"]},
                 fn=docker_list, mutating=False, tags=["docker"]),
        ToolSpec(name="docker_inspect",
                 description="Inspect a Docker container on a target: state, health, image, env, ports, binds, networks, restart policy.",
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "container": {"type": "string"}},
                     "required": ["target_id", "container"]},
                 fn=docker_inspect, mutating=False, tags=["docker"]),
        ToolSpec(name="docker_logs",
                 description="Read recent container logs from a Docker host (tail).",
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "container": {"type": "string"}, "tail": {"type": "integer"}},
                     "required": ["target_id", "container"]},
                 fn=docker_logs, mutating=False, tags=["docker"]),
        ToolSpec(name="docker_pull",
                 description="Pull a container image on a Docker host and return its image id / repo digests.",
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "image": {"type": "string"}},
                     "required": ["target_id", "image"]},
                 fn=docker_pull, mutating=True, tags=["docker"]),
        ToolSpec(name="docker_update_container_image",
                 description=("Replace a running container with a new image while preserving its name, env, ports, binds, restart policy "
                              "and custom network. Stops/renames the old container, starts the new one, waits briefly for running/healthy, "
                              "and returns a rollback handle {container, previousContainer, previousImage} for docker_restore_container."),
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "container": {"type": "string"},
                     "new_image": {"type": "string"}, "wait_seconds": {"type": "number"}},
                     "required": ["target_id", "container", "new_image"]},
                 fn=docker_update_container_image, mutating=True, tags=["docker"]),
        ToolSpec(name="docker_restore_container",
                 description="Rollback helper: remove the replacement container and restore/start the renamed previous container.",
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "container": {"type": "string"},
                     "previous_container": {"type": "string"}},
                     "required": ["target_id", "container", "previous_container"]},
                 fn=docker_restore_container, mutating=True, tags=["docker"]),
        ToolSpec(name="docker_run",
                 description="Run a new detached Docker container on a target with specified image, name, ports, env, volumes and optional command.",
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "image": {"type": "string"}, "name": {"type": "string"},
                     "ports": {"type": "array", "items": {"type": "string"}},
                     "env": {"type": "object", "additionalProperties": {"type": "string"}},
                     "volumes": {"type": "array", "items": {"type": "string"}},
                     "restart_policy": {"type": "string"}, "network": {"type": "string"},
                     "command": {"type": "string"}, "wait_seconds": {"type": "number"}},
                     "required": ["target_id", "image", "name"]},
                 fn=docker_run, mutating=True, tags=["docker"]),
    ]
