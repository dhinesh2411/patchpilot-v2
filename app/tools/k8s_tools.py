"""Real Kubernetes tools via kubectl over SSH (list, set image, rollout status/undo, logs)."""
from __future__ import annotations

import re
import shlex
from typing import Any

from ..config import AppConfig, TargetConfig
from ..models import ToolResult
from ..normalize import parse_json_tolerant
from .base import ToolContext, ToolFailure, ToolSpec
from .ssh import SSHTransport

_KIND_RE = re.compile(r"^(deployment|deployments|deploy|statefulset|statefulsets|sts|daemonset|daemonsets|ds)$", re.I)
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
_NS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$")
_CONTAINER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_./:@-]{0,300}$")


def _kind_norm(kind: str) -> str:
    k = str(kind or "").strip().lower()
    if not _KIND_RE.match(k):
        raise ToolFailure(f"unsupported kubernetes workload kind: {kind!r} (deployment|statefulset|daemonset)")
    return {"deploy": "deployment", "deployments": "deployment", "sts": "statefulset", "statefulsets": "statefulset",
            "ds": "daemonset", "daemonsets": "daemonset"}.get(k, k)


class K8sService:
    def __init__(self, config: AppConfig, ssh: SSHTransport):
        self.config = config
        self.ssh = ssh

    def _target(self, ctx: ToolContext, target_id: str) -> TargetConfig:
        t = ctx.target(target_id)
        if t.kind != "kubernetes" or t.ssh is None:
            raise ToolFailure(f"target '{t.id}' is not a kubernetes target with SSH access")
        return t

    def kubectl(self, t: TargetConfig, args: list[str], *, timeout: float = 120.0) -> dict[str, Any]:
        parts = []
        if t.kubernetes and t.kubernetes.kubeconfigFile:
            parts.append(f"KUBECONFIG={shlex.quote(t.kubernetes.kubeconfigFile)}")
        parts.append("kubectl")
        if t.kubernetes and t.kubernetes.context:
            parts += ["--context", shlex.quote(t.kubernetes.context)]
        parts += [shlex.quote(a) for a in args]
        return self.ssh.exec(t, " ".join(parts), timeout=timeout)

    def kubectl_json(self, t: TargetConfig, args: list[str], label: str, timeout: float = 120.0) -> dict[str, Any]:
        res = self.kubectl(t, args + ["-o", "json"], timeout=timeout)
        data = parse_json_tolerant(res.get("stdout"))
        if res.get("exitCode") != 0 or not isinstance(data, dict):
            raise ToolFailure(f"kubectl {label} failed on '{t.id}' (exit {res.get('exitCode')}): "
                              f"{(res.get('stderr') or res.get('stdout') or '')[:500]}")
        return data

    @staticmethod
    def _summary(item: dict[str, Any]) -> dict[str, Any]:
        meta = item.get("metadata") or {}
        spec = item.get("spec") or {}
        status = item.get("status") or {}
        tpl = ((spec.get("template") or {}).get("spec") or {}) if item.get("kind") != "Pod" else (spec)
        containers = []
        for c in (tpl.get("containers") or []):
            if isinstance(c, dict):
                containers.append({"name": c.get("name"), "image": c.get("image")})
        return {"kind": item.get("kind"), "name": meta.get("name"), "namespace": meta.get("namespace"),
                "replicas": spec.get("replicas"), "readyReplicas": status.get("readyReplicas"),
                "availableReplicas": status.get("availableReplicas"), "containers": containers}

    def pods_summary(self, t: TargetConfig, namespace: str | None, label_selector: str | None = None) -> list[dict[str, Any]]:
        args = ["get", "pods"]
        if namespace:
            args += ["-n", namespace]
        elif t.kubernetes and t.kubernetes.namespace:
            args += ["-n", t.kubernetes.namespace]
        else:
            args += ["-A"]
        if label_selector:
            args += ["-l", label_selector]
        res = self.kubectl(t, args + ["-o", "json"], timeout=60)
        data = parse_json_tolerant(res.get("stdout"))
        out = []
        if isinstance(data, dict):
            for item in data.get("items") or []:
                if not isinstance(item, dict):
                    continue
                meta = item.get("metadata") or {}
                st = item.get("status") or {}
                out.append({
                    "name": meta.get("name"), "namespace": meta.get("namespace"), "phase": st.get("phase"),
                    "podIP": st.get("podIP"),
                    "containers": [{"name": c.get("name"), "image": c.get("image"), "ready": c.get("ready"),
                                    "restartCount": c.get("restartCount"), "state": c.get("state")}
                                   for c in (st.get("containerStatuses") or []) if isinstance(c, dict)],
                })
        return out


def build_k8s_tools(config: AppConfig, ssh_transport: SSHTransport) -> list[ToolSpec]:
    svc = K8sService(config, ssh_transport)

    def _ns(t: TargetConfig, namespace: str | None) -> str:
        ns = (namespace or (t.kubernetes.namespace if t.kubernetes else None) or "").strip()
        if ns and not _NS_RE.match(ns):
            raise ToolFailure(f"invalid namespace: {namespace!r}")
        return ns

    def k8s_list_workloads(ctx: ToolContext, target_id: str = "", namespace: str | None = None,
                           include_pods: bool = True) -> ToolResult:
        t = svc._target(ctx, target_id)
        ns = _ns(t, namespace)
        args = ["get", "deployments,statefulsets,daemonsets"]
        args += ["-n", ns] if ns else ["-A"]
        data = svc.kubectl_json(t, args, "get workloads")
        workloads = [svc._summary(item) for item in (data.get("items") or []) if isinstance(item, dict)]
        pods = svc.pods_summary(t, ns) if include_pods else []
        return ToolResult(ok=True, data={"targetId": t.id, "namespace": ns or "all", "workloads": workloads,
                                         "pods": pods[:300]})

    def k8s_get_workload(ctx: ToolContext, target_id: str = "", namespace: str | None = None, kind: str = "deployment",
                         name: str = "") -> ToolResult:
        t = svc._target(ctx, target_id)
        ns = _ns(t, namespace)
        k = _kind_norm(kind)
        n = str(name or "").strip()
        if not _NAME_RE.match(n):
            raise ToolFailure(f"invalid workload name: {name!r}")
        args = ["get", k, n] + (["-n", ns] if ns else [])
        data = svc.kubectl_json(t, args, f"get {k}/{n}")
        summary = svc._summary(data)
        summary["selector"] = ((data.get("spec") or {}).get("selector") or {}).get("matchLabels") or {}
        return ToolResult(ok=True, data={"targetId": t.id, "workload": summary})

    def k8s_set_image(ctx: ToolContext, target_id: str = "", namespace: str | None = None, kind: str = "deployment",
                      name: str = "", container: str = "", image: str = "", timeout_seconds: int = 150,
                      **extra: Any) -> ToolResult:
        t = svc._target(ctx, target_id)
        ns = _ns(t, namespace)
        k = _kind_norm(kind)
        n = str(name or "").strip()
        c = str(container or "").strip()
        img = str(image or "").strip()
        if not _NAME_RE.match(n) or not _CONTAINER_RE.match(c) or not _IMAGE_RE.match(img) or ".." in img:
            raise ToolFailure("invalid workload name, container name or image reference")
        args = ["get", k, n] + (["-n", ns] if ns else [])
        before = svc.kubectl_json(t, args, f"get {k}/{n}")
        before_sum = svc._summary(before)
        previous_image = next((x["image"] for x in before_sum["containers"] if x["name"] == c), None)
        if previous_image is None:
            raise ToolFailure(f"container '{c}' not found in {k}/{n} namespace '{ns or 'default'}'; containers: "
                              f"{[x['name'] for x in before_sum['containers']]}")
        target_ref = f"{k}/{n}"
        ns_args = ["-n", ns] if ns else []
        set_res = svc.kubectl(t, ["set", "image", target_ref, f"{c}={img}"] + ns_args, timeout=120)
        timeout_s = max(5, min(int(timeout_seconds or 150), 1800))
        roll_res = svc.kubectl(t, ["rollout", "status", target_ref] + ns_args + [f"--timeout={timeout_s}s"],
                               timeout=timeout_s + 30)
        selector = ((before.get("spec") or {}).get("selector") or {}).get("matchLabels") or {}
        label_selector = ",".join(f"{kk}={vv}" for kk, vv in selector.items()) if selector else None
        pods = svc.pods_summary(t, ns, label_selector=label_selector) if ns else []
        after = svc.kubectl(t, args, timeout=60)
        after_data = parse_json_tolerant(after.get("stdout"))
        after_containers = svc._summary(after_data)["containers"] if isinstance(after_data, dict) else []
        return ToolResult(ok=True, data={
            "targetId": t.id, "namespace": ns or "default", "kind": k, "name": n, "container": c,
            "previousImage": previous_image, "newImage": img,
            "setImage": {"exitCode": set_res.get("exitCode"), "stdout": (set_res.get("stdout") or "")[-1000:],
                         "stderr": (set_res.get("stderr") or "")[-1000:]},
            "rollout": {"exitCode": roll_res.get("exitCode"), "stdout": (roll_res.get("stdout") or "")[-2000:],
                        "stderr": (roll_res.get("stderr") or "")[-1000:]},
            "rolloutOk": roll_res.get("exitCode") == 0,
            "pods": pods, "currentContainers": after_containers,
            "rollback": {"namespace": ns or "default", "kind": k, "name": n, "container": c, "previousImage": previous_image},
        })

    def k8s_rollout_undo(ctx: ToolContext, target_id: str = "", namespace: str | None = None, kind: str = "deployment",
                         name: str = "", to_revision: int | None = None, timeout_seconds: int = 150,
                         **extra: Any) -> ToolResult:
        t = svc._target(ctx, target_id)
        ns = _ns(t, namespace)
        k = _kind_norm(kind)
        n = str(name or "").strip()
        if not _NAME_RE.match(n):
            raise ToolFailure(f"invalid workload name: {name!r}")
        ns_args = ["-n", ns] if ns else []
        args = ["rollout", "undo", f"{k}/{n}"] + ns_args
        if to_revision is not None:
            args.append(f"--to-revision={int(to_revision)}")
        undo = svc.kubectl(t, args, timeout=120)
        timeout_s = max(5, min(int(timeout_seconds or 150), 1800))
        roll = svc.kubectl(t, ["rollout", "status", f"{k}/{n}"] + ns_args + [f"--timeout={timeout_s}s"],
                           timeout=timeout_s + 30)
        return ToolResult(ok=True, data={
            "targetId": t.id, "namespace": ns or "default", "kind": k, "name": n,
            "undo": {"exitCode": undo.get("exitCode"), "stdout": (undo.get("stdout") or "")[-1500:],
                     "stderr": (undo.get("stderr") or "")[-800:]},
            "rollout": {"exitCode": roll.get("exitCode"), "stdout": (roll.get("stdout") or "")[-1500:],
                        "stderr": (roll.get("stderr") or "")[-800:]},
            "rolloutOk": roll.get("exitCode") == 0,
            "pods": svc.pods_summary(t, ns) if ns else [],
        })

    def k8s_rollout_status(ctx: ToolContext, target_id: str = "", namespace: str | None = None, kind: str = "deployment",
                           name: str = "") -> ToolResult:
        t = svc._target(ctx, target_id)
        ns = _ns(t, namespace)
        k = _kind_norm(kind)
        n = str(name or "").strip()
        if not _NAME_RE.match(n):
            raise ToolFailure(f"invalid workload name: {name!r}")
        args = ["rollout", "status", f"{k}/{n}"] + (["-n", ns] if ns else []) + ["--timeout=20s"]
        res = svc.kubectl(t, args, timeout=40)
        return ToolResult(ok=True, data={"targetId": t.id, "namespace": ns or "default", "kind": k, "name": n,
                                         "exitCode": res.get("exitCode"), "stdout": (res.get("stdout") or "")[-2000:],
                                         "stderr": (res.get("stderr") or "")[-1000:], "rolloutOk": res.get("exitCode") == 0})

    def k8s_logs(ctx: ToolContext, target_id: str = "", namespace: str | None = None, pod: str | None = None,
                 kind: str | None = None, workload: str | None = None, container: str | None = None,
                 tail: int = 200) -> ToolResult:
        t = svc._target(ctx, target_id)
        ns = _ns(t, namespace)
        tail = max(1, min(int(tail or 200), 5000))
        args = ["logs"]
        if pod:
            if not _NAME_RE.match(str(pod)):
                raise ToolFailure(f"invalid pod name: {pod!r}")
            args.append(str(pod))
        elif kind and workload:
            args += [_kind_norm(kind), str(workload)]
        else:
            raise ToolFailure("provide pod or kind+workload")
        if ns:
            args += ["-n", ns]
        if container:
            if not _CONTAINER_RE.match(str(container)):
                raise ToolFailure(f"invalid container name: {container!r}")
            args += ["-c", str(container)]
        args += ["--tail", str(tail)]
        res = svc.kubectl(t, args, timeout=60)
        out = res.get("stdout") or ""
        snap = ctx.snapshot(t.id, "k8s_logs", out, {"args": args, "exitCode": res.get("exitCode")})
        return ToolResult(ok=True, data={"targetId": t.id, "exitCode": res.get("exitCode"),
                                         "logsTail": out[-12000:], "stderr": (res.get("stderr") or "")[-800:],
                                         "snapshotId": snap})

    return [
        ToolSpec(name="k8s_list_workloads",
                 description="List Kubernetes deployments/statefulsets/daemonsets and pods (optionally one namespace) using kubectl over SSH.",
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "namespace": {"type": "string"},
                     "include_pods": {"type": "boolean"}}, "required": ["target_id"]},
                 fn=k8s_list_workloads, mutating=False, tags=["kubernetes"]),
        ToolSpec(name="k8s_get_workload",
                 description="Get one Kubernetes workload summary (containers, images, replicas, status).",
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "namespace": {"type": "string"},
                     "kind": {"type": "string"}, "name": {"type": "string"}},
                     "required": ["target_id", "name"]},
                 fn=k8s_get_workload, mutating=False, tags=["kubernetes"]),
        ToolSpec(name="k8s_set_image",
                 description=("Update a workload container image with kubectl set image, wait for rollout status, return previous/new image, pods and rollback info."),
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "namespace": {"type": "string"}, "kind": {"type": "string"},
                     "name": {"type": "string"}, "container": {"type": "string"}, "image": {"type": "string"},
                     "timeout_seconds": {"type": "integer"}},
                     "required": ["target_id", "name", "container", "image"]},
                 fn=k8s_set_image, mutating=True, tags=["kubernetes"]),
        ToolSpec(name="k8s_rollout_undo",
                 description="Undo a Kubernetes workload rollout (kubectl rollout undo) and wait for rollout status.",
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "namespace": {"type": "string"}, "kind": {"type": "string"},
                     "name": {"type": "string"}, "to_revision": {"type": "integer"},
                     "timeout_seconds": {"type": "integer"}},
                     "required": ["target_id", "name"]},
                 fn=k8s_rollout_undo, mutating=True, tags=["kubernetes"]),
        ToolSpec(name="k8s_rollout_status",
                 description="Check rollout status of a Kubernetes workload.",
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "namespace": {"type": "string"}, "kind": {"type": "string"},
                     "name": {"type": "string"}}, "required": ["target_id", "name"]},
                 fn=k8s_rollout_status, mutating=False, tags=["kubernetes"]),
        ToolSpec(name="k8s_logs",
                 description="Read recent Kubernetes pod/workload logs (kubectl logs --tail) for verification.",
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "namespace": {"type": "string"},
                     "pod": {"type": "string"}, "kind": {"type": "string"}, "workload": {"type": "string"},
                     "container": {"type": "string"}, "tail": {"type": "integer"}},
                     "required": ["target_id"]},
                 fn=k8s_logs, mutating=False, tags=["kubernetes"]),
    ]
