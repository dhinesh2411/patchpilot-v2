"""Real multi-scanner integration (Trivy, Grype, OSV-Scanner, Nuclei) + finding persistence tools."""
from __future__ import annotations

import json
import shlex
import subprocess
from collections import Counter
from typing import Any

from ..config import AppConfig, TargetConfig
from ..models import ToolResult
from ..normalize import (normalize_grype, normalize_nuclei, normalize_osv, normalize_trivy,
                         parse_json_tolerant)
from .base import ToolContext, ToolFailure, ToolSpec
from .ssh import SSHTransport

_SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}


def _finding_brief(f: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": f.get("id"), "severity": f.get("severity"), "cvss": f.get("cvss"),
        "cveIds": f.get("cveIds"), "title": f.get("title"), "package": f.get("package_name"),
        "ecosystem": f.get("ecosystem"), "installedVersion": f.get("installed_version"),
        "fixedVersions": f.get("fixedVersions"), "targetId": f.get("target_id"),
        "location": f.get("location"), "status": f.get("status"),
    }


class ScannerService:
    def __init__(self, config: AppConfig, ssh_transport: SSHTransport):
        self.config = config
        self.ssh = ssh_transport

    # ------------------------------------------------------------------ binary / execution helpers
    def binary(self, engine: str, target: TargetConfig | None = None) -> str:
        sc = self.config.scanner
        if target is not None:
            if engine == "trivy":
                return target.trivyPath or target.scannerPaths.get("trivy") or sc.trivyPath or "trivy"
            if target.scannerPaths.get(engine):
                return target.scannerPaths[engine]
        return {"trivy": sc.trivyPath, "grype": sc.grypePath, "osv": sc.osvPath,
                "nuclei": sc.nucleiPath}.get(engine) or engine

    def _trivy_base(self, target: TargetConfig | None = None) -> str:
        return self.binary("trivy", target)

    def _run_local(self, args: list[str], timeout: float) -> tuple[int, str, str]:
        try:
            proc = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace",
                                  timeout=timeout)
            return proc.returncode, proc.stdout, proc.stderr
        except FileNotFoundError:
            raise ToolFailure(f"scanner binary not found: '{args[0]}'. Install the scanner on this host or on the target, or set its path in Settings (scanner paths / target scanner paths).")
        except subprocess.TimeoutExpired:
            raise ToolFailure(f"scanner timed out after {timeout}s: {' '.join(args[:5])}")
        except Exception as exc:
            raise ToolFailure(f"scanner execution failed: {type(exc).__name__}: {str(exc)[:300]}") from None

    def _run_remote(self, target: TargetConfig, args: list[str], timeout: float) -> tuple[int, str, str]:
        cmd = " ".join(shlex.quote(a) for a in args)
        res = self.ssh.exec(target, cmd, timeout=timeout)
        return int(res.get("exitCode", 0)), str(res.get("stdout") or ""), str(res.get("stderr") or "")

    def execution_mode(self, engine: str) -> str:
        try:
            return str((self.config.scanner.execution or {}).get(engine, "auto")).lower()
        except Exception:
            return "auto"

    def _run(self, args: list[str], target: TargetConfig | None, timeout: float, engine: str = "") -> tuple[int, str, str]:
        """Run a scanner respecting the configured execution location for that engine.

        auto   -> on the target over SSH when a target is given, otherwise locally.
        local  -> always on the PatchPilot host (binary from scanner.*Path config).
        remote -> always on the selected target over SSH; error when no usable target is given.
        Scanners may or may not be installed on the same system as PatchPilot, per engine.
        """
        mode = self.execution_mode(engine) if engine else "auto"
        can_remote = target is not None and target.ssh is not None and target.kind != "windows"
        if mode == "local":
            return self._run_local(args, timeout)
        if mode == "remote":
            if not can_remote:
                raise ToolFailure(f"scanner '{engine}' is configured to run on the target (execution=remote) but no SSH target was provided. "
                                  "Pass target_id or set execution to auto/local in Settings.")
            return self._run_remote(target, args, timeout)
        if can_remote:
            return self._run_remote(target, args, timeout)
        return self._run_local(args, timeout)

    def _parse_report(self, stdout: str, stderr: str, code: int, label: str) -> dict[str, Any]:
        raw = parse_json_tolerant(stdout)
        if not isinstance(raw, dict):
            detail = (stderr or stdout or "").strip()[-800:]
            raise ToolFailure(f"{label} did not return valid JSON (exit {code}): {detail}")
        return raw

    def _ingest(self, ctx: ToolContext, target_id: str | None, raw: dict[str, Any], scan_kind: str,
                source_label: str) -> tuple[str | None, list[Any], list[str]]:
        snap = ctx.snapshot(target_id, scan_kind, raw, raw)
        norm = normalize_trivy(raw, target_id=target_id, source_label=source_label)
        if norm.findings:
            ctx.db.upsert_findings(ctx.run_id, norm.findings, raw_ref=snap)
            ctx.kg.record_findings(norm.findings)
        ctx.db.add_event(ctx.run_id, ctx.agent_id, "scan.ingested",
                         {"scanKind": scan_kind, "targetId": target_id, "findings": len(norm.findings),
                          "warnings": norm.warnings[:10], "snapshotId": snap, "scanner": source_label})
        return snap, norm.findings, norm.warnings

    def _ingest_normalized(self, ctx: ToolContext, target_id: str | None, raw: Any, norm: Any,
                           scan_kind: str, source_label: str) -> tuple[str | None, list[Any], list[str]]:
        snap = ctx.snapshot(target_id, scan_kind, raw, raw if isinstance(raw, (dict, list)) else None)
        if norm.findings:
            ctx.db.upsert_findings(ctx.run_id, norm.findings, raw_ref=snap)
            ctx.kg.record_findings(norm.findings)
        ctx.db.add_event(ctx.run_id, ctx.agent_id, "scan.ingested",
                         {"scanKind": scan_kind, "targetId": target_id, "findings": len(norm.findings),
                          "warnings": norm.warnings[:10], "snapshotId": snap, "scanner": source_label})
        return snap, norm.findings, norm.warnings

    @staticmethod
    def _summary(target_id: str | None, scan_kind: str, raw_ref: str | None, findings: list[Any], warnings: list[str],
                 extra: dict[str, Any] | None = None, limit: int = 200) -> dict[str, Any]:
        by_sev = Counter(f.severity for f in findings)
        briefs = []
        for f in sorted(findings, key=lambda x: (-_SEV_ORDER.get(x.severity, 0), -(x.cvssScore or 0)))[:limit]:
            d = f.model_dump(mode="json")
            briefs.append({"id": d["id"], "severity": d["severity"], "cvss": d.get("cvssScore"),
                           "cveIds": d.get("cveIds"), "sourceId": d.get("sourceId"), "title": d.get("title"),
                           "component": d.get("component"), "target": d.get("target"), "location": d.get("location")})
        out = {"targetId": target_id, "scanKind": scan_kind, "rawRef": raw_ref, "total": len(findings),
               "bySeverity": dict(by_sev), "warnings": warnings[:20], "truncated": len(findings) > limit,
               "findings": briefs}
        if extra:
            out.update(extra)
        return out


def build_scanner_tools(config: AppConfig, ssh_transport: SSHTransport) -> list[ToolSpec]:
    svc = ScannerService(config, ssh_transport)
    timeout = float(config.scanner.timeoutSeconds)

    # ------------------------------------------------------------------ Trivy
    def trivy_scan_image(ctx: ToolContext, image: str = "", target_id: str | None = None,
                         extra_args: list[str] | None = None) -> ToolResult:
        if not str(image).strip():
            raise ToolFailure("image reference is required (e.g. 'nginx:1.24' or 'bkimminich/juice-shop:<tag>')")
        target = ctx.target(target_id) if target_id else None
        args = [svc._trivy_base(target), "image", "--format", "json", "--quiet", "--no-progress",
                "--scanners", "vuln"] + list(config.scanner.extraArgs) + list(extra_args or []) + [str(image)]
        code, out, err = svc._run(args, target, timeout, engine="trivy")
        raw = svc._parse_report(out, err, code, f"trivy image {image}")
        snap, findings, warnings = svc._ingest(ctx, target_id, raw, "trivy_image", "trivy-image")
        return ToolResult(ok=True, data=svc._summary(target_id, "image", snap, findings, warnings,
                                                     {"image": image, "executedOn": target_id or "local", "scanner": "trivy"}))

    def trivy_scan_host(ctx: ToolContext, target_id: str = "", path: str = "/", extra_args: list[str] | None = None) -> ToolResult:
        t = ctx.target(target_id)
        args = [svc._trivy_base(t), "rootfs", "--format", "json", "--quiet", "--no-progress",
                "--scanners", "vuln"] + list(config.scanner.extraArgs) + list(extra_args or []) + [str(path or "/")]
        code, out, err = svc._run(args, t, timeout, engine="trivy")
        raw = svc._parse_report(out, err, code, f"trivy rootfs on {t.id}")
        if not raw.get("ArtifactName"):
            raw["ArtifactName"] = t.id
        snap, findings, warnings = svc._ingest(ctx, t.id, raw, "trivy_rootfs", "trivy-rootfs")
        return ToolResult(ok=True, data=svc._summary(t.id, "rootfs", snap, findings, warnings, {"path": path, "scanner": "trivy"}))

    def trivy_scan_k8s(ctx: ToolContext, target_id: str = "", namespace: str | None = None,
                       extra_args: list[str] | None = None) -> ToolResult:
        t = ctx.target(target_id)
        args = [svc._trivy_base(t), "k8s", "--format", "json", "--quiet", "--no-progress"] + \
               list(config.scanner.extraArgs) + list(extra_args or [])
        if namespace:
            args += ["--namespace", str(namespace)]
        args += ["cluster"]
        code, out, err = svc._run(args, t, timeout, engine="trivy")
        raw = svc._parse_report(out, err, code, f"trivy k8s on {t.id}")
        snap, findings, warnings = svc._ingest(ctx, t.id, raw, "trivy_k8s", "trivy-k8s")
        return ToolResult(ok=True, data=svc._summary(t.id, "k8s", snap, findings, warnings,
                                                     {"namespace": namespace or "all", "scanner": "trivy"}))

    # ------------------------------------------------------------------ Grype (containers / filesystems / SBOM)
    def grype_scan_image(ctx: ToolContext, image: str = "", target_id: str | None = None,
                         extra_args: list[str] | None = None) -> ToolResult:
        if not str(image).strip():
            raise ToolFailure("image reference is required (e.g. 'bkimminich/juice-shop:<tag>')")
        target = ctx.target(target_id) if target_id else None
        args = [svc.binary("grype", target)] + list(config.scanner.extraArgs) + list(extra_args or []) + [str(image), "-o", "json"]
        code, out, err = svc._run(args, target, timeout, engine="grype")
        raw = svc._parse_report(out, err, code, f"grype image {image}")
        if not isinstance(raw, dict) or "matches" not in raw:
            raise ToolFailure(f"grype image output is not a Grype report (exit {code}, keys={list(raw)[:8] if isinstance(raw, dict) else '?'}): {(err or out)[-600:]}")
        norm = normalize_grype(raw, target_id=target_id, source_label="grype-image")
        if target_id and not norm.findings:
            pass
        snap, findings, warnings = svc._ingest_normalized(ctx, target_id, raw, norm, "grype_image", "grype-image")
        return ToolResult(ok=True, data=svc._summary(target_id, "grype-image", snap, findings, warnings,
                                                     {"image": image, "executedOn": target_id or "local", "scanner": "grype"}))

    def grype_scan_dir(ctx: ToolContext, target_id: str | None = None, path: str = "/",
                       extra_args: list[str] | None = None) -> ToolResult:
        target = ctx.target(target_id) if target_id else None
        spec_arg = f"dir:{path or '/'}"
        args = [svc.binary("grype", target)] + list(config.scanner.extraArgs) + list(extra_args or []) + [spec_arg, "-o", "json"]
        code, out, err = svc._run(args, target, timeout, engine="grype")
        raw = svc._parse_report(out, err, code, f"grype {spec_arg}")
        if not isinstance(raw, dict) or "matches" not in raw:
            raise ToolFailure(f"grype dir output is not a Grype report (exit {code}): {(err or out)[-600:]}")
        norm = normalize_grype(raw, target_id=target_id, source_label="grype-dir")
        snap, findings, warnings = svc._ingest_normalized(ctx, target_id, raw, norm, "grype_dir", "grype-dir")
        return ToolResult(ok=True, data=svc._summary(target_id, "grype-dir", snap, findings, warnings,
                                                     {"path": path, "executedOn": target_id or "local", "scanner": "grype"}))

    # ------------------------------------------------------------------ OSV-Scanner (source repositories / dependency lockfiles)
    def osv_scan_dir(ctx: ToolContext, target_id: str | None = None, path: str = ".",
                     extra_args: list[str] | None = None) -> ToolResult:
        target = ctx.target(target_id) if target_id else None
        binary = svc.binary("osv", target)
        extra = list(config.scanner.extraArgs) + list(extra_args or [])
        p = path or "."
        variants = [
            [binary, "scan", "source", "--format", "json", "-r", p] + extra,
            [binary, "scan", "--format", "json", "-r", p] + extra,
            [binary, "--format", "json", "-r", p] + extra,
        ]
        last_err = ""
        for args in variants:
            try:
                code, out, err = svc._run(args, target, timeout, engine="osv")
            except ToolFailure as exc:
                last_err = str(exc)
                if "binary not found" in last_err:
                    raise
                continue
            raw = parse_json_tolerant(out)
            if isinstance(raw, dict) and ("results" in raw or "experimental_config" in raw or "vulnerabilities" in raw):
                norm = normalize_osv(raw, target_id=target_id, source_label="osv-scanner")
                snap, findings, warnings = svc._ingest_normalized(ctx, target_id, raw, norm, "osv_scan", "osv-scanner")
                return ToolResult(ok=True, data=svc._summary(target_id, "osv", snap, findings, warnings,
                                                             {"path": p, "executedOn": target_id or "local",
                                                              "scanner": "osv", "command": " ".join(args[:5])}))
            last_err = f"exit {code}: {(err or out or '').strip()[-500:]}"
        raise ToolFailure(f"osv-scanner did not return an OSV JSON report on '{target_id or 'local'}': {last_err}")

    # ------------------------------------------------------------------ Nuclei (live web application scanning)
    def nuclei_scan_url(ctx: ToolContext, target_id: str | None = None, url: str = "",
                        extra_args: list[str] | None = None) -> ToolResult:
        if not str(url).startswith(("http://", "https://")):
            raise ToolFailure("url must start with http:// or https://")
        target = ctx.target(target_id) if target_id else None
        args = [svc.binary("nuclei", target), "-u", str(url), "-jsonl", "-silent", "-no-color"] + \
               list(config.scanner.extraArgs) + list(extra_args or [])
        code, out, err = svc._run(args, target, timeout, engine="nuclei")
        if code not in (0, 1) and not out.strip():
            raise ToolFailure(f"nuclei scan failed (exit {code}): {(err or '')[-600:]}")
        norm = normalize_nuclei(out, target_id=target_id or url, source_label="nuclei")
        snap, findings, warnings = svc._ingest_normalized(ctx, target_id or url, out, norm, "nuclei_web", "nuclei")
        return ToolResult(ok=True, data=svc._summary(target_id or url, "nuclei-web", snap, findings, warnings,
                                                     {"url": url, "executedOn": target_id or "local",
                                                      "scanner": "nuclei", "exitCode": code}))

    # ------------------------------------------------------------------ capabilities / findings
    def scanner_capabilities(ctx: ToolContext) -> ToolResult:
        engines = []
        for name in config.scanner.enabled:
            engines.append({"scanner": name, "localBinary": svc.binary(name, None),
                            "targetOverrides": {t.id: svc.binary(name, t) for t in config.targets
                                                if t.scannerPaths.get(name) or (name == "trivy" and t.trivyPath)}})
        return ToolResult(ok=True, data={"enabledScanners": engines, "timeoutSeconds": config.scanner.timeoutSeconds,
                                         "execution": dict(config.scanner.execution or {}),
                                         "executionNote": "auto = on target over SSH when target_id given else local; local = PatchPilot host only; remote = target over SSH only (error without target).",
                                         "scanModes": {
                                             "trivy": ["trivy_scan_image", "trivy_scan_host", "trivy_scan_k8s"],
                                             "grype": ["grype_scan_image", "grype_scan_dir"],
                                             "osv": ["osv_scan_dir"],
                                             "nuclei": ["nuclei_scan_url"]}})

    def list_findings(ctx: ToolContext, target_id: str | None = None, status: str | None = None,
                      severity: str | None = None, limit: int = 200) -> ToolResult:
        rows = ctx.db.list_findings(target_id=target_id, status=status, severity=severity,
                                    limit=max(1, min(int(limit or 200), 2000)))
        return ToolResult(ok=True, data={"count": len(rows), "findings": [_finding_brief(r) | {"status": r.get("status")} for r in rows]})

    def get_finding(ctx: ToolContext, finding_id: str = "") -> ToolResult:
        row = ctx.db.get_finding(str(finding_id))
        if row is None:
            return ToolResult(ok=False, error=f"finding '{finding_id}' not found")
        row = {**row, "statusHistory": ctx.db.list_finding_status_history(finding_id=str(finding_id), limit=50)}
        return ToolResult(ok=True, data=row)

    def update_finding_status(ctx: ToolContext, finding_id: str = "", status: str = "", note: str = "",
                              finding_ids: list[str] | None = None, target_id: str = "",
                              from_status: str = "", verification: Any = None, **extra: Any) -> ToolResult:
        status = str(status or "").strip().lower()
        if not status:
            raise ToolFailure("status is required: open | remediating | fixed | verified | mitigated | rolled_back | failed")
        allowed_statuses = {"open", "remediating", "fixed", "verified", "mitigated", "rolled_back", "failed", "deferred"}
        if status not in allowed_statuses:
            raise ToolFailure(f"invalid status '{status}'. Use one of: {', '.join(sorted(allowed_statuses))}. "
                              "Definitions: fixed/verified = root cause resolved & confirmed; mitigated = an added control "
                              "DIRECTLY blocks the exploit (re-test fails); exposure reduction/localhost-only/NSG/hardening/"
                              "compensating controls are NOT mitigation — keep the finding open and note them as residual risk.")
        if isinstance(verification, str):
            s = verification.strip()
            if s[:1] in ("{", "["):
                try:
                    verification = json.loads(s)
                except Exception:
                    verification = {"summary": s}
            elif s:
                verification = {"summary": s}
        if verification is not None and not isinstance(verification, dict):
            verification = {"summary": str(verification)}
        ids: list[str] = []
        if finding_id:
            ids.append(str(finding_id))
        if isinstance(finding_ids, list):
            for fid in finding_ids:
                if str(fid).strip() and str(fid) not in ids:
                    ids.append(str(fid))
        if target_id:
            rows = ctx.db.list_findings(target_id=str(target_id), limit=5000)
            for r in rows:
                if from_status and str(r.get("status") or "") != str(from_status):
                    continue
                if r["id"] not in ids:
                    ids.append(r["id"])
            if not ids:
                return ToolResult(ok=False, error=f"no findings found for target '{target_id}'"
                                                  + (f" with status '{from_status}'" if from_status else ""))
        if not ids:
            raise ToolFailure("finding_id (or finding_ids / target_id) and status are required")
        agent_role = None
        try:
            if ctx.agent_id:
                ag = ctx.db.get_agent(ctx.agent_id) or {}
                agent_role = ag.get("role")
        except Exception:
            pass
        updated: list[str] = []
        missing: list[str] = []
        for fid in ids:
            ok = ctx.db.update_finding_status(fid, status, str(note or ""), run_id=ctx.run_id,
                                              agent_id=ctx.agent_id, agent_role=agent_role,
                                              verification=verification)
            if not ok:
                missing.append(fid)
                continue
            node = ctx.kg.get_node("finding", fid)
            if node:
                ctx.kg.upsert_node("finding", fid, properties={"status": status, "statusNote": str(note or "")[:2000]})
            updated.append(fid)
        if not updated:
            return ToolResult(ok=False, error=f"no matching findings updated; missing: {missing[:5]}")
        ctx.db.add_event(ctx.run_id, ctx.agent_id, "finding.status",
                         {"findingIds": updated[:500], "count": len(updated), "status": status,
                          "note": str(note or "")[:1500],
                          "verificationProvided": bool(verification)})
        closing = status in {"fixed", "verified", "mitigated"}
        warnings: list[str] = []
        if closing and not verification:
            warnings.append("No structured verification evidence was supplied (verification={...}); closing statuses must be "
                            "backed by an independent re-test after the change and recorded as verification evidence.")
        if closing and len(updated) > 1:
            warnings.append("Bulk closing update applied one note/verification to multiple findings; each finding needs its own "
                            "verification result (do not close heterogeneous findings with a shared claim).")
        return ToolResult(ok=True, data={"findingId": updated[0] if len(updated) == 1 else None,
                                         "findingIds": updated[:500], "updated": len(updated),
                                         "missing": missing[:20], "status": status, "note": str(note or ""),
                                         "verification": verification, "warnings": warnings})

    return [
        ToolSpec(name="scanner_capabilities",
                 description="Show enabled vulnerability scanners (trivy/grype/osv/nuclei), their local binary paths, target overrides and available scan tools.",
                 parameters={"type": "object", "properties": {}}, fn=scanner_capabilities, mutating=False, tags=["scanner"]),
        ToolSpec(name="trivy_scan_image",
                 description=("Scan a container image with real Trivy (JSON) and ingest normalised findings. Runs on the target host over SSH "
                              "when target_id is given, otherwise locally. Records findings + graph."),
                 parameters={"type": "object", "properties": {
                     "image": {"type": "string"}, "target_id": {"type": "string"},
                     "extra_args": {"type": "array", "items": {"type": "string"}}}, "required": ["image"]},
                 fn=trivy_scan_image, mutating=False, tags=["scanner"]),
        ToolSpec(name="trivy_scan_host",
                 description="Scan a Linux target's filesystem (rootfs) with Trivy over SSH for OS/package vulnerabilities; normalises and records findings + graph.",
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "path": {"type": "string"},
                     "extra_args": {"type": "array", "items": {"type": "string"}}}, "required": ["target_id"]},
                 fn=trivy_scan_host, mutating=False, tags=["scanner"]),
        ToolSpec(name="trivy_scan_k8s",
                 description="Scan a Kubernetes cluster (via kubectl reachable on the target host) with Trivy k8s; normalises and records findings + graph.",
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "namespace": {"type": "string"},
                     "extra_args": {"type": "array", "items": {"type": "string"}}}, "required": ["target_id"]},
                 fn=trivy_scan_k8s, mutating=False, tags=["scanner"]),
        ToolSpec(name="grype_scan_image",
                 description="Scan a container image with Anchore Grype (JSON); runs over SSH on target_id when given (image present there) else locally; normalises and records findings + graph.",
                 parameters={"type": "object", "properties": {
                     "image": {"type": "string"}, "target_id": {"type": "string"},
                     "extra_args": {"type": "array", "items": {"type": "string"}}}, "required": ["image"]},
                 fn=grype_scan_image, mutating=False, tags=["scanner"]),
        ToolSpec(name="grype_scan_dir",
                 description="Scan a filesystem directory (grype dir:<path>) with Grype over SSH on target_id or locally; normalises and records findings + graph.",
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "path": {"type": "string"},
                     "extra_args": {"type": "array", "items": {"type": "string"}}}},
                 fn=grype_scan_dir, mutating=False, tags=["scanner"]),
        ToolSpec(name="osv_scan_dir",
                 description="Scan a source directory/lockfiles (package.json/package-lock, requirements, go.mod, etc.) with OSV-Scanner over SSH on target_id or locally; normalises and records dependency findings + graph.",
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "path": {"type": "string"},
                     "extra_args": {"type": "array", "items": {"type": "string"}}}},
                 fn=osv_scan_dir, mutating=False, tags=["scanner"]),
        ToolSpec(name="nuclei_scan_url",
                 description="Scan a live web application URL with Nuclei (JSONL) over SSH on target_id or locally; normalises web-template/CVE findings and records them + graph.",
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "url": {"type": "string"},
                     "extra_args": {"type": "array", "items": {"type": "string"}}}, "required": ["url"]},
                 fn=nuclei_scan_url, mutating=False, tags=["scanner"]),
        ToolSpec(name="list_findings",
                 description="List stored findings (optionally filtered by target_id, status, severity).",
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "status": {"type": "string"}, "severity": {"type": "string"},
                     "limit": {"type": "integer"}}},
                 fn=list_findings, mutating=False, tags=["scanner"]),
        ToolSpec(name="get_finding",
                 description="Get full stored details of one finding by id (component, fixed versions, target, raw metadata, status history + verification evidence).",
                 parameters={"type": "object", "properties": {"finding_id": {"type": "string"}}, "required": ["finding_id"]},
                 fn=get_finding, mutating=False, tags=["scanner"]),
        ToolSpec(name="update_finding_status",
                 description=("Record the verified outcome of finding(s) with evidence. STATUS MEANING (attacker capability): "
                              "open = still exploitable/present in any reachable path (INCLUDING localhost/host access; binding to "
                              "127.0.0.1, NSG/firewall-only restriction, resource limits or compensating hygiene reduce exposure but "
                              "do NOT mitigate a vulnerability — keep it open and note the exposure reduction as residual risk); "
                              "remediating = change in progress; fixed = root cause removed and the original exploit/condition was "
                              "re-run after the change and now fails; verified = confirmed resolved by independent verification evidence; "
                              "mitigated = an added control DIRECTLY blocks the exploit (e.g. WAF/input validation/endpoint disabled) "
                              "and the original exploit attempt now fails; rolled_back / failed = change reverted or failed. "
                              "Implementers must NOT self-close findings: after remediation an independent verifier agent must re-test "
                              "the original exploit/condition (critical/high: two independent confirmations) and supply 'verification' "
                              "evidence. Do not bulk-close heterogeneous findings with one shared claim; each finding needs its own "
                              "verification result. Single: finding_id. Bulk: finding_ids / target_id (+ from_status) only for identical "
                              "proven outcomes with evidence."),
                 parameters={"type": "object", "properties": {
                     "finding_id": {"type": "string"}, "finding_ids": {"type": "array", "items": {"type": "string"}},
                     "target_id": {"type": "string"}, "from_status": {"type": "string"},
                     "status": {"type": "string",
                                "description": "open|remediating|fixed|verified|mitigated|rolled_back|failed|deferred"},
                     "note": {"type": "string", "description": "Plain-language evidence-based explanation of the current state; say explicitly if not fixed."},
                     "verification": {"type": "object", "description": "Structured verification evidence: {method, before, after, retest_passed, attempts, verifier_ids, evidence_refs, note}. Required for fixed/verified/mitigated."}},
                     "required": ["status"]},
                 fn=update_finding_status, mutating=True, tags=["scanner"]),
    ]
