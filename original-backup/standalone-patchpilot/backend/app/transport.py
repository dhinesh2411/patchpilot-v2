"""Simulated server execution transport (SSH / WinRM / cloud-native identities).

Nothing here touches a real host. Every job runs in ``simulated`` mode and walks the same
precheck → execute → verify → rollback stages a live transport must implement, so the
orchestrator and policy code are unchanged when a real transport is plugged in.

Transport interface for a live adapter::

    class Transport:
        def connect(self, asset, lease_id) -> Session     # JIT credential minted from vault
        def precheck(self, session, finding, intel) -> dict
        def execute(self, session, finding, intel) -> dict
        def verify(self, session, finding, intel) -> dict
        def rollback(self, session, finding, intel) -> dict

All methods return JSON-serialisable dicts; ``status`` is ``ok``, ``warn`` or ``failed``.
"""
from __future__ import annotations

import time
from typing import Any

from . import config


def _short(dry_run_ids: int) -> int:
    return dry_run_ids


def resolve_mode(asset: dict[str, Any]) -> str:
    """'real' when this asset has a configured target (or PATCHPILOT_TRANSPORT=real), else 'simulated'."""
    from . import remote
    return remote.resolve_mode(asset)


def execute_stage(mode: str, stage: str, sim: str | None, attempt: int, finding: dict[str, Any], intel: dict[str, Any], asset: dict[str, Any]) -> dict[str, Any]:
    """Dispatch a stage to the real SSH/WinRM transport or the deterministic simulator."""
    if mode == "real":
        from . import remote
        return remote.run_stage(stage, attempt, finding, intel, asset)
    return _simulated_stage(stage, sim, attempt, finding, intel, asset)


def _simulated_stage(stage: str, sim: str | None, attempt: int, finding: dict[str, Any], intel: dict[str, Any], asset: dict[str, Any]) -> dict[str, Any]:
    """Return a deterministic stage result for the simulated transport."""
    time.sleep(config.AGENT_STEP_DELAY_SECONDS)
    mode = sim or "ok"
    target = intel.get("target_version") or finding.get("fixed_version") or "latest"
    pkg = finding.get("package")
    reboot = int(intel.get("reboot_required") or 0)
    service = intel.get("restart_service") or ""
    kind = intel.get("kind") or "package"

    if stage == "precheck":
        return {
            "status": "ok",
            "transport": "simulated",
            "checks": [
                {"name": "installed_version", "ok": True, "detail": f"Observed {finding.get('installed_version')} on {asset['hostname']}."},
                {"name": "target_version", "ok": True, "detail": f"{target} is available and newer."},
                {"name": "repository_signature", "ok": True, "detail": "Repository metadata and package signature verified."},
                {"name": "dependency_solver", "ok": True, "detail": "No dependency conflict predicted."},
                {"name": "disk_space", "ok": True, "detail": "Free space exceeds package + rollback cache requirement."},
                {"name": "service_dependencies", "ok": True, "detail": f"{service or 'No dependent service'} mapped; restart order planned."},
                {"name": "system_health", "ok": True, "detail": "Host heartbeating; agent and endpoint sensor healthy."},
                {"name": "snapshot", "ok": True, "detail": "Pre-patch snapshot captured; rollback cache primed."},
                {"name": "baseline", "ok": True, "detail": f"Baseline recorded for {pkg} ({finding.get('installed_version')} → {target})."},
            ],
            "snapshot_id": f"snap-{finding['id']}-{attempt}",
        }

    if stage == "execute":
        if mode == "rollback":
            return {
                "status": "ok",
                "transport": "simulated",
                "action": "install",
                "package": pkg,
                "from_version": finding.get("installed_version"),
                "to_version": target,
                "commands": _commands(asset, finding, intel),
                "restart_service": service,
                "reboot_required": bool(reboot),
                "notes": "Upgrade applied; service restart completed." if not reboot else "Upgrade applied; host staged for reboot.",
            }
        if mode == "flaky":
            if attempt <= 1:
                return {
                    "status": "failed",
                    "failure_class": "transient_repository_timeout",
                    "transport": "simulated",
                    "detail": "Package repository connection timed out mid-download; no packages were changed.",
                    "retryable": True,
                    "commands": _commands(asset, finding, intel),
                }
            return {
                "status": "ok",
                "transport": "simulated",
                "recovered": True,
                "detail": "Retry succeeded from the local package cache; upgrade applied.",
                "commands": _commands(asset, finding, intel),
                "restart_service": service,
                "reboot_required": bool(reboot),
                "packages": [pkg],
            }
        return {
            "status": "ok",
            "transport": "simulated",
            "action": "install",
            "package": pkg,
            "from_version": finding.get("installed_version"),
            "to_version": target,
            "commands": _commands(asset, finding, intel),
            "restart_service": service,
            "reboot_required": bool(reboot),
            "notes": "Upgrade applied; service restart completed." if not reboot else "Upgrade applied; host staged for reboot.",
            "packages": [pkg],
        }

    if stage == "verify":
        if mode == "rollback":
            return {
                "status": "failed",
                "failure_class": "service_health_regression",
                "transport": "simulated",
                "verification": [
                    {"name": "installed_version", "ok": True, "detail": f"{pkg} reports {target}."},
                    {"name": "cve_remediated", "ok": True, "detail": "Scanner confirms the CVE is no longer detected."},
                    {"name": "service_health", "ok": False, "detail": f"{service or 'Dependent service'} failed post-patch health check."},
                    {"name": "system_stability", "ok": True, "detail": "Kernel and event log clean."},
                    {"name": "post_scan", "ok": True, "detail": "Post-patch vulnerability scan completed."},
                ],
                "detail": f"Precheck and version checks passed, but {service or 'dependent service'} failed its health check.",
            }
        return {
            "status": "ok",
            "transport": "simulated",
            "verification": [
                {"name": "installed_version", "ok": True, "detail": f"{pkg} is at {target}."},
                {"name": "cve_remediated", "ok": True, "detail": f"CVE {finding['cve']} no longer detected."},
                {"name": "service_health", "ok": True, "detail": f"{service or 'Services'} healthy and listening."},
                {"name": "application_health", "ok": True, "detail": "Application health endpoint returned 200."},
                {"name": "system_stability", "ok": True, "detail": "No crash, OOM or kernel errors post-change."},
                {"name": "post_scan", "ok": True, "detail": "Post-patch scan confirms 0 open detections for this finding."},
                {"name": "posture", "ok": True, "detail": "CrowdStrike exposure score improved after the change."},
                {"name": "reboot_verification", "ok": True, "detail": "Reboot status confirmed." if reboot else "No reboot needed."},
            ],
            "detail": "All post-patch checks passed; closure evidence captured.",
        }

    if stage == "rollback":
        return {
            "status": "ok",
            "transport": "simulated",
            "detail": f"Restored snapshot snap-{finding['id']}-{attempt}; {pkg} rolled back to {finding.get('installed_version')} and service restarted.",
            "restored_version": finding.get("installed_version"),
        }

    return {"status": "ok", "transport": "simulated"}


def _commands(asset: dict[str, Any], finding: dict[str, Any], intel: dict[str, Any]) -> list[str]:
    pm = (intel.get("package_manager") or "apt").lower()
    pkg = finding.get("package") or "package"
    target = intel.get("target_version") or finding.get("fixed_version") or "latest"
    if pm == "apt":
        return [f"JIT lease → apt-get update -o Acquire::Retries=2",
                f"apt-get install --only-upgrade -y {pkg}={target}",
                f"dpkg-query -W -f='${{Version}}' {pkg}"]
    if pm in {"dnf", "yum"}:
        return [f"JIT lease → {pm} makecache --refresh",
                f"{pm} update -y {pkg}-{target}",
                f"rpm -q --qf '%{{VERSION}}-%{{RELEASE}}' {pkg}"]
    if pm == "windows":
        return [f"JIT WinRM → Start-WindowsUpdate -Install -KBArticleID {target}",
                f"Get-HotFix -Id {target}",
                "Get-Service | Where-Object Status -eq 'Running'"]
    return [f"JIT artifact token → deploy {pkg}@{target}", f"service restart {intel.get('restart_service') or pkg}"]
