"""Real WinRM transport (pywinrm) + generic winrm tool."""
from __future__ import annotations

import base64
import time
from typing import Any

from ..config import AppConfig, TargetConfig
from ..models import ToolResult
from .base import ToolContext, ToolFailure, ToolSpec


def _decode(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        for enc in ("utf-8", "cp1252", "latin-1"):
            try:
                return value.decode(enc)
            except Exception:
                continue
        return value.decode("utf-8", errors="replace")
    return str(value)


class WinRMTransport:
    def __init__(self, config: AppConfig):
        self.config = config

    def _session(self, target: TargetConfig):
        import winrm
        auth = self.config.winrm_auth(target)
        try:
            return winrm.Session(
                auth["endpoint"], auth=(auth["username"], auth["password"]), transport=auth["transport"],
                server_cert_validation="ignore" if auth["insecure_tls"] else "validate",
                operation_timeout_sec=int(auth["operation_timeout"]), read_timeout_sec=int(auth["read_timeout"]),
            )
        except Exception as exc:
            raise ToolFailure(f"cannot create WinRM session for target '{target.id}': {type(exc).__name__}: {str(exc)[:300]}") from None

    def run_ps(self, target: TargetConfig, script: str, timeout: float | None = None) -> dict[str, Any]:
        auth = self.config.winrm_auth(target)
        session = self._session(target)
        started = time.perf_counter()
        try:
            # Encode as UTF-16LE base64 and use -EncodedCommand for reliable quoting.
            encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
            res = session.run_cmd("powershell.exe", ["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded])
            code = int(res.status_code)
            stdout = _decode(res.std_out)
            stderr = _decode(res.std_err)
            return {"exitCode": code, "stdout": stdout, "stderr": stderr, "transport": "winrm",
                    "durationMs": int((time.perf_counter() - started) * 1000)}
        except Exception as exc:
            raise ToolFailure(f"WinRM execution failed on target '{target.id}': {type(exc).__name__}: {str(exc)[:400]}") from None

    def run_ps_retry(self, target: TargetConfig, script: str, retries: int = 1, timeout: float | None = None) -> dict[str, Any]:
        last: Exception | None = None
        for attempt in range(retries + 1):
            try:
                return self.run_ps(target, script, timeout=timeout)
            except ToolFailure as exc:
                last = exc
                if attempt < retries:
                    time.sleep(1.0 * (attempt + 1))
        raise last if last else ToolFailure("WinRM execution failed")


def build_winrm_tools(config: AppConfig, transport: WinRMTransport | None = None) -> list[ToolSpec]:
    transport = transport or WinRMTransport(config)

    def winrm_exec(ctx: ToolContext, target_id: str = "", script: str = "", **extra: Any) -> ToolResult:
        t = ctx.target(target_id)
        if not str(script).strip():
            raise ToolFailure("script is required")
        res = transport.run_ps(t, str(script))
        if len(res.get("stdout", "")) > 20000 or len(res.get("stderr", "")) > 20000:
            snap = ctx.snapshot(t.id, "winrm_exec", res.get("stdout", "") + "\n--- STDERR ---\n" + res.get("stderr", ""), res)
            res["snapshotId"] = snap
        return ToolResult(ok=True, data=res)

    return [
        ToolSpec(name="winrm_exec",
                 description="Run a PowerShell script on a registered Windows target over WinRM. Returns exitCode, stdout and stderr.",
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "script": {"type": "string"}},
                     "required": ["target_id", "script"]},
                 fn=winrm_exec, mutating=True, tags=["winrm"]),
    ]
