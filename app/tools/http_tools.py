"""Real HTTP/TCP probes used by discovery and verification agents."""
from __future__ import annotations

import socket
import time
from typing import Any
from urllib.parse import urljoin

import httpx

from ..config import AppConfig
from ..models import ToolResult
from .base import ToolContext, ToolFailure, ToolSpec


def _join_url(base: str, path: str) -> str:
    if not base:
        return path
    if not path:
        return base
    return base.rstrip("/") + "/" + path.lstrip("/")


def build_http_tools(config: AppConfig) -> list[ToolSpec]:
    def http_probe(ctx: ToolContext, url: str = "", method: str = "GET", headers: dict[str, str] | None = None,
                   body: Any = None, timeout: float = 15.0, expect_status: list[int] | int | None = None,
                   follow_redirects: bool = True, **extra: Any) -> ToolResult:
        if not str(url).startswith(("http://", "https://")):
            raise ToolFailure(f"url must start with http:// or https:// (got {url!r})")
        method = str(method or "GET").upper()
        hdrs = {str(k): str(v) for k, v in (headers or {}).items()}
        started = time.perf_counter()
        try:
            kwargs: dict[str, Any] = {"headers": hdrs, "timeout": float(timeout or 15), "follow_redirects": bool(follow_redirects)}
            if body is not None:
                if isinstance(body, (dict, list)):
                    kwargs["json"] = body
                else:
                    kwargs["content"] = str(body).encode("utf-8")
            with httpx.Client() as client:
                resp = client.request(method, str(url), **kwargs)
        except Exception as exc:
            return ToolResult(ok=False, error=f"HTTP probe failed for {url}: {type(exc).__name__}: {str(exc)[:300]}",
                              data={"url": url, "method": method, "elapsedMs": int((time.perf_counter() - started) * 1000)})
        elapsed = int((time.perf_counter() - started) * 1000)
        text = resp.text if resp.text is not None else ""
        data: dict[str, Any] = {
            "url": str(resp.url), "method": method, "statusCode": resp.status_code, "elapsedMs": elapsed,
            "headers": {k: v for k, v in resp.headers.items() if k.lower() in {"content-type", "server", "location", "content-length", "date"}},
            "bodyLength": len(resp.content), "bodySnippet": text[:3000],
        }
        try:
            data["json"] = resp.json()
        except Exception:
            pass
        if expect_status is not None:
            expected = [expect_status] if isinstance(expect_status, int) else list(expect_status)
            data["expectedStatus"] = expected
            data["statusMatches"] = resp.status_code in expected
        return ToolResult(ok=True, data=data)

    def tcp_probe(ctx: ToolContext, host: str = "", port: int = 0, timeout: float = 5.0, **extra: Any) -> ToolResult:
        if not host or not (0 < int(port or 0) < 65536):
            raise ToolFailure("valid host and port are required")
        started = time.perf_counter()
        try:
            with socket.create_connection((str(host), int(port)), timeout=float(timeout or 5)):
                pass
            return ToolResult(ok=True, data={"host": host, "port": int(port), "reachable": True,
                                             "elapsedMs": int((time.perf_counter() - started) * 1000)})
        except Exception as exc:
            return ToolResult(ok=True, data={"host": host, "port": int(port), "reachable": False,
                                             "error": f"{type(exc).__name__}: {str(exc)[:200]}",
                                             "elapsedMs": int((time.perf_counter() - started) * 1000)})

    def probe_service(ctx: ToolContext, target_id: str = "", service_name: str = "",
                      url_override: str | None = None, method: str | None = None, timeout: float = 15.0) -> ToolResult:
        t = ctx.target(target_id)
        svc = next((s for s in t.services if s.name == service_name), None)
        if svc is None:
            names = ", ".join(s.name for s in t.services) or "(none configured)"
            raise ToolFailure(f"service '{service_name}' not configured for target '{t.id}'. Configured services: {names}")
        base = url_override or svc.url
        if not base:
            raise ToolFailure(f"service '{svc.name}' has no url configured; pass url_override for this probe")
        url = _join_url(base, svc.healthPath or "/")
        return http_probe(ctx, url=url, method=method or svc.method or "GET", timeout=timeout,
                          expect_status=svc.expectStatus)

    return [
        ToolSpec(name="http_probe",
                 description=("Perform a real HTTP request (GET/POST/etc.) to any URL and return status code, headers, body snippet, JSON if any, "
                              "and statusMatches when expect_status is given. HTTP error statuses are returned as data, not tool errors."),
                 parameters={"type": "object", "properties": {
                     "url": {"type": "string"}, "method": {"type": "string"},
                     "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                     "body": {}, "timeout": {"type": "number"},
                     "expect_status": {"oneOf": [{"type": "integer"}, {"type": "array", "items": {"type": "integer"}}]},
                     "follow_redirects": {"type": "boolean"}}, "required": ["url"]},
                 fn=http_probe, mutating=False, tags=["verification"]),
        ToolSpec(name="probe_service",
                 description="Probe a configured target service (uses its configured url + healthPath + expected status) for health/smoke verification.",
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "service_name": {"type": "string"},
                     "url_override": {"type": "string"}, "method": {"type": "string"}, "timeout": {"type": "number"}},
                     "required": ["target_id", "service_name"]},
                 fn=probe_service, mutating=False, tags=["verification"]),
        ToolSpec(name="tcp_probe",
                 description="Check whether a TCP port is reachable on a host.",
                 parameters={"type": "object", "properties": {
                     "host": {"type": "string"}, "port": {"type": "integer"}, "timeout": {"type": "number"}},
                     "required": ["host", "port"]},
                 fn=tcp_probe, mutating=False, tags=["verification"]),
    ]
