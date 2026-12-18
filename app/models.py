"""Canonical data models shared by normalisers, tools, graph and API."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def stable_id(*parts: Any, length: int = 16) -> str:
    raw = json.dumps(["" if p is None else str(p).strip().lower() for p in parts], ensure_ascii=True,
                     separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:length]


Severity = Literal["critical", "high", "medium", "low", "unknown"]


class _Model(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)


class Component(_Model):
    ecosystem: str = "unknown"       # apt, rpm, apk, windows, npm, pip, go, cargo, composer, nuget, maven, gem, ...
    packageManager: str | None = None
    name: str = "unknown"
    installedVersion: str | None = None
    fixedVersions: list[str] = Field(default_factory=list)
    purl: str | None = None
    path: str | None = None


class FindingTarget(_Model):
    targetId: str | None = None
    host: str | None = None
    container: str | None = None
    image: str | None = None
    digest: str | None = None
    namespace: str | None = None
    workloadKind: str | None = None
    workloadName: str | None = None
    k8sContainer: str | None = None
    location: str | None = None


class NormalizedFinding(_Model):
    id: str
    source: str = "trivy"
    sourceId: str | None = None
    cveIds: list[str] = Field(default_factory=list)
    title: str = ""
    description: str = ""
    severity: Severity = "unknown"
    cvssScore: float | None = None
    cvssVector: str | None = None
    epss: float | None = None
    kev: bool | None = None
    component: Component = Field(default_factory=Component)
    target: FindingTarget = Field(default_factory=FindingTarget)
    location: str | None = None
    references: list[str] = Field(default_factory=list)
    rawRef: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class NormalizationResult(_Model):
    findings: list[NormalizedFinding] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    rawKind: str = "unknown"


class AgentToolCall(_Model):
    id: str
    name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    parseError: str | None = None
    rawArguments: str | None = None


class LLMResponse(_Model):
    text: str = ""
    toolCalls: list[AgentToolCall] = Field(default_factory=list)
    finishReason: str | None = None
    usage: dict[str, Any] | None = None
    model: str | None = None
    raw: dict[str, Any] | None = None
    parseWarnings: list[str] = Field(default_factory=list)


class ToolResult(_Model):
    ok: bool = True
    data: Any = None
    error: str | None = None
    meta: dict[str, Any] = Field(default_factory=dict)

    def to_wire(self) -> dict[str, Any]:
        out: dict[str, Any] = {"ok": self.ok}
        if self.ok:
            out["data"] = self.data
        else:
            out["error"] = self.error or "tool failed"
            if self.data is not None:
                out["data"] = self.data
        if self.meta:
            out["meta"] = self.meta
        return out
