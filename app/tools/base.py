"""Tool primitives shared by all real integrations."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from ..config import AppConfig, TargetConfig
from ..db import Database
from ..kg import KnowledgeGraph
from ..models import ToolResult


class ToolFailure(Exception):
    """Expected, reportable tool error (bad input, unreachable target, command failure...)."""


@dataclass
class ToolContext:
    run_id: str | None
    agent_id: str | None
    config: AppConfig
    db: Database
    kg: KnowledgeGraph
    runtime: Any = None
    dry_run: bool = False

    def target(self, target_id: str) -> TargetConfig:
        t = self.config.target(target_id)
        if t is None:
            known = ", ".join(x.id for x in self.config.targets) or "(none registered)"
            raise ToolFailure(f"unknown target_id '{target_id}'. Registered targets: {known}")
        return t

    def snapshot(self, target_id: str | None, kind: str, raw: Any, parsed: Any = None,
                 tool_call_id: str | None = None) -> str | None:
        try:
            return self.db.save_snapshot(self.run_id, self.agent_id, tool_call_id, target_id, kind, raw, parsed)
        except Exception:
            return None


ToolFn = Callable[..., ToolResult]


@dataclass
class ToolSpec:
    name: str
    description: str
    parameters: dict[str, Any]
    fn: ToolFn
    mutating: bool = False
    tags: list[str] = field(default_factory=list)

    def schema(self) -> dict[str, Any]:
        return {"type": "function", "function": {"name": self.name, "description": self.description,
                                                 "parameters": self.parameters}}


class ToolRegistry:
    def __init__(self) -> None:
        self._specs: dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> None:
        if spec.name in self._specs:
            raise ValueError(f"duplicate tool: {spec.name}")
        self._specs[spec.name] = spec

    def get(self, name: str) -> ToolSpec | None:
        return self._specs.get(name)

    def names(self) -> list[str]:
        return sorted(self._specs)

    def specs(self) -> list[ToolSpec]:
        return [self._specs[n] for n in self.names()]

    def llm_tools(self, allowed: list[str] | None = None) -> list[dict[str, Any]]:
        names = self.names() if allowed is None else [n for n in allowed if n in self._specs]
        return [self._specs[n].schema() for n in names]

    def call(self, name: str, ctx: ToolContext, arguments: dict[str, Any] | None = None) -> ToolResult:
        spec = self._specs.get(name)
        if spec is None:
            return ToolResult(ok=False, error=f"unknown tool '{name}'")
        args = arguments or {}
        if not isinstance(args, dict):
            return ToolResult(ok=False, error="tool arguments must be a JSON object")
        if spec.mutating and ctx.dry_run:
            return ToolResult(
                ok=True,
                data={"dryRun": True, "wouldCall": name, "arguments": args,
                      "note": "Mutating tool intercepted by dryRun harness switch; nothing was changed."},
                meta={"blocked": True, "wouldMutate": True, "mutating": True},
            )
        try:
            res = spec.fn(ctx, **args)
            if isinstance(res, ToolResult):
                return res
            return ToolResult(ok=True, data=res)
        except ToolFailure as exc:
            return ToolResult(ok=False, error=str(exc), meta={"mutating": spec.mutating})
        except TypeError as exc:
            return ToolResult(ok=False, error=f"invalid arguments for '{name}': {exc}", meta={"mutating": spec.mutating})
        except Exception as exc:  # tool crashes never crash the run
            return ToolResult(ok=False, error=f"tool '{name}' failed: {type(exc).__name__}: {str(exc)[:800]}",
                              meta={"mutating": spec.mutating})
