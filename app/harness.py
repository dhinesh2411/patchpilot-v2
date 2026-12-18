"""Agent runtime / harness: tool registry, dynamic agent spawning, loops, persistence, budgets."""
from __future__ import annotations

import json
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from .agents import DEFAULT_ROOT_GOAL, build_context_brief, build_system_prompt
from .config import AppConfig
from .db import Database
from .kg import KnowledgeGraph
from .llm import LLMClient, LLMError
from .models import AgentToolCall, LLMResponse, ToolResult, now_iso
from .tools.base import ToolContext, ToolFailure, ToolRegistry, ToolSpec


def _truncate_text(text: str, limit: int) -> tuple[str, bool]:
    if limit <= 0 or len(text) <= limit:
        return text, False
    return text[:limit] + f"\n...[truncated {len(text) - limit} chars]", True


def _loads_lenient_json(text: str) -> Any:
    """Parse JSON emitted by a model, tolerating invalid backslash escapes (common in shell/regex snippets,
    e.g. ``\\|`` inside a task string) by escaping them and retrying."""
    try:
        return json.loads(text)
    except Exception:
        repaired = re.sub(r'\\(?!["\\/bfnrtu])', r"\\\\", text)
        return json.loads(repaired)


class AgentRuntime:
    def __init__(self, config: AppConfig, db: Database, llm: Any, *, registry: ToolRegistry | None = None,
                 kg: KnowledgeGraph | None = None):
        self.config = config
        self.db = db
        self.llm = llm
        self.kg = kg or KnowledgeGraph(db)
        if registry is None:
            from .tools import build_registry
            registry = build_registry(config)
        self.registry = registry
        self._spawn_lock = threading.Lock()
        self._llm_sem = threading.BoundedSemaphore(config.agent.maxParallelAgents)
        self._pricing = None
        self._stops: dict[str, threading.Event] = {}
        self._register_spawn_tool()

    def request_stop(self, run_id: str) -> bool:
        """Ask a running run to stop at the next safe boundary (before the next LLM/tool batch)."""
        ev = self._stops.get(run_id)
        if ev is None:
            return False
        ev.set()
        return True

    def _stop_requested(self, run_id: str) -> bool:
        ev = self._stops.get(run_id)
        return bool(ev is not None and ev.is_set())

    def _pricing_service(self) -> Any:
        if self._pricing is None:
            from .pricing import PricingService
            self._pricing = PricingService(self.config)
        return self._pricing

    def _record_llm_usage(self, run_id: str | None, agent_id: str | None, resp: Any, *, step: int | None = None) -> None:
        """Persist real provider-reported token usage + USD cost (provider cost or computed from the live rate card)."""
        model = getattr(resp, "model", None) or self.config.llm.model
        usage = getattr(resp, "usage", None)
        cost_fields: dict[str, Any] = {}
        try:
            if isinstance(usage, dict) and usage:
                svc = self._pricing_service()
                cf = svc.usage_cost_fields(usage, model=model)
                for key in ("cost_usd", "list_cost_usd", "allowance_usd", "cost_source"):
                    if cf.get(key) is not None:
                        cost_fields[key] = cf[key]
        except Exception:
            cost_fields = {}
        try:
            self.db.add_llm_usage(run_id, agent_id, model=model, provider=self.config.llm.provider,
                                  usage=usage if isinstance(usage, dict) else None, step=step, **cost_fields)
        except Exception:
            pass

    # ------------------------------------------------------------------ spawn tools
    def _register_spawn_tool(self) -> None:
        if self.registry.get("spawn_agent") is None:
            schema = {
                "type": "object",
                "properties": {
                    "role": {"type": "string", "description": "Short specialist role name, e.g. 'linux-patch-engineer'."},
                    "task": {"type": "string", "description": "Clear objective + scope + what to report back."},
                    "tools": {"type": "array", "items": {"type": "string"},
                              "description": "Optional subset of tool names the child may use (defaults to parent's tools)."},
                    "max_steps": {"type": "integer", "description": "Optional step budget for the child."},
                },
                "required": ["role", "task"],
            }
            self.registry.register(ToolSpec(
                name="spawn_agent",
                description=("Create and run a specialist sub-agent that shares this run's knowledge graph and real tools. "
                             "Multiple spawn_agent calls in one turn run in parallel. Returns the child's final report. "
                             "Sub-agents can spawn their own sub-agents too."),
                parameters=schema,
                fn=lambda ctx, **kw: self._spawn_agent_tool(ctx, **kw),
                mutating=False, tags=["agent"],
            ))
        if self.registry.get("spawn_agents") is None:
            self.registry.register(ToolSpec(
                name="spawn_agents",
                description=("Spawn SEVERAL specialist sub-agents and run them IN PARALLEL within this run (multi-agent batch). "
                             "Use this whenever independent workstreams exist (e.g. one service-analysis agent per service, a "
                             "vulnerability analyst, a remediation engineer, a verifier). They share the knowledge graph and run "
                             "concurrently; each can also spawn its own sub-agents. Returns every child's final report."),
                parameters={
                    "type": "object",
                    "properties": {
                        "agents": {
                            "type": "array", "minItems": 1, "maxItems": 8,
                            "items": {
                                "type": "object",
                                "properties": {
                                    "role": {"type": "string", "description": "Short specialist role name."},
                                    "task": {"type": "string", "description": "Clear objective + scope + what to report back."},
                                    "tools": {"type": "array", "items": {"type": "string"},
                                              "description": "Optional subset of tool names (defaults to parent's tools)."},
                                    "max_steps": {"type": "integer", "description": "Optional step budget for the child."},
                                },
                                "required": ["role", "task"],
                            },
                        }
                    },
                    "required": ["agents"],
                },
                fn=lambda ctx, **kw: self._spawn_agents_tool(ctx, **kw),
                mutating=False, tags=["agent"],
            ))
        if self.registry.get("update_plan") is None:
            self.registry.register(ToolSpec(
                name="update_plan",
                description=("Maintain the run's shared task plan (agent-owned task board visible to all agents and the operator). "
                             "Use it to decompose the goal, assign owners, and mark progress instead of holding everything in your head. "
                             "Pass the full list of tasks each time (replace semantics)."),
                parameters={"type": "object", "properties": {
                    "tasks": {"type": "array", "items": {"type": "object", "properties": {
                        "id": {"type": "string"}, "title": {"type": "string"},
                        "status": {"type": "string", "description": "todo | in_progress | done | blocked"},
                        "owner": {"type": "string", "description": "Agent role responsible (or 'supervisor')."},
                        "notes": {"type": "string"},
                    }, "required": ["title"]}},
                }, "required": ["tasks"]},
                fn=lambda ctx, **kw: self._update_plan_tool(ctx, **kw),
                mutating=False, tags=["agent"],
            ))

    def _update_plan_tool(self, ctx: ToolContext, tasks: Any = None, **extra: Any) -> ToolResult:
        if isinstance(tasks, str):
            try:
                tasks = json.loads(tasks)
            except Exception:
                tasks = None
        if isinstance(tasks, dict) and isinstance(tasks.get("tasks"), list):
            tasks = tasks["tasks"]
        if not isinstance(tasks, list):
            return ToolResult(ok=False, error="update_plan requires 'tasks' as a list of {title, status?, owner?, notes?}")
        norm: list[dict[str, Any]] = []
        for i, t in enumerate(tasks[:60]):
            if isinstance(t, str):
                t = {"title": t}
            if not isinstance(t, dict):
                continue
            title = str(t.get("title") or t.get("task") or t.get("description") or "").strip()[:300]
            if not title:
                continue
            status = str(t.get("status") or "todo").strip().lower().replace(" ", "_")
            if status in ("pending", "open", "not_started"):
                status = "todo"
            if status not in ("todo", "in_progress", "done", "blocked"):
                status = "todo"
            norm.append({"id": str(t.get("id") or f"t{i + 1}")[:40], "title": title, "status": status,
                         "owner": str(t.get("owner") or "")[:80] or None,
                         "notes": str(t.get("notes") or "")[:600] or None})
        if not norm:
            return ToolResult(ok=False, error="update_plan requires at least one task with a title")
        if ctx.run_id:
            ctx.db.save_run_plan(ctx.run_id, norm, updated_by=ctx.agent_id)
            counts: dict[str, int] = {}
            for t in norm:
                counts[t["status"]] = counts.get(t["status"], 0) + 1
            try:
                ctx.db.add_event(ctx.run_id, ctx.agent_id, "plan.updated",
                                 {"count": len(norm), "counts": counts, "tasks": [{"title": t["title"], "status": t["status"], "owner": t["owner"]} for t in norm[:30]]})
            except Exception:
                pass
        return ToolResult(ok=True, data={"tasks": norm, "count": len(norm)})

    # ------------------------------------------------------------------ public API
    def run_goal(self, goal: str | None = None, *, run_id: str | None = None,
                 dry_run: bool | None = None) -> dict[str, Any]:
        goal = (goal or DEFAULT_ROOT_GOAL).strip()
        dry = self.config.dryRun if dry_run is None else bool(dry_run)
        if run_id is None:
            run_id = self.db.create_run(goal, mode=self.config.mode, dry_run=dry)
        self.db.update_run(run_id, status="running", started_at=now_iso())
        self._stops[run_id] = threading.Event()
        self.db.add_event(run_id, None, "run.started", {"goal": goal, "mode": self.config.mode, "dryRun": dry,
                                                        "targets": [t.id for t in self.config.targets]})
        started = time.perf_counter()
        result: dict[str, Any]
        try:
            root_id = self.db.create_agent(run_id, None, "supervisor", goal, self.registry.names(), depth=0)
            self.db.add_event(run_id, root_id, "agent.spawned", {"role": "supervisor", "depth": 0, "parentId": None})
            child = self._run_loop(run_id=run_id, agent_id=root_id, role="supervisor", task=goal, depth=0,
                                   tool_names=None, max_steps=self.config.agent.maxSteps, dry_run=dry)
            child_status = child.get("status")
            if child_status == "completed":
                status = "completed"
            elif child_status == "stopped":
                status = "stopped"
            else:
                status = "failed"
            err = child.get("error")
            summary = child.get("final") or ""
            # Record terminal events BEFORE flipping run status, so pollers that wait for a
            # terminal status always see the complete event trail.
            self.db.add_event(run_id, root_id, "run.stopped" if status == "stopped" else "run.completed",
                              {"status": status, "metrics": self._metrics(run_id)})
            self.db.update_run(run_id, status=status, finished_at=now_iso(), error=err, summary=(summary or "")[:20000])
            if status == "completed":
                try:
                    self._draft_report(run_id)
                except Exception as exc:
                    self.db.add_event(run_id, root_id, "report.draft_failed",
                                      {"error": f"{type(exc).__name__}: {str(exc)[:300]}"})
            reports = self._generate_reports_safe(run_id)
            self.db.update_run(run_id, result_json={"root": child, "metrics": self._metrics(run_id), "reports": reports})
            self.db.add_event(run_id, root_id, "report.generated", reports)
            result = self.db.get_run(run_id) or {"id": run_id, "status": status}
            return result
        except Exception as exc:
            err = f"{type(exc).__name__}: {str(exc)[:1000]}"
            self.db.add_event(run_id, None, "run.failed", {"error": err})
            self.db.update_run(run_id, status="failed", finished_at=now_iso(), error=err)
            reports = self._generate_reports_safe(run_id)
            self.db.update_run(run_id, result_json={"error": err, "metrics": self._metrics(run_id), "reports": reports})
            self.db.add_event(run_id, None, "report.generated", reports)
            result = self.db.get_run(run_id) or {"id": run_id, "status": "failed", "error": err}
            return result
        finally:
            self._stops.pop(run_id, None)

    def _draft_report(self, run_id: str) -> dict[str, Any]:
        """Agent-drafted human report written after a completed run (usage/cost accounted like any LLM call)."""
        from .report import draft_run_report

        def _chat(messages: list[dict[str, Any]]) -> Any:
            with self._llm_sem:
                resp = self.llm.chat(messages, tools=None)
            self._record_llm_usage(run_id, None, resp)
            return resp

        return draft_run_report(self.config, self.db, self.kg, run_id, _chat)

    def _generate_reports_safe(self, run_id: str) -> dict[str, Any]:
        try:
            from .report import generate_run_reports
            return generate_run_reports(self.config, self.db, self.kg, run_id)
        except Exception as exc:
            return {"html": None, "pdf": None, "error": f"report generation failed: {type(exc).__name__}: {str(exc)[:300]}",
                    "generatedAt": now_iso()}

    # ------------------------------------------------------------------ agent loop
    def _run_loop(self, *, run_id: str, agent_id: str, role: str, task: str, depth: int,
                  tool_names: list[str] | None, max_steps: int, dry_run: bool) -> dict[str, Any]:
        ctx = ToolContext(run_id=run_id, agent_id=agent_id, config=self.config, db=self.db, kg=self.kg,
                          runtime=self, dry_run=dry_run)
        spawn_names = [n for n in ("spawn_agent", "spawn_agents", "update_plan") if self.registry.get(n) is not None]
        if tool_names is None:
            allowed = self.registry.names()
        else:
            allowed = [n for n in tool_names if self.registry.get(n) is not None]
            for sn in spawn_names:
                if sn not in allowed:
                    allowed.append(sn)
            allowed = sorted(set(allowed))
        llm_tool_schemas = self.registry.llm_tools(allowed)
        system_prompt = build_system_prompt(role, dry_run=dry_run)
        brief = build_context_brief(self.config, self.kg, self.db, run_id=run_id)
        user_payload = {"role": role, "task": task, "depth": depth,
                        "canSpawnSubagents": depth < self.config.agent.maxDepth, "context": brief}
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)},
        ]
        self.db.add_message(run_id, agent_id, "system", system_prompt)
        self.db.add_message(run_id, agent_id, "user", messages[1]["content"])
        steps = 0
        last_text = ""
        tokens_used = 0
        loop_started = time.perf_counter()
        try:
            for step in range(1, max_steps + 1):
                if self._stop_requested(run_id):
                    return self._finish_agent(agent_id, "stopped", error="Stopped by operator",
                                              result={"final": last_text, "steps": steps}, steps=steps)
                steps = step
                self.db.update_agent(agent_id, steps=steps)
                try:
                    with self._llm_sem:
                        resp: LLMResponse = self.llm.chat(messages, tools=llm_tool_schemas)
                except LLMError as exc:
                    return self._finish_agent(agent_id, "failed", error=str(exc), steps=steps)
                except Exception as exc:
                    return self._finish_agent(agent_id, "failed", error=f"LLM call failed: {type(exc).__name__}: {exc}", steps=steps)
                # Real provider-reported token usage + USD cost for this call (never estimated).
                self._record_llm_usage(run_id, agent_id, resp, step=step)
                try:
                    u = resp.usage if isinstance(resp.usage, dict) else {}
                    tokens_used += int(u.get("total_tokens") or ((u.get("prompt_tokens") or 0) + (u.get("completion_tokens") or 0)) or 0)
                except Exception:
                    pass
                last_text = resp.text or ""
                assistant_msg: dict[str, Any] = {"role": "assistant", "content": last_text}
                if resp.toolCalls:
                    assistant_msg["tool_calls"] = [
                        {"id": c.id, "type": "function",
                         "function": {"name": c.name, "arguments": c.rawArguments if c.rawArguments is not None else json.dumps(c.arguments)}}
                        for c in resp.toolCalls
                    ]
                messages.append(assistant_msg)
                self.db.add_message(run_id, agent_id, "assistant", last_text,
                                    tool_calls=assistant_msg.get("tool_calls"))
                if self._stop_requested(run_id):
                    return self._finish_agent(agent_id, "stopped", error="Stopped by operator",
                                              result={"final": last_text, "steps": steps}, steps=steps)
                if not resp.toolCalls:
                    final = last_text.strip()
                    if not final:
                        final = "(agent finished without a textual report)"
                    return self._finish_agent(agent_id, "completed", result={"final": final, "steps": steps}, steps=steps)
                if resp.parseWarnings:
                    self.db.add_event(run_id, agent_id, "llm.warning", {"warnings": resp.parseWarnings})
                if self._stop_requested(run_id):
                    return self._finish_agent(agent_id, "stopped", error="Stopped by operator",
                                              result={"final": last_text, "steps": steps}, steps=steps)
                # execute tool call batch (parallel when >1 and allowed)
                results = self._execute_calls(ctx, allowed, resp.toolCalls)
                plan = self.db.get_run_plan(run_id) or {}
                plan_counts: dict[str, int] = {}
                for t in (plan.get("tasks") or []):
                    st = str(t.get("status") or "todo")
                    plan_counts[st] = plan_counts.get(st, 0) + 1
                runtime_note = (f"[harness runtime: step {step}/{max_steps} · elapsed {round(time.perf_counter() - loop_started, 1)}s · "
                                f"tokens used {tokens_used} · depth {depth}"
                                + (f" · plan {', '.join(f'{k}={v}' for k, v in sorted(plan_counts.items()))}" if plan_counts else "")
                                + "]")
                for call, res in zip(resp.toolCalls, results):
                    wire = res.to_wire()
                    content = json.dumps(wire, ensure_ascii=False, default=str)
                    content, truncated = _truncate_text(content, self.config.agent.maxObservationChars)
                    if truncated:
                        snap = ctx.snapshot(None, "tool_result_overflow",
                                            {"tool": call.name, "arguments": call.arguments, "result": res.to_wire()}, None)
                        content += f"\n[full result stored as snapshot {snap}]"
                    content += "\n" + runtime_note
                    messages.append({"role": "tool", "tool_call_id": call.id, "name": call.name, "content": content})
                    self.db.add_message(run_id, agent_id, "tool", content, tool_call_id=call.id, name=call.name)
            # max steps exhausted
            return self._finish_agent(agent_id, "stopped_max_steps", error=f"reached max steps ({max_steps})",
                                      result={"final": last_text, "steps": steps}, steps=steps)
        except Exception as exc:
            return self._finish_agent(agent_id, "failed", error=f"agent loop error: {type(exc).__name__}: {str(exc)[:600]}", steps=steps)

    def _execute_calls(self, ctx: ToolContext, allowed: list[str], calls: list[AgentToolCall]) -> list[ToolResult]:
        workers = max(1, min(self.config.agent.maxParallelToolCalls, len(calls)))
        if workers == 1 or len(calls) == 1:
            return [self._execute_one(ctx, allowed, c) for c in calls]
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="pp-tool") as pool:
            futures = [pool.submit(self._execute_one, ctx, allowed, c) for c in calls]
            return [f.result() for f in futures]

    def _execute_one(self, ctx: ToolContext, allowed: list[str], call: AgentToolCall) -> ToolResult:
        started = time.perf_counter()
        self.db.add_event(ctx.run_id, ctx.agent_id, "tool.called", {"tool": call.name, "arguments": call.arguments})
        if call.parseError:
            res = ToolResult(ok=False, error=f"invalid tool arguments: {call.parseError}",
                             data={"rawArguments": call.rawArguments})
        elif self.registry.get(call.name) is None:
            res = ToolResult(ok=False, error=f"unknown tool '{call.name}'. Available: {', '.join(allowed)}")
        elif call.name not in allowed:
            res = ToolResult(ok=False, error=f"tool '{call.name}' is not enabled for this agent. Available: {', '.join(allowed)}")
        else:
            res = self.registry.call(call.name, ctx, call.arguments)
        duration_ms = int((time.perf_counter() - started) * 1000)
        blocked = bool((res.meta or {}).get("blocked"))
        call_id: int | None = None
        try:
            call_id = self.db.add_tool_call(ctx.run_id or "", ctx.agent_id or "", call.name, call.arguments, res.to_wire(),
                                            res.ok, blocked, duration_ms)
        except Exception:
            pass
        self.db.add_event(ctx.run_id, ctx.agent_id, "tool.completed",
                          {"tool": call.name, "ok": res.ok, "blocked": blocked, "durationMs": duration_ms,
                           "toolCallId": call_id,
                           "error": (res.error or "")[:300] or None})
        return res

    def _spawn_one(self, ctx: ToolContext, role: str, task: str, tools: list[str] | None,
                   max_steps: int | None = None) -> dict[str, Any]:
        """Create + run one sub-agent (blocking). Safe to call concurrently from several threads."""
        role = str(role or "").strip()[:80]
        task = str(task or "").strip()
        if not role or not task:
            return {"ok": False, "error": "spawn requires non-empty 'role' and 'task'"}
        assert ctx.runtime is self and ctx.run_id
        parent = self.db.get_agent(ctx.agent_id) if ctx.agent_id else None
        depth = int(parent["depth"]) + 1 if parent else 1
        if depth > self.config.agent.maxDepth:
            return {"ok": False, "error": f"max agent depth {self.config.agent.maxDepth} reached; do the work directly"}
        with self._spawn_lock:
            total = self.db.count_subagents(ctx.run_id)
            if total >= self.config.agent.maxSubagents:
                return {"ok": False, "error": f"max sub-agents per run ({self.config.agent.maxSubagents}) reached; continue directly"}
            if tools is not None and not isinstance(tools, list):
                return {"ok": False, "error": "'tools' must be a list of tool names"}
            requested = [str(t) for t in (tools or [])]
            if requested:
                known = [n for n in requested if self.registry.get(n) is not None]
                if not known:
                    return {"ok": False, "error": f"none of the requested tools exist: {requested}. Available: {', '.join(self.registry.names())}"}
                tool_names = known
            else:
                # inherit parent's enabled tools minus spawn tools (re-added by _run_loop)
                parent_agent = parent or {}
                tool_names = [t for t in (parent_agent.get("tools") or []) if t not in {"spawn_agent", "spawn_agents"}] or None
            child_id = self.db.create_agent(ctx.run_id, ctx.agent_id, role, task, tool_names, depth=depth)
        self.db.add_event(ctx.run_id, ctx.agent_id, "agent.spawned",
                          {"role": role, "depth": depth, "parentId": ctx.agent_id, "childId": child_id})
        steps_limit = self.config.agent.subagentMaxSteps
        if max_steps is not None:
            try:
                steps_limit = max(1, min(int(max_steps), self.config.agent.maxSteps))
            except (TypeError, ValueError):
                steps_limit = self.config.agent.subagentMaxSteps
        child_result = self._run_loop(run_id=ctx.run_id, agent_id=child_id, role=role, task=task, depth=depth,
                                      tool_names=tool_names, max_steps=steps_limit, dry_run=ctx.dry_run)
        summary_text, _ = _truncate_text(str(child_result.get("final") or ""), 12000)
        return {
            "ok": child_result.get("status") == "completed",
            "data": {"agentId": child_id, "role": role, "status": child_result.get("status"),
                     "depth": depth, "steps": child_result.get("steps"), "report": summary_text},
            "error": child_result.get("error"),
            "meta": {"childAgentId": child_id, "depth": depth},
        }

    def _spawn_agent_tool(self, ctx: ToolContext, role: str = "", task: str = "", tools: list[str] | None = None,
                          max_steps: int | None = None, **extra: Any) -> ToolResult:
        r = self._spawn_one(ctx, role, task, tools, max_steps)
        return ToolResult(ok=bool(r["ok"]), data=r.get("data"), error=r.get("error"), meta=r.get("meta") or {})

    def _spawn_agents_tool(self, ctx: ToolContext, agents: Any = None, **extra: Any) -> ToolResult:
        """Run a batch of sub-agents concurrently (multi-agent parallelism)."""
        if isinstance(agents, str):
            try:
                agents = _loads_lenient_json(agents.strip())
            except Exception:
                pass
        if isinstance(agents, dict):
            for key in ("agents", "items", "team"):
                if isinstance(agents.get(key), list):
                    agents = agents[key]
                    break
        if not isinstance(agents, list) or not agents:
            return ToolResult(ok=False, error="spawn_agents requires a non-empty 'agents' list of {role, task, tools?, max_steps?}")
        if len(agents) > 8:
            return ToolResult(ok=False, error="at most 8 agents per spawn_agents batch")
        specs: list[dict[str, Any]] = []
        for i, a in enumerate(agents):
            if not isinstance(a, dict):
                return ToolResult(ok=False, error=f"agents[{i}] must be an object with role and task")
            role = str(a.get("role") or a.get("name") or "").strip()[:80]
            task = str(a.get("task") or a.get("objective") or a.get("prompt") or a.get("description") or "").strip()
            if not role or not task:
                return ToolResult(ok=False, error=f"agents[{i}] requires non-empty role and task")
            tools = a.get("tools") if isinstance(a.get("tools"), list) else None
            specs.append({"role": role, "task": task, "tools": tools, "max_steps": a.get("max_steps")})
        with self._spawn_lock:
            remaining = self.config.agent.maxSubagents - self.db.count_subagents(ctx.run_id)
        if len(specs) > remaining:
            return ToolResult(ok=False, error=f"spawn_agents would exceed max sub-agents per run ({self.config.agent.maxSubagents}); only {max(0, remaining)} slot(s) remain")
        self.db.add_event(ctx.run_id, ctx.agent_id, "agents.spawn_batch",
                          {"roles": [s["role"] for s in specs], "count": len(specs), "parallel": True})
        workers = max(1, min(len(specs), max(2, self.config.agent.maxParallelAgents)))
        started = time.perf_counter()
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="pp-agent") as pool:
            futures = [pool.submit(self._spawn_one, ctx, s["role"], s["task"], s["tools"], s["max_steps"]) for s in specs]
            results = [f.result() for f in futures]
        out: list[dict[str, Any]] = []
        failed: list[str] = []
        for s, r in zip(specs, results):
            if r.get("ok"):
                out.append(r["data"])
            else:
                out.append({"role": s["role"], "status": "failed", "error": r.get("error")})
                failed.append(s["role"])
        duration_ms = int((time.perf_counter() - started) * 1000)
        self.db.add_event(ctx.run_id, ctx.agent_id, "agents.batch_completed",
                          {"count": len(out), "failed": failed, "durationMs": duration_ms, "parallel": True})
        return ToolResult(ok=not failed, data={"parallel": True, "count": len(out), "durationMs": duration_ms, "agents": out},
                          error=(f"sub-agents failed: {', '.join(failed)}" if failed else None))

    def _finish_agent(self, agent_id: str, status: str, *, error: str | None = None,
                      result: dict[str, Any] | None = None, steps: int = 0) -> dict[str, Any]:
        self.db.update_agent(agent_id, status=status, finished_at=now_iso(), error=error, result_json=result or {},
                             steps=steps)
        agent = self.db.get_agent(agent_id) or {"id": agent_id}
        self.db.add_event(agent.get("run_id"), agent_id, "agent.finished",
                          {"status": status, "steps": steps, "error": (error or "")[:300] or None})
        res = dict(result or {})
        res.update({"agentId": agent_id, "status": status, "steps": steps, "error": error})
        return res

    def _metrics(self, run_id: str) -> dict[str, Any]:
        agents = self.db.list_agents(run_id)
        calls = self.db.list_tool_calls(run_id, limit=5000)
        return {
            "agents": len(agents),
            "subagents": sum(1 for a in agents if a.get("parent_id")),
            "agentsFailed": sum(1 for a in agents if a.get("status") == "failed"),
            "toolCalls": len(calls),
            "toolCallsFailed": sum(1 for c in calls if not c["ok"]),
            "dryRunBlocked": sum(1 for c in calls if c["blocked"]),
            "stats": self.db.stats(),
        }
