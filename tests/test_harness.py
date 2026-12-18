from __future__ import annotations

import json
import threading

from app.db import Database
from app.harness import AgentRuntime
from app.llm import LLMError
from app.models import ToolResult
from app.tools.base import ToolRegistry, ToolSpec

from conftest import ScriptedLLM, final_response, tool_response


def _echo_registry(counter: dict | None = None) -> ToolRegistry:
    counter = counter if counter is not None else {"mutate": 0, "boom": 0}
    reg = ToolRegistry()

    def echo(ctx, value="", **extra):
        return ToolResult(ok=True, data={"echo": value, "dryRun": ctx.dry_run})

    def mutate(ctx, value="", **extra):
        counter["mutate"] += 1
        return ToolResult(ok=True, data={"mutated": value})

    def boom(ctx, **extra):
        counter["boom"] += 1
        raise RuntimeError("kaboom")

    reg.register(ToolSpec("echo", "echo tool", {"type": "object", "properties": {"value": {"type": "string"}}}, echo, mutating=False))
    reg.register(ToolSpec("mutate", "mutating tool", {"type": "object", "properties": {"value": {"type": "string"}}}, mutate, mutating=True))
    reg.register(ToolSpec("boom", "exploding tool", {"type": "object", "properties": {}}, boom, mutating=False))
    return reg


def test_update_plan_shared_board_and_runtime_feedback(cfg, tmp_path):
    """Agents own a shared task plan; children see it in context; tool results carry runtime budget feedback."""
    db = Database(tmp_path / "data" / "t.db")
    seen_child_plan: dict = {}
    seen_tool_content = []

    def script(messages, tools):
        user = json.loads(messages[1]["content"])
        role = user["role"]
        if role == "supervisor":
            assistant = [m for m in messages if m["role"] == "assistant"]
            if len(assistant) == 0:
                return tool_response(("update_plan", {"tasks": [
                    {"title": "Fix SQLi login", "status": "in_progress", "owner": "supervisor"},
                    {"title": "Independent verification", "status": "todo", "owner": "verifier"},
                ]}))
            if len(assistant) == 1:
                for m in messages:
                    if m["role"] == "tool":
                        seen_tool_content.append(m["content"])
                return tool_response(("spawn_agent", {"role": "verifier", "task": "verify the fix", "tools": ["echo"]}))
            return final_response("done with plan")
        seen_child_plan.update(user.get("context", {}).get("plan") or {})
        return final_response("verified")

    rt = AgentRuntime(cfg, db, ScriptedLLM(script), registry=_echo_registry())
    res = rt.run_goal("plan test")
    assert res["status"] == "completed", res.get("error")
    plan = db.get_run_plan(res["id"])
    assert plan and len(plan["tasks"]) == 2
    assert plan["tasks"][0]["title"] == "Fix SQLi login" and plan["tasks"][0]["status"] == "in_progress"
    # child received the shared plan in its context brief
    assert any(t.get("title") == "Independent verification" for t in (seen_child_plan.get("tasks") or []))
    # tool observation included the harness runtime budget note
    assert any("[harness runtime:" in c and "plan in_progress=1" in c and "todo=1" in c for c in seen_tool_content)
    evtypes = [e["type"] for e in db.list_events(res["id"])]
    assert "plan.updated" in evtypes


def test_stop_request_stops_run_at_safe_boundary(cfg, tmp_path):
    db = Database(tmp_path / "data" / "t.db")
    ready = threading.Event()
    gate = threading.Event()
    calls = {"n": 0}

    def script(messages, tools):
        calls["n"] += 1
        if calls["n"] == 1:
            return tool_response(("echo", {"value": "first"}))
        ready.set()
        gate.wait(5)
        return final_response("late final answer")

    rt = AgentRuntime(cfg, db, ScriptedLLM(script), registry=_echo_registry())
    rid = db.create_run("stop test", mode="live", dry_run=False)
    out: dict = {}
    th = threading.Thread(target=lambda: out.update(rt.run_goal("stop test", run_id=rid)))
    th.start()
    assert ready.wait(5), "second LLM call did not start"
    assert rt.request_stop(rid) is True
    gate.set()
    th.join(10)
    assert not th.is_alive()
    run = db.get_run(rid)
    assert run["status"] == "stopped" and "Stopped by operator" in (run.get("error") or "")
    agents = db.list_agents(rid)
    assert agents and agents[0]["status"] == "stopped"
    assert db.get_run_report(rid) is None
    # stopping a non-active run via the API is rejected cleanly
    from fastapi.testclient import TestClient
    from app.api import create_app
    with TestClient(create_app(cfg)) as client:
        assert client.post("/api/runs/run-nope/stop").status_code == 409


def test_tool_loop_completes_and_persists(cfg, tmp_path):
    db = Database(tmp_path / "data" / "t.db")
    llm = ScriptedLLM([
        tool_response(("echo", {"value": "hello"})),
        final_response("all done: hello verified"),
    ])
    rt = AgentRuntime(cfg, db, llm, registry=_echo_registry())
    res = rt.run_goal("test goal")
    assert res["status"] == "completed"
    assert "all done" in res["summary"]
    agents = db.list_agents(res["id"])
    assert len(agents) == 1 and agents[0]["role"] == "supervisor" and agents[0]["status"] == "completed"
    tc = db.list_tool_calls(res["id"])
    assert len(tc) == 1 and tc[0]["tool"] == "echo" and tc[0]["ok"] is True
    msgs = db.list_messages(agents[0]["id"])
    assert [m["role"] for m in msgs] == ["system", "user", "assistant", "tool", "assistant"]
    evtypes = [e["type"] for e in db.list_events(res["id"])]
    assert "run.started" in evtypes and "agent.finished" in evtypes and "run.completed" in evtypes
    assert llm.calls[0]["tools"] and any(t["function"]["name"] == "echo" for t in llm.calls[0]["tools"])


def test_dynamic_parallel_spawn_and_result_propagation(cfg, tmp_path):
    db = Database(tmp_path / "data" / "t.db")
    seen_roles = []
    lock = threading.Lock()

    def script(messages, tools):
        system = messages[0]["content"]
        user = json.loads(messages[1]["content"])
        role = user["role"]
        with lock:
            seen_roles.append(role)
        if role == "supervisor":
            if len([m for m in messages if m["role"] == "assistant"]) == 0:
                return tool_response(("spawn_agent", {"role": "alpha", "task": "do alpha", "tools": ["echo"]}),
                                     ("spawn_agent", {"role": "beta", "task": "do beta", "tools": ["echo"]}))
            return final_response("root summary: children finished")
        if role == "alpha":
            has_tool = any(m["role"] == "tool" for m in messages)
            if not has_tool:
                return tool_response(("echo", {"value": "from-alpha"}))
            return final_response("alpha-report: fixed A")
        if role == "beta":
            return final_response("beta-report: checked B")
        return final_response("unknown")

    llm = ScriptedLLM(script)
    rt = AgentRuntime(cfg, db, llm, registry=_echo_registry())
    res = rt.run_goal("spawn test")
    assert res["status"] == "completed"
    agents = db.list_agents(res["id"])
    assert len(agents) == 3
    by_role = {a["role"]: a for a in agents}
    assert by_role["supervisor"]["parent_id"] is None
    assert by_role["alpha"]["parent_id"] == by_role["supervisor"]["id"]
    assert by_role["beta"]["parent_id"] == by_role["supervisor"]["id"]
    assert all(a["status"] == "completed" for a in agents)
    assert all(a["depth"] == 1 for a in agents if a["role"] in {"alpha", "beta"})
    assert "alpha" in seen_roles and "beta" in seen_roles
    spawn_calls = [c for c in db.list_tool_calls(res["id"]) if c["tool"] == "spawn_agent"]
    assert len(spawn_calls) == 2
    reports = {c["result"]["data"]["role"]: c["result"]["data"]["report"] for c in spawn_calls}
    assert reports["alpha"] == "alpha-report: fixed A" and reports["beta"] == "beta-report: checked B"
    assert all(c["result"]["data"]["status"] == "completed" for c in spawn_calls)


def test_dry_run_intercepts_mutating_tools(cfg, tmp_path):
    cfg.dryRun = True
    db = Database(tmp_path / "data" / "t.db")
    counter = {"mutate": 0, "boom": 0}
    llm = ScriptedLLM([
        tool_response(("echo", {"value": "reads-real"}), ("mutate", {"value": "nope"})),
        final_response("planned only"),
    ])
    rt = AgentRuntime(cfg, db, llm, registry=_echo_registry(counter))
    res = rt.run_goal("dry run test")
    assert res["status"] == "completed" and res["dryRun"] is True
    assert counter["mutate"] == 0
    calls = {c["tool"]: c for c in db.list_tool_calls(res["id"]) if c["tool"] != "spawn_agent"}
    assert calls["echo"]["blocked"] is False and calls["echo"]["result"]["data"]["echo"] == "reads-real"
    assert calls["mutate"]["blocked"] is True
    out = calls["mutate"]["result"]["data"]
    assert out["dryRun"] is True and out["wouldCall"] == "mutate" and out["arguments"] == {"value": "nope"}


def test_tool_errors_unknown_tool_and_recovery(cfg, tmp_path):
    db = Database(tmp_path / "data" / "t.db")
    counter = {"mutate": 0, "boom": 0}
    llm = ScriptedLLM([
        tool_response(("does_not_exist", {}), ("boom", {}), ("echo", {"value": "ok"})),
        final_response("recovered"),
    ])
    rt = AgentRuntime(cfg, db, llm, registry=_echo_registry(counter))
    res = rt.run_goal("error handling")
    assert res["status"] == "completed"
    assert counter["boom"] == 1
    calls = [c for c in db.list_tool_calls(res["id"]) if c["tool"] != "spawn_agent"]
    by_tool = {}
    for c in calls:
        by_tool.setdefault(c["tool"], []).append(c)
    assert by_tool["does_not_exist"][0]["ok"] is False and "unknown tool" in by_tool["does_not_exist"][0]["result"]["error"]
    assert by_tool["boom"][0]["ok"] is False and "kaboom" in by_tool["boom"][0]["result"]["error"]
    assert by_tool["echo"][0]["ok"] is True
    # tool error observations are fed back to the model (find the agent call that carried the tool results;
    # the last call in llm.calls is the post-run report-writer pass)
    error_obs = [
        m for c in llm.calls for m in c["messages"]
        if m["role"] == "tool" and "unknown tool" in str(m.get("content") or "")
    ]
    assert error_obs, "unknown-tool observation must be fed back to the model"


def test_llm_failure_and_max_steps(cfg, tmp_path):
    cfg.agent.maxSteps = 2
    db = Database(tmp_path / "data" / "t.db")
    llm = ScriptedLLM([tool_response(("echo", {"value": "1"})), tool_response(("echo", {"value": "2"})), final_response("late")])
    rt = AgentRuntime(cfg, db, llm, registry=_echo_registry())
    res = rt.run_goal("too many steps")
    assert res["status"] == "failed" and "max steps" in (res["error"] or "")
    assert db.list_agents(res["id"])[0]["status"] == "stopped_max_steps"

    class FailingLLM:
        def chat(self, messages, tools=None):
            raise LLMError("provider down", status=503, retryable=True)

    db2 = Database(tmp_path / "data" / "t2.db")
    rt2 = AgentRuntime(cfg, db2, FailingLLM(), registry=_echo_registry())
    res2 = rt2.run_goal("llm fails")
    assert res2["status"] == "failed" and "provider down" in (res2["error"] or "")
    assert db2.list_agents(res2["id"])[0]["status"] == "failed"


def test_spawn_limits_and_child_tool_scoping(cfg, tmp_path):
    cfg.agent.maxDepth = 0
    cfg.agent.maxSubagents = 0
    db = Database(tmp_path / "data" / "t.db")
    llm = ScriptedLLM([
        tool_response(("spawn_agent", {"role": "child", "task": "should not run"})),
        final_response("continued without child"),
    ])
    rt = AgentRuntime(cfg, db, llm, registry=_echo_registry())
    res = rt.run_goal("spawn blocked")
    assert res["status"] == "completed"
    spawn_call = [c for c in db.list_tool_calls(res["id"]) if c["tool"] == "spawn_agent"][0]
    assert spawn_call["ok"] is False and "max agent depth" in spawn_call["result"]["error"]
    assert len(db.list_agents(res["id"])) == 1

    # child tool scoping: child requesting unknown tool gets no tools except spawn/echo; verify unknown tool rejected
    cfg2 = cfg.model_copy(deep=True)
    cfg2.agent.maxDepth = 2
    cfg2.agent.maxSubagents = 4
    child_tools_offered = {}

    def script(messages, tools):
        user = json.loads(messages[1]["content"])
        role = user["role"]
        if role == "supervisor":
            if not any(m["role"] == "tool" for m in messages):
                return tool_response(("spawn_agent", {"role": "limited", "task": "try forbidden tool", "tools": ["echo"]}))
            return final_response("done")
        child_tools_offered["names"] = [t["function"]["name"] for t in (tools or [])]
        if not any(m["role"] == "tool" for m in messages):
            return tool_response(("mutate", {"value": "x"}))
        return final_response("denied handled")

    db2 = Database(tmp_path / "data" / "t2.db")
    rt2 = AgentRuntime(cfg2, db2, ScriptedLLM(script), registry=_echo_registry())
    res2 = rt2.run_goal("scoping")
    assert res2["status"] == "completed"
    assert "mutate" not in child_tools_offered["names"]
    assert "echo" in child_tools_offered["names"] and "spawn_agent" in child_tools_offered["names"]
    assert "spawn_agents" in child_tools_offered["names"]


class _BarrierLLM:
    """Test double: the three spawned workers must be in chat() at the same time (barrier), proving real parallelism."""

    def __init__(self, workers: int):
        self.lock = threading.Lock()
        self.active = 0
        self.max_active = 0
        self.barrier = threading.Barrier(workers, timeout=5)
        self.broken = False

    def chat(self, messages, tools=None):
        user = json.loads(messages[1]["content"])
        role = user["role"]
        if role == "supervisor":
            if not any(m["role"] == "assistant" for m in messages):
                specs = [{"role": f"worker-{i}", "task": f"independent workstream {i}", "tools": ["echo"]}
                         for i in range(1, 4)]
                return tool_response(("spawn_agents", {"agents": specs}))
            return final_response("root summary: 3 parallel workers finished")
        with self.lock:
            self.active += 1
            self.max_active = max(self.max_active, self.active)
        try:
            try:
                self.barrier.wait()
            except threading.BrokenBarrierError:
                self.broken = True
        finally:
            with self.lock:
                self.active -= 1
        if not any(m["role"] == "tool" for m in messages):
            return tool_response(("echo", {"value": role}))
        return final_response(f"{role}: done")


def test_spawn_agents_batch_really_runs_in_parallel(cfg, tmp_path):
    db = Database(tmp_path / "data" / "t.db")
    llm = _BarrierLLM(3)
    rt = AgentRuntime(cfg, db, llm, registry=_echo_registry())
    res = rt.run_goal("parallel team test")
    assert res["status"] == "completed", res.get("error")
    assert llm.broken is False and llm.max_active == 3  # all three children were inside the LLM call simultaneously
    agents = db.list_agents(res["id"])
    assert len(agents) == 4
    sup = next(a for a in agents if a["role"] == "supervisor")
    kids = [a for a in agents if a["role"].startswith("worker-")]
    assert {k["role"] for k in kids} == {"worker-1", "worker-2", "worker-3"}
    assert all(k["parent_id"] == sup["id"] and k["depth"] == 1 and k["status"] == "completed" for k in kids)
    batch_calls = [c for c in db.list_tool_calls(res["id"]) if c["tool"] == "spawn_agents"]
    assert len(batch_calls) == 1 and batch_calls[0]["ok"] is True
    out = batch_calls[0]["result"]["data"]
    assert out["parallel"] is True and out["count"] == 3
    assert {a["role"] for a in out["agents"]} == {"worker-1", "worker-2", "worker-3"}
    assert all(a["status"] == "completed" and a["report"].endswith(": done") for a in out["agents"])
    evtypes = [e["type"] for e in db.list_events(res["id"])]
    assert "agents.spawn_batch" in evtypes and "agents.batch_completed" in evtypes


def test_nested_agent_spawning_agent_creates_agent(cfg, tmp_path):
    """A spawned lead agent can itself spawn a parallel team of sub-agents (depth 2)."""
    db = Database(tmp_path / "data" / "t.db")

    def script(messages, tools):
        role = json.loads(messages[1]["content"])["role"]
        used_tool = any(m["role"] == "tool" for m in messages)
        if role == "supervisor":
            if not used_tool:
                return tool_response(("spawn_agents", {"agents": [
                    {"role": "lead", "task": "coordinate two helpers", "tools": ["echo"]}]}))
            return final_response("supervisor done")
        if role == "lead":
            if not used_tool:
                return tool_response(("spawn_agents", {"agents": [
                    {"role": "helper-a", "task": "part A", "tools": ["echo"]},
                    {"role": "helper-b", "task": "part B", "tools": ["echo"]}]}))
            return final_response("lead: helpers finished")
        if role in {"helper-a", "helper-b"}:
            if not used_tool:
                return tool_response(("echo", {"value": role}))
            return final_response(f"{role} report")
        return final_response("unknown")

    rt = AgentRuntime(cfg, db, ScriptedLLM(script), registry=_echo_registry())
    res = rt.run_goal("nested spawning test")
    assert res["status"] == "completed", res.get("error")
    agents = db.list_agents(res["id"])
    by_role = {a["role"]: a for a in agents}
    assert set(by_role) == {"supervisor", "lead", "helper-a", "helper-b"}
    assert by_role["lead"]["depth"] == 1 and by_role["lead"]["parent_id"] == by_role["supervisor"]["id"]
    for h in ("helper-a", "helper-b"):
        assert by_role[h]["depth"] == 2 and by_role[h]["parent_id"] == by_role["lead"]["id"]
        assert by_role[h]["status"] == "completed"
    batches = [c for c in db.list_tool_calls(res["id"]) if c["tool"] == "spawn_agents"]
    assert len(batches) == 2
    sup_batch = next(c for c in batches if c["agent_id"] == by_role["supervisor"]["id"])
    lead_batch = next(c for c in batches if c["agent_id"] == by_role["lead"]["id"])
    assert sup_batch["result"]["data"]["agents"][0]["report"] == "lead: helpers finished"
    assert {a["role"] for a in lead_batch["result"]["data"]["agents"]} == {"helper-a", "helper-b"}
    assert all(a["report"].endswith("report") for a in lead_batch["result"]["data"]["agents"])


def test_spawn_agents_accepts_json_string_with_invalid_escapes(cfg, tmp_path):
    """Models sometimes pass `agents` as a JSON string containing shell/regex backslashes like \\| (invalid JSON
    escape). The harness must repair and still spawn the team."""
    db = Database(tmp_path / "data" / "t.db")
    bad_json_str = '[{"role": "grep-worker", "task": "run: dpkg -l | grep -vE \'^(ii|Desired|\\||\\+)\' | head"}]'
    with __import__("pytest").raises(Exception):
        json.loads(bad_json_str)  # sanity: indeed invalid JSON

    def script(messages, tools):
        role = json.loads(messages[1]["content"])["role"]
        if role == "supervisor":
            if not any(m["role"] == "tool" for m in messages):
                return tool_response(("spawn_agents", {"agents": bad_json_str}))
            return final_response("root: string-spawned worker finished")
        return final_response("grep-worker: ok")

    rt = AgentRuntime(cfg, db, ScriptedLLM(script), registry=_echo_registry())
    res = rt.run_goal("lenient json string spawn")
    assert res["status"] == "completed", res.get("error")
    agents = db.list_agents(res["id"])
    assert {a["role"] for a in agents} == {"supervisor", "grep-worker"}
    call = next(c for c in db.list_tool_calls(res["id"]) if c["tool"] == "spawn_agents")
    assert call["ok"] is True and call["result"]["data"]["count"] == 1


def test_spawn_agents_validates_batch_and_budget(cfg, tmp_path):
    cfg.agent.maxSubagents = 2
    db = Database(tmp_path / "data" / "t.db")
    llm = ScriptedLLM([
        tool_response(("spawn_agents", {"agents": [
            {"role": f"w{i}", "task": "x"} for i in range(3)]})),
        final_response("continued"),
    ])
    rt = AgentRuntime(cfg, db, llm, registry=_echo_registry())
    res = rt.run_goal("budget test")
    assert res["status"] == "completed"
    call = next(c for c in db.list_tool_calls(res["id"]) if c["tool"] == "spawn_agents")
    assert call["ok"] is False and "max sub-agents" in call["result"]["error"]
    assert len(db.list_agents(res["id"])) == 1
