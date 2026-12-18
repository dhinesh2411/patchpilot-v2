"""Run trace for the Runs detail view: agent team tree, per-agent line-by-line steps, exact tool outputs."""
from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any

from .db import Database, _unjson

_SNAP_RE = re.compile(r"snap-[0-9a-f]{16}")


def _duration_ms(a: str | None, b: str | None) -> int | None:
    if not a or not b:
        return None
    try:
        da = datetime.fromisoformat(str(a).replace("Z", "+00:00"))
        db_ = datetime.fromisoformat(str(b).replace("Z", "+00:00"))
        return max(0, int((db_ - da).total_seconds() * 1000))
    except Exception:
        return None


def _row_cost_parts(row: dict[str, Any]) -> dict[str, Any]:
    """Return recorded/billed/computed/vendor USD pieces for one llm_usage row."""
    src = str(row.get("cost_source") or "")
    cost_v, list_v = row.get("cost_usd"), row.get("list_cost_usd")
    try:
        cost_f = float(cost_v) if cost_v is not None else None
    except Exception:
        cost_f = None
    try:
        list_f = float(list_v) if list_v is not None else None
    except Exception:
        list_f = None
    provider = src == "provider"
    billed = cost_f if (provider and cost_f is not None) else None
    computed = None if provider else (list_f if list_f is not None else cost_f)
    vendor = list_f if list_f is not None else (billed if billed is not None else computed)
    recorded = billed if billed is not None else computed
    return {"billed": billed, "computed": computed, "vendor": vendor, "recorded": recorded,
            "billingSource": row.get("billing_source")}


def _norm_usage(rows: list[dict[str, Any]]) -> dict[str, Any]:
    prompt = sum(int(r.get("prompt_tokens") or 0) for r in rows)
    completion = sum(int(r.get("completion_tokens") or 0) for r in rows)
    total = sum(int(r["total_tokens"]) if r.get("total_tokens") is not None
                else int(r.get("prompt_tokens") or 0) + int(r.get("completion_tokens") or 0) for r in rows)
    reasoning = sum(int(r.get("reasoning_tokens") or 0) for r in rows)
    cached = sum(int(r.get("cached_tokens") or 0) for r in rows)
    recorded, vendor, billed, computed = [], [], [], []
    billing: set[str] = set()
    for r in rows:
        p = _row_cost_parts(r)
        if p["recorded"] is not None:
            recorded.append(p["recorded"])
        if p["vendor"] is not None:
            vendor.append(p["vendor"])
        if p["billed"] is not None:
            billed.append(p["billed"])
        if p["computed"] is not None:
            computed.append(p["computed"])
        if p["billingSource"]:
            billing.add(str(p["billingSource"]))
    sources = sorted({str(r.get("cost_source")) for r in rows if r.get("cost_source")})
    return {"calls": len(rows), "reportedCalls": sum(1 for r in rows if r.get("reported")),
            "unreportedCalls": sum(1 for r in rows if not r.get("reported")),
            "promptTokens": prompt, "completionTokens": completion, "totalTokens": total,
            "reasoningTokens": reasoning, "cachedTokens": cached,
            "costUsd": round(sum(recorded), 8) if recorded else None,
            "listCostUsd": round(sum(vendor), 8) if vendor else None,
            "vendorCostUsd": round(sum(vendor), 8) if vendor else None,
            "providerBilledUsd": round(sum(billed), 8) if billed else None,
            "computedCostUsd": round(sum(computed), 8) if computed else None,
            "costKnownCalls": len(vendor), "costSource": sources,
            "billingSources": sorted(billing)}


def _result_preview(result: Any) -> str:
    if isinstance(result, dict):
        if result.get("error"):
            return str(result.get("error"))[:300]
        data = result.get("data")
        if isinstance(data, dict):
            for key in ("stdout", "stderr"):
                if data.get(key):
                    txt = str(data.get(key)).strip()
                    if txt:
                        return txt[:300]
            if data.get("dryRun"):
                return "dry-run: mutating call intercepted (nothing executed)"
            for key in ("summary", "error", "message", "output", "text"):
                if data.get(key):
                    return str(data.get(key))[:300]
        try:
            return json.dumps(data if data is not None else result, ensure_ascii=False, default=str)[:300]
        except Exception:
            return str(data)[:300]
    return str(result or "")[:300]


def _match_call(call: dict[str, Any], remaining: list[dict[str, Any]]) -> dict[str, Any] | None:
    name = call.get("name") or (call.get("function") or {}).get("name")
    fn = call.get("function") if isinstance(call.get("function"), dict) else {}
    raw_args = fn.get("arguments")
    try:
        args = json.loads(raw_args) if isinstance(raw_args, str) and raw_args.strip() else (raw_args if isinstance(raw_args, dict) else {})
    except Exception:
        args = {}
    for i, row in enumerate(remaining):
        if row.get("tool") != name:
            continue
        if row.get("arguments") == args:
            return remaining.pop(i)
    for i, row in enumerate(remaining):
        if row.get("tool") == name:
            return remaining.pop(i)
    return remaining.pop(0) if remaining else None


def build_run_trace(db: Database, run_id: str) -> dict[str, Any] | None:
    run = db.get_run(run_id)
    if run is None:
        return None
    agents = db.list_agents(run_id, limit=1000)
    all_calls = db.list_tool_calls(run_id, limit=10000)
    usage_rows = db.llm_usage_for_run(run_id)
    usage_by_agent: dict[str, list[dict[str, Any]]] = {}
    for u in usage_rows:
        usage_by_agent.setdefault(str(u.get("agent_id") or ""), []).append(u)

    calls_by_agent: dict[str, list[dict[str, Any]]] = {}
    for c in all_calls:
        calls_by_agent.setdefault(str(c.get("agent_id") or ""), []).append(c)

    agent_out: list[dict[str, Any]] = []
    for a in agents:
        aid = a["id"]
        msgs = db.list_messages(aid, limit=5000)
        remaining = [dict(c) for c in calls_by_agent.get(aid, [])]
        usage = usage_by_agent.get(aid, [])
        usage_by_step: dict[int, list[dict[str, Any]]] = {}
        for u in usage:
            st = u.get("step")
            if isinstance(st, int):
                usage_by_step.setdefault(st, []).append(u)
        steps: list[dict[str, Any]] = []
        step_no = 0
        for m in msgs:
            if m.get("role") != "assistant":
                continue
            step_no += 1
            tcs = m.get("tool_calls") if isinstance(m.get("tool_calls"), list) else []
            calls_out: list[dict[str, Any]] = []
            for tc in tcs:
                fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
                name = fn.get("name") or tc.get("name") or "tool"
                raw_args = fn.get("arguments")
                try:
                    args = json.loads(raw_args) if isinstance(raw_args, str) and raw_args.strip() else (raw_args if isinstance(raw_args, dict) else {})
                except Exception:
                    args = {"_raw": str(raw_args)[:500]}
                row = _match_call(tc, remaining)
                entry: dict[str, Any] = {"callId": tc.get("id") or "", "tool": name, "arguments": args,
                                         "ok": None, "blocked": False, "durationMs": None, "at": None,
                                         "resultPreview": "", "error": None, "detailAvailable": False}
                if row is not None:
                    res = row.get("result") if isinstance(row.get("result"), dict) else {}
                    entry.update({
                        "callId": row.get("id"), "tool": row.get("tool") or name,
                        "arguments": row.get("arguments") if isinstance(row.get("arguments"), dict) else args,
                        "ok": bool(row.get("ok")), "blocked": bool(row.get("blocked")),
                        "durationMs": row.get("duration_ms"), "at": row.get("created_at"),
                        "resultPreview": _result_preview(res), "error": res.get("error"),
                        "detailAvailable": True,
                    })
                calls_out.append(entry)
            step_usage = _norm_usage(usage_by_step.get(step_no, []))
            steps.append({
                "index": step_no, "at": m.get("created_at"),
                "text": str(m.get("content") or ""),
                "usage": step_usage if step_usage["calls"] else None,
                "toolCalls": calls_out,
            })
        # tool calls that never appeared in a recorded assistant message (defensive)
        orphan = []
        for row in remaining:
            res = row.get("result") if isinstance(row.get("result"), dict) else {}
            orphan.append({"callId": row.get("id"), "tool": row.get("tool"), "arguments": row.get("arguments") or {},
                           "ok": bool(row.get("ok")), "blocked": bool(row.get("blocked")),
                           "durationMs": row.get("duration_ms"), "at": row.get("created_at"),
                           "resultPreview": _result_preview(res), "error": res.get("error"), "detailAvailable": True})
        if orphan:
            steps.append({"index": step_no + 1, "at": orphan[0].get("at"), "text": "",
                          "usage": None, "toolCalls": orphan})
        totals = _norm_usage(usage)
        final_text = ""
        if isinstance(a.get("result"), dict):
            final_text = str(a["result"].get("final") or "")
        agent_out.append({
            **a, "durationMs": _duration_ms(a.get("created_at"), a.get("finished_at")),
            "finalText": final_text, "usage": totals, "steps": steps,
            "toolCallCount": len(calls_by_agent.get(aid, [])),
        })

    totals = _norm_usage(usage_rows)
    # run-level (unattributed) usage such as the report-writer pass
    attributed_ids = {a["id"] for a in agents}
    unattributed = [u for u in usage_rows if str(u.get("agent_id") or "") not in attributed_ids]
    report_row = db.get_run_report(run_id)
    return {
        "run": {
            "id": run["id"], "status": run.get("status"), "goal": run.get("goal"),
            "startedAt": run.get("started_at"), "finishedAt": run.get("finished_at"),
            "createdAt": run.get("created_at"), "durationMs": _duration_ms(run.get("started_at") or run.get("created_at"),
                                                                          run.get("finished_at")),
            "summary": run.get("summary"), "error": run.get("error"), "dryRun": run.get("dryRun"),
            "result": run.get("result"), "report": ({"title": report_row.get("title"), "source": report_row.get("source"),
                                                     "generatedAt": report_row.get("generated_at"),
                                                     "model": report_row.get("model")} if report_row else None),
        },
        "agents": agent_out,
        "plan": db.get_run_plan(run_id),
        "totals": {**totals, "agents": len(agents),
                   "subagents": sum(1 for a in agents if a.get("parent_id")),
                   "toolCalls": len(all_calls),
                   "toolCallsFailed": sum(1 for c in all_calls if not c.get("ok")),
                   "unattributedUsage": _norm_usage(unattributed) if unattributed else None},
    }


def enrich_events(db: Database, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Attach agent role + toolCallId (incl. legacy tool.completed events) so the Activity Log can open exact output."""
    agent_cache: dict[str, str | None] = {}
    out = []
    for e in events:
        d = dict(e)
        payload = d.get("payload") if isinstance(d.get("payload"), dict) else {}
        aid = d.get("agent_id")
        if aid and aid not in agent_cache:
            ag = db.get_agent(aid)
            agent_cache[aid] = (ag or {}).get("role")
        d["agentRole"] = agent_cache.get(aid) if aid else None
        payload = dict(payload)
        if d.get("type") == "tool.completed":
            tool = payload.get("tool")
            if tool and not payload.get("toolCallId") and d.get("run_id"):
                try:
                    cid = db.latest_tool_call_id(str(d["run_id"]), aid, str(tool), d.get("created_at"))
                    if cid is not None:
                        payload["toolCallId"] = cid
                except Exception:
                    pass
        d["payload"] = payload
        out.append(d)
    return out


def tool_call_detail(db: Database, call_id: int) -> dict[str, Any] | None:
    row = db.get_tool_call(call_id)
    if row is None:
        return None
    run_id = row.get("run_id")
    aid = row.get("agent_id")
    events = []
    try:
        for e in db.list_events(run_id=run_id, limit=5000):
            p = e.get("payload") if isinstance(e.get("payload"), dict) else {}
            if str(p.get("toolCallId")) == str(call_id):
                events.append(e)
    except Exception:
        pass
    snapshots = []
    try:
        raw = json.dumps(row.get("result"), ensure_ascii=False, default=str)
        for sid in sorted(set(_SNAP_RE.findall(raw)))[:10]:
            snap = db.get_snapshot(sid)
            if snap:
                snapshots.append({"id": sid, "kind": snap.get("kind"), "createdAt": snap.get("created_at"),
                                  "raw": (snap.get("raw_text") or "")[:20000], "parsed": snap.get("parsed")})
    except Exception:
        pass
    result = row.get("result") if isinstance(row.get("result"), dict) else {}
    data = result.get("data") if isinstance(result, dict) and isinstance(result.get("data"), dict) else None
    output_text = None
    if isinstance(data, dict):
        parts = []
        if data.get("stdout") not in (None, ""):
            parts.append(str(data.get("stdout")))
        if data.get("stderr") not in (None, ""):
            parts.append("--- stderr ---\n" + str(data.get("stderr")))
        if parts:
            output_text = "\n".join(parts)
    return {
        "id": row.get("id"), "runId": run_id, "agentId": aid, "agentRole": row.get("agent_role"),
        "tool": row.get("tool"), "arguments": row.get("arguments") or {},
        "ok": bool(row.get("ok")), "blocked": bool(row.get("blocked")),
        "durationMs": row.get("duration_ms"), "createdAt": row.get("created_at"),
        "result": row.get("result"), "outputText": output_text,
        "error": result.get("error") if isinstance(result, dict) else None,
        "snapshots": snapshots, "events": events,
    }
