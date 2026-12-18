"""Agent-drafted human-readable run reports + clean HTML / PDF export.

Reports are written by an LLM report-writer pass at the end of a completed run (or on demand for an existing
completed run), from factual run data — verified/claimed finding outcomes, changes, verification evidence,
residual risks, cost. The report is prose/tables for a human operator: it never dumps raw tool calls, event
logs or JSON walls. Failed/stopped runs do not get a polished report.
"""
from __future__ import annotations

import html as _html
import json
import re
from pathlib import Path
from typing import Any, Callable

from .config import AppConfig
from .db import Database, _unjson
from .kg import KnowledgeGraph
from .models import now_iso

MUTATING_TOOLS = {
    "ssh_exec", "ssh_write_file", "winrm_exec", "linux_apply_upgrade", "linux_rollback_packages",
    "linux_restart_services", "windows_install_updates", "windows_uninstall_kb", "docker_pull",
    "docker_update_container_image", "docker_restore_container", "docker_run", "k8s_set_image",
    "k8s_rollout_undo", "update_finding_status", "ci_create_branch", "ci_commit_files",
    "ci_open_change_request", "ci_merge_change_request", "ci_trigger_pipeline", "ci_sandbox_run",
}

REPORT_SECTIONS = [
    "Executive summary", "Scope", "Verified outcomes", "Mitigated outcomes (exploit blocked)",
    "Open findings & residual risk", "Changes made & rollback", "Recommendations", "Cost & effort",
]


# --------------------------------------------------------------------------- helper formatting
def _short(value: Any, limit: int = 320) -> str:
    s = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
    s = re.sub(r"\s+", " ", s).strip()
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _money(v: float | None) -> str | None:
    if v is None:
        return None
    if v == 0:
        return "$0.00"
    if abs(v) < 0.01:
        return f"${v:.6f}"
    return f"${v:,.2f}"


def _action_brief(tool: str, args: dict[str, Any]) -> str:
    if not isinstance(args, dict):
        return ""
    if tool == "ssh_exec":
        return _short(args.get("command") or "", 180)
    if tool == "ssh_write_file":
        return f"write {args.get('path') or args.get('file_path') or 'file'}"
    if tool == "linux_apply_upgrade":
        return f"upgrade packages {args.get('packages') or args.get('package') or ''}".strip()
    if tool in {"docker_update_container_image", "docker_run", "docker_pull"}:
        return _short({k: v for k, v in args.items() if v not in (None, "", [], {})}, 160)
    if tool == "update_finding_status":
        ids = args.get("finding_ids") or ([args.get("finding_id")] if args.get("finding_id") else [])
        return f"status -> {args.get('status')} ({len(ids) or 'bulk'} finding(s))"
    return _short({k: v for k, v in args.items() if v not in (None, "", [], {})}, 160)


# --------------------------------------------------------------------------- factual digest for the writer
def build_report_facts(config: AppConfig, db: Database, kg: KnowledgeGraph, run_id: str) -> dict[str, Any]:
    run = db.get_run(run_id) or {}
    findings = db.list_findings(limit=5000)
    by_status: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    for f in findings:
        st = str(f.get("status") or "open")
        sv = str(f.get("severity") or "unknown")
        by_status[st] = by_status.get(st, 0) + 1
        by_severity[sv] = by_severity.get(sv, 0) + 1

    history = db.list_finding_status_history(limit=5000)
    hist_by_finding: dict[str, list[dict[str, Any]]] = {}
    for h in history:
        hist_by_finding.setdefault(h["finding_id"], []).append(h)

    agent_findings: list[dict[str, Any]] = []
    scanner_open: list[dict[str, Any]] = []
    scanner_resolved = {"fixed": 0, "verified": 0, "mitigated": 0, "other": 0}
    for f in findings:
        st = str(f.get("status") or "open").lower()
        if f.get("source") == "agent-analysis":
            hist = hist_by_finding.get(f["id"], [])[:3]
            agent_findings.append({
                "id": f["id"], "title": _short(f.get("title"), 220), "severity": f.get("severity"),
                "status": st, "category": f.get("package_manager"),
                "location": f.get("location"),
                "description": _short(f.get("description"), 420),
                "statusNote": _short(f.get("status_note"), 700),
                "history": [{"from": h.get("from_status"), "to": h.get("to_status"), "at": h.get("created_at"),
                             "by": h.get("agent_role") or h.get("agent_id"),
                             "verification": _short(h.get("verification"), 300) if h.get("verification") else None}
                            for h in hist],
            })
        else:
            if st in ("open", "remediating", "deferred"):
                if f.get("severity") in ("critical", "high"):
                    scanner_open.append({"id": f["id"], "cve": (f.get("cveIds") or [f.get("source_id") or f.get("title")])[0],
                                         "title": _short(f.get("title"), 160), "severity": f.get("severity"),
                                         "package": f.get("package_name"), "installed": f.get("installed_version"),
                                         "fixedVersions": f.get("fixedVersions")})
            elif st in scanner_resolved:
                scanner_resolved[st] += 1
            else:
                scanner_resolved["other"] += 1

    agents = db.list_agents(run_id, limit=1000)
    calls = db.list_tool_calls(run_id, limit=5000)
    changes: list[dict[str, Any]] = []
    for c in calls:
        if c.get("tool") not in MUTATING_TOOLS or c.get("blocked") or not c.get("ok"):
            continue
        args = c.get("arguments") if isinstance(c.get("arguments"), dict) else {}
        res = c.get("result") if isinstance(c.get("result"), dict) else {}
        data = res.get("data") if isinstance(res.get("data"), dict) else {}
        result_brief = _short({k: v for k, v in data.items() if k in
                               ("stdout", "stderr", "exitCode", "status", "updated", "image", "container", "ok", "error")}
                              or data, 240)
        changes.append({"tool": c.get("tool"), "agent": next((a.get("role") for a in agents if a.get("id") == c.get("agent_id")), None),
                        "at": c.get("created_at"), "action": _action_brief(c.get("tool") or "", args),
                        "result": result_brief})
    # collapse repetitive ssh_exec noise: keep last 25 changes
    changes = changes[-25:]

    # token/cost totals for this run
    usage_rows = db.llm_usage_for_run(run_id)
    prompt = sum(r.get("prompt_tokens") or 0 for r in usage_rows)
    completion = sum(r.get("completion_tokens") or 0 for r in usage_rows)
    total_tokens = sum((r.get("total_tokens") if r.get("total_tokens") is not None else (r.get("prompt_tokens") or 0) + (r.get("completion_tokens") or 0)) for r in usage_rows)
    recorded, vendor_vals, provider_billed, computed_vals = [], [], [], []
    src_counter: dict[str, int] = {}
    for r in usage_rows:
        src = str(r.get("cost_source") or "") or "computed"
        src_counter[src] = src_counter.get(src, 0) + 1
        provider = src == "provider"
        cost_v, list_v = r.get("cost_usd"), r.get("list_cost_usd")
        b = float(cost_v) if (provider and cost_v is not None) else None
        comp = None if provider else (float(list_v) if list_v is not None else (float(cost_v) if cost_v is not None else None))
        vend = float(list_v) if list_v is not None else (b if b is not None else comp)
        rec = b if b is not None else comp
        if rec is not None:
            recorded.append(rec)
        if vend is not None:
            vendor_vals.append(vend)
        if b is not None:
            provider_billed.append(b)
        if comp is not None:
            computed_vals.append(comp)
    if src_counter.get("provider") and len(src_counter) == 1:
        cost_src_label = "provider"
    elif src_counter.get("provider") and (src_counter.get("computed") or src_counter.get("unpriced")):
        cost_src_label = "mixed"
    elif vendor_vals:
        cost_src_label = "computed"
    else:
        cost_src_label = "unavailable"
    cost = {"calls": len(usage_rows), "promptTokens": prompt, "completionTokens": completion,
            "totalTokens": total_tokens,
            "costUsd": round(sum(recorded), 8) if recorded else None,
            "vendorCostUsd": round(sum(vendor_vals), 8) if vendor_vals else None,
            "listCostUsd": round(sum(vendor_vals), 8) if vendor_vals else None,
            "providerBilledUsd": round(sum(provider_billed), 8) if provider_billed else None,
            "computedCostUsd": round(sum(computed_vals), 8) if computed_vals else None,
            "costSources": src_counter,
            "billingSources": sorted({str(r.get("billing_source")) for r in usage_rows if r.get("billing_source")}),
            "costSource": cost_src_label}
    cost["costDisplay"] = _money(cost["vendorCostUsd"])
    cost["vendorCostDisplay"] = cost["costDisplay"]
    cost["listCostDisplay"] = _money(cost["listCostUsd"])
    cost["providerBilledDisplay"] = _money(cost["providerBilledUsd"])
    cost["computedDisplay"] = _money(cost["computedCostUsd"])

    views = []
    try:
        views = [{"name": v.get("name"), "description": _short(v.get("description"), 200),
                  "nodeCount": v.get("nodeCount"), "edgeCount": v.get("edgeCount")}
                 for v in kg.views_directory(limit=40) if v.get("targetId") in {t.id for t in config.targets}]
    except Exception:
        pass
    residual_notes = []
    try:
        for n in kg.query_nodes(limit=500):
            if n.get("kind") in ("residual_risk", "note", "rebaseline"):
                props = n.get("properties") or {}
                residual_notes.append({"kind": n.get("kind"), "name": _short(n.get("name"), 120),
                                       "description": _short(props.get("description") or props.get("summary") or props.get("notes") or props, 500)})
    except Exception:
        pass

    targets = [{"id": t.id, "kind": t.kind, "host": t.host, "description": t.description} for t in config.targets]
    duration_s = None
    try:
        from datetime import datetime
        if run.get("started_at") and run.get("finished_at"):
            a = datetime.fromisoformat(str(run["started_at"]).replace("Z", "+00:00"))
            b = datetime.fromisoformat(str(run["finished_at"]).replace("Z", "+00:00"))
            duration_s = int((b - a).total_seconds())
    except Exception:
        pass
    team_counts = {
        "totalAgents": len(agents),
        "supervisors": sum(1 for a in agents if not a.get("parent_id")),
        "specialists": sum(1 for a in agents if a.get("depth") == 1),
        "nestedSubAgents": sum(1 for a in agents if int(a.get("depth") or 0) >= 2),
        "roster": [{"role": a.get("role"), "depth": a.get("depth"), "status": a.get("status")} for a in agents],
    }
    return {
        "run": {"id": run_id, "status": run.get("status"), "goal": _short(run.get("goal"), 1400),
                "startedAt": run.get("started_at"), "finishedAt": run.get("finished_at"),
                "durationSeconds": duration_s, "mode": run.get("mode"),
                "supervisorSummary": run.get("summary") or ""},
        "team": team_counts,
        "targets": targets,
        "findings": {"total": len(findings), "byStatus": by_status, "bySeverity": by_severity,
                     "agentFindings": agent_findings, "scannerOpenCriticalHigh": scanner_open[:25],
                     "scannerResolved": scanner_resolved},
        "agents": [{"role": a.get("role"), "status": a.get("status"), "depth": a.get("depth"),
                    "steps": a.get("steps"), "parentRole": next((p.get("role") for p in agents if p.get("id") == a.get("parent_id")), None),
                    "report": _short(((a.get("result") or {}).get("final") if isinstance(a.get("result"), dict) else ""), 500)}
                   for a in agents],
        "changes": changes,
        "cost": cost,
        "graphViews": views,
        "residualRiskNotes": residual_notes[:15],
        "totals": {"toolCalls": len(calls), "toolCallsFailed": sum(1 for c in calls if not c.get("ok"))},
    }


def _report_system_prompt() -> str:
    return (
        "You are a senior security consultant writing the final remediation report for a human operator (security lead / "
        "engineering manager / auditor). Write clear, concise, factual prose — a real report, NOT a machine log.\n"
        "Rules:\n"
        "- Use ONLY the facts provided. Never invent findings, actions, evidence or numbers.\n"
        "- Never dump raw tool calls, command lines, JSON blobs, event payloads or agent chatter. Summarise what was done and why.\n"
        "- Be strictly honest about verification status:\n"
        "  * 'verified' / 'fixed' outcomes are those confirmed resolved (ideally independently re-tested).\n"
        "  * 'mitigated' means an added control directly blocks the exploit (re-test shows the exploit fails).\n"
        "  * If a finding's note says the underlying weakness is NOT fixed, exposure was only reduced (e.g. bound to "
        "localhost/NSG), a compensating control exists, or it was NOT CHANGED, it is NOT mitigated — put it under "
        "'Open findings & residual risk' with the reason and what a real fix needs.\n"
        "  * Distinguish findings with independent verification evidence from claims without it; never overstate certainty.\n"
        "- Only cover successful changes that actually happened; note rolled-back/failed actions if relevant.\n"
        "- Use the exact counts and totals provided in facts.findings, facts.team, facts.totals and facts.cost verbatim "
        "(e.g. facts.team.totalAgents / specialists / nestedSubAgents). Never recount agents, tools, tokens or findings yourself.\n"
        "- Include the cost/effort summary using the provided real token and USD figures. The headline USD amount is the "
        "vendor list-price value of the tokens (facts.cost.vendorCostUsd / costDisplay). If facts.cost.providerBilledUsd is "
        "different (e.g. $0 under OpenCode Go plan), say what was actually billed and that the rest is the list-price value; "
        "if parts were computed from the vendor rate card because the provider returned no per-call cost (facts.cost.computedCostUsd), "
        "label those computed, never as provider-billed.\n"
        "- Write for humans: short paragraphs and bullet points; every bullet is a complete sentence.\n"
        "Return strict JSON (no markdown fence needed) with this shape:\n"
        '{"title": "<short report title>", "sections": [{"heading": "<heading>", "body": "<markdown-ish text: paragraphs, "- " bullets, **bold**; no tables required>"}]}\n'
        "Use exactly these section headings in order (include all): "
        + ", ".join(REPORT_SECTIONS) + "."
    )


def _report_messages(facts: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        {"role": "system", "content": _report_system_prompt()},
        {"role": "user", "content": json.dumps(facts, ensure_ascii=False, default=str)},
    ]


def _fallback_sections(facts: dict[str, Any]) -> list[dict[str, str]]:
    run = facts.get("run") or {}
    findings = facts.get("findings") or {}
    cost = facts.get("cost") or {}
    status = findings.get("byStatus") or {}
    summary = (run.get("supervisorSummary") or "").strip()
    lines = []
    for f in findings.get("agentFindings") or []:
        if str(f.get("status")).lower() in ("open", "remediating"):
            lines.append(f"- **{str(f.get('severity') or '').upper()}** {f.get('title')} — status: {f.get('status')}")
    open_body = "\n".join(lines) or "- No open agent-analysis findings recorded."
    verified_lines = []
    for f in findings.get("agentFindings") or []:
        if str(f.get("status")).lower() in ("verified", "fixed", "mitigated"):
            verified_lines.append(f"- ({f.get('status')}) {f.get('title')} — {_short(f.get('statusNote') or '', 240)}")
    verified_body = "\n".join(verified_lines) or "- No agent-analysis findings are marked resolved yet."
    changes = "\n".join(f"- [{c.get('agent')}] {c.get('tool')}: {_short(c.get('action'), 160)}" for c in (facts.get("changes") or [])[-12:]) or "- No mutating changes recorded."
    cost_body = (f"Tokens: {cost.get('totalTokens', 0):,} across {cost.get('calls', 0)} LLM calls. "
                 f"Vendor value: {cost.get('vendorCostDisplay') or 'n/a'}; provider-billed {cost.get('providerBilledDisplay') or 'n/a'}; "
                 f"computed from vendor rates {cost.get('computedDisplay') or 'n/a'} ({cost.get('costSource')}).")
    return [
        {"heading": "Executive summary", "body": summary[:2500] or "Run completed; no narrative summary was recorded."},
        {"heading": "Scope", "body": ", ".join(f"{t.get('id')} ({t.get('kind')} {t.get('host')})" for t in (facts.get("targets") or [])) or "All configured targets."},
        {"heading": "Verified outcomes", "body": verified_body},
        {"heading": "Mitigated outcomes (exploit blocked)", "body": "- See resolved findings above; entries labelled mitigated require the exploit to be blocked by an added control."},
        {"heading": "Open findings & residual risk", "body": open_body},
        {"heading": "Changes made & rollback", "body": changes},
        {"heading": "Recommendations", "body": "- Re-verify any finding whose closure was self-reported; apply code-level or WAF controls for intentionally vulnerable application behaviour that configuration cannot fix."},
        {"heading": "Cost & effort", "body": cost_body},
    ]


def parse_report_response(text: str, facts: dict[str, Any]) -> tuple[str, list[dict[str, Any]], str]:
    """Return (title, sections, markdown). Tolerant: accepts JSON in fences/embedded, or markdown fallback."""
    raw = str(text or "").strip()
    obj: Any = None
    # try direct JSON
    candidates: list[str] = []
    m = re.search(r"```(?:json)?\s*([\s\S]*?)```", raw, flags=re.I)
    if m:
        candidates.append(m.group(1).strip())
    candidates.append(raw)
    if raw.startswith("{") or raw.startswith("["):
        # embedded json object
        start = raw.find("{")
        end = raw.rfind("}")
        if start >= 0 and end > start:
            candidates.append(raw[start:end + 1])
    for cand in candidates:
        try:
            parsed = json.loads(cand)
            if isinstance(parsed, dict) and isinstance(parsed.get("sections"), list):
                obj = parsed
                break
        except Exception:
            continue
    title = "Patch remediation report"
    sections: list[dict[str, Any]] = []
    if isinstance(obj, dict):
        title = str(obj.get("title") or title).strip()[:200]
        for s in obj.get("sections") or []:
            if not isinstance(s, dict):
                continue
            heading = str(s.get("heading") or "").strip()[:120]
            body = s.get("body")
            if isinstance(body, list):
                body = "\n".join(f"- {_short(x, 500)}" if not str(x).startswith("-") else str(x) for x in body)
            body = str(body or "").strip()
            if heading:
                sections.append({"heading": heading, "body": body})
    elif raw:
        # markdown fallback: split on # / ## headings
        cur_h, cur_lines = None, []
        for line in raw.splitlines():
            if re.match(r"^#{1,3}\s+", line):
                if cur_h:
                    sections.append({"heading": cur_h, "body": "\n".join(cur_lines).strip()})
                if line.startswith("# ") and not title or (line.startswith("# ") and cur_h is None and "report" not in title.lower()):
                    title = re.sub(r"^#\s+", "", line).strip()[:200]
                    cur_h, cur_lines = None, []
                else:
                    cur_h = re.sub(r"^#{1,3}\s+", "", line).strip()[:120]
                    cur_lines = []
            else:
                if cur_h is not None:
                    cur_lines.append(line)
        if cur_h:
            sections.append({"heading": cur_h, "body": "\n".join(cur_lines).strip()})
    if not sections:
        sections = _fallback_sections(facts)
    markdown = report_markdown(title, sections)
    return title, sections, markdown


def report_markdown(title: str, sections: list[dict[str, Any]]) -> str:
    parts = [f"# {title}"]
    for s in sections:
        parts.append(f"\n## {s.get('heading')}\n\n{str(s.get('body') or '').strip()}")
    return "\n".join(parts).strip() + "\n"


def _facts_for_run(config: AppConfig, db: Database, kg: KnowledgeGraph, run_id: str) -> dict[str, Any]:
    return build_report_facts(config, db, kg, run_id)


def draft_run_report(config: AppConfig, db: Database, kg: KnowledgeGraph, run_id: str,
                     llm_chat: Callable[[list[dict[str, Any]]], Any], *, model: str | None = None) -> dict[str, Any]:
    """Draft + store the human report for a completed run using the LLM report-writer pass."""
    run = db.get_run(run_id)
    if run is None:
        return {"ok": False, "error": "run not found"}
    if run.get("status") != "completed":
        return {"ok": False, "error": f"run is '{run.get('status')}'; a full report is only drafted for completed runs"}
    facts = _facts_for_run(config, db, kg, run_id)
    messages = _report_messages(facts)
    err: str | None = None
    title = "Patch remediation report"
    sections: list[dict[str, Any]] = []
    markdown = ""
    source = "agent_report_writer"
    model_used = model or config.llm.model
    try:
        resp = llm_chat(messages)
        text = getattr(resp, "text", None)
        if text is None and isinstance(resp, dict):
            text = resp.get("text") or resp.get("content")
        model_used = getattr(resp, "model", None) or model_used
        title, sections, markdown = parse_report_response(str(text or ""), facts)
    except Exception as exc:
        err = f"{type(exc).__name__}: {str(exc)[:400]}"
        source = "supervisor_summary_fallback"
        title = "Patch remediation report"
        sections = _fallback_sections(facts)
        markdown = report_markdown(title, sections)
    db.save_run_report(run_id, title=title, sections=sections, markdown=markdown, model=model_used,
                       source=source, error=err)
    db.add_event(run_id, None, "report.drafted", {"title": title, "sections": len(sections), "source": source,
                                                  "model": model_used, "error": err})
    return {"ok": err is None, "title": title, "sections": sections, "markdown": markdown, "source": source,
            "error": err, "model": model_used}


# --------------------------------------------------------------------------- HTML rendering (clean report only)
def _h(value: Any) -> str:
    return _html.escape(str(value if value is not None else ""))


def _inline_md(text: str) -> str:
    s = _h(text)
    s = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    return s


def render_body_fragment(text: str) -> str:
    """Render a report section body (paragraphs, - bullets, **bold**, `code`) to safe HTML."""
    body = str(text or "").strip()
    if not body:
        return ""
    out: list[str] = []
    in_list = False
    in_code = False
    for raw_line in body.splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        if stripped.startswith("```"):
            if in_list:
                out.append("</ul>"); in_list = False
            if not in_code:
                out.append("<pre>"); in_code = True
            else:
                out.append("</pre>"); in_code = False
            continue
        if in_code:
            out.append(_h(line))
            continue
        if re.match(r"^[-*•]\s+", stripped):
            if not in_list:
                out.append("<ul>"); in_list = True
            item_text = re.sub(r"^[-*•]\s+", "", stripped)
            out.append("<li>" + _inline_md(item_text) + "</li>")
            continue
        if in_list:
            out.append("</ul>"); in_list = False
        m = re.match(r"^#{3,6}\s+(.*)$", stripped)
        if m:
            out.append(f"<h4>{_inline_md(m.group(1))}</h4>")
        elif not stripped:
            continue
        else:
            out.append(f"<p>{_inline_md(stripped)}</p>")
    if in_list:
        out.append("</ul>")
    if in_code:
        out.append("</pre>")
    return "\n".join(out)


def render_report_html(report: dict[str, Any], run: dict[str, Any]) -> str:
    title = report.get("title") or "Patch remediation report"
    sections = report.get("sections") or []
    toc = "".join(f'<li><a href="#s{i}">{_h(s.get("heading"))}</a></li>' for i, s in enumerate(sections))
    body = "".join(
        f'<section id="s{i}"><h2>{_h(s.get("heading"))}</h2>{render_body_fragment(s.get("body") or "")}</section>'
        for i, s in enumerate(sections)
    )
    meta_bits = [f"Run {run.get('id')}", f"Status {run.get('status')}", f"Completed {run.get('finished_at') or '—'}"]
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>{_h(title)}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif; color:#0f172a; background:#f8fafc; margin:0; }}
  .wrap {{ max-width: 880px; margin: 0 auto; padding: 40px 28px 64px; }}
  .masthead {{ background:#0f172a; color:#e2e8f0; border-radius: 14px; padding: 26px 30px; margin-bottom: 26px; }}
  .masthead h1 {{ margin: 0 0 8px; font-size: 26px; letter-spacing:-0.01em; color:#fff; }}
  .masthead .meta {{ color:#94a3b8; font-size: 13px; display:flex; gap:16px; flex-wrap:wrap; }}
  .agent-note {{ font-size: 12px; color:#64748b; margin-top: 10px; }}
  .toc {{ background:#fff; border:1px solid #e2e8f0; border-radius: 10px; padding: 14px 20px; margin-bottom: 22px; }}
  .toc b {{ font-size: 12px; text-transform: uppercase; letter-spacing: .06em; color:#64748b; }}
  .toc ol {{ margin: 8px 0 0; padding-left: 18px; columns: 2; }}
  .toc a {{ color:#0f766e; text-decoration:none; font-size: 14px; }}
  section {{ background:#fff; border:1px solid #e2e8f0; border-radius: 12px; padding: 20px 26px 8px; margin-bottom: 16px; }}
  section h2 {{ font-size: 18px; margin: 0 0 10px; color:#0f172a; }}
  h4 {{ font-size: 14px; margin: 16px 0 6px; color:#334155; }}
  p, li {{ font-size: 14.5px; line-height: 1.62; color:#1e293b; }}
  p {{ margin: 8px 0; }}
  ul {{ margin: 8px 0 14px; padding-left: 20px; }}
  code {{ background:#f1f5f9; border-radius:4px; padding: 1px 4px; font-size: 12.5px; }}
  pre {{ background:#0f172a; color:#e2e8f0; padding: 12px 14px; border-radius: 8px; overflow-x:auto; font-size:12.5px; }}
  footer {{ color:#64748b; font-size:12px; text-align:center; margin-top: 26px; }}
</style></head>
<body><div class="wrap">
  <div class="masthead">
    <h1>{_h(title)}</h1>
    <div class="meta">{''.join(f'<span>{_h(b)}</span>' for b in meta_bits)}</div>
    <div class="agent-note">Drafted by the PatchPilot report-writer agent ({(report.get('model') or 'LLM')}) from verified run data · source: {_h(report.get('source') or 'agent_report_writer')}. Raw action logs and evidence stay in the Activity Log.</div>
  </div>
  <div class="toc"><b>Contents</b><ol>{toc}</ol></div>
  {body}
  <footer>PatchPilot — agent-drafted remediation report · {_h(report.get('generated_at') or '')}</footer>
</div></body></html>"""


# --------------------------------------------------------------------------- PDF rendering (ReportLab)
def _pdf_safe(value: Any) -> str:
    s = str(value if value is not None else "")
    repl = {"→": "->", "←": "<-", "—": "-", "–": "-", "•": "-", "·": "-", "✓": "[OK]", "✗": "[FAIL]",
            "…": "...", "’": "'", "‘": "'", "“": '"', "”": '"', "\u00a0": " "}
    for k, v in repl.items():
        s = s.replace(k, v)
    # ReportLab Paragraph parses mini-XML; escape dynamic text so '<', '>', '&' can never break the PDF.
    s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return s.encode("latin-1", errors="replace").decode("latin-1")


def render_report_pdf(report: dict[str, Any], run: dict[str, Any], path: str | Path) -> str:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    ss = getSampleStyleSheet()
    title_st = ParagraphStyle("ppmTitle", parent=ss["Title"], fontSize=20, leading=25, textColor=colors.HexColor("#0f172a"), spaceAfter=4)
    sub_st = ParagraphStyle("ppmSub", parent=ss["Normal"], fontSize=9, leading=12, textColor=colors.HexColor("#64748b"), spaceAfter=10)
    h2_st = ParagraphStyle("ppmH2", parent=ss["Heading2"], fontSize=13.5, leading=17, textColor=colors.HexColor("#0f766e"), spaceBefore=12, spaceAfter=5)
    h4_st = ParagraphStyle("ppmH4", parent=ss["Heading3"], fontSize=10.5, leading=14, textColor=colors.HexColor("#334155"), spaceBefore=6, spaceAfter=2)
    body_st = ParagraphStyle("ppmBody", parent=ss["BodyText"], fontSize=9.6, leading=13.6, spaceAfter=4)
    bullet_st = ParagraphStyle("ppmBullet", parent=body_st, leftIndent=10, bulletIndent=0, spaceAfter=2.5)

    doc = SimpleDocTemplate(str(path), pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=16 * mm,
                            title=str(report.get("title") or "Patch remediation report"), author="PatchPilot report-writer agent")
    story: list[Any] = []
    story.append(Paragraph(_pdf_safe(report.get("title") or "Patch remediation report"), title_st))
    story.append(Paragraph(_pdf_safe(
        f"Run {run.get('id')} | status {run.get('status')} | completed {run.get('finished_at') or '-'} | "
        f"drafted by the report-writer agent ({report.get('model') or 'LLM'}) from verified run data | "
        f"generated {report.get('generated_at') or ''}"), sub_st))
    story.append(Spacer(1, 4))
    for s in report.get("sections") or []:
        heading = str(s.get("heading") or "").strip()
        if heading:
            story.append(Paragraph(_pdf_safe(heading), h2_st))
        for raw_line in str(s.get("body") or "").splitlines():
            line = raw_line.strip()
            if not line:
                story.append(Spacer(1, 2))
                continue
            if re.match(r"^[-*•]\s+", line):
                text = re.sub(r"^[-*•]\s+", "", line)
                text = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", _pdf_safe(text))
                text = re.sub(r"`([^`]+)`", r"\1", text)
                try:
                    story.append(Paragraph(text, bullet_st, bulletText="•"))
                except Exception:
                    story.append(Paragraph(_pdf_safe(line), body_st))
                continue
            m = re.match(r"^#{3,6}\s+(.*)$", line)
            if m:
                story.append(Paragraph(_pdf_safe(m.group(1)), h4_st))
                continue
            text = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", _pdf_safe(line))
            text = re.sub(r"`([^`]+)`", r"\1", text)
            try:
                story.append(Paragraph(text, body_st))
            except Exception:
                story.append(Paragraph(_pdf_safe(line), body_st))

    def _footer(canvas: Any, _doc: Any) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(18 * mm, 9 * mm, _pdf_safe(f"PatchPilot - {report.get('title') or 'report'} - run {run.get('id')}"))
        canvas.drawRightString(A4[0] - 18 * mm, 9 * mm, f"Page {canvas.getPageNumber()}")
        canvas.restoreState()

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return str(path)


def generate_run_reports(config: AppConfig, db: Database, kg: KnowledgeGraph, run_id: str) -> dict[str, Any]:
    """Render HTML + PDF files from the stored agent-drafted report. No raw logs are included."""
    result: dict[str, Any] = {"html": None, "pdf": None, "error": None, "generatedAt": now_iso()}
    run = db.get_run(run_id)
    if run is None:
        result["error"] = "run not found"
        return result
    if run.get("status") != "completed":
        result["error"] = f"no report for run with status '{run.get('status')}' (full reports are only drafted for completed runs)"
        return result
    report = db.get_run_report(run_id)
    if report is None:
        result["error"] = "no agent-drafted report stored for this run yet"
        return result
    out_dir = config.data_path() / "reports"
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        html_path = out_dir / f"{run_id}.html"
        html_path.write_text(render_report_html(report, run), encoding="utf-8")
        result["html"] = str(html_path)
    except Exception as exc:
        result["error"] = f"html render failed: {type(exc).__name__}: {exc}"
    try:
        pdf_path = out_dir / f"{run_id}.pdf"
        render_report_pdf(report, run, pdf_path)
        result["pdf"] = str(pdf_path)
    except Exception as exc:
        result["error"] = ((result["error"] + "; ") if result["error"] else "") + f"pdf render failed: {type(exc).__name__}: {exc}"
    return result
