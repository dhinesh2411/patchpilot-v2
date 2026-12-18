"""Deliver selected case events to operator-configured HTTPS routes."""
import json
import os
import re
import sqlite3
import sys
import tempfile
import time
import uuid
from pathlib import Path
import email_route
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


class RejectRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def routes(path):
    if not path:
        return []
    configs = json.loads(Path(path).read_text(encoding="utf-8"))
    seen = set()
    for cfg in configs:
        route = (cfg["tenant"], cfg["channel"])
        if route in seen or cfg["channel"] not in {"slack", "teams", "webhook", "email"}:
            raise ValueError("Invalid notification route")
        seen.add(route)
        if cfg["channel"] == "email":
            email_route.validate(cfg)
        urls = [cfg["console"]] if cfg["channel"]=="email" else [cfg["endpoint"],cfg["console"]]
        for url in urls:
            site = urlsplit(url)
            loopback_console = url == cfg["console"] and site.scheme == "http" and site.hostname in {"127.0.0.1", "localhost", "::1"}
            if (site.scheme != "https" and not loopback_console) or not site.hostname or site.username or site.password or site.fragment:
                raise ValueError("A configured HTTPS destination is required")
        if not cfg["events"] or not all(re.fullmatch(r"[a-z_.-]{1,64}", e) for e in cfg["events"]):
            raise ValueError("Configure specific event types")
        if not isinstance(cfg.get("fromEvent"), int) or cfg["fromEvent"] < 0:
            raise ValueError("Specify the first eligible event sequence")
        if cfg.setdefault("detail", "reference") not in {"reference", "full"}:
            raise ValueError("Notification detail must be reference or full")
        if not isinstance(cfg.setdefault("criticalPing", False), bool):
            raise ValueError("criticalPing must be true or false")
    return configs


SEVERITY_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵"}
OUTCOME_LABEL = {"closed_verified": "Closed after independent verification",
                 "escalated": "Escalated: verification criteria not met",
                 "recovery_exhausted": "Escalated: automated investigation could not complete"}


def _cut(value, limit):
    value = str(value or "").strip()
    return value if len(value) <= limit else value[:limit - 1] + "…"


def report_sections(report):
    """Plain-text sections of a full investigation report, shared by every channel."""
    inv = report.get("investigation") or {}
    alert = report.get("alert") or {}
    facts = [("Severity", report["severity"].title()), ("Outcome", OUTCOME_LABEL.get(report["outcome"], report["outcome"])),
             ("Verdict", report["verdict"].replace("_", " ")), ("Entity", report["entity"]), ("Source", report["source"])]
    if alert.get("rule"):
        facts.append(("Detection", alert["rule"]))
    sections = [("Summary", report.get("summary") or "")]
    if inv.get("whatHappened"):
        sections.append(("What happened", inv["whatHappened"]))
    if inv.get("targetedAsset") or inv.get("affectedAssets"):
        assets = ", ".join(inv.get("affectedAssets") or [])
        sections.append(("Affected assets", "; ".join(x for x in (inv.get("targetedAsset"), assets) if x)))
    if inv.get("impact"):
        sections.append(("Potential impact", inv["impact"]))
    if report.get("techniques"):
        sections.append(("MITRE ATT&CK", "\n".join(f'{t["id"]} {t["name"]}' for t in report["techniques"][:10])))
    if report.get("stages"):
        sections.append(("Investigation stages", "\n".join(
            f'{s["stage"].upper()}: {s["summary"]}' for s in report["stages"])))
    if report.get("recommendations"):
        sections.append(("Recommended actions (advisory)", "\n".join(
            f'[{r["priority"].upper()}] {r["actionType"]} {r["target"]}: {r["rationale"]}'
            for r in report["recommendations"][:6])))
    sections.append(("Verification", report["verification"]["detail"] or "Independent verification matched."))
    return facts, [(title, _cut(body, 2800)) for title, body in sections if body], report.get("advisory", "")


SEVERITY_COLOR = {"critical": "#DC2626", "high": "#EA580C", "medium": "#CA8A04", "low": "#2563EB"}
OUTCOME_HEADLINE = {
    "closed_verified": ("✅ Closed after independent verification",
                        "Independent records matched the alert, so the case was closed as expected activity."),
    "escalated": ("⚠️ Escalated for analyst review",
                  "The automated investigation could not rule out malicious activity. A person must decide."),
    "recovery_exhausted": ("⛔ Automated analysis could not complete",
                           "The AI stages failed repeatedly; the case needs manual investigation."),
}
TEAMS_STYLE = {"closed_verified": "good", "escalated": "warning", "recovery_exhausted": "attention"}
STAGE_LABEL = {"triage": "L1 triage", "deep": "L2 deep", "advanced": "L3 advanced"}


def _human(value):
    value = str(value or "").replace("_", " ").replace("-", " ").strip()
    return value[:1].upper() + value[1:] if value else ""


ASSESSMENT_LABEL = {"true_positive": "True positive", "false_positive": "False positive",
                    "benign_positive": "Benign positive", "inconclusive": "Inconclusive"}
PRIORITY_RANK = {"critical": "HIGH", "high": "HIGH", "medium": "MEDIUM", "low": "LOW"}


def _structured(report):
    s = report.get("structured")
    return s if isinstance(s, dict) and s.get("version") == 2 else {}


def _pct(value):
    return f"{round(max(0.0, min(1.0, float(value))) * 100)}%" if isinstance(value, (int, float)) else "not measured"


def _first_sentence(text, limit=170):
    text = " ".join(str(text or "").split())
    cut = text.find(". ")
    return _cut(text[:cut + 1] if 0 < cut < limit else text, limit)


def _assessment(a):
    if not isinstance(a, dict):
        return None
    return f'{ASSESSMENT_LABEL.get(a.get("assessment"), _human(a.get("assessment")) or "Not run")} · confidence {_pct(a.get("confidence"))}'


def report_digest(report):
    """The scannable core of a report, in the structured layout: facts, assessments, finding summary, MITRE, actions."""
    st = _structured(report)
    inv = report.get("investigation") or {}
    alert = report.get("alert") or {}
    headline, meaning = OUTCOME_HEADLINE.get(report.get("outcome"), (_human(report.get("outcome")), ""))
    triage, investigation = st.get("triage"), st.get("investigation")
    if not st:
        base = report.get("verdict") if report.get("outcome") == "closed_verified" and \
            report.get("verdict") in ("false_positive", "benign_positive") else "inconclusive"
        stages = report.get("stages") or []
        triage = {"assessment": base, "confidence": None} if any(x.get("stage") == "triage" for x in stages) else None
        investigation = {"assessment": base, "confidence": None} if stages else None
    conf = (investigation or {}).get("confidence")
    if conf is None:
        conf = (triage or {}).get("confidence")
    facts = [("Severity", str(report.get("severity", "")).upper()), ("Status", _human(report.get("status")) or "-"),
             ("Confidence", _pct(conf)), ("Entity", report.get("entity") or "unspecified"),
             ("Source", report.get("source") or "-")]
    if alert.get("rule"):
        facts.append(("Detection", alert["rule"]))
    if st.get("mitre"):
        techniques = [f'{m.get("technique")} {m.get("name", "")}'.strip() +
                      (f' ({m["tacticId"]} {m.get("tactic", "")})' if m.get("tacticId") else "") for m in st["mitre"][:6]]
    else:
        techniques = [f'{t["id"]} {t.get("name", "")}'.strip() for t in (report.get("techniques") or [])[:6]]
    if st.get("recommendations"):
        recs = st["recommendations"]
        actions = [((r.get("priority") or "medium").upper(), r.get("action") or "", "", r.get("justification") or "",
                    bool(r.get("highImpact")), _first_sentence(r.get("howTo"))) for r in recs[:3]]
    else:
        recs = report.get("recommendations") or []
        actions = [(PRIORITY_RANK.get(r.get("priority"), "MEDIUM"), _human(r.get("actionType")), r.get("target") or "",
                    r.get("rationale") or "", bool(r.get("highImpactContainment")), "") for r in recs[:3]]
    stages = [f'{STAGE_LABEL.get(s.get("stage"), _human(s.get("stage")))}: {_cut(s.get("summary"), 220)}'
              for s in report.get("stages") or []]
    ver = report.get("verification") or {}
    return dict(headline=headline, meaning=meaning, facts=facts,
                summary=st.get("findingSummary") or report.get("summary") or "",
                what=inv.get("whatHappened") or "", impact=inv.get("impact") or "",
                triage=_assessment(triage), investigation=_assessment(investigation), actions=actions,
                more=max(0, len(recs) - 3), techniques=techniques, stages=stages,
                verified=bool(ver.get("verified")), verification=ver.get("detail") or "",
                advisory=st.get("disclaimer") or report.get("advisory", ""))


def _action_line(i, action, markdown):
    p, a, t, why, hi, how = action
    target = (f" `{_cut(t, 80)}`" if markdown else f" · {_cut(t, 80)}") if t else ""
    bold = f"*{_cut(a, 160)}*" if markdown else f"**{_cut(a, 160)}**"
    line = f'{i}. {bold}{target} · {p} priority{" · high-impact" if hi else ""}'
    if why:
        line += ("\n      " if markdown else "  \n") + "Why: " + _cut(why, 260)
    if how:
        line += ("\n      " if markdown else "  \n") + "How: " + how
    return line


def slack_report(report, link):
    d = report_digest(report)
    icon = SEVERITY_ICON.get(report["severity"], "")
    head = [{"type": "header", "text": {"type": "plain_text", "text": _cut(f'{icon} {report["title"]}', 150)}},
            {"type": "section", "text": {"type": "mrkdwn", "text": _cut(f'*{d["headline"]}*\n{d["meaning"]}', 2900)}},
            {"type": "context", "elements": [{"type": "mrkdwn", "text": _cut(
                "  ·  ".join(f"*{k}:* {v}" for k, v in d["facts"]), 2900)}]}]
    body = []
    assess = []
    if d["triage"]:
        assess.append({"type": "mrkdwn", "text": _cut("*Triage agent assessment*\n" + d["triage"], 1900)})
    if d["investigation"]:
        assess.append({"type": "mrkdwn", "text": _cut("*Investigation assessment*\n" + d["investigation"], 1900)})
    if assess:
        body.append({"type": "section", "fields": assess})
    body.append({"type": "section", "text": {"type": "mrkdwn", "text": _cut(
        "*Finding summary*\n>" + d["summary"].replace("\n", "\n>"), 2900)}})
    fields = []
    if d["what"] and d["what"] != d["summary"]:
        fields.append({"type": "mrkdwn", "text": _cut("*What happened*\n" + d["what"], 1900)})
    if d["impact"]:
        fields.append({"type": "mrkdwn", "text": _cut("*Potential impact*\n" + d["impact"], 1900)})
    fields.append({"type": "mrkdwn", "text": _cut("*Verification*\n" + ("Verified" if d["verified"] else "Not verified") +
                                                   (" · " + d["verification"] if d["verification"] else ""), 1900)})
    body.append({"type": "section", "fields": fields[:10]})
    if d["techniques"]:
        body.append({"type": "section", "text": {"type": "mrkdwn", "text": _cut(
            "*MITRE ATT&CK*\n" + "\n".join(f"• `{t}`" for t in d["techniques"]), 2900)}})
    if d["actions"]:
        lines = [_action_line(i, a, True) for i, a in enumerate(d["actions"], 1)]
        if d["more"]:
            lines.append(f'_+{d["more"]} more in the full report_')
        body.append({"type": "section", "text": {"type": "mrkdwn", "text": _cut(
            "*Recommended actions (advisory)*\n" + "\n".join(lines), 2900)}})
    if d["stages"]:
        body.append({"type": "context", "elements": [{"type": "mrkdwn", "text": _cut(
            "AI stages: " + "  →  ".join(d["stages"]), 2900)}]})
    body += [{"type": "context", "elements": [{"type": "mrkdwn", "text": _cut(d["advisory"], 300) or " "}]},
             {"type": "actions", "elements": [{"type": "button", "style": "primary",
                                               "text": {"type": "plain_text", "text": "Open full report"}, "url": link}]}]
    return {"text": _cut(f'{icon} {report["severity"].upper()} · {report["title"]} · {d["headline"]}', 300),
            "blocks": head, "attachments": [{"color": SEVERITY_COLOR.get(report["severity"], "#64748B"), "blocks": body[:45]}],
            "unfurl_links": False, "unfurl_media": False}


def teams_report(report, link):
    d = report_digest(report)
    style = TEAMS_STYLE.get(report.get("outcome"), "emphasis")
    color = "Attention" if report["severity"] in ("critical", "high") else "Warning" if report["severity"] == "medium" else "Accent"
    body = [
        {"type": "Container", "style": style, "bleed": True, "items": [
            {"type": "TextBlock", "text": str(report["severity"]).upper() + " · AUTOMATED INVESTIGATION REPORT",
             "size": "Small", "weight": "Bolder", "color": color, "wrap": True},
            {"type": "TextBlock", "text": _cut(report["title"], 200), "weight": "Bolder", "size": "Large", "wrap": True},
            {"type": "TextBlock", "text": d["headline"], "weight": "Bolder", "wrap": True, "spacing": "Small"},
            {"type": "TextBlock", "text": d["meaning"], "wrap": True, "isSubtle": True, "spacing": "None"}]},
        {"type": "ColumnSet", "spacing": "Medium", "columns": [
            {"type": "Column", "width": "stretch", "items": [
                {"type": "TextBlock", "text": k, "size": "Small", "isSubtle": True, "wrap": True},
                {"type": "TextBlock", "text": _cut(v, 80), "weight": "Bolder", "wrap": True, "spacing": "None"}]}
            for k, v in d["facts"][:6]]},
    ]
    if d["triage"] or d["investigation"]:
        body.append({"type": "ColumnSet", "spacing": "Medium", "columns": [
            {"type": "Column", "width": "stretch", "style": "emphasis", "items": [
                {"type": "TextBlock", "text": title, "size": "Small", "isSubtle": True, "wrap": True},
                {"type": "TextBlock", "text": value, "weight": "Bolder", "wrap": True, "spacing": "None"}]}
            for title, value in (("Triage agent assessment", d["triage"]), ("Investigation assessment", d["investigation"]))
            if value]})
    body += [{"type": "TextBlock", "text": "Finding summary", "weight": "Bolder", "spacing": "Medium", "wrap": True},
             {"type": "TextBlock", "text": _cut(d["summary"], 1500), "wrap": True, "spacing": "Small"}]
    facts = []
    if d["what"] and d["what"] != d["summary"]:
        facts.append({"title": "What happened", "value": _cut(d["what"], 600)})
    if d["impact"]:
        facts.append({"title": "Potential impact", "value": _cut(d["impact"], 600)})
    facts.append({"title": "Verification", "value": ("Verified" if d["verified"] else "Not verified") +
                  (" · " + _cut(d["verification"], 400) if d["verification"] else "")})
    body.append({"type": "FactSet", "spacing": "Medium", "facts": facts})
    if d["techniques"]:
        body += [{"type": "TextBlock", "text": "MITRE ATT&CK", "weight": "Bolder", "spacing": "Medium", "wrap": True},
                 {"type": "TextBlock", "text": "\n".join(f"- {t}" for t in d["techniques"]), "wrap": True, "spacing": "Small"}]
    if d["actions"]:
        body.append({"type": "TextBlock", "text": "Recommended actions (advisory)", "weight": "Bolder",
                     "spacing": "Medium", "wrap": True})
        for i, a in enumerate(d["actions"], 1):
            body.append({"type": "TextBlock", "wrap": True, "spacing": "Small", "text": _action_line(i, a, False)})
        if d["more"]:
            body.append({"type": "TextBlock", "text": f'+{d["more"]} more in the full report', "isSubtle": True, "wrap": True})
    if d["stages"]:
        body.append({"type": "TextBlock", "text": "AI stages: " + "  →  ".join(d["stages"]), "isSubtle": True,
                     "size": "Small", "wrap": True, "spacing": "Medium"})
    body.append({"type": "TextBlock", "text": _cut(d["advisory"], 300), "isSubtle": True, "size": "Small", "wrap": True})
    return {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": {
        "type": "AdaptiveCard", "version": "1.4", "msteams": {"width": "Full"}, "body": body,
        "actions": [{"type": "Action.OpenUrl", "title": "Open full report", "url": link, "style": "positive"}]}}]}


def text_report(report, link):
    facts, sections, advisory = report_sections(report)
    lines = [report["title"], *(f"{k}: {v}" for k, v in facts), ""]
    for title, body in sections:
        lines += [title, body, ""]
    return "\n".join([*lines, advisory, link])


def deliver(cfg, event):
    key = str(event["id"])
    link = cfg["console"].rstrip("/") + "/#/cases/" + quote(event["case_id"], safe="")
    message = f'SOC case {event["case_id"]} · {event["severity"]} · {event["kind"]}\n{link}'
    if event["kind"] == "alert_received" and event["severity"] == "critical":
        message = (f'🔴 CRITICAL alert received on case {event["case_id"]}. Automated L1→L3 investigation has started; '
                   f'the full report follows when it completes.\n{link}')
    report = event["report"] if cfg.get("detail") == "full" and "report" in event.keys() else None
    if report and cfg["channel"] == "email":
        return email_route.send(cfg, event, text_report(report, link))
    if cfg["channel"] == "email":
        return email_route.send(cfg,event,message)
    if report and cfg["channel"] == "teams":
        body = teams_report(report, link)
    elif report and cfg["channel"] == "slack":
        body = slack_report(report, link)
    elif report:
        body = {"caseId": event["case_id"], "event": event["kind"], "url": link, "eventId": key, "report": report}
    elif cfg["channel"] == "teams":
        body = {"type":"message","attachments":[{"contentType":"application/vnd.microsoft.card.adaptive",
                "content":{"type":"AdaptiveCard","version":"1.4","body":[{"type":"TextBlock","text":message,"wrap":True}]}}]}
    elif cfg["channel"] == "slack":
        body = {"text":message,"unfurl_links":False,"unfurl_media":False}
    else:
        body = {"caseId":event["case_id"],"event":event["kind"],"url":link,"eventId":key}
    req = Request(cfg["endpoint"], json.dumps(body).encode(), headers={
        "Content-Type":"application/json","Idempotency-Key":f'{cfg["tenant"]}:{cfg["channel"]}:{key}'})
    try:
        with build_opener(ProxyHandler({}), RejectRedirect()).open(req, timeout=8) as response:
            return response.status
    except HTTPError as exc:
        return exc.code
    except (URLError, TimeoutError, OSError):
        return 503


def tick(db, cfg, now, sender=deliver):
    tenant, channel = cfg["tenant"], cfg["channel"]
    kinds = ",".join("?" for _ in cfg["events"])
    db.execute("BEGIN IMMEDIATE")
    try:
        db.execute(f"""INSERT OR IGNORE INTO notification_deliveries(tenant_id,event_id,channel,due,state)
            SELECT ?,e.id,?,?,'queued' FROM events e WHERE e.tenant_id=? AND e.id>=?
            AND (e.kind IN ({kinds}) OR (? AND e.kind='alert_received' AND EXISTS(SELECT 1 FROM cases c
                WHERE c.tenant_id=e.tenant_id AND c.id=e.case_id AND c.severity='critical'))) AND NOT EXISTS(SELECT 1 FROM notification_deliveries d
            WHERE d.tenant_id=e.tenant_id AND d.event_id=e.id AND d.channel=?) ORDER BY e.id LIMIT 100""",
            [tenant,channel,now,tenant,cfg["fromEvent"],*cfg["events"],int(cfg.get("criticalPing", False)),channel])
        row = db.execute("""SELECT e.*,d.attempts,c.severity FROM notification_deliveries d
            JOIN events e ON e.id=d.event_id AND e.tenant_id=d.tenant_id
            JOIN cases c ON c.tenant_id=e.tenant_id AND c.id=e.case_id
            WHERE d.tenant_id=? AND d.channel=? AND d.due<=? AND d.state IN ('queued','sending')
            ORDER BY d.due,e.id LIMIT 1""",(tenant,channel,now)).fetchone()
        lease = uuid.uuid4().hex
        if row:
            db.execute("""UPDATE notification_deliveries SET state='sending',due=?,lease=?,attempts=attempts+1
                WHERE tenant_id=? AND event_id=? AND channel=?""",(now+60,lease,tenant,row["id"],channel))
        db.commit()
    except BaseException:
        db.rollback()
        raise
    if row:
        row = dict(row)
        if cfg.get("detail") == "full" and row["kind"] == "investigation_report":
            found = db.execute("""SELECT body FROM investigation_reports WHERE tenant_id=? AND case_id=? AND created_at<=?
                ORDER BY created_at DESC, rowid DESC LIMIT 1""", (tenant, row["case_id"], row["created_at"])).fetchone()
            row["report"] = json.loads(found[0]) if found else None
        code = sender(cfg,row) if row["attempts"]<6 else 503
        retry = (code in (408,429) or code>=500) and row["attempts"]<5
        state = "accepted" if 200<=code<300 else "queued" if retry else "failed"
        db.execute("""UPDATE notification_deliveries SET state=?,last_code=?,due=?,lease=NULL
            WHERE tenant_id=? AND event_id=? AND channel=? AND lease=?""",
            (state,code,now+min(300,2**(row["attempts"]+1)),tenant,row["id"],channel,lease))


def publish_inventory(db, configured, now, bindings=()):
    db.execute("BEGIN IMMEDIATE")
    try:
        db.execute("DELETE FROM channel_inventory")
        db.executemany("""INSERT OR IGNORE INTO channel_inventory SELECT id,? FROM tenants WHERE id=?""",
                       [(cfg["channel"],cfg["tenant"]) for cfg in configured]+[("jira",cfg["tenant"]) for cfg in bindings])
        db.execute("""INSERT INTO runtime_publication VALUES ('notifier',?)
                      ON CONFLICT(service) DO UPDATE SET published_at=excluded.published_at""",(now,))
        db.commit()
    except BaseException:
        db.rollback()
        raise


if __name__ == "__main__":
    import jira
    sys_backend = Path(__file__).resolve().parent.parent / "backend"
    if str(sys_backend.parent) not in sys.path:
        sys.path.insert(0, str(sys_backend.parent))
    from backend.app.env_loader import autoload_dotenv
    autoload_dotenv()
    bindings = jira.routes(os.getenv("SOC_JIRA_BINDINGS_FILE"))
    configured = routes(os.getenv("SOC_NOTIFICATION_ROUTES_FILE"))
    db = sqlite3.connect(os.environ["SOC_DB"], isolation_level=None, timeout=10)
    db.row_factory = sqlite3.Row
    heartbeat = Path(os.getenv("SOC_NOTIFIER_HEARTBEAT") or os.path.join(tempfile.gettempdir(), "soc-notifier-heartbeat"))
    next_inventory = 0
    while True:
        now = int(time.time())
        if now >= next_inventory:
            publish_inventory(db, configured, now, bindings)
            next_inventory = now + 60
        db.execute("SELECT 1 FROM notification_deliveries LIMIT 1").fetchone()
        heartbeat.touch()
        for route in configured:
            tick(db,route,int(time.time()))
            heartbeat.touch()
        for binding in bindings:
            jira.tick(db,binding,int(time.time()))
            heartbeat.touch()
        time.sleep(2)

