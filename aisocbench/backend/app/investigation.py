"""Tenant-scoped, presentation-ready view of the latest automated investigation report for a case.

The stored `investigation_reports` body is the record of what the pipeline concluded. This view joins it with the
case's current evidence, ATT&CK mappings, recommendations and timeline so a reader gets one complete, cited report.
Nothing here is inferred: indicators are extracted verbatim from stored evidence text and every finding keeps the
evidence IDs it cited.
"""
import json
import re
import time

from fastapi import APIRouter, HTTPException, Request, Response

from .attack_graph import indicators, tactic as tactic_of
from .cases import iso
from .db import connect
from .research_agent import redact, redact_obj

STAGES = ("triage", "deep", "advanced")
STAGE_LABELS = {"triage": "L1 triage", "deep": "L2 deep investigation", "advanced": "L3 advanced investigation"}
FINDING = re.compile(r"^(observation|hypothesis|contradiction) · (.*?)(?: \[([^\]]*)\])?$", re.S)
PRIORITY = {"critical": 0, "high": 1, "medium": 2, "low": 3}
OUTCOMES = {
    "closed_verified": ("Closed after independent verification",
                        "Independent records matched the alert, so the case was closed as expected activity."),
    "escalated": ("Escalated for analyst review",
                  "The automated investigation could not rule out malicious activity. A person must decide."),
    "recovery_exhausted": ("Automated analysis could not complete",
                           "The AI stages failed repeatedly; the case needs manual investigation."),
}


def _finding(line):
    m = FINDING.match(line.strip())
    if not m:
        return {"type": "observation", "text": line.strip(), "evidenceIds": []}
    ids = [i.strip() for i in (m.group(3) or "").split(",") if i.strip()]
    return {"type": m.group(1), "text": m.group(2).strip(), "evidenceIds": ids}


def _stages(db, tenant, key, body):
    rows = db.execute("SELECT id,kind,summary,evidence_ids,created_at FROM reports WHERE tenant_id=? AND case_id=? "
                      "AND kind IN ('triage','deep','advanced') ORDER BY created_at,id", (tenant, key)).fetchall()
    usage = {r["stage"]: r for r in db.execute(
        "SELECT stage,max(model) model,sum(input_tokens) i,sum(output_tokens) o FROM model_usage "
        "WHERE tenant_id=? AND case_id=? GROUP BY stage", (tenant, key))}
    out = []
    for r in rows:
        lines = [l for l in (r["summary"] or "").split("\n") if l.strip()]
        try:
            cited = [str(x) for x in json.loads(r["evidence_ids"] or "[]")]
        except ValueError:
            cited = []
        u = usage.get(r["kind"])
        out.append({
            "stage": r["kind"], "label": STAGE_LABELS[r["kind"]], "reportId": r["id"],
            "summary": lines[0] if lines else "",
            "findings": [_finding(l) for l in lines[1:] if not l.startswith("Uncertainty · ")],
            "uncertainty": [l[14:] for l in lines if l.startswith("Uncertainty · ")],
            "evidenceIds": cited, "at": iso(r["created_at"]),
            "model": u["model"] if u else None,
            "tokens": (u["i"] or 0) + (u["o"] or 0) if u else None,
        })
    if out:
        return out
    # Fall back to the stage list captured inside the stored body.
    return [{"stage": s.get("stage"), "label": STAGE_LABELS.get(s.get("stage"), s.get("stage")), "reportId": None,
             "summary": s.get("summary", ""), "findings": [_finding(f) for f in s.get("findings", [])],
             "uncertainty": list(s.get("uncertainty", [])), "evidenceIds": [],
             "at": iso(s["at"]) if isinstance(s.get("at"), int) else None, "model": None, "tokens": None}
            for s in body.get("stages", []) if isinstance(s, dict)]


ANALYSIS_TITLES = {
    "historical": "Historical alert analysis", "threat_intel": "Threat intelligence analysis",
    "primary_activity": "Primary activity analysis", "vulnerability": "Vulnerability analysis",
    "identity": "User and identity analysis", "mitre": "MITRE ATT&CK analysis",
}
SKIPPED = {
    "historical": "No historical alert data available; section skipped.",
    "threat_intel": "No threat intelligence data available; section skipped.",
    "primary_activity": "No primary activity analysis available; section skipped.",
    "vulnerability": "No vulnerability data available; section skipped.",
    "identity": "No user or identity data available; section skipped.",
    "mitre": "No MITRE ATT&CK data available; section skipped.",
}
TACTIC_IDS = {"reconnaissance": "TA0043", "resource-development": "TA0042", "initial-access": "TA0001", "execution": "TA0002",
              "persistence": "TA0003", "privilege-escalation": "TA0004", "defense-evasion": "TA0005",
              "credential-access": "TA0006", "discovery": "TA0007", "lateral-movement": "TA0008", "collection": "TA0009",
              "command-and-control": "TA0011", "exfiltration": "TA0010", "impact": "TA0040"}
ACTION_LABELS = {"isolate_host": "Isolate host", "block_indicator": "Block indicator", "reset_credentials": "Reset credentials for",
                 "terminate_process": "Terminate process", "collect_forensics": "Collect forensic evidence from",
                 "patch_or_harden": "Patch or harden", "investigate": "Investigate"}
DISCLAIMER = ("This report was generated using AI-assisted analysis and is intended to support analyst decision making. "
              "Findings must be reviewed and validated by a security analyst before action. Recommendations are advisory; no "
              "remediation or containment action was executed automatically, and an AI assessment never closes a case on its own.")


def _tactic(technique_id):
    name = tactic_of(technique_id)
    if not name:
        return None, None
    return " ".join(w if w == "and" else w.capitalize() for w in name.split("-")), TACTIC_IDS.get(name)


def _norm(text):
    text = re.sub(r"[^a-z0-9.]+", " ", re.sub(r"\[[^\]]*\]", " ", str(text).lower()))
    return " ".join(w.strip(".") for w in text.split() if w.strip("."))


def _similar(a, b):
    if a == b or (len(a) > 20 and len(b) > 20 and (a in b or b in a)):
        return True
    x, y = set(a.split()), set(b.split())
    return len(x & y) / (len(x | y) or 1) >= 0.8


def dedupe_analysis(analysis):
    """Collapse near-identical detail bullets (keep the first, union citations)."""
    if not isinstance(analysis, dict) or not isinstance(analysis.get("details"), list):
        return analysis
    cites = analysis.get("detailCitations") if isinstance(analysis.get("detailCitations"), list) else []
    keep = []
    for i, text in enumerate(analysis["details"]):
        n, ids = _norm(text), list(cites[i]) if i < len(cites) and isinstance(cites[i], list) else []
        prior = next((k for k in keep if _similar(k["n"], n)), None) if n else None
        if prior:
            prior["ids"] = list(dict.fromkeys(prior["ids"] + ids))
        elif n:
            keep.append({"text": text, "n": n, "ids": ids})
    citations = list(dict.fromkeys([*(analysis.get("citations") or []), *(i for k in keep for i in k["ids"])]))
    return {**analysis, "details": [k["text"] for k in keep], "detailCitations": [k["ids"] for k in keep], "citations": citations}


def _skipped(key):
    return dict(key=key, title=ANALYSIS_TITLES[key], status="skipped", confidence=None, justification=SKIPPED[key],
                details=[], citations=[], detailCitations=[])


def synthesize_structured(case, outcome, alert, evidence, details, stages, techniques, recs, verification, summary, inv):
    """Best-effort v2 report for reports stored before the pipeline produced one. Unknown sections are skipped."""
    signals = [e for e in evidence if e["kind"] != "independent_verification"]
    deepest = [details[s] for s in ("advanced", "deep", "triage") if s in details]
    times = [t for t in [case["created_at"]] if isinstance(t, int)]
    first_iso = min([e["observedAt"] for e in signals if e["observedAt"]] + [iso(t) for t in times])
    last_iso = max([e["observedAt"] for e in signals if e["observedAt"]] + [iso(t) for t in times])
    mitre = []
    for t in techniques:
        name, tid = _tactic(t["id"])
        mitre.append(dict(technique=t["id"], name=t.get("name") or "", tactic=name, tacticId=tid,
                          inferred=t.get("source") == "ai_inferred"))
    analyses = []
    for key in ANALYSIS_TITLES:
        found = next((a for d in deepest for a in (d.get("analyses") or [])
                      if isinstance(a, dict) and a.get("key") == key and a.get("status") == "completed"), None)
        if found:
            analyses.append({"detailCitations": [], **found, "title": ANALYSIS_TITLES[key]})
        elif key == "mitre" and any(not m["inferred"] for m in mitre):
            src = [t for t in techniques if t.get("source") != "ai_inferred"]
            analyses.append(dict(key=key, title=ANALYSIS_TITLES[key], status="completed", confidence=None,
                                 justification="Techniques mapped by the source alert; no separate AI ATT&CK assessment was stored.",
                                 details=[f"{m['technique']} - {m['name']}" + (f" ({m['tacticId']} - {m['tactic']})" if m["tactic"] else "")
                                          for m in mitre if not m["inferred"]],
                                 citations=list(dict.fromkeys(i for t in src for i in t["evidenceIds"])),
                                 detailCitations=[t["evidenceIds"] for t in src]))
        elif key == "primary_activity" and stages:
            last = stages[-1]
            analyses.append(dict(key=key, title=ANALYSIS_TITLES[key], status="completed", confidence=None,
                                 justification="Summarised from the latest AI stage findings.",
                                 details=[x for x in [last["summary"], *(f["text"] for f in last["findings"])] if x][:6],
                                 citations=list(dict.fromkeys(i for f in last["findings"] for i in f["evidenceIds"])),
                                 detailCitations=[[], *(f["evidenceIds"] for f in last["findings"])]))
        else:
            analyses.append(_skipped(key))
    raw_recs = [r for d in deepest for r in (d.get("recommendations") or []) if isinstance(r, dict)]

    def how_to(r):
        for x in raw_recs:
            if x.get("howTo") and r["target"].lower() in str(x.get("target", "")).lower():
                return str(x["howTo"])[:900]
        return ""

    def disposition(stage):
        d = details.get(stage, {}).get("disposition")
        return d if isinstance(d, dict) and d.get("assessment") else None

    label = lambda r: (ACTION_LABELS.get(r["actionType"]) or r["actionType"].replace("_", " ").capitalize()) + (
        f" {r['target']}" if r["target"] and r["target"] != "unspecified" else "")
    return dict(
        version=2,
        alert=dict(id=(alert or {}).get("externalId") or case["id"], caseId=case["id"], title=case["title"],
                   severity=case["severity"], status=case["status"], source=case["source"], entity=case["entity"],
                   rule=(alert or {}).get("rule"), firstSeen=first_iso, lastSeen=last_iso,
                   ageDays=max(0, int((time.time() - case["created_at"]) // 86400)),
                   eventSummary=(signals[0]["detail"] if signals else case["summary"] or "")[:800]),
        mitre=mitre,
        triage=disposition("triage"),
        investigation=disposition("advanced") or disposition("deep"),
        findingSummary=next((d.get("findingSummary") for d in deepest if d.get("findingSummary")), None) or summary,
        description=next((d.get("description") for d in deepest if d.get("description")), None)
        or " ".join(x for x in [(inv or {}).get("whatHappened"), (inv or {}).get("impact")] if x)
        or (signals[0]["detail"] if signals else ""),
        analyses=analyses,
        recommendations=[dict(action=label(r), howTo=how_to(r), justification=r["rationale"],
                              priority="high" if r["priority"] == "critical" else r["priority"],
                              highImpact=r["highImpactContainment"]) for r in recs[:10]],
        outcome=outcome,
        verification=dict(status="not_run", summary="Automated analysis did not complete, so verification was not attempted.")
        if outcome == "recovery_exhausted" else dict(status="verified", summary=verification.get("detail") or "")
        if verification.get("verified") else dict(status="not_met", summary=verification.get("detail") or
                                                  "Independent verification criteria were not met; the case is escalated for analyst review."),
        disclaimer=DISCLAIMER,
    )


def _iso(value):
    return iso(value) if isinstance(value, (int, float)) else value


def report_view(db, tenant, key):
    case = db.execute("SELECT * FROM cases WHERE tenant_id=? AND id=?", (tenant, key)).fetchone()
    if not case:
        raise HTTPException(404, "Case not found.")
    row = db.execute("SELECT id,outcome,body,created_at FROM investigation_reports WHERE tenant_id=? AND case_id=? "
                     "ORDER BY created_at DESC, rowid DESC LIMIT 1", (tenant, key)).fetchone()
    if not row:
        raise HTTPException(404, "No investigation report has been generated for this case yet.")
    try:
        body = json.loads(row["body"])
    except ValueError:
        body = {}
    evidence = [dict(id=r["id"], source=r["source"], kind=r["kind"], detail=redact(r["detail"])[:700],
                     observedAt=iso(r["observed_at"]))
                for r in db.execute("SELECT id,source,kind,detail,observed_at FROM evidence WHERE tenant_id=? AND case_id=? "
                                    "ORDER BY observed_at,id LIMIT 200", (tenant, key))]
    techniques = {}
    for r in db.execute("""SELECT t.id,t.name,t.url,e.id evidence_id FROM evidence e JOIN evidence_techniques et
            ON et.tenant_id=e.tenant_id AND et.evidence_id=e.id JOIN attack_techniques t ON t.id=et.technique_id
            WHERE e.tenant_id=? AND e.case_id=? ORDER BY t.id""", (tenant, key)):
        t = techniques.setdefault(r["id"], dict(id=r["id"], name=r["name"], url=r["url"], evidenceIds=[], source="alert"))
        t["evidenceIds"].append(r["evidence_id"])
    for t in body.get("techniques") or []:
        if isinstance(t, dict) and t.get("id") and t["id"] not in techniques:
            techniques[t["id"]] = dict(id=t["id"], name=t.get("name", ""), url=t.get("url", ""), evidenceIds=[],
                                       source="alert")
    inv = body.get("investigation") if isinstance(body.get("investigation"), dict) else None
    if inv:
        names = dict(db.execute("SELECT id,name FROM attack_techniques"))
        for tid in re.findall(r"\bT\d{4}(?:\.\d{3})?\b", str(inv.get("technique") or "")):
            if tid not in techniques and tid in names:
                techniques[tid] = dict(id=tid, name=names[tid], url=f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/",
                                       evidenceIds=[], source="ai_inferred")
    recs = [dict(id=r["id"], priority=r["priority"], category=r["category"], actionType=r["action_type"],
                 target=r["target"], rationale=r["rationale"], highImpactContainment=bool(r["high_impact_containment"]),
                 status=r["status"])
            for r in db.execute("SELECT * FROM defense_recommendations WHERE tenant_id=? AND case_id=?", (tenant, key))]
    recs.sort(key=lambda r: (PRIORITY.get(r["priority"], 4), r["actionType"]))
    remediations = [
        dict(
            id=r["id"],
            recommendationId=r["recommendation_id"],
            actionType=r["action_type"],
            category=r["category"],
            target=r["target"],
            priority=r["priority"],
            highImpact=bool(r["high_impact"]),
            status=r["status"],
            executionMode=r["execution_mode"],
            operatorNote=r["operator_note"],
            approvedBy=r["approved_by"],
            evidenceId=r["evidence_id"],
            verificationEvidenceId=r["verification_evidence_id"],
            createdAt=iso(r["created_at"]),
            completedAt=iso(r["completed_at"]),
        )
        for r in db.execute(
            "SELECT * FROM remediation_actions WHERE tenant_id=? AND case_id=? ORDER BY created_at DESC, id",
            (tenant, key),
        )
    ]
    meta = db.execute(
        "SELECT assigned_to, resolution_note, resolved_by FROM case_workflow_meta WHERE tenant_id=? AND case_id=?",
        (tenant, key),
    ).fetchone()
    iocs = {}
    for e in evidence:
        if e["kind"] == "independent_verification":
            continue
        for kind, value in indicators(e["detail"]):
            item = iocs.setdefault((kind, value.lower()), dict(type=kind, value=value, evidenceIds=[], firstSeen=e["observedAt"]))
            if e["id"] not in item["evidenceIds"]:
                item["evidenceIds"].append(e["id"])
    assets = []
    if inv:
        for a in [inv.get("targetedAsset"), *(inv.get("affectedAssets") or [])]:
            if isinstance(a, str) and a.strip() and a.strip() not in assets:
                assets.append(a.strip())
    if case["entity"] and case["entity"] not in assets:
        assets.insert(0, case["entity"])
    timeline = [dict(kind=r["kind"], message=r["message"], at=iso(r["created_at"]))
                for r in db.execute("SELECT kind,message,created_at FROM events WHERE tenant_id=? AND case_id=? "
                                    "ORDER BY created_at,id LIMIT 80", (tenant, key))]
    stages = _stages(db, tenant, key, body)
    findings = [f for s in stages for f in s["findings"]]
    outcome = row["outcome"]
    headline, meaning = OUTCOMES.get(outcome, (outcome.replace("_", " ").capitalize(), ""))
    verification = body.get("verification") if isinstance(body.get("verification"), dict) else {}
    tokens = body.get("tokens") if isinstance(body.get("tokens"), dict) else {}
    if tokens.get("input") is None and tokens.get("output") is None:
        used = db.execute("SELECT sum(input_tokens),sum(output_tokens) FROM model_usage WHERE tenant_id=? AND case_id=?",
                          (tenant, key)).fetchone()
        tokens = {"input": used[0], "output": used[1]}
    alert = body.get("alert") if isinstance(body.get("alert"), dict) else None
    generated = body.get("generatedAt", row["created_at"])
    summary = next((st["summary"] for st in reversed(stages) if st.get("summary")), None) or body.get("summary") or case["summary"] or ""
    structured = body.get("structured") if isinstance(body.get("structured"), dict) and body["structured"].get("version") == 2 else None
    if structured is None:
        details = {}
        for r in db.execute("SELECT stage,detail FROM stage_investigations WHERE tenant_id=? AND case_id=?", (tenant, key)):
            try:
                details[r["stage"]] = json.loads(r["detail"])
            except ValueError:
                pass
        structured = synthesize_structured(case, outcome, alert, evidence, details, stages, list(techniques.values()), recs,
                                           verification, summary, inv)
    structured = {**structured, "analyses": [dedupe_analysis(a) for a in structured.get("analyses") or []]}
    view = dict(
        id=row["id"], caseId=key, title=case["title"], severity=case["severity"], status=case["status"],
        verdict=case["verdict"], outcome=outcome, outcomeHeadline=headline, outcomeMeaning=meaning,
        entity=case["entity"], source=case["source"], openedAt=iso(case["created_at"]),
        generatedAt=_iso(generated),
        durationSeconds=(generated - case["created_at"]) if isinstance(generated, int) else None,
        summary=summary,
        whatHappened=(inv or {}).get("whatHappened") or "", impact=(inv or {}).get("impact") or "",
        targetedAsset=(inv or {}).get("targetedAsset") or case["entity"] or "",
        alert=dict(rule=alert.get("rule"), externalId=alert.get("externalId"), observedAt=_iso(alert.get("observedAt")))
        if alert else None,
        stages=stages,
        findingCounts={k: sum(1 for f in findings if f["type"] == k) for k in ("observation", "hypothesis", "contradiction")},
        techniques=list(techniques.values()), affectedAssets=assets[:20], iocs=list(iocs.values())[:60],
        recommendations=recs,
        remediations=remediations,
        closure=dict(
            assignedTo=meta["assigned_to"] if meta else None,
            resolvedBy=meta["resolved_by"] if meta else None,
            resolutionNote=meta["resolution_note"] if meta else None,
            closedAt=iso(case["closed_at"]),
        ),
        verification=dict(verified=bool(verification.get("verified")), detail=verification.get("detail") or ""),
        evidence=evidence, timeline=timeline,
        models=[m for m in body.get("models", []) if isinstance(m, str)],
        tokens=dict(input=tokens.get("input"), output=tokens.get("output")),
        advisory=body.get("advisory") or "Recommendations are advisory. No remediation or containment action was executed.",
        structured=structured,
    )
    return redact_obj(view)


def latest_report(db, tenant, key):
    """Report view for PDF rendering, or None when no automated report exists."""
    try:
        return report_view(db, tenant, key)
    except HTTPException:
        return None


def create_router(path, user):
    api = APIRouter()

    @api.get("/api/cases/{key}/investigation-report")
    def investigation_report(key: str, request: Request):
        with connect(path) as db:
            return report_view(db, user(db, request)["tenant_id"], key)

    @api.get("/api/cases/{key}/investigation-report.pdf")
    def investigation_report_pdf(key: str, request: Request):
        from .report_pdf import render_investigation_pdf

        with connect(path) as db:
            view = report_view(db, user(db, request)["tenant_id"], key)
        return Response(render_investigation_pdf(view), media_type="application/pdf",
                        headers={"Content-Disposition": 'attachment; filename="investigation-report.pdf"'})

    return api
