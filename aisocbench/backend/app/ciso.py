"""Deterministic CISO intelligence: explainable cyber risk score, executive KPIs and the Security Pulse.

Every number here is computed from tenant-scoped records. Factors without a data source are
reported as unavailable and excluded from the weighted score instead of being counted as zero risk.
"""
import json
import time

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field

from . import crowdstrike, detection
from .attack_graph import TACTIC_ORDER, tactic
from .cases import iso
from .db import connect, transaction
from .research_agent import redact

CALC_VERSION = "risk-v1"
FACTORS = (
    ("active_incidents", "Active incident severity", 25),
    ("threat_activity", "Threat activity and trend", 20),
    ("asset_exposure", "Asset criticality and exposure", 20),
    ("detection_gaps", "Detection coverage gaps", 15),
    ("open_findings", "Unresolved security findings", 10),
    ("control_gaps", "Verified security control gaps", 10),
)
FACTOR_KEYS = tuple(key for key, _, _ in FACTORS)
DEFAULT_WEIGHTS = {key: weight for key, _, weight in FACTORS}
DEFAULT_WINDOW_DAYS = 7
BANDS = ((20, "low"), (40, "moderate"), (60, "elevated"), (80, "high"), (100, "critical"))
SEVERITY_POINTS = {"critical": 40, "high": 20, "medium": 6, "low": 2}
ACTIVITY_WEIGHT = {"critical": 4, "high": 3, "medium": 2, "low": 1}
FINDING_POINTS = {"critical": 25, "high": 12, "medium": 4, "low": 1}
POLICY_ROLES = {"tenant_admin", "super_admin", "soc_manager"}
# Every authenticated role may read the CISO dashboard, so every role may export the same figures as a PDF.
PERIODS = {1, 7, 30, 90}
SEVERITY_RANK = "CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END"
PRIORITY_RANK = "CASE priority WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END"
BENIGN_VERDICTS = ("false_positive", "benign_positive")
COLLECTOR_STALE_SECONDS = 3600
DAY = 86400

COVERAGE_ACTIONS = {
    "asset_exposure": "Connect an asset inventory with business criticality so exposure can be measured.",
    "control_gaps": "Connect a control-validation source so verified control gaps can be scored.",
    "detection_gaps": "Map detections to ATT&CK techniques so coverage gaps can be measured.",
    "active_incidents": "Connect an alert source so incident severity can be measured.",
    "threat_activity": "Connect an alert source so threat activity can be measured.",
    "open_findings": "Connect an alert source so open findings can be tracked.",
}


class RiskPolicy(BaseModel):
    weights: dict[str, int]
    windowDays: int = Field(ge=1, le=90)


def classify(score):
    if score is None:
        return None
    for limit, label in BANDS:
        if score <= limit:
            return label
    return "critical"


def confidence(coverage):
    if coverage >= 0.85:
        return "high"
    if coverage >= 0.6:
        return "medium"
    return "low"


def rule_techniques():
    return {tech for _, _, techniques, _, _ in detection.RULES for tech in techniques}


def load_policy(db, tenant):
    row = db.execute("SELECT * FROM risk_policies WHERE tenant_id=?", (tenant,)).fetchone()
    if not row:
        return dict(version=0, default=True, weights=dict(DEFAULT_WEIGHTS), windowDays=DEFAULT_WINDOW_DAYS,
                    updatedBy=None, updatedAt=None)
    return dict(version=row["version"], default=False, weights=json.loads(row["weights"]),
                windowDays=row["window_days"], updatedBy=row["updated_by"], updatedAt=iso(row["updated_at"]))


def _telemetry_present(db, tenant):
    return any(
        db.execute(f"SELECT 1 FROM {table} WHERE tenant_id=? LIMIT 1", (tenant,)).fetchone()
        for table in ("cases", "alert_receipts", "ingested_events", "collector_state")
    )


def _factor(key, available, score=None, explanation="", evidence=None, metrics=None):
    label = next(name for k, name, _ in FACTORS if k == key)
    return dict(key=key, label=label, available=available,
                score=round(score, 1) if available else None,
                explanation=explanation, evidence=evidence or [], metrics=metrics or {})


def _active_incidents(db, tenant):
    counts = dict(db.execute(
        "SELECT severity,count(*) FROM cases WHERE tenant_id=? AND status!='closed' GROUP BY severity", (tenant,)))
    points = sum(SEVERITY_POINTS[s] * n for s, n in counts.items())
    top = db.execute(
        f"SELECT id,title,severity FROM cases WHERE tenant_id=? AND status!='closed' "
        f"ORDER BY {SEVERITY_RANK} DESC, updated_at DESC LIMIT 5", (tenant,)).fetchall()
    total = sum(counts.values())
    text = (f"{total} open case(s): " + ", ".join(f"{counts.get(s, 0)} {s}" for s in ("critical", "high", "medium", "low"))
            if total else "No open cases.")
    return _factor("active_incidents", True, min(100, points), text,
                   [dict(type="case", id=r["id"], label=redact(r["title"]), severity=r["severity"]) for r in top],
                   {s: counts.get(s, 0) for s in SEVERITY_POINTS})


def _weighted_cases(db, tenant, start, end):
    rows = db.execute("SELECT severity,count(*) FROM cases WHERE tenant_id=? AND created_at>=? AND created_at<? "
                      "GROUP BY severity", (tenant, start, end))
    return sum(ACTIVITY_WEIGHT[s] * n for s, n in rows)


def _threat_activity(db, tenant, now, window):
    current = _weighted_cases(db, tenant, now - window, now + 1)
    previous = _weighted_cases(db, tenant, now - 2 * window, now - window)
    level = min(100, current * 4)
    if previous == 0:
        trend = 100 if current else 0
    else:
        trend = max(0, min(100, 50 + 50 * (current - previous) / previous))
    days = window // DAY
    text = (f"Severity-weighted case volume {current} in the last {days} day(s) versus {previous} in the prior "
            f"{days} day(s).")
    return _factor("threat_activity", True, 0.6 * level + 0.4 * trend, text,
                   metrics=dict(current=current, previous=previous, level=level, trend=round(trend, 1)))


def _detection_gaps(db, tenant, now, window):
    observed = [r[0] for r in db.execute(
        """SELECT DISTINCT et.technique_id FROM evidence_techniques et JOIN evidence e
           ON e.tenant_id=et.tenant_id AND e.id=et.evidence_id WHERE et.tenant_id=? AND e.observed_at>=?""",
        (tenant, now - window))]
    if not observed:
        return _factor("detection_gaps", False,
                       explanation="No ATT&CK-mapped evidence was observed in the scoring window.")
    configured = rule_techniques()
    uncovered = sorted(t for t in observed if t not in configured and t.split(".")[0] not in configured)
    names = dict(db.execute(
        f"SELECT id,name FROM attack_techniques WHERE id IN ({','.join('?' * len(uncovered))})", uncovered)
    ) if uncovered else {}
    text = (f"{len(uncovered)} of {len(observed)} observed technique(s) have no configured internal detection rule. "
            "Configured rules are not validated coverage.")
    return _factor("detection_gaps", True, 100 * len(uncovered) / len(observed), text,
                   [dict(type="technique", id=t, label=names.get(t, t)) for t in uncovered[:10]],
                   dict(observed=len(observed), uncovered=len(uncovered)))


def _open_findings(db, tenant):
    counts = dict(db.execute("SELECT priority,count(*) FROM defense_recommendations WHERE tenant_id=? "
                             "AND status='recommended' GROUP BY priority", (tenant,)))
    points = sum(FINDING_POINTS[p] * n for p, n in counts.items())
    top = db.execute(f"SELECT id,case_id,action_type,target,priority FROM defense_recommendations WHERE tenant_id=? "
                     f"AND status='recommended' ORDER BY {PRIORITY_RANK} DESC, created_at DESC LIMIT 5",
                     (tenant,)).fetchall()
    total = sum(counts.values())
    return _factor("open_findings", True, min(100, points),
                   f"{total} unreviewed recommendation(s)." if total else "No unreviewed recommendations.",
                   [dict(type="recommendation", id=r["id"], caseId=r["case_id"], priority=r["priority"],
                         label=redact(f"{r['action_type']} {r['target']}")) for r in top],
                   {p: counts.get(p, 0) for p in FINDING_POINTS})


def compute_risk(db, tenant, now=None):
    now = int(now or time.time())
    policy = load_policy(db, tenant)
    weights = policy["weights"]
    window = policy["windowDays"] * DAY
    no_telemetry = "No security telemetry has been received for this tenant."
    if _telemetry_present(db, tenant):
        factors = [_active_incidents(db, tenant), _threat_activity(db, tenant, now, window),
                   _factor("asset_exposure", False, explanation="No asset inventory or business-criticality source "
                                                                "is connected."),
                   _detection_gaps(db, tenant, now, window), _open_findings(db, tenant)]
    else:
        factors = [_factor(key, False, explanation=no_telemetry)
                   for key in ("active_incidents", "threat_activity", "asset_exposure", "detection_gaps",
                               "open_findings")]
    factors.append(_factor("control_gaps", False,
                           explanation="No control-validation source records verified control gaps."))
    total_weight = sum(weights.values()) or 1
    available_weight = sum(weights[f["key"]] for f in factors if f["available"])
    for f in factors:
        f["weight"] = weights[f["key"]]
        f["contribution"] = (round(f["weight"] * f["score"] / available_weight, 1)
                             if f["available"] and available_weight else None)
    score = (round(sum(f["weight"] * f["score"] for f in factors if f["available"]) / available_weight, 1)
             if available_weight else None)
    coverage = round(available_weight / total_weight, 3)
    return dict(score=score, classification=classify(score), coverage=coverage, confidence=confidence(coverage),
                partial=coverage < 1, calcVersion=CALC_VERSION, policyVersion=policy["version"],
                windowDays=policy["windowDays"], computedAt=iso(now), computedAtEpoch=now, factors=factors)


def _snapshot_factors(risk):
    return [dict(key=f["key"], available=f["available"], score=f["score"], weight=f["weight"],
                 contribution=f["contribution"]) for f in risk["factors"]]


def record_snapshot(db, tenant, risk):
    now = risk["computedAtEpoch"]
    db.execute("INSERT OR IGNORE INTO risk_snapshots VALUES (?,?,?,?,?,?,?,?,?)",
               (tenant, now // 3600, now, risk["calcVersion"], risk["policyVersion"], risk["score"],
                risk["classification"], risk["coverage"], json.dumps(_snapshot_factors(risk))))


def compare(db, tenant, risk):
    row = db.execute("SELECT * FROM risk_snapshots WHERE tenant_id=? AND computed_at<=? ORDER BY computed_at DESC "
                     "LIMIT 1", (tenant, risk["computedAtEpoch"] - risk["windowDays"] * DAY)).fetchone()
    if not row:
        return dict(status="no_history", reason="No snapshot exists from the previous period yet.")
    prior = {f["key"]: f for f in json.loads(row["factors"])}
    current = {f["key"]: f for f in risk["factors"]}
    if row["calc_version"] != risk["calcVersion"] or row["policy_version"] != risk["policyVersion"]:
        return dict(status="not_comparable", previousAt=iso(row["computed_at"]),
                    reason="The scoring method or policy changed since the previous snapshot.")
    if {k for k, f in prior.items() if f["available"]} != {k for k, f in current.items() if f["available"]}:
        return dict(status="not_comparable", previousAt=iso(row["computed_at"]),
                    reason="Data coverage changed since the previous snapshot.")
    if risk["score"] is None or row["score"] is None:
        return dict(status="no_history", reason="The previous snapshot had insufficient data.")
    drivers = []
    for key, f in current.items():
        if f["available"]:
            delta = round(f["contribution"] - (prior[key]["contribution"] or 0), 1)
            if delta:
                drivers.append(dict(key=key, label=f["label"], delta=delta,
                                    direction="increased" if delta > 0 else "decreased"))
    drivers.sort(key=lambda d: -abs(d["delta"]))
    return dict(status="comparable", previousAt=iso(row["computed_at"]), previousScore=row["score"],
                delta=round(risk["score"] - row["score"], 1), drivers=drivers[:5])


def history(db, tenant, days, now=None):
    now = int(now or time.time())
    daily = {}
    for row in db.execute("SELECT computed_at,score,classification,coverage,calc_version,policy_version FROM "
                          "risk_snapshots WHERE tenant_id=? AND computed_at>=? ORDER BY computed_at",
                          (tenant, now - days * DAY)):
        daily[row["computed_at"] // DAY] = dict(at=iso(row["computed_at"]), score=row["score"],
                                                classification=row["classification"], coverage=row["coverage"],
                                                calcVersion=row["calc_version"], policyVersion=row["policy_version"])
    return list(daily.values())


def kpi(key, label, value=None, unit=None, status="measured", method="", previous=None, denominator=None,
        route=None, evidence=None):
    return dict(key=key, label=label, value=value, unit=unit, status=status, methodology=method,
                previous=previous, denominator=denominator, route=route, evidence=evidence or [])


def _scalar(db, query, args):
    return db.execute(query, args).fetchone()[0]


def _periods(db, query, tenant, now, days):
    start = now - days * DAY
    return (_scalar(db, query, (tenant, start, now + 1)), _scalar(db, query, (tenant, start - days * DAY, start)))


def kpis(db, tenant, risk, comparison, now, days):
    gaps = next(f for f in risk["factors"] if f["key"] == "detection_gaps")
    open_counts = next(f for f in risk["factors"] if f["key"] == "active_incidents")["metrics"]
    if not open_counts:
        open_counts = dict(db.execute("SELECT severity,count(*) FROM cases WHERE tenant_id=? AND status!='closed' "
                                      "GROUP BY severity", (tenant,)))
    investigated = _periods(db, "SELECT count(DISTINCT case_id) FROM reports WHERE tenant_id=? AND created_at>=? "
                                "AND created_at<?", tenant, now, days)
    benign = _periods(db, f"""SELECT count(*) FROM cases c WHERE c.tenant_id=? AND c.closed_at>=? AND c.closed_at<?
        AND c.verdict IN {BENIGN_VERDICTS} AND EXISTS(SELECT 1 FROM evidence e WHERE e.tenant_id=c.tenant_id
        AND e.case_id=c.id AND e.kind='independent_verification')""", tenant, now, days)
    mttd = _periods(db, """SELECT avg(c.created_at-a.observed_at) FROM alert_receipts a JOIN cases c
        ON c.tenant_id=a.tenant_id AND c.id=a.case_id WHERE a.tenant_id=? AND c.created_at>=? AND c.created_at<?
        AND c.created_at>=a.observed_at""", tenant, now, days)
    mtti = _periods(db, """SELECT avg(first-created_at) FROM (SELECT c.created_at, min(r.created_at) first FROM cases c
        JOIN reports r ON r.tenant_id=c.tenant_id AND r.case_id=c.id WHERE c.tenant_id=? AND c.created_at>=?
        AND c.created_at<? GROUP BY c.id)""", tenant, now, days)
    created = _periods(db, "SELECT count(*) FROM cases WHERE tenant_id=? AND created_at>=? AND created_at<?",
                       tenant, now, days)
    with_ai = _periods(db, """SELECT count(*) FROM cases c WHERE c.tenant_id=? AND c.created_at>=? AND c.created_at<?
        AND EXISTS(SELECT 1 FROM model_usage m WHERE m.tenant_id=c.tenant_id AND m.case_id=c.id)""", tenant, now, days)
    collectors = db.execute("SELECT failures,last_success FROM collector_state WHERE tenant_id=?", (tenant,)).fetchall()
    healthy = sum(1 for c in collectors if not c["failures"] and (c["last_success"] or 0) >= now - COLLECTOR_STALE_SECONDS)

    def pct(part, whole):
        return round(100 * part / whole, 1) if whole else None

    def timed(key, label, pair, method):
        value, prev = (round(v) if v is not None else None for v in pair)
        return kpi(key, label, value, "seconds", "measured" if value is not None else "insufficient_data", method,
                   prev)

    prev_score = comparison.get("previousScore") if comparison.get("status") == "comparable" else None
    return [
        kpi("risk_score", "Enterprise Cyber Risk Score", risk["score"], "score",
            "measured" if risk["score"] is not None else "insufficient_data",
            f"Weighted factor model {risk['calcVersion']} over {round(risk['coverage'] * 100)}% of factor weight.",
            prev_score, route="/ciso"),
        kpi("posture_score", "Security Posture Score", status="not_measured",
            method="No vulnerability, configuration or identity posture source is connected."),
        kpi("active_critical", "Active critical incidents", open_counts.get("critical", 0), "count",
            method="Open cases (not closed) with critical severity. Point-in-time value.",
            route="/cases?severity=critical"),
        kpi("active_high", "Active high-severity incidents", open_counts.get("high", 0), "count",
            method="Open cases (not closed) with high severity. Point-in-time value.", route="/cases?severity=high"),
        kpi("investigated", "Investigated cases", investigated[0], "count",
            method="Distinct cases with at least one investigation report created in the period.",
            previous=investigated[1], route="/reports"),
        kpi("confirmed_incidents", "Confirmed security incidents", status="not_measured",
            method="No analyst confirmation workflow records confirmed incidents yet."),
        kpi("verified_benign", "Verified benign cases", benign[0], "count",
            method="Cases closed in the period as false or benign positive with independent verification evidence.",
            previous=benign[1]),
        kpi("detection_coverage", "Detection coverage", round(100 - gaps["score"], 1) if gaps["available"] else None,
            "percent", "measured" if gaps["available"] else "insufficient_data",
            "Share of ATT&CK techniques observed in the scoring window that have a configured internal detection "
            "rule. Configured is not validated coverage.",
            denominator=f"{gaps['metrics'].get('observed', 0)} observed techniques"),
        timed("mttd", "Mean time to detect", mttd,
              "Average seconds from source alert observation to case creation, for cases created in the period."),
        timed("mtti", "Mean time to investigate", mtti,
              "Average seconds from case creation to the first investigation report, for cases created in the period."),
        kpi("mttr", "Mean time to respond", status="not_measured",
            method="No response or remediation timestamps are recorded. Case closure is not remediation."),
        kpi("ai_coverage", "AI investigation coverage", pct(with_ai[0], created[0]), "percent",
            "measured" if created[0] else "insufficient_data",
            "Cases created in the period with at least one recorded model run.", pct(with_ai[1], created[1]),
            f"{created[0]} cases created in period"),
        kpi("source_health", "Data source health", pct(healthy, len(collectors)), "percent",
            "measured" if collectors else "insufficient_data",
            f"Collectors with no consecutive failures and a success within {COLLECTOR_STALE_SECONDS // 60} minutes.",
            denominator=f"{len(collectors)} configured collectors", route="/operations"),
    ]


def pulse(db, tenant, risk, comparison, now):
    threat = db.execute(f"SELECT id,title,severity,entity,status,verdict FROM cases WHERE tenant_id=? AND "
                        f"status!='closed' ORDER BY {SEVERITY_RANK} DESC, updated_at DESC LIMIT 1",
                        (tenant,)).fetchone()
    techniques = []
    if threat:
        techniques = [dict(id=r[0], name=r[1]) for r in db.execute(
            """SELECT DISTINCT t.id,t.name FROM evidence e JOIN evidence_techniques et ON et.tenant_id=e.tenant_id
               AND et.evidence_id=e.id JOIN attack_techniques t ON t.id=et.technique_id
               WHERE e.tenant_id=? AND e.case_id=? LIMIT 5""", (tenant, threat["id"]))]
    exposed = [redact(r[0]) for r in db.execute(
        "SELECT entity FROM cases WHERE tenant_id=? AND status!='closed' AND severity IN ('critical','high') "
        "GROUP BY entity ORDER BY max(updated_at) DESC", (tenant,))]
    priorities = [dict(source="recommendation", id=r["id"], caseId=r["case_id"], priority=r["priority"],
                       title=redact(f"{r['action_type']} {r['target']}"), rationale=redact(r["rationale"]))
                  for r in db.execute(f"SELECT id,case_id,priority,action_type,target,rationale FROM "
                                      f"defense_recommendations WHERE tenant_id=? AND status='recommended' "
                                      f"ORDER BY {PRIORITY_RANK} DESC, created_at DESC LIMIT 3", (tenant,))]
    for f in risk["factors"]:
        if len(priorities) >= 3:
            break
        if not f["available"] and f["weight"]:
            priorities.append(dict(source="coverage", id=f"coverage:{f['key']}", priority="coverage",
                                   title=COVERAGE_ACTIONS[f["key"]], rationale=f["explanation"]))
    contributors = sorted((f for f in risk["factors"] if f["available"] and f["contribution"]),
                          key=lambda f: -f["contribution"])[:3]
    return dict(
        classification=risk["classification"], score=risk["score"], comparison=comparison,
        contributors=[dict(key=f["key"], label=f["label"], contribution=f["contribution"],
                           explanation=f["explanation"]) for f in contributors],
        threat=dict(id=threat["id"], title=redact(threat["title"]), severity=threat["severity"],
                    entity=redact(threat["entity"]), status=threat["status"], verdict=threat["verdict"],
                    confirmed=False, techniques=techniques) if threat else None,
        exposure=dict(count=len(exposed), entities=exposed[:5],
                      basis="Distinct entities in open high or critical cases. Business criticality is not measured."),
        priorities=priorities[:3],
        completeness=dict(coverage=risk["coverage"], confidence=risk["confidence"],
                          missing=[f["label"] for f in risk["factors"] if not f["available"]]),
        updatedAt=iso(now),
    )


TACTIC_LABELS = {t: t.replace("-", " ").title().replace("And", "and") for t in TACTIC_ORDER}
TACTIC_LABELS["command-and-control"] = "Command and Control"


def _age(seconds):
    if seconds is None:
        return None
    if seconds < 3600:
        return f"{max(1, seconds // 60)}m"
    if seconds < DAY:
        return f"{seconds // 3600}h"
    return f"{seconds // DAY}d"


def top_threats(db, tenant, now, limit=5):
    rows = db.execute(f"""SELECT id,title,severity,entity,status,created_at FROM cases WHERE tenant_id=? AND
        status!='closed' AND severity IN ('critical','high') ORDER BY {SEVERITY_RANK} DESC, updated_at DESC LIMIT ?""",
                      (tenant, limit)).fetchall()
    out = []
    for r in rows:
        techniques = [dict(id=t[0], name=t[1]) for t in db.execute(
            """SELECT DISTINCT t.id,t.name FROM evidence e JOIN evidence_techniques et ON et.tenant_id=e.tenant_id
               AND et.evidence_id=e.id JOIN attack_techniques t ON t.id=et.technique_id
               WHERE e.tenant_id=? AND e.case_id=? ORDER BY t.id LIMIT 4""", (tenant, r["id"]))]
        age = now - r["created_at"] if r["created_at"] is not None else None
        out.append(dict(id=r["id"], title=redact(r["title"]), severity=r["severity"], entity=redact(r["entity"]),
                        status=r["status"], ageSeconds=age, age=_age(age), techniques=techniques))
    return out


def tactic_coverage(db, tenant, now, days):
    """ATT&CK tactics evidenced by source technique mappings on cases created in the period."""
    counts = {t: dict(cases=set(), techniques=set()) for t in TACTIC_ORDER}
    unmapped = set()
    for case_id, tid in db.execute("""SELECT DISTINCT e.case_id, et.technique_id FROM evidence_techniques et
            JOIN evidence e ON e.tenant_id=et.tenant_id AND e.id=et.evidence_id JOIN cases c ON c.tenant_id=e.tenant_id
            AND c.id=e.case_id WHERE et.tenant_id=? AND c.created_at>=?""", (tenant, now - days * DAY)):
        t = tactic(tid)
        if t:
            counts[t]["cases"].add(case_id)
            counts[t]["techniques"].add(tid)
        else:
            unmapped.add(tid)
    return dict(
        items=[dict(key=t, label=TACTIC_LABELS[t], cases=len(c["cases"]), techniques=sorted(c["techniques"]))
               for t, c in counts.items()],
        observed=sum(1 for c in counts.values() if c["cases"]),
        unmapped=sorted(unmapped),
        basis="Tactics from source ATT&CK technique mappings on cases created in the period. "
              "AI-inferred techniques are excluded.")


def _join(items):
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def executive_summary(risk, comparison, threats, exposure, tactics, kpi_list, days):
    """Deterministic plain-language sentences built only from the computed figures."""
    lines = []
    if risk["score"] is None:
        lines.append("There is not enough security data to calculate an enterprise risk score yet.")
    else:
        lead = f"Enterprise cyber risk is {risk['classification'].title()} at {risk['score']:g} out of 100"
        if comparison.get("status") == "comparable":
            d = comparison["delta"]
            lead += (", unchanged from the previous period" if not d else
                     f", {'up' if d > 0 else 'down'} {abs(d):g} points from the previous period")
        drivers = sorted((f for f in risk["factors"] if f["available"] and f["contribution"]),
                         key=lambda f: -f["contribution"])
        if drivers:
            lead += f", driven mainly by {drivers[0]['label'].lower()}"
        lines.append(lead + ".")
    by_key = {k["key"]: k for k in kpi_list}
    crit, high = by_key["active_critical"]["value"], by_key["active_high"]["value"]
    if crit or high:
        sentence = f"{crit} critical and {high} high-severity incidents are open"
        if threats:
            sentence += f"; the most significant is \"{threats[0]['title']}\" on {threats[0]['entity']}"
        lines.append(sentence + ".")
    else:
        lines.append("No critical or high-severity incidents are open.")
    if exposure["count"]:
        lines.append(f"{exposure['count']} distinct entities are involved in open high or critical cases.")
    if tactics["observed"]:
        seen = [t["label"] for t in tactics["items"] if t["cases"]]
        lines.append(f"Activity in the last {days} day{'s' if days != 1 else ''} spans {tactics['observed']} of "
                     f"{len(TACTIC_ORDER)} ATT&CK tactics, furthest along the kill chain at {seen[-1]}.")
    lines.append(f"Confidence is {risk['confidence']}: {round(risk['coverage'] * 100)}% of the scoring model has data"
                 + (f"; {_join([f['label'].lower() for f in risk['factors'] if not f['available']])} "
                    f"{'is' if sum(1 for f in risk['factors'] if not f['available']) == 1 else 'are'} not measured."
                    if risk["partial"] else "."))
    return lines


def freshness(db, tenant, now):
    latest = max((v for v in (
        _scalar(db, "SELECT max(updated_at) FROM cases WHERE tenant_id=?", (tenant,)),
        _scalar(db, "SELECT max(observed_at) FROM alert_receipts WHERE tenant_id=?", (tenant,)),
        _scalar(db, "SELECT max(observed_at) FROM ingested_events WHERE tenant_id=?", (tenant,)),
    ) if v is not None), default=None)
    return dict(latestDataAt=iso(latest), ageSeconds=now - latest if latest is not None else None)


def overview(db, tenant, days, now=None):
    now = int(now or time.time())
    risk = compute_risk(db, tenant, now)
    record_snapshot(db, tenant, risk)
    comparison = compare(db, tenant, risk)
    risk["comparison"] = comparison
    kpi_list = kpis(db, tenant, risk, comparison, now, days)
    pulse_view = pulse(db, tenant, risk, comparison, now)
    threats = top_threats(db, tenant, now)
    tactics = tactic_coverage(db, tenant, now, days)
    return dict(periodDays=days, generatedAt=iso(now), freshness=freshness(db, tenant, now), risk=risk,
                kpis=kpi_list, pulse=pulse_view, threats=threats, tactics=tactics,
                crowdstrike=crowdstrike.coverage(db, tenant, now, days),
                summary=executive_summary(risk, comparison, threats, pulse_view["exposure"], tactics, kpi_list, days))


def validate_policy(body: RiskPolicy):
    if set(body.weights) != set(FACTOR_KEYS):
        raise HTTPException(422, "Weights must name every risk factor exactly once.")
    if any(not 0 <= w <= 100 for w in body.weights.values()):
        raise HTTPException(422, "Each weight must be between 0 and 100.")
    if sum(body.weights.values()) != 100:
        raise HTTPException(422, "Weights must sum to 100.")


def create_router(path, user, check_csrf):
    api = APIRouter()

    @api.get("/api/ciso/overview")
    def get_overview(request: Request, days: int = 7):
        if days not in PERIODS:
            raise HTTPException(422, "Period must be 1, 7, 30 or 90 days.")
        with connect(path) as db:
            principal = user(db, request)
            return overview(db, principal["tenant_id"], days)

    @api.get("/api/ciso/risk/history")
    def get_history(request: Request, days: int = 30):
        if days not in PERIODS:
            raise HTTPException(422, "Period must be 1, 7, 30 or 90 days.")
        with connect(path) as db:
            principal = user(db, request)
            return dict(days=days, calcVersion=CALC_VERSION, items=history(db, principal["tenant_id"], days))

    @api.get("/api/ciso/report.pdf")
    def get_report(request: Request, days: int = 7):
        if days not in PERIODS:
            raise HTTPException(422, "Period must be 1, 7, 30 or 90 days.")
        from .ciso_report import render_ciso_pdf

        with connect(path) as db:
            principal = user(db, request)
            tenant, now = principal["tenant_id"], int(time.time())
            data = overview(db, tenant, days, now)
            trend = history(db, tenant, max(days, 7), now)
            db.execute("INSERT INTO access_log(tenant_id,actor,action,at) VALUES (?,?,?,?)",
                       (tenant, principal["id"], f"ciso_report_downloaded:{days}d", now))
        return Response(render_ciso_pdf(data, trend, tenant), media_type="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="ciso-briefing-{days}d.pdf"'})

    @api.get("/api/ciso/risk-policy")
    def get_policy(request: Request):
        with connect(path) as db:
            principal = user(db, request)
            return dict(policy=load_policy(db, principal["tenant_id"]), calcVersion=CALC_VERSION,
                        canEdit=principal["role"] in POLICY_ROLES,
                        factors=[dict(key=k, label=label, defaultWeight=w) for k, label, w in FACTORS],
                        bands=[dict(max=limit, label=label) for limit, label in BANDS])

    @api.put("/api/ciso/risk-policy")
    def put_policy(body: RiskPolicy, request: Request):
        with connect(path) as db:
            principal = user(db, request)
            check_csrf(request)
            if principal["role"] not in POLICY_ROLES:
                raise HTTPException(403, "Risk policy changes require an administrative or SOC manager role.")
            validate_policy(body)
            tenant, now = principal["tenant_id"], int(time.time())
            with transaction(db):
                current = db.execute("SELECT version FROM risk_policies WHERE tenant_id=?", (tenant,)).fetchone()
                version = (current["version"] if current else 0) + 1
                db.execute("""INSERT INTO risk_policies VALUES (?,?,?,?,?,?) ON CONFLICT(tenant_id) DO UPDATE SET
                    version=excluded.version,weights=excluded.weights,window_days=excluded.window_days,
                    updated_by=excluded.updated_by,updated_at=excluded.updated_at""",
                           (tenant, version, json.dumps({k: body.weights[k] for k in FACTOR_KEYS}), body.windowDays,
                            principal["id"], now))
                db.execute("INSERT INTO access_log(tenant_id,actor,action,at) VALUES (?,?,?,?)",
                           (tenant, principal["id"], f"risk_policy_updated:v{version}", now))
            return dict(policy=load_policy(db, tenant))

    return api
