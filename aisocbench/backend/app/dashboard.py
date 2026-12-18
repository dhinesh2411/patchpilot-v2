"""Executive dashboard, risks list, KPI definitions and dashboard settings.

Every figure is derived from tenant-scoped records. Metrics without a data source are reported as
"not_measured" with the source that would be needed; nothing is estimated.
"""
import json
import re
import time
from datetime import date, datetime, timedelta, timezone
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from . import ciso
from .attack_graph import step_tactic
from .cases import iso
from .db import connect, transaction
from .inventory import inventory
from .research_agent import redact

DAY = 86400
MAX_RANGE_DAYS = 90
REFRESH_SECONDS = 300
WRITE_ROLES = {"tenant_admin", "super_admin", "soc_manager"}
INDICATOR_OF = {"critical": "high", "high": "high", "medium": "mid", "low": "low"}
SEVERITIES_OF = {"high": ("critical", "high"), "mid": ("medium",), "low": ("low",)}
UNASSIGNED = "Unassigned"
DEFAULT_DEPARTMENTS = [
    {"prefix": "FIN", "department": "Finance"},
    {"prefix": "HR", "department": "Human Resources"},
    {"prefix": "ENG", "department": "Engineering"},
    {"prefix": "WEB", "department": "Web Services"},
    {"prefix": "DC", "department": "IT Infrastructure"},
    {"prefix": "FS", "department": "IT Infrastructure"},
    {"prefix": "SRV", "department": "IT Infrastructure"},
]
RATING_MAX = 900
RATING_METHOD = ("Security rating = round((100 - enterprise risk score) x 9), using the deterministic CISO risk "
                 "engine (risk-v1). 900 means no measured risk; it is not an external or peer rating.")
METRICS = {
    "intrusions": ("No. of Intrusions", "count"),
    "security_intrusions": ("Security Intrusions", "count"),
    "vulnerabilities": ("Vulnerabilities", "count"),
    "mttd": ("Mean time to detect", "seconds"),
    "mttr": ("Mean time to resolve", "seconds"),
    "access_management": ("Access Management", "count"),
    "inventory_hardware": ("Inventory of hardware", "count"),
    "inventory_software": ("Inventory of software", "count"),
}
DEFAULT_KPIS = [
    ("intrusions", True, 5, 15, 30),
    ("security_intrusions", True, 1, 3, 5),
    ("vulnerabilities", True, 10, 50, 100),
    ("mttd", True, 300, 900, 3600),
    ("mttr", True, 3600, 14400, 86400),
    ("access_management", False, 5, 20, 50),
    ("inventory_hardware", False, 100, 500, 1000),
    ("inventory_software", False, 100, 500, 1000),
]
METRIC_WINDOW_DAYS = 30
PREFIX = re.compile(r"[A-Za-z0-9._-]{1,32}")


def _band(score):
    if score is None:
        return None
    return "excellent" if score >= 800 else "good" if score >= 650 else "fair" if score >= 500 else "poor"


def rating(risk_score):
    return None if risk_score is None else int(round((100 - risk_score) * 9))


def parse_range(start, end, today=None):
    today = today or datetime.now(timezone.utc).date()
    try:
        to = date.fromisoformat(end) if end else today
        frm = date.fromisoformat(start) if start else to - timedelta(days=6)
    except ValueError:
        raise HTTPException(422, "Dates must use the YYYY-MM-DD format.")
    if frm > to:
        raise HTTPException(422, "The start date must be on or before the end date.")
    if (to - frm).days + 1 > MAX_RANGE_DAYS:
        raise HTTPException(422, f"The date range can be at most {MAX_RANGE_DAYS} days.")
    lo = int(datetime.combine(frm, datetime.min.time(), timezone.utc).timestamp())
    hi = int(datetime.combine(to + timedelta(days=1), datetime.min.time(), timezone.utc).timestamp())
    return frm, to, lo, hi


# ---------- settings storage ----------

def _setting(db, tenant, key):
    row = db.execute("SELECT * FROM dashboard_settings WHERE tenant_id=? AND key=?", (tenant, key)).fetchone()
    return row


def _save_setting(db, tenant, key, value, actor, now):
    row = _setting(db, tenant, key)
    version = (row["version"] + 1) if row else 1
    db.execute("""INSERT INTO dashboard_settings VALUES (?,?,?,?,?,?) ON CONFLICT(tenant_id,key) DO UPDATE SET
                  value=excluded.value, version=excluded.version, updated_by=excluded.updated_by,
                  updated_at=excluded.updated_at""", (tenant, key, json.dumps(value), version, actor, now))
    return version


def department_rules(db, tenant):
    row = _setting(db, tenant, "departments")
    if not row:
        return dict(rules=[dict(r) for r in DEFAULT_DEPARTMENTS], version=0, default=True, updatedAt=None)
    return dict(rules=json.loads(row["value"]), version=row["version"], default=False, updatedAt=iso(row["updated_at"]))


def department_of(entity, rules):
    value = str(entity or "").lower()
    for rule in sorted(rules, key=lambda r: -len(r["prefix"])):
        if value.startswith(rule["prefix"].lower()):
            return rule["department"]
    return UNASSIGNED


# ---------- dashboard ----------

def _counted(items):
    return [dict(key=k, count=n) for k, n in sorted(items.items(), key=lambda kv: (-kv[1], kv[0]))]


def dashboard(db, tenant, frm, to, lo, hi, now=None):
    now = int(now or time.time())
    risk = ciso.compute_risk(db, tenant, now)
    ciso.record_snapshot(db, tenant, risk)
    score = rating(risk["score"])
    daily = {}
    for row in db.execute("SELECT computed_at,score FROM risk_snapshots WHERE tenant_id=? AND computed_at>=? "
                          "AND computed_at<? ORDER BY computed_at", (tenant, lo, hi)):
        if row["score"] is not None:
            day = datetime.fromtimestamp(row["computed_at"], timezone.utc).date().isoformat()
            daily[day] = rating(row["score"])

    open_counts = dict(db.execute("SELECT severity,count(*) FROM cases WHERE tenant_id=? AND status!='closed' "
                                  "GROUP BY severity", (tenant,)))

    def created(start, end):
        return dict(db.execute("SELECT severity,count(*) FROM cases WHERE tenant_id=? AND created_at>=? "
                               "AND created_at<? GROUP BY severity", (tenant, start, end)))

    recent, prior = created(now - DAY, now + 1), created(now - 2 * DAY, now - DAY)
    indicators = {}
    for key, severities in SEVERITIES_OF.items():
        new = sum(recent.get(s, 0) for s in severities)
        previous = sum(prior.get(s, 0) for s in severities)
        indicators[key] = dict(count=sum(open_counts.get(s, 0) for s in severities), new24h=new, previous=previous,
                               changePct=round((new - previous) * 100 / previous, 1) if previous else None)
    indicators["total"] = sum(indicators[k]["count"] for k in SEVERITIES_OF)
    indicators["comparison"] = ("Counts are open cases. Change compares new cases created in the last 24 hours "
                                "with the previous 24 hours.")

    rules = department_rules(db, tenant)["rules"]
    sources, departments = {}, {}
    for row in db.execute("SELECT source,entity,severity FROM cases WHERE tenant_id=? AND created_at>=? AND created_at<?",
                          (tenant, lo, hi)):
        src = redact(row["source"])
        sources[src] = sources.get(src, 0) + 1
        dep = departments.setdefault(department_of(row["entity"], rules), dict(count=0, high=0, mid=0, low=0))
        dep["count"] += 1
        dep[INDICATOR_OF[row["severity"]]] += 1
    return dict(
        range=dict(**{"from": frm.isoformat()}, to=to.isoformat()), generatedAt=iso(now),
        refreshSeconds=REFRESH_SECONDS,
        rating=dict(score=score, max=RATING_MAX, band=_band(score), method=RATING_METHOD,
                    riskScore=risk["score"], coverage=risk["coverage"],
                    history=[dict(day=d, score=s) for d, s in daily.items()]),
        indicators=indicators, sources=_counted(sources),
        departments=[dict(key=k, **v) for k, v in sorted(departments.items(), key=lambda kv: (-kv[1]["count"], kv[0]))],
    )


# ---------- risks ----------

def _risk_types(db, tenant, ids):
    """Furthest ATT&CK kill-chain tactic evidenced in each case, else its detection rule, else Uncategorised.

    A case whose evidence shows Valid Accounts (Initial Access) and LSASS dumping (Credential Access) is a
    credential-access risk, so the most advanced stage reached describes the risk better than the first one seen.
    """
    if not ids:
        return {}
    marks = ",".join("?" for _ in ids)
    techniques = {}
    for case_id, tid in db.execute(f"""SELECT e.case_id, et.technique_id FROM evidence e JOIN evidence_techniques et
            ON et.tenant_id=e.tenant_id AND et.evidence_id=e.id WHERE e.tenant_id=? AND e.case_id IN ({marks})""",
            (tenant, *ids)):
        techniques.setdefault(case_id, []).append(tid)
    first = {}
    for case_id, tids in techniques.items():
        furthest = step_tactic(tids)
        if furthest:
            first[case_id] = ciso.TACTIC_LABELS.get(furthest, furthest)
    for case_id, rule in db.execute(f"""SELECT case_id, rule FROM alert_receipts WHERE tenant_id=? AND case_id IN ({marks})
            ORDER BY observed_at""", (tenant, *ids)):
        if case_id not in first and rule:
            first[case_id] = redact(str(rule))[:120]
    # ingested_events no longer carries case_id/matched_rules (removed in migration 020)
    return {i: first.get(i, "Uncategorised") for i in ids}


def risks(db, tenant, q, source, department, indicator, frm, to, limit, offset):
    clauses, args = ["tenant_id=?"], [tenant]
    if q:
        clauses.append("(instr(lower(title),lower(?))>0 OR instr(lower(entity),lower(?))>0 OR id=?"
                       " OR id IN (SELECT e.case_id FROM evidence e JOIN evidence_techniques et ON et.tenant_id=e.tenant_id"
                       " AND et.evidence_id=e.id WHERE e.tenant_id=cases.tenant_id AND upper(et.technique_id)=upper(?)))")
        args += [q, q, q, q]
    if frm is not None:
        clauses.append("created_at>=? AND created_at<?")
        args += [frm, to]
    rules = department_rules(db, tenant)["rules"]
    rows = db.execute("SELECT * FROM cases WHERE " + " AND ".join(clauses) + " ORDER BY created_at DESC, id LIMIT 5000",
                      args).fetchall()
    base = [dict(row=r, source=redact(r["source"]), department=department_of(r["entity"], rules),
                 indicator=INDICATOR_OF[r["severity"]]) for r in rows]
    wanted = dict(source=source or None, department=department or None, indicator=indicator or None)

    def keep(item, skip=None):
        return all(v is None or k == skip or item[k] == v for k, v in wanted.items())

    def facet(key):
        counts = {}
        for item in base:
            if keep(item, skip=key):
                counts[item[key]] = counts.get(item[key], 0) + 1
        return _counted(counts)

    chosen = [i for i in base if keep(i)]
    page = chosen[offset:offset + limit]
    types = _risk_types(db, tenant, [i["row"]["id"] for i in page])
    items = [dict(id=i["row"]["id"], title=redact(i["row"]["title"]), indicator=i["indicator"],
                  severity=i["row"]["severity"], riskType=types[i["row"]["id"]], department=i["department"],
                  source=i["source"], entity=redact(i["row"]["entity"]), status=i["row"]["status"],
                  createdAt=iso(i["row"]["created_at"])) for i in page]
    return dict(items=items, total=len(chosen),
                facets=dict(sources=facet("source"), departments=facet("department"), indicators=facet("indicator")))


# ---------- KPIs ----------

def metrics(db, tenant, now=None):
    now = int(now or time.time())
    start = now - METRIC_WINDOW_DAYS * DAY
    window = f"last {METRIC_WINDOW_DAYS} days"

    def scalar(query, args):
        return db.execute(query, args).fetchone()[0]

    intrusions = scalar("SELECT count(*) FROM cases WHERE tenant_id=? AND created_at>=? AND severity IN ('high','critical')",
                        (tenant, start))
    escalated = scalar("""SELECT count(*) FROM cases WHERE tenant_id=? AND created_at>=? AND severity IN ('high','critical')
                          AND status='escalated'""", (tenant, start))
    telemetry = scalar("SELECT count(*) FROM cases WHERE tenant_id=?", (tenant,))
    mttd = scalar("""SELECT avg(c.created_at-a.observed_at) FROM alert_receipts a JOIN cases c ON c.tenant_id=a.tenant_id
                     AND c.id=a.case_id WHERE a.tenant_id=? AND c.created_at>=? AND c.created_at>=a.observed_at""",
                  (tenant, start))

    def m(key, value=None, status="measured", method=""):
        label, unit = METRICS[key]
        return dict(key=key, label=label, unit=unit, value=value, status=status, method=method)

    counted = "measured" if telemetry else "insufficient_data"
    return [
        m("intrusions", intrusions if telemetry else None, counted,
          f"High or critical severity cases created in the {window}. These are detected intrusion attempts, "
          "not confirmed compromises."),
        m("security_intrusions", escalated if telemetry else None, counted,
          f"High or critical severity cases created in the {window} that automated investigation could not rule out "
          "and escalated to an analyst. Not analyst-confirmed."),
        m("vulnerabilities", status="not_measured",
          method="Needs a vulnerability scanner source (for example Falcon Spotlight, Tenable or Qualys)."),
        m("mttd", round(mttd) if mttd is not None else None, "measured" if mttd is not None else "insufficient_data",
          f"Average seconds from source alert observation to case creation, cases created in the {window}."),
        m("mttr", status="not_measured",
          method="Needs response or remediation timestamps from an ITSM or SOAR source. Case closure is not remediation."),
        m("access_management", status="not_measured",
          method="Needs an identity source (for example Entra ID, Okta or Falcon Identity) for privileged-access findings."),
        m("inventory_hardware", status="not_measured",
          method="Needs a hardware asset inventory source (for example Falcon host inventory or a CMDB)."),
        m("inventory_software", status="not_measured",
          method="Needs a software inventory source (for example Falcon Discover or a CMDB)."),
    ]


def _kpi_rows(db, tenant):
    return [dict(id=r["id"], metric=r["metric"], label=r["label"], position=r["position"], enabled=bool(r["enabled"]),
                 low=r["low"], mid=r["mid"], high=r["high"])
            for r in db.execute("SELECT * FROM kpi_definitions WHERE tenant_id=? ORDER BY position, id", (tenant,))]


def kpi_definitions(db, tenant, now=None, seed=True):
    now = int(now or time.time())
    row = _setting(db, tenant, "kpis")
    if not row and seed:
        with transaction(db):
            if not _setting(db, tenant, "kpis"):
                for pos, (metric, enabled, low, mid, high) in enumerate(DEFAULT_KPIS):
                    db.execute("INSERT INTO kpi_definitions VALUES (?,?,?,?,?,?,?,?,?,?)",
                               (tenant, "kpi-" + uuid4().hex[:10], metric, METRICS[metric][0], pos, int(enabled),
                                low, mid, high, now))
                _save_setting(db, tenant, "kpis", {"seeded": True}, "system", now)
        row = _setting(db, tenant, "kpis")
    return dict(items=_kpi_rows(db, tenant), version=row["version"] if row else 0)


class KpiDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str | None = Field(default=None, max_length=40)
    metric: str = Field(max_length=40)
    label: str | None = Field(default=None, max_length=80)
    position: int | None = Field(default=None, ge=0, le=1000)
    enabled: bool = True
    low: float
    mid: float
    high: float


class KpiList(BaseModel):
    model_config = ConfigDict(extra="forbid")
    items: list[KpiDefinition] = Field(max_length=50)


class DepartmentRule(BaseModel):
    model_config = ConfigDict(extra="forbid")
    prefix: str = Field(min_length=1, max_length=32)
    department: str = Field(min_length=1, max_length=64)


class DepartmentRules(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rules: list[DepartmentRule] = Field(max_length=100)


def _validate_kpi(item: KpiDefinition):
    if item.metric not in METRICS:
        raise HTTPException(422, f"Unknown metric '{item.metric}'.")
    if not item.low < item.mid < item.high:
        raise HTTPException(422, "Thresholds must satisfy low < mid < high.")
    label = (item.label or "").strip() or METRICS[item.metric][0]
    return label


# ---------- settings summary ----------

def settings_summary(db, principal, now=None):
    now = int(now or time.time())
    tenant = principal["tenant_id"]
    policy = ciso.load_policy(db, tenant)
    inv = inventory(db, tenant, now)
    intake = {"MCP alert intake", "HTTP alert ingest", "Independent verification", "VirusTotal"}
    items = [dict(name=c["name"], state=c["state"]) for c in inv["connectors"] if c["name"] in intake]
    channels = sorted(r[0] for r in db.execute("SELECT channel FROM channel_inventory WHERE tenant_id=?", (tenant,)))
    defs = kpi_definitions(db, tenant, now, seed=False)
    return dict(
        riskLogic=dict(policyVersion=policy["version"], updatedAt=policy["updatedAt"], default=policy["default"]),
        sources=dict(configured=any(i["state"] == "configured" for i in items if i["name"] != "VirusTotal"), items=items),
        notifications=dict(channels=channels),
        kpis=dict(count=len(defs["items"]) if defs["version"] else len(DEFAULT_KPIS)),
        account=dict(role=principal["role"], email=principal["email"]),
    )


# ---------- router ----------

def create_router(path, user, check_csrf):
    api = APIRouter()

    def writer(db, request):
        principal = user(db, request)
        if principal["role"] not in WRITE_ROLES:
            raise HTTPException(403, "Changing dashboard settings requires an administrative role.")
        check_csrf(request)
        return principal

    def audit(db, principal, action, now):
        db.execute("INSERT INTO access_log(tenant_id,actor,action,at) VALUES (?,?,?,?)",
                   (principal["tenant_id"], principal["id"], action, now))

    @api.get("/api/dashboard")
    def get_dashboard(request: Request, start: str | None = Query(None, alias="from", max_length=10),
                      end: str | None = Query(None, alias="to", max_length=10)):
        frm, to, lo, hi = parse_range(start, end)
        with connect(path) as db:
            principal = user(db, request)
            return dashboard(db, principal["tenant_id"], frm, to, lo, hi)

    @api.get("/api/risks")
    def get_risks(request: Request, q: str = Query("", max_length=200), source: str = Query("", max_length=120),
                  department: str = Query("", max_length=64), indicator: str = Query("", max_length=4),
                  start: str | None = Query(None, alias="from", max_length=10),
                  end: str | None = Query(None, alias="to", max_length=10),
                  limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0)):
        if indicator and indicator not in SEVERITIES_OF:
            raise HTTPException(422, "Indicator must be high, mid or low.")
        lo = hi = None
        if start or end:
            _, _, lo, hi = parse_range(start, end)
        with connect(path) as db:
            principal = user(db, request)
            return risks(db, principal["tenant_id"], q, source, department, indicator, lo, hi, limit, offset)

    @api.get("/api/kpis/metrics")
    def get_metrics(request: Request):
        with connect(path) as db:
            principal = user(db, request)
            return metrics(db, principal["tenant_id"])

    @api.get("/api/kpis/definitions")
    def get_definitions(request: Request):
        with connect(path) as db:
            principal = user(db, request)
            return kpi_definitions(db, principal["tenant_id"])

    @api.post("/api/kpis/definitions", status_code=201)
    def create_definition(body: KpiDefinition, request: Request):
        label = _validate_kpi(body)
        now = int(time.time())
        with connect(path) as db:
            principal = writer(db, request)
            tenant = principal["tenant_id"]
            kpi_definitions(db, tenant, now)
            with transaction(db):
                if db.execute("SELECT count(*) FROM kpi_definitions WHERE tenant_id=?", (tenant,)).fetchone()[0] >= 50:
                    raise HTTPException(422, "At most 50 KPI definitions are allowed.")
                position = body.position if body.position is not None else (db.execute(
                    "SELECT coalesce(max(position)+1,0) FROM kpi_definitions WHERE tenant_id=?", (tenant,)).fetchone()[0])
                kid = "kpi-" + uuid4().hex[:10]
                db.execute("INSERT INTO kpi_definitions VALUES (?,?,?,?,?,?,?,?,?,?)",
                           (tenant, kid, body.metric, label, position, int(body.enabled), body.low, body.mid, body.high, now))
                version = _save_setting(db, tenant, "kpis", {"seeded": True}, principal["id"], now)
                audit(db, principal, f"kpi_created:{kid}", now)
            return dict(item=next(i for i in _kpi_rows(db, tenant) if i["id"] == kid), version=version)

    @api.put("/api/kpis/definitions")
    def replace_definitions(body: KpiList, request: Request):
        labels = [_validate_kpi(i) for i in body.items]
        now = int(time.time())
        with connect(path) as db:
            principal = writer(db, request)
            tenant = principal["tenant_id"]
            kpi_definitions(db, tenant, now)
            with transaction(db):
                existing = {r[0] for r in db.execute("SELECT id FROM kpi_definitions WHERE tenant_id=?", (tenant,))}
                db.execute("DELETE FROM kpi_definitions WHERE tenant_id=?", (tenant,))
                seen = set()
                for pos, (item, label) in enumerate(zip(body.items, labels)):
                    kid = item.id if item.id in existing and item.id not in seen else "kpi-" + uuid4().hex[:10]
                    seen.add(kid)
                    db.execute("INSERT INTO kpi_definitions VALUES (?,?,?,?,?,?,?,?,?,?)",
                               (tenant, kid, item.metric, label, pos, int(item.enabled), item.low, item.mid, item.high, now))
                version = _save_setting(db, tenant, "kpis", {"seeded": True}, principal["id"], now)
                audit(db, principal, f"kpi_definitions_replaced:v{version}", now)
            return dict(items=_kpi_rows(db, tenant), version=version)

    @api.delete("/api/kpis/definitions/{kid}", status_code=204)
    def delete_definition(kid: str, request: Request):
        now = int(time.time())
        with connect(path) as db:
            principal = writer(db, request)
            tenant = principal["tenant_id"]
            with transaction(db):
                if not db.execute("DELETE FROM kpi_definitions WHERE tenant_id=? AND id=?", (tenant, kid)).rowcount:
                    raise HTTPException(404, "KPI definition not found.")
                _save_setting(db, tenant, "kpis", {"seeded": True}, principal["id"], now)
                audit(db, principal, f"kpi_deleted:{kid}", now)

    @api.get("/api/settings/departments")
    def get_departments(request: Request):
        with connect(path) as db:
            principal = user(db, request)
            return department_rules(db, principal["tenant_id"])

    @api.put("/api/settings/departments")
    def put_departments(body: DepartmentRules, request: Request):
        rules, seen = [], set()
        for r in body.rules:
            prefix, dep = r.prefix.strip(), r.department.strip()
            if not PREFIX.fullmatch(prefix) or not dep:
                raise HTTPException(422, "Prefixes use letters, digits, dot, dash or underscore; departments are required.")
            if prefix.lower() in seen:
                raise HTTPException(422, f"Prefix '{prefix}' is listed twice.")
            seen.add(prefix.lower())
            rules.append(dict(prefix=prefix, department=dep))
        now = int(time.time())
        with connect(path) as db:
            principal = writer(db, request)
            with transaction(db):
                version = _save_setting(db, principal["tenant_id"], "departments", rules, principal["id"], now)
                audit(db, principal, f"department_rules_updated:v{version}", now)
            return department_rules(db, principal["tenant_id"])

    @api.get("/api/settings/summary")
    def get_settings_summary(request: Request):
        with connect(path) as db:
            principal = user(db, request)
            return settings_summary(db, principal)

    return api
