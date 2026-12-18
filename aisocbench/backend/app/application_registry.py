"""Application Asset Registry API — read and update authorized application scope."""
import fnmatch
import ipaddress
import json
import os
import re
import time

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from . import crowdstrike
from .cases import iso
from .db import connect, transaction

CONSOLE_READ_ROLES = frozenset({
    "super_admin",
    "tenant_admin",
    "soc_manager",
    "soc_analyst",
    "threat_hunter",
    "intelligence_analyst",
    "security_engineer",
    "viewer",
})

SUPPORTED_ENDPOINTS: dict[str, dict] = {
    "beh": {
        "name": "BEH from CrowdStrike",
        "cloud_provider": "multi",
        "criticality": "critical",
        "environment": "production",
        "authorized_log_connectors": ["crowdstrike"],
    },
    "chaos-game": {
        "name": "Chaos Game",
        "cloud_provider": "multi",
        "criticality": "high",
        "environment": "production",
        "authorized_log_connectors": ["chaos-game"],
    },
    "upg": {
        "name": "UPG",
        "cloud_provider": "multi",
        "criticality": "high",
        "environment": "production",
        "authorized_log_connectors": ["upg"],
    },
    "chaos-game-gitlab": {
        "name": "GitLab Server for Chaos Game",
        "cloud_provider": "on-prem",
        "criticality": "high",
        "environment": "production",
        "authorized_log_connectors": ["gitlab"],
    },
}

_ENDPOINT_ORDER = {app_id: idx for idx, app_id in enumerate(SUPPORTED_ENDPOINTS)}
_SHARED_CONNECTORS = frozenset({"crowdstrike", "falcon", "siem", "http-ingest", "ingest"})
_ENDPOINT_ENV_PREFIX = {
    "beh": "BEH",
    "chaos-game": "CHAOS_GAME",
    "upg": "UPG",
    "chaos-game-gitlab": "CHAOS_GAME_GITLAB",
}
_ENDPOINT_TOKEN_RULES = (
    ("chaos-game-gitlab", re.compile(r"(?:chaos[-_ .]?game[-_ .]?gitlab|chaos[-_ .]?gitlab|gitlab[-_ .]?chaos)", re.I)),
    ("chaos-game", re.compile(r"(?:chaos[-_ .]?game|clash[-_ .]?game)", re.I)),
    ("beh", re.compile(r"(?:^|[^a-z0-9])beh(?:[^a-z0-9]|$)", re.I)),
    ("upg", re.compile(r"(?:^|[^a-z0-9])upg(?:[^a-z0-9]|$)", re.I)),
)


def canonical_application_id(raw: str | None) -> str | None:
    if not isinstance(raw, str):
        return None
    k = re.sub(r"[_\s]+", "-", raw.strip().lower())
    if k in SUPPORTED_ENDPOINTS:
        return k
    if k == "beh-from-crowdstrike":
        return "beh"
    if k in {"clashgame", "clash-game"}:
        return "chaos-game"
    if k in {"gitlab", "chaos-gitlab", "gitlab-server-for-chaos-game"}:
        return "chaos-game-gitlab"
    return None


def _env_list(name: str) -> list[str]:
    return [part.strip() for part in (os.environ.get(name) or "").split(",") if part.strip()]


def _json_str_list(raw: str | None) -> list[str]:
    try:
        items = json.loads(raw or "[]")
    except Exception:
        return []
    return [x.strip() for x in items if isinstance(x, str) and x.strip()]


def wildcard_match(value: str | None, pattern: str | None, *, substring_fallback: bool = False) -> bool:
    if not isinstance(value, str) or not isinstance(pattern, str):
        return False
    v = value.strip().lower()
    p = pattern.strip().lower()
    if not v or not p:
        return False
    if "*" in p or "?" in p:
        return fnmatch.fnmatchcase(v, p)
    return (p in v) if substring_fallback else (v == p)


def ipv4_in_cidr(ip: str | None, cidr: str | None) -> bool:
    if not isinstance(ip, str) or not isinstance(cidr, str) or "/" not in cidr:
        return False
    try:
        addr = ipaddress.IPv4Address(ip.strip())
        net = ipaddress.IPv4Network(cidr.strip(), strict=False)
        return addr in net
    except ValueError:
        return False


def _ip_matches(ip: str, pattern: str) -> bool:
    p = pattern.strip()
    if not p:
        return False
    if "/" in p:
        return ipv4_in_cidr(ip, p)
    return wildcard_match(ip, p, substring_fallback=False)


def _detail_field(text: str | None, label: str) -> str:
    if not isinstance(text, str):
        return ""
    m = re.search(rf"^{re.escape(label)}:\s*(.+)$", text, re.I | re.M)
    return m.group(1).strip() if m else ""


def _build_endpoint_mapping(r) -> dict:
    app_id = r["application_id"]
    pfx = _ENDPOINT_ENV_PREFIX[app_id]
    m = {
        "id": app_id,
        "match_all": (os.environ.get(f"{pfx}_MATCH_ALL") or "false").strip().lower() == "true",
        "agent_ids": [*_json_str_list(r["authorized_agent_ids"]), *_env_list(f"{pfx}_AGENT_IDS")],
        "host_groups": [*_json_str_list(r["authorized_host_groups"]), *_env_list(f"{pfx}_HOST_GROUPS")],
        "tags": [*_env_list(f"{pfx}_TAGS")],
        "ips": [*_env_list(f"{pfx}_IPS")],
        "hosts": [*_env_list(f"{pfx}_HOSTS"), *_env_list(f"{pfx}_HOST_IDENTIFIERS")],
        "cloud_accounts": [
            *_json_str_list(r["aws_account_ids"]),
            *_json_str_list(r["azure_subscription_ids"]),
            *_env_list(f"{pfx}_CLOUD_ACCOUNTS"),
        ],
        "cloud_resources": [*_json_str_list(r["cloud_resource_ids"]), *_env_list(f"{pfx}_CLOUD_RESOURCES")],
        "rules": [*_env_list(f"{pfx}_RULES")],
        "source_products": [*_env_list(f"{pfx}_SOURCE_PRODUCTS")],
        "connectors": [v.lower() for v in _json_str_list(r["authorized_log_connectors"])],
    }
    for entry in _json_str_list(r["host_identifiers"]):
        if ":" in entry:
            prefix, rest = entry.split(":", 1)
            prefix, rest = prefix.strip().lower(), rest.strip()
            if rest and prefix == "ip":
                m["ips"].append(rest)
                continue
            if rest and prefix == "tag":
                m["tags"].append(rest)
                continue
            if rest and prefix in {"group", "hostgroup"}:
                m["host_groups"].append(rest)
                continue
            if rest and prefix in {"agent", "aid"}:
                m["agent_ids"].append(rest)
                continue
            if rest and prefix == "rule":
                m["rules"].append(rest)
                continue
            if rest and prefix in {"product", "source_product"}:
                m["source_products"].append(rest)
                continue
            if rest and prefix == "cloud":
                m["cloud_resources"].append(rest)
                continue
            if rest and prefix == "host":
                m["hosts"].append(rest)
                continue
        if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}$", entry):
            m["ips"].append(entry)
        else:
            m["hosts"].append(entry)
    return m


def resolve_application_id(
    db,
    tenant: str,
    *,
    application_id: str | None = None,
    source: str | None = None,
    entity: str | None = None,
    hostname: str | None = None,
    ips: list[str] | None = None,
    agent_id: str | None = None,
    host_groups: list[str] | None = None,
    tags: list[str] | None = None,
    source_products: list[str] | None = None,
    rule: str | None = None,
    cloud_account_id: str | None = None,
    cloud_resource_id: str | None = None,
    message: str | None = None,
) -> str | None:
    explicit = canonical_application_id(application_id)
    if explicit:
        return explicit

    rows = [
        r
        for r in db.execute(
            """SELECT application_id, authorized_agent_ids, authorized_host_groups,
                      host_identifiers, aws_account_ids, azure_subscription_ids,
                      cloud_resource_ids, authorized_log_connectors
               FROM application_assets WHERE tenant_id=?""",
            (tenant,),
        ).fetchall()
        if r["application_id"] in SUPPORTED_ENDPOINTS
    ]
    if not rows:
        return None

    mappings = [_build_endpoint_mapping(r) for r in rows]
    agent_vals = [agent_id.strip()] if isinstance(agent_id, str) and agent_id.strip() else []
    group_vals = [str(g).strip() for g in (host_groups or []) if str(g).strip()]
    tag_vals = [str(t).strip() for t in (tags or []) if str(t).strip()]
    detail_host = _detail_field(message, "Host")
    detail_ip = _detail_field(message, "IP")
    host_vals = list(dict.fromkeys(v.strip() for v in (hostname, entity, detail_host) if isinstance(v, str) and v.strip()))
    ip_raw = [*(ips or []), detail_ip]
    if isinstance(entity, str) and entity.strip():
        try:
            ipaddress.IPv4Address(entity.strip())
            ip_raw.append(entity.strip())
        except ValueError:
            pass
    ip_vals = list(dict.fromkeys(v.strip() for v in ip_raw if isinstance(v, str) and v.strip()))
    cloud_acct_vals = [cloud_account_id.strip()] if isinstance(cloud_account_id, str) and cloud_account_id.strip() else []
    cloud_res_vals = [cloud_resource_id.strip()] if isinstance(cloud_resource_id, str) and cloud_resource_id.strip() else []
    rule_vals = [rule.strip()] if isinstance(rule, str) and rule.strip() else []
    prod_raw = [
        *(source_products or []),
        *_detail_field(message, "Reported by").split(","),
        _detail_field(message, "Falcon product"),
    ]
    product_vals = list(dict.fromkeys(v.strip() for v in prod_raw if isinstance(v, str) and v.strip()))
    src_lower = (source or "").strip().lower()

    def _any(vals: list[str], pats: list[str], fn) -> bool:
        return bool(vals and pats and any(fn(v, p) for v in vals for p in pats))

    def _checks_for(m: dict):
        return (
            (m["agent_ids"], lambda: _any(agent_vals, m["agent_ids"], lambda v, p: wildcard_match(v, p))),
            (m["host_groups"], lambda: _any(group_vals, m["host_groups"], lambda v, p: wildcard_match(v, p))),
            (m["tags"], lambda: _any(tag_vals, m["tags"], lambda v, p: wildcard_match(v, p))),
            (m["ips"], lambda: _any(ip_vals, m["ips"], _ip_matches)),
            (m["hosts"], lambda: _any(host_vals, m["hosts"], lambda v, p: wildcard_match(v, p, substring_fallback=True))),
            (m["cloud_accounts"], lambda: _any(cloud_acct_vals, m["cloud_accounts"], lambda v, p: wildcard_match(v, p))),
            (m["cloud_resources"], lambda: _any(cloud_res_vals, m["cloud_resources"], lambda v, p: wildcard_match(v, p, substring_fallback=True))),
            (m["rules"], lambda: _any(rule_vals, m["rules"], lambda v, p: wildcard_match(v, p, substring_fallback=True))),
            (m["source_products"], lambda: _any(product_vals, m["source_products"], lambda v, p: wildcard_match(v, p, substring_fallback=True))),
        )

    # 1. Composite AND endpoints first
    for m in mappings:
        if not m["match_all"]:
            continue
        active = [(pats, fn) for pats, fn in _checks_for(m) if pats]
        if active and all(fn() for _, fn in active):
            return m["id"]

    # 2. Per-endpoint OR field tiers in specificity order
    or_mappings = [m for m in mappings if not m["match_all"]]
    for tier in range(9):
        for m in or_mappings:
            pats, fn = _checks_for(m)[tier]
            if pats and fn():
                return m["id"]

    # 3. Dedicated non-shared connector source
    if src_lower and src_lower not in _SHARED_CONNECTORS:
        by_src = canonical_application_id(src_lower)
        if by_src:
            return by_src
        for m in mappings:
            if src_lower in m["connectors"]:
                return m["id"]

    # 4. Optional endpoint keyword fallback
    if (os.environ.get("ENDPOINT_KEYWORD_FALLBACK") or "true").strip().lower() == "true":
        for cand in host_vals:
            for app_id, pattern in _ENDPOINT_TOKEN_RULES:
                if pattern.search(cand):
                    return app_id

    return None


class ApplicationUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=128)
    cloud_provider: str = Field(pattern="^(aws|azure|gcp|on-prem|multi)$")
    criticality: str = Field(pattern="^(critical|high|medium|low)$")
    environment: str = Field(pattern="^(production|staging|development|test)$")
    business_owner: str | None = Field(None, max_length=256)
    authorized_agent_ids: list[str] = Field(default_factory=list, max_length=200)
    authorized_host_groups: list[str] = Field(default_factory=list, max_length=200)
    host_identifiers: list[str] = Field(default_factory=list, max_length=500)
    aws_account_ids: list[str] = Field(default_factory=list, max_length=50)
    azure_subscription_ids: list[str] = Field(default_factory=list, max_length=50)
    cloud_resource_ids: list[str] = Field(default_factory=list, max_length=200)
    authorized_log_connectors: list[str] = Field(default_factory=list, max_length=50)
    auto_deploy_rules: bool = False
    max_alerts_per_hour: int = Field(20, ge=1, le=1000)


def ensure_supported_endpoints(db, tenant: str) -> None:
    """Prune any unapproved/stale endpoints and upsert the 4 supported defaults for tenant."""
    now = int(time.time())
    placeholders = ",".join("?" for _ in SUPPORTED_ENDPOINTS)
    db.execute(
        f"DELETE FROM application_assets WHERE tenant_id=? AND application_id NOT IN ({placeholders})",
        (tenant, *SUPPORTED_ENDPOINTS.keys()),
    )
    for app_id, spec in SUPPORTED_ENDPOINTS.items():
        db.execute(
            """INSERT INTO application_assets
               (tenant_id, application_id, name, cloud_provider, criticality, environment,
                authorized_agent_ids, authorized_host_groups, host_identifiers,
                aws_account_ids, azure_subscription_ids, cloud_resource_ids,
                authorized_log_connectors, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, '[]', '[]', '[]', '[]', '[]', '[]', ?, ?, ?)
               ON CONFLICT(tenant_id, application_id) DO UPDATE SET
                 name = CASE WHEN application_assets.name = 'BEH' AND excluded.application_id = 'beh'
                             THEN excluded.name ELSE application_assets.name END,
                 cloud_provider = COALESCE(application_assets.cloud_provider, excluded.cloud_provider),
                 authorized_log_connectors = CASE WHEN application_assets.authorized_log_connectors = '[]'
                                                  THEN excluded.authorized_log_connectors
                                                  ELSE application_assets.authorized_log_connectors END""",
            (
                tenant,
                app_id,
                spec["name"],
                spec["cloud_provider"],
                spec["criticality"],
                spec["environment"],
                json.dumps(spec["authorized_log_connectors"]),
                now,
                now,
            ),
        )


def _needs_endpoint_sync(db, tenant: str) -> bool:
    rows = db.execute(
        "SELECT application_id, name, authorized_log_connectors FROM application_assets WHERE tenant_id=?",
        (tenant,),
    ).fetchall()
    existing = {r["application_id"]: (r["name"], r["authorized_log_connectors"]) for r in rows}
    if set(existing) != set(SUPPORTED_ENDPOINTS):
        return True
    if existing.get("beh", ("", ""))[0] == "BEH":
        return True
    if any(connectors == "[]" for _, connectors in existing.values()):
        return True
    return False


def _connector_state(db, tenant: str, row, ingested_count: int, cs_state: str, now: int) -> str:
    connectors = json.loads(row["authorized_log_connectors"] or "[]")
    if "crowdstrike" in connectors:
        return cs_state
    if connectors:
        marks = ",".join("?" for _ in connectors)
        rows = db.execute(
            f"SELECT failures, last_success FROM collector_state WHERE tenant_id=? AND source IN ({marks})",
            (tenant, *connectors),
        ).fetchall()
        if rows:
            if any(r["failures"] for r in rows):
                return "degraded"
            if any(r["last_success"] and now - r["last_success"] <= 3600 for r in rows):
                return "healthy"
            return "configured"
    if ingested_count > 0:
        return "healthy"
    has_scope = any(
        json.loads(row[col] or "[]")
        for col in (
            "authorized_agent_ids",
            "authorized_host_groups",
            "host_identifiers",
            "aws_account_ids",
            "azure_subscription_ids",
            "cloud_resource_ids",
        )
    )
    if has_scope or row["falcon_cid"]:
        return "configured"
    return "not_configured"


def _row_to_dict(row, open_cases: int = 0, total_cases: int = 0, ingested_events: int = 0, connector_state: str = "not_configured"):
    return {
        "applicationId": row["application_id"],
        "name": row["name"],
        "falconCid": row["falcon_cid"],
        "cloudProvider": row["cloud_provider"],
        "criticality": row["criticality"],
        "environment": row["environment"],
        "businessOwner": row["business_owner"],
        "authorizedAgentIds": json.loads(row["authorized_agent_ids"]),
        "authorizedHostGroups": json.loads(row["authorized_host_groups"]),
        "hostIdentifiers": json.loads(row["host_identifiers"]),
        "awsAccountIds": json.loads(row["aws_account_ids"]),
        "azureSubscriptionIds": json.loads(row["azure_subscription_ids"]),
        "cloudResourceIds": json.loads(row["cloud_resource_ids"]),
        "authorizedLogConnectors": json.loads(row["authorized_log_connectors"]),
        "autoDeployRules": bool(row["auto_deploy_rules"]),
        "maxAlertsPerHour": row["max_alerts_per_hour"],
        "openCases": open_cases,
        "totalCases": total_cases,
        "ingestedEvents": ingested_events,
        "connectorState": connector_state,
        "createdAt": iso(row["created_at"]),
        "updatedAt": iso(row["updated_at"]),
    }


def _enrich_rows(db, tenant: str, rows: list) -> list[dict]:
    now = int(time.time())
    case_stats = {
        r["application_id"]: (int(r["open_cases"] or 0), int(r["total_cases"] or 0))
        for r in db.execute(
            """SELECT application_id,
                      sum(CASE WHEN status != 'closed' THEN 1 ELSE 0 END) AS open_cases,
                      count(*) AS total_cases
               FROM cases
               WHERE tenant_id=? AND application_id IS NOT NULL
               GROUP BY application_id""",
            (tenant,),
        )
    }
    event_stats = {
        r["application_id"]: int(r["n"] or 0)
        for r in db.execute(
            """SELECT application_id, count(*) AS n
               FROM ingested_events
               WHERE tenant_id=? AND application_id IS NOT NULL
               GROUP BY application_id""",
            (tenant,),
        )
    }
    for r in db.execute(
        """SELECT c.application_id, count(*) AS n
           FROM alert_receipts ar
           JOIN cases c ON c.tenant_id=ar.tenant_id AND c.id=ar.case_id
           WHERE ar.tenant_id=? AND c.application_id IS NOT NULL
           GROUP BY c.application_id""",
        (tenant,),
    ):
        app_id = r["application_id"]
        event_stats[app_id] = event_stats.get(app_id, 0) + int(r["n"] or 0)
    cs_state = crowdstrike.status(db, tenant, now)["state"]
    items = []
    for r in rows:
        app_id = r["application_id"]
        open_n, total_n = case_stats.get(app_id, (0, 0))
        events_n = event_stats.get(app_id, 0)
        c_state = _connector_state(db, tenant, r, events_n, cs_state, now)
        items.append(_row_to_dict(r, open_n, total_n, events_n, c_state))
    items.sort(key=lambda item: _ENDPOINT_ORDER.get(item["applicationId"], 999))
    return items


def create_router(path, user, check_csrf):
    router = APIRouter()

    @router.get("/api/applications")
    def list_applications(request: Request):
        with connect(path) as db:
            row = user(db, request)
            if row["role"] not in CONSOLE_READ_ROLES:
                raise HTTPException(403, "Insufficient role.")
            tenant = row["tenant_id"]
            if _needs_endpoint_sync(db, tenant):
                with transaction(db):
                    ensure_supported_endpoints(db, tenant)
            rows = db.execute(
                "SELECT * FROM application_assets WHERE tenant_id=?",
                (tenant,),
            ).fetchall()
            items = _enrich_rows(db, tenant, rows)
        return {"items": items}

    @router.get("/api/applications/{app_id}")
    def get_application(app_id: str, request: Request):
        with connect(path) as db:
            row = user(db, request)
            if row["role"] not in CONSOLE_READ_ROLES:
                raise HTTPException(403, "Insufficient role.")
            if app_id not in SUPPORTED_ENDPOINTS:
                raise HTTPException(404, "Application not found.")
            tenant = row["tenant_id"]
            if _needs_endpoint_sync(db, tenant):
                with transaction(db):
                    ensure_supported_endpoints(db, tenant)
            app = db.execute(
                "SELECT * FROM application_assets WHERE tenant_id=? AND application_id=?",
                (tenant, app_id),
            ).fetchone()
            if not app:
                raise HTTPException(404, "Application not found.")
            return _enrich_rows(db, tenant, [app])[0]

    @router.put("/api/applications/{app_id}", status_code=200)
    def update_application(app_id: str, body: ApplicationUpdate, request: Request):
        with connect(path) as db:
            row = user(db, request)
            if row["role"] not in ("tenant_admin", "super_admin"):
                raise HTTPException(403, "Only administrators can update application scope.")
            check_csrf(request)
            if app_id not in SUPPORTED_ENDPOINTS:
                raise HTTPException(404, "Unsupported application endpoint.")
            tenant = row["tenant_id"]
            now = int(time.time())
            with transaction(db):
                ensure_supported_endpoints(db, tenant)
                existing = db.execute(
                    "SELECT application_id FROM application_assets WHERE tenant_id=? AND application_id=?",
                    (tenant, app_id),
                ).fetchone()
                if not existing:
                    raise HTTPException(404, "Application not found.")
                db.execute(
                    """UPDATE application_assets SET name=?,cloud_provider=?,criticality=?,environment=?,
                       business_owner=?,authorized_agent_ids=?,authorized_host_groups=?,host_identifiers=?,
                       aws_account_ids=?,azure_subscription_ids=?,cloud_resource_ids=?,
                       authorized_log_connectors=?,auto_deploy_rules=?,max_alerts_per_hour=?,updated_at=?
                       WHERE tenant_id=? AND application_id=?""",
                    (
                        body.name, body.cloud_provider, body.criticality, body.environment,
                        body.business_owner,
                        json.dumps(body.authorized_agent_ids),
                        json.dumps(body.authorized_host_groups),
                        json.dumps(body.host_identifiers),
                        json.dumps(body.aws_account_ids),
                        json.dumps(body.azure_subscription_ids),
                        json.dumps(body.cloud_resource_ids),
                        json.dumps(body.authorized_log_connectors),
                        1 if body.auto_deploy_rules else 0,
                        body.max_alerts_per_hour,
                        now, tenant, app_id,
                    ),
                )
                updated = db.execute(
                    "SELECT * FROM application_assets WHERE tenant_id=? AND application_id=?",
                    (tenant, app_id),
                ).fetchone()
            return _enrich_rows(db, tenant, [updated])[0]

    @router.get("/api/applications/{app_id}/quarantine")
    def quarantined_alerts(app_id: str, request: Request):
        """Alerts quarantined because they could not be mapped to an authorized application."""
        with connect(path) as db:
            row = user(db, request)
            if row["role"] not in CONSOLE_READ_ROLES:
                raise HTTPException(403, "Insufficient role.")
            if app_id not in SUPPORTED_ENDPOINTS:
                raise HTTPException(404, "Application not found.")
            tenant = row["tenant_id"]
            rows = db.execute(
                """SELECT id,source,external_id,raw_entity,raw_hostname,reason,quarantined_at,
                   resolved_at,resolved_by,resolution
                   FROM alert_quarantine WHERE tenant_id=? AND resolved_at IS NULL
                   ORDER BY quarantined_at DESC LIMIT 100""",
                (tenant,),
            ).fetchall()
        return {
            "items": [
                {
                    "id": r["id"],
                    "source": r["source"],
                    "externalId": r["external_id"],
                    "entity": r["raw_entity"],
                    "hostname": r["raw_hostname"],
                    "reason": r["reason"],
                    "quarantinedAt": iso(r["quarantined_at"]),
                }
                for r in rows
            ]
        }

    return router
