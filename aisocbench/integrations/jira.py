"""Reconcile pre-bound Jira Cloud tickets with independently verified local cases."""

import base64
import hashlib
import json
import re
import uuid
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, build_opener, ProxyHandler, HTTPRedirectHandler


class ProviderError(Exception):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def routes(path):
    if not path:
        return []
    configs = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(configs, list) or len(configs) > 64:
        raise ValueError("Invalid Jira bindings")
    cases, issues = set(), set()
    for cfg in configs:

        def valid(field, pattern):
            return re.fullmatch(pattern, cfg.get(field, "")) is not None

        if not (
            valid("origin", r"https://[a-z0-9][a-z0-9-]{0,60}\.atlassian\.net")
            and valid("project", r"[A-Z][A-Z0-9]{1,19}")
            and valid("tenant", r"[a-z0-9][a-z0-9_-]{0,63}")
            and valid("caseId", r"[A-Za-z0-9_-]{1,128}")
            and valid("email", r"[^\s:@]+@[^\s:@]+")
            and valid("issue", cfg["project"] + r"-[1-9][0-9]{0,15}")
            and Path(cfg["tokenFile"]).is_absolute()
        ):
            raise ValueError("Invalid Jira issue, tenant, site or credential reference")
        targets = cfg.get("targets", {})
        if (
            not isinstance(targets, dict)
            or not targets
            or set(targets) - {"open", "closed"}
        ):
            raise ValueError("Set explicit allowed Jira targets")
        for target in targets.values():
            if not isinstance(target, dict) or not all(
                re.fullmatch(r"[0-9]{1,12}", str(target.get(key, "")))
                for key in ("status", "transition")
            ):
                raise ValueError("Invalid destination status or transition ID")
            if (
                not isinstance(target.get("from"), list)
                or not target["from"]
                or len(target["from"]) > 20
                or any(not re.fullmatch(r"[0-9]{1,12}", str(x)) for x in target["from"])
            ):
                raise ValueError("Specify permitted starting statuses")
        if len({str(t["status"]) for t in targets.values()}) != len(targets):
            raise ValueError("Open and closed statuses must be distinct")
        case_key = (cfg["tenant"], cfg["caseId"])
        issue_key = (cfg["origin"], cfg["issue"])
        if case_key in cases or issue_key in issues:
            raise ValueError("Jira bindings must be unique")
        cases.add(case_key)
        issues.add(issue_key)
    return configs


def provider(cfg, method, suffix, body=None):
    token = Path(cfg["tokenFile"]).read_text().strip()
    if not token or len(token) > 4096:
        raise ProviderError("jira_credentials")
    url = cfg["origin"] + "/rest/api/3/issue/" + cfg["issue"] + suffix
    key = base64.b64encode((cfg["email"] + ":" + token).encode()).decode()
    req = Request(
        url,
        data=None if body is None else json.dumps(body).encode(),
        method=method,
        headers={
            "Authorization": "Basic " + key,
            "Accept": "application/json",
            "Content-Type": "application/json",
        },
    )
    try:
        with build_opener(ProxyHandler({}), NoRedirect()).open(req, timeout=6) as resp:
            if method == "POST":
                if resp.status != 204:
                    raise ProviderError("transition_unconfirmed")
                return None
            raw = resp.read(262145)
            if len(raw) > 262144 or resp.status != 200:
                raise ProviderError("invalid_provider_response")
            return json.loads(raw)
    except HTTPError as error:
        raise ProviderError(f"jira_http_{error.code}") from None


def target(db, cfg):
    key = (cfg["tenant"], cfg["caseId"])
    case = db.execute(
        "SELECT status,verdict,closed_at FROM cases WHERE tenant_id=? AND id=?", key
    ).fetchone()
    if not case:
        return None
    if case["status"] != "closed":
        return "open" if "open" in cfg["targets"] else None
    if (
        "closed" not in cfg["targets"]
        or case["verdict"] not in {"benign_positive", "false_positive"}
        or not case["closed_at"]
    ):
        return None
    attested = db.execute(
        """SELECT 1 FROM cases c JOIN reports r ON r.tenant_id=c.tenant_id AND r.case_id=c.id
        JOIN events t ON t.tenant_id=c.tenant_id AND t.case_id=c.id
        WHERE c.tenant_id=? AND c.id=? AND t.kind='case_closed' AND t.created_at=c.closed_at
        AND r.kind='final' AND r.created_at=c.closed_at
        AND NOT EXISTS(SELECT 1 FROM events x WHERE x.tenant_id=c.tenant_id AND x.case_id=c.id AND x.kind='conflicting_evidence')
        AND EXISTS(SELECT 1 FROM evidence a JOIN json_each(r.evidence_ids) j ON a.id=j.value
            WHERE a.tenant_id=c.tenant_id AND a.case_id=c.id AND a.kind='alert' AND a.source=c.source)
        AND EXISTS(SELECT 1 FROM evidence p JOIN json_each(r.evidence_ids) j ON p.id=j.value
            WHERE p.tenant_id=c.tenant_id AND p.case_id=c.id AND p.kind='independent_verification' AND p.source<>c.source) LIMIT 1""",
        key,
    ).fetchone()
    return "closed" if attested else None


def claim(db, cfg, now):
    key = (cfg["tenant"], cfg["caseId"])
    db.execute("BEGIN IMMEDIATE")
    try:
        desired = target(db, cfg)
        if desired is None:
            db.commit()
            return None
        revision = hashlib.sha256(
            json.dumps(cfg["targets"], sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        db.execute(
            """INSERT OR IGNORE INTO jira_sync(tenant_id,case_id,origin,issue_key,policy_hash,desired,state,due)
                      VALUES (?,?,?,?,?,?,'queued',?)""",
            (*key, cfg["origin"], cfg["issue"], revision, desired, now),
        )
        row = db.execute(
            "SELECT * FROM jira_sync WHERE tenant_id=? AND case_id=?", key
        ).fetchone()
        if (
            not row
            or row["origin"] != cfg["origin"]
            or row["issue_key"] != cfg["issue"]
        ):
            db.execute(
                """INSERT INTO events(tenant_id,case_id,kind,message,created_at)
                        SELECT ?,?,'jira_binding_blocked','Jira binding conflicts with a previously authorized case or issue.',?
                        WHERE NOT EXISTS(SELECT 1 FROM events WHERE tenant_id=? AND case_id=? AND kind='jira_binding_blocked')""",
                (*key, now, *key),
            )
            db.commit()
            return None
        if row["state"] == "running" and row["due"] > now:
            db.commit()
            return None
        if row["policy_hash"] != revision or row["desired"] != desired:
            db.execute(
                "UPDATE jira_sync SET state='queued',policy_hash=?,desired=?,due=?,attempts=0,last_error=NULL WHERE tenant_id=? AND case_id=?",
                (revision, desired, now, *key),
            )
        lease = uuid.uuid4().hex
        job = db.execute(
            """UPDATE jira_sync SET state='running',attempts=attempts+1,due=?,lease=?
                    WHERE tenant_id=? AND case_id=? AND state IN ('queued','running') AND due<=? AND attempts<6 RETURNING *""",
            (now + 90, lease, *key, now),
        ).fetchone()
        if job is None:
            db.execute(
                """UPDATE jira_sync SET state='failed',lease=NULL,last_error='lease_expired'
                WHERE tenant_id=? AND case_id=? AND state='running' AND due<=? AND attempts>=6""",
                (*key, now),
            )
        db.commit()
        return job
    except BaseException:
        db.rollback()
        raise


def tick(db, cfg, now, send=provider):
    job = claim(db, cfg, now)
    if not job:
        return False
    key = (cfg["tenant"], cfg["caseId"])
    desired = job["desired"]
    policy = cfg["targets"][desired]

    def status():
        issue = send(cfg, "GET", "?fields=status,project")
        fields = issue["fields"]
        if issue["key"] != cfg["issue"] or fields["project"]["key"] != cfg["project"]:
            raise ProviderError("issue_scope_mismatch")
        return str(fields["status"]["id"])

    error = None
    try:
        observed = status()
        if observed != str(policy["status"]):
            if observed not in {str(v) for v in policy["from"]}:
                raise ProviderError("starting_status_not_authorized")
            options = send(cfg, "GET", "/transitions")["transitions"]
            if not any(
                str(t["id"]) == str(policy["transition"])
                and str(t["to"]["id"]) == str(policy["status"])
                for t in options
            ):
                raise ProviderError("transition_not_authorized")
            if (
                target(db, cfg) != desired
                or not db.execute(
                    "SELECT 1 FROM jira_sync WHERE tenant_id=? AND case_id=? AND lease=?",
                    (*key, job["lease"]),
                ).fetchone()
            ):
                raise ProviderError("case_changed")
            send(
                cfg,
                "POST",
                "/transitions",
                {"transition": {"id": str(policy["transition"])}},
            )
            if status() != str(policy["status"]):
                raise ProviderError("status_unverified")
    except ProviderError as cause:
        error = str(cause)
    except (TypeError, KeyError, ValueError, OSError):
        error = "jira_unavailable"
    db.execute("BEGIN IMMEDIATE")
    try:
        if not error and target(db, cfg) != desired:
            error = "case_changed"
        state = (
            "verified" if not error else "failed" if job["attempts"] >= 6 else "queued"
        )
        changed = db.execute(
            """UPDATE jira_sync SET state=?,lease=NULL,last_error=?,due=?
                    WHERE tenant_id=? AND case_id=? AND lease=?""",
            (
                state,
                error,
                now + min(300, 5 * 2 ** job["attempts"]),
                *key,
                job["lease"],
            ),
        ).rowcount
        if changed and state in {"verified", "failed"}:
            message = (
                cfg["issue"] + " status verified as " + desired
                if not error
                else cfg["issue"] + " synchronization failed: " + error
            )
            db.execute(
                "INSERT INTO events(tenant_id,case_id,kind,message,created_at) VALUES (?,?,?,?,?)",
                (*key, "jira_" + state, message, now),
            )
        db.commit()
    except BaseException:
        db.rollback()
        raise
    return True
