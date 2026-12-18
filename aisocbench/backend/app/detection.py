"""Hybrid deterministic + behavioral attack detection, risk scoring, and case promotion."""
import json
import os
import re
import time
from uuid import uuid4

from .research_agent import redact

RULES = [
    ("sqli_payload", 55, ["T1190"], None, re.compile(r"(\bunion\s+select\b|\bor\s+1\s*=\s*1\b|information_schema|sleep\(\d+\)|benchmark\()", re.I)),
    ("xss_payload", 42, ["T1190"], {"website"}, re.compile(r"(<script\b|javascript:|onerror\s*=|onload\s*=)", re.I)),
    ("path_traversal", 45, ["T1190", "T1005"], {"website", "server"}, re.compile(r"(\.\./\.\./|/etc/passwd|/etc/shadow|win\.ini)", re.I)),
    ("command_injection", 65, ["T1059"], None, re.compile(r"(;\s*(?:bash|sh|nc|ncat|curl|wget|powershell|cmd\.exe)\b|\$\([^)]+\)|`[^`]+`)", re.I)),
    ("ssrf_probe", 50, ["T1190"], {"website", "cloud"}, re.compile(r"(169\.254\.169\.254|metadata\.google\.internal|http://127\.0\.0\.1|file:///)", re.I)),
    ("auth_bruteforce", 45, ["T1110"], {"auth", "server"}, re.compile(r"(failed\s+(?:login|password|auth)|invalid\s+credentials|authentication\s+failure|brute.?force|credential\s+stuffing)", re.I)),
    ("impossible_travel_or_privesc", 55, ["T1078"], {"auth", "cloud"}, re.compile(r"(impossible\s+travel|anomalous\s+login|sudo\s+.*root|privilege\s+escalation|assumed\s+role\s+admin)", re.I)),
    ("port_scan", 45, ["T1046"], {"firewall", "server"}, re.compile(r"(port\s+scan|syn\s+flood|nmap|masscan|multiple\s+blocked\s+ports)", re.I)),
    ("c2_beacon", 70, ["T1071"], None, re.compile(r"(c2\s+beacon|command\s+and\s+control|tor\s+exit|cobalt\s+strike|reverse\s+shell)", re.I)),
    ("iam_tampering", 65, ["T1098"], {"cloud", "auth"}, re.compile(r"(AttachUserPolicy|AttachRolePolicy|PutUserPolicy|CreateAccessKey|iam:PassRole|AdminAccess)", re.I)),
    ("sensitive_exec", 50, ["T1059", "T1005"], {"server"}, re.compile(r"(mimikatz|lsass|procdump|chmod\s+\+s|/tmp/\S+\.sh|certutil\s+-urlcache)", re.I)),
]


def threshold() -> int:
    raw = os.getenv("SOC_DETECTION_THRESHOLD", "40").strip()
    try:
        return max(1, min(100, int(raw)))
    except ValueError:
        return 40


def score_to_severity_level(score: int) -> int:
    if score >= 85:
        return 5
    if score >= 65:
        return 4
    if score >= 40:
        return 3
    if score >= 20:
        return 2
    return 1


def level_to_case_severity(level: int) -> str:
    return {5: "critical", 4: "high", 3: "medium"}.get(level, "low")


def evaluate_event(db, tenant: str, event: dict) -> dict:
    source_type = event.get("sourceType", "server")
    entity = str(event.get("entity") or "unknown")
    message = str(event.get("message") or "")
    raw_text = f"{event.get('source', '')} {message} {json.dumps(event.get('raw') or {}, default=str)}"
    observed_at = int(event.get("observedAt") or time.time())

    score = 0
    matched_rules: list[str] = []
    mitre: list[str] = []

    for rule_id, weight, techniques, allowed_types, pattern in RULES:
        if allowed_types and source_type not in allowed_types:
            continue
        if pattern.search(raw_text):
            score += weight
            matched_rules.append(rule_id)
            for tech in techniques:
                if tech not in mitre:
                    mitre.append(tech)

    recent_count = db.execute(
        "SELECT count(*) FROM ingested_events WHERE tenant_id=? AND entity=? AND observed_at BETWEEN ? AND ?",
        (tenant, entity, observed_at - 600, observed_at + 60),
    ).fetchone()[0]
    if recent_count >= 5:
        score += 25
        matched_rules.append("behavioral_burst")
        if source_type == "auth" and "T1110" not in mitre:
            mitre.append("T1110")

    score = max(0, min(100, score))
    level = score_to_severity_level(score)
    return {
        "riskScore": score,
        "severityLevel": level,
        "caseSeverity": level_to_case_severity(level),
        "matchedRules": matched_rules,
        "mitreTechniques": mitre,
        "promote": score >= threshold(),
    }


def _default_recommendation(event: dict, evaluation: dict) -> tuple[str, str, str, str, str, int]:
    rules = set(evaluation["matchedRules"])
    entity = redact(str(event.get("entity") or "unknown"))[:120]
    source_type = event.get("sourceType", "server")
    level = evaluation["severityLevel"]
    priority = "critical" if level == 5 else ("high" if level == 4 else "medium")

    if "auth_bruteforce" in rules or "impossible_travel_or_privesc" in rules:
        return ("identity", priority, "lock_or_reset_account", entity,
                f"Detected {', '.join(evaluation['matchedRules'])} targeting {entity}. Recommend MFA enforcement and session review.",
                1 if level >= 5 else 0)
    if "iam_tampering" in rules:
        return ("cloud_iam", priority, "revoke_iam_policy_or_key", entity,
                f"IAM policy or access key modification detected for {entity}. Recommend auditing and reverting unauthorized permissions.",
                1 if level >= 5 else 0)
    if "c2_beacon" in rules or "command_injection" in rules or "sensitive_exec" in rules:
        return ("containment", priority, "isolate_workload", entity,
                f"High-risk execution or C2 indicator ({', '.join(evaluation['matchedRules'])}) on {entity}. Recommend workload isolation and process inspection.",
                1)
    if source_type in {"website", "firewall"}:
        return ("network", priority, "block_source_or_rate_limit", entity,
                f"Suspicious {source_type} activity ({', '.join(evaluation['matchedRules'])}) from {entity}. Recommend WAF/firewall block or rate limit.",
                0)
    return ("hardening", priority, "investigate_and_harden", entity,
            f"Suspicious activity ({', '.join(evaluation['matchedRules'])}) observed for {entity}.",
            0)


def promote_event(db, tenant: str, event: dict, evaluation: dict, application_id: str | None = None) -> str:
    now = int(time.time())
    entity = redact(str(event.get("entity") or "unknown"))[:120]
    source = redact(str(event.get("source") or event.get("sourceType") or "ingest"))[:120]
    source_type = event.get("sourceType", "server")
    severity = evaluation["caseSeverity"]
    observed_at = int(event.get("observedAt") or now)
    rules_label = ", ".join(evaluation["matchedRules"]) or "anomalous_activity"
    title = redact(f"Autonomous detection: {rules_label} on {entity}")[:180]
    detail = redact(str(event.get("message") or ""))[:1000]

    existing = db.execute(
        """SELECT id, severity FROM cases
           WHERE tenant_id=? AND entity=? AND source=? AND status IN ('queued','investigating','escalated')
           ORDER BY updated_at DESC LIMIT 1""",
        (tenant, entity, source_type),
    ).fetchone()

    rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
    if existing:
        case_id = existing["id"]
        new_sev = severity if rank[severity] > rank[existing["severity"]] else existing["severity"]
        if application_id:
            db.execute(
                "UPDATE cases SET severity=?, updated_at=?, application_id=COALESCE(application_id, ?) WHERE tenant_id=? AND id=?",
                (new_sev, now, application_id, tenant, case_id),
            )
        else:
            db.execute(
                "UPDATE cases SET severity=?, updated_at=? WHERE tenant_id=? AND id=?",
                (new_sev, now, tenant, case_id),
            )
    else:
        case_id = f"case-{uuid4().hex[:12]}"
        db.execute(
            """INSERT INTO cases(tenant_id,id,title,severity,status,verdict,summary,entity,source,created_at,updated_at,closed_at,application_id)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,NULL,?)""",
            (tenant, case_id, title, severity, "queued", "inconclusive",
             f"Auto-promoted from {source_type} telemetry (risk score {evaluation['riskScore']}/100).",
             entity, source_type, now, now, application_id),
        )
        db.execute(
            "INSERT OR IGNORE INTO work(tenant_id,case_id,stage,attempt,due,lease) VALUES (?,?,?,0,?,NULL)",
            (tenant, case_id, "triage", now),
        )

    evidence_id = f"ev-{uuid4().hex[:12]}"
    db.execute(
        "INSERT INTO evidence(tenant_id,id,case_id,source,kind,detail,observed_at) VALUES (?,?,?,?,?,?,?)",
        (tenant, evidence_id, case_id, source, source_type, detail, observed_at),
    )
    db.execute(
        "INSERT INTO events(tenant_id,case_id,kind,message,created_at) VALUES (?,?,?,?,?)",
        (tenant, case_id, "detection_promoted",
         f"Detected {rules_label} (score {evaluation['riskScore']}/100, severity {severity}).", now),
    )
    for tech_id in evaluation["mitreTechniques"]:
        db.execute(
            """INSERT OR IGNORE INTO evidence_techniques(tenant_id,evidence_id,technique_id)
               SELECT ?, ?, id FROM attack_techniques WHERE id=?""",
            (tenant, evidence_id, tech_id),
        )

    if evaluation["severityLevel"] >= 3:
        cat, prio, action, target, rationale, high_impact = _default_recommendation(event, evaluation)
        dup_rec = db.execute(
            "SELECT 1 FROM defense_recommendations WHERE tenant_id=? AND case_id=? AND action_type=? AND target=?",
            (tenant, case_id, action, target),
        ).fetchone()
        if not dup_rec:
            db.execute(
                """INSERT INTO defense_recommendations
                   (tenant_id,id,case_id,category,priority,action_type,target,rationale,high_impact_containment,status,created_at)
                   VALUES (?,?,?,?,?,?,?,?,?,'recommended',?)""",
                (tenant, f"rec-{uuid4().hex[:12]}", case_id, cat, prio, action, target, rationale, high_impact, now),
            )
    return case_id
