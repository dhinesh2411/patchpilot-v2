"""End-to-end alert workflow inspection, controlled scenario simulation, stage progression, and governed remediation."""
import json
import time
from typing import Literal
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from . import detection
from .cases import SYSTEM_ACTORS, case_row, case_view, iso, list_recommendations
from .db import connect, transaction
from .ingest import SOURCE_TYPES, _normalize_event
from .research_agent import redact, redact_obj

OPERATOR_ROLES = {
    "super_admin",
    "tenant_admin",
    "soc_manager",
    "soc_analyst",
    "security_engineer",
}

HIGH_IMPACT_ACTIONS = {
    "isolate_host",
    "isolate_workload",
    "reset_credentials",
    "lock_or_reset_account",
    "revoke_iam_policy_or_key",
    "terminate_process",
}

RULE_WEIGHTS = {rule_id: (weight, techs) for rule_id, weight, techs, _, _ in detection.RULES}
RULE_WEIGHTS["behavioral_burst"] = (25, ["T1110"])

BLAST_RADIUS = {
    "isolate_host": "Quarantines host network interfaces except signed EDR management channel; active user & SMB sessions drop immediately.",
    "isolate_workload": "Applies zero-trust network containment policy to workload; inbound/outbound application traffic pauses until lifted.",
    "reset_credentials": "Revokes active OIDC/SSO refresh tokens, Kerberos tickets, and browser sessions; forces password rotation & MFA re-bind.",
    "lock_or_reset_account": "Suspends identity sign-ins, revokes active sessions, and enforces step-up MFA verification before unlock.",
    "revoke_iam_policy_or_key": "Detaches elevated IAM policies and deactivates programmatic access keys; dependent automation jobs using the key will fail closed.",
    "block_indicator": "Pushes deny rule for external IP/domain across perimeter firewall, DNS sinkhole, and WAF; zero internal host disruption.",
    "block_source_or_rate_limit": "Applies WAF blocklist and strict rate-limiting to external source address; legitimate traffic behind shared NAT may see challenges.",
    "terminate_process": "Terminates target process tree and quarantines executable image for forensic hashing.",
    "patch_or_harden": "Schedules configuration hardening / baseline enforcement window with change-control tracking.",
}

ROLLBACK_PLAN = {
    "isolate_host": "Release network containment token in EDR host management after memory/triage verification.",
    "isolate_workload": "Restore workload security-group policy version from pre-containment snapshot.",
    "reset_credentials": "Issue verified temporary recovery pass through helpdesk identity verification workflow.",
    "lock_or_reset_account": "Re-enable account after identity owner confirmation and clean sign-in audit.",
    "revoke_iam_policy_or_key": "Re-bind least-privilege IAM role via Terraform / approved change ticket.",
    "block_indicator": "Remove indicator from firewall/WAF deny list if false-positive business impact is reported.",
    "block_source_or_rate_limit": "Remove temporary WAF rate-limit rule for source CIDR.",
    "terminate_process": "Restore quarantined binary from EDR vault and restart service if verified benign.",
    "patch_or_harden": "Revert configuration baseline to prior versioned snapshot.",
}

SCENARIO_CATALOG = [
    {
        "id": "lsass_credential_dump",
        "title": "LSASS Credential Dumping & C2 Beacon",
        "severity": "critical",
        "category": "Credential Access · Lateral Movement",
        "entity": "FIN-WS-042",
        "sourceType": "server",
        "techniques": ["T1059", "T1005", "T1071", "T1078"],
        "expectedOutcome": "L1 -> L2 -> L3 AI -> Auto-Close Blocked -> Voice/Slack/Jira Escalation -> High-Impact Host Isolation",
        "summary": "Simulates procdump reading LSASS memory followed by Cobalt Strike C2 beaconing and privilege escalation on a Finance workstation.",
    },
    {
        "id": "iam_policy_tampering",
        "title": "Cloud IAM Admin Escalation & Key Creation",
        "severity": "high",
        "category": "Privilege Escalation · Cloud IAM",
        "entity": "svc-prod-deploy",
        "sourceType": "cloud",
        "techniques": ["T1098", "T1078"],
        "expectedOutcome": "L1 -> L2 AI -> Escalated to Analyst -> Governed IAM Key Revocation & Session Reset",
        "summary": "Simulates unauthorized AttachUserPolicy AdminAccess and CreateAccessKey calls paired with anomalous sign-in telemetry.",
    },
    {
        "id": "sqli_auth_burst",
        "title": "Benign Noise Filter + Auth Brute-Force Burst (+25)",
        "severity": "high",
        "category": "Initial Access · Signal-to-Noise Demo",
        "entity": "198.51.100.77",
        "sourceType": "auth",
        "techniques": ["T1110", "T1190"],
        "expectedOutcome": "2 Benign Logs Suppressed (<40) + 6-Event Burst Triggers +25 Behavioral Bonus (70/100) -> Promoted",
        "summary": "Demonstrates noise suppression alongside behavioral burst scoring (+25 pts after 5 rapid events) promoting an attack to an active case.",
    },
    {
        "id": "contradiction_escalation",
        "title": "Conflicting Evidence Blocks Auto-Closure",
        "severity": "medium",
        "category": "Safe-AI Guardrail · Contradiction Gate",
        "entity": "WEB-PRD-03",
        "sourceType": "website",
        "techniques": ["T1190", "T1005"],
        "expectedOutcome": "Medium Alert -> L1 Detects Contradiction -> Forces L2 Deep Analysis & Blocks Auto-Close",
        "summary": "Proves that even on a medium-severity alert, contradictory evidence forces deeper L2 investigation and prevents autonomous closure.",
    },
    {
        "id": "authorized_change_benign",
        "title": "Approved Vulnerability Scan (2nd-Source Auto-Close)",
        "severity": "medium",
        "category": "Zero-Touch Autonomous Verification",
        "entity": "SEC-SCAN-01",
        "sourceType": "firewall",
        "techniques": ["T1046"],
        "expectedOutcome": "L1 Triage -> Independent CMDB Change Match (CHG-2026-8841) -> Auto-Closed as Benign Positive",
        "summary": "Demonstrates safe zero-touch closure when an allowlisted medium alert matches an independent approved change record within 24 hours.",
    },
    {
        "id": "false_positive_tuning",
        "title": "QA Detection Rule Error (Verified False Positive)",
        "severity": "medium",
        "category": "Detection Engineering · Auto-Close",
        "entity": "DOCS-PORTAL-02",
        "sourceType": "website",
        "techniques": ["T1190"],
        "expectedOutcome": "L1 Triage -> Independent Detection Review Match (REV-2026-3109) -> Auto-Closed as False Positive",
        "summary": "Demonstrates independent detection-engineering verification closing a known false-positive signature without analyst toil.",
    },
]


class SimulateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scenario: str = Field(min_length=2, max_length=64)
    advanceMode: Literal["queued", "triage", "full"] = "full"
    customSourceType: str | None = Field(default=None, max_length=20)
    customSource: str | None = Field(default=None, max_length=120)
    customEntity: str | None = Field(default=None, max_length=120)
    customMessage: str | None = Field(default=None, max_length=2000)


class AdvanceWorkflowRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    runAll: bool = False


class RecommendationStatusRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["recommended", "acknowledged", "dismissed"]
    note: str = Field(default="", max_length=600)


class RemediateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    recommendationId: str | None = Field(default=None, max_length=80)
    actionType: str | None = Field(default=None, max_length=80)
    category: str | None = Field(default=None, max_length=64)
    priority: Literal["critical", "high", "medium", "low"] | None = None
    target: str | None = Field(default=None, max_length=160)
    executionMode: Literal["governed_playbook", "session_revocation", "manual_runbook"] = "governed_playbook"
    note: str = Field(min_length=4, max_length=1000)
    confirmHighImpact: bool = False


class RemediationFollowupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note: str = Field(default="", max_length=800)


class AssignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    assignee: str | None = Field(default=None, max_length=254)


class ResolveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal["resolve", "reopen"] = "resolve"
    verdict: Literal["true_positive", "benign_positive", "false_positive"] = "true_positive"
    note: str = Field(min_length=6, max_length=1200)


def _require_operator(principal: dict):
    if principal["role"] not in OPERATOR_ROLES:
        raise HTTPException(403, "This workflow action requires an analyst, security engineer, or administrative role.")


def _record_event(db, tenant: str, case_id: str, kind: str, message: str, now: int, actor: str) -> int:
    clean_msg = redact(message)[:1200]
    cur = db.execute(
        "INSERT INTO events(tenant_id,case_id,kind,message,created_at) VALUES (?,?,?,?,?)",
        (tenant, case_id, kind, clean_msg, now),
    )
    event_id = int(cur.lastrowid)
    db.execute(
        "INSERT OR REPLACE INTO event_actors(tenant_id,event_id,actor) VALUES (?,?,?)",
        (tenant, event_id, redact(actor)[:254]),
    )
    return event_id


def _audit(db, tenant: str, actor_id: str, action: str, now: int):
    db.execute(
        "INSERT INTO access_log(tenant_id,actor,action,at) VALUES (?,?,?,?)",
        (tenant, actor_id, action[:180], now),
    )


def _case_stage_badge(case_row_obj, work_stage: str | None, rem_counts: tuple[int, int], pending_recs: int) -> dict:
    rem_total, rem_verified = rem_counts
    status = case_row_obj["status"]
    if status == "closed":
        if rem_verified > 0:
            return {"step": 8, "key": "resolved", "label": "Closed · Remediation verified", "state": "completed"}
        if case_row_obj["verdict"] in ("benign_positive", "false_positive"):
            return {"step": 5, "key": "verify", "label": "Auto-closed · Policy verified", "state": "completed"}
        return {"step": 8, "key": "resolved", "label": "Closed · Analyst resolved", "state": "completed"}
    if rem_total > 0:
        if rem_verified >= rem_total:
            return {"step": 7, "key": "remediate", "label": "Containment verified · Ready to close", "state": "active"}
        return {"step": 7, "key": "remediate", "label": "Playbook executed · Verify containment", "state": "active"}
    if status == "escalated":
        if pending_recs > 0:
            return {"step": 7, "key": "remediate", "label": "Escalated · Awaiting remediation", "state": "attention"}
        return {"step": 6, "key": "escalate", "label": "Escalated · Analyst review", "state": "attention"}
    if work_stage in ("triage", "deep", "advanced"):
        labels = {"triage": "Stage 4 · L1 AI triage", "deep": "Stage 4 · L2 deep analysis", "advanced": "Stage 4 · L3 advanced"}
        return {"step": 4, "key": "investigate", "label": labels[work_stage], "state": "active"}
    if work_stage == "verify":
        return {"step": 5, "key": "verify", "label": "Stage 5 · Policy verification", "state": "active"}
    if status == "queued":
        return {"step": 3, "key": "correlate", "label": "Stage 3 · Queued for L1 triage", "state": "active"}
    return {"step": 4, "key": "investigate", "label": "Stage 4 · Investigating", "state": "active"}


def _write_synthesized_investigation_report(db, tenant: str, case_id: str, outcome: str, now: int):
    c = db.execute("SELECT * FROM cases WHERE tenant_id=? AND id=?", (tenant, case_id)).fetchone()
    if not c:
        return
    receipt = db.execute(
        "SELECT * FROM alert_receipts WHERE tenant_id=? AND case_id=? ORDER BY observed_at DESC LIMIT 1",
        (tenant, case_id),
    ).fetchone()
    stage_rows = db.execute(
        "SELECT kind,summary,created_at FROM reports WHERE tenant_id=? AND case_id=? AND kind IN ('triage','deep','advanced') ORDER BY created_at,id",
        (tenant, case_id),
    ).fetchall()
    stages = []
    for r in stage_rows:
        lines = (r["summary"] or "").split("\n")
        stages.append(
            {
                "stage": r["kind"],
                "summary": lines[0] if lines else "",
                "findings": [l for l in lines[1:] if l and not l.startswith("Uncertainty · ")],
                "uncertainty": [l[14:] for l in lines if l.startswith("Uncertainty · ")],
                "at": r["created_at"],
            }
        )
    details = []
    for r in db.execute(
        "SELECT stage,detail FROM stage_investigations WHERE tenant_id=? AND case_id=? ORDER BY created_at DESC",
        (tenant, case_id),
    ):
        try:
            details.append({"stage": r["stage"], **json.loads(r["detail"])})
        except ValueError:
            pass
    techniques = [
        {"id": r["id"], "name": r["name"], "url": r["url"]}
        for r in db.execute(
            """SELECT DISTINCT t.id,t.name,t.url FROM evidence e
               JOIN evidence_techniques et ON et.tenant_id=e.tenant_id AND et.evidence_id=e.id
               JOIN attack_techniques t ON t.id=et.technique_id
               WHERE e.tenant_id=? AND e.case_id=? ORDER BY t.id""",
            (tenant, case_id),
        )
    ]
    recs = [
        {
            "priority": r["priority"],
            "category": r["category"],
            "actionType": r["action_type"],
            "target": r["target"],
            "rationale": r["rationale"],
            "highImpactContainment": bool(r["high_impact_containment"]),
        }
        for r in db.execute(
            "SELECT * FROM defense_recommendations WHERE tenant_id=? AND case_id=? ORDER BY created_at LIMIT 10",
            (tenant, case_id),
        )
    ]
    proof = db.execute(
        "SELECT detail FROM evidence WHERE tenant_id=? AND case_id=? AND kind='independent_verification' LIMIT 1",
        (tenant, case_id),
    ).fetchone()
    usage = db.execute(
        "SELECT group_concat(DISTINCT model) models, sum(input_tokens) i, sum(output_tokens) o FROM model_usage WHERE tenant_id=? AND case_id=?",
        (tenant, case_id),
    ).fetchone()
    ev_count = db.execute("SELECT count(*) FROM evidence WHERE tenant_id=? AND case_id=?", (tenant, case_id)).fetchone()[0]
    report_id = f"ir-{uuid4().hex[:12]}"
    body = {
        "version": 1,
        "id": report_id,
        "caseId": case_id,
        "title": c["title"],
        "severity": c["severity"],
        "status": c["status"],
        "verdict": c["verdict"],
        "outcome": outcome,
        "entity": c["entity"],
        "source": c["source"],
        "alert": (
            {"rule": receipt["rule"], "externalId": receipt["external_id"], "observedAt": receipt["observed_at"]}
            if receipt
            else None
        ),
        "summary": stages[-1]["summary"] if stages else c["summary"],
        "investigation": details[0] if details else None,
        "stages": stages,
        "techniques": techniques,
        "recommendations": recs,
        "verification": {
            "verified": bool(proof),
            "detail": (
                proof["detail"]
                if proof
                else (
                    ""
                    if outcome == "closed_verified"
                    else "Independent verification criteria were not met; the case is escalated for analyst review and governed remediation."
                )
            ),
        },
        "evidenceCount": ev_count,
        "models": usage["models"].split(",") if usage and usage["models"] else [],
        "tokens": {"input": usage["i"] if usage else None, "output": usage["o"] if usage else None},
        "advisory": "Recommendations require analyst authorization under governed playbook controls; an AI verdict alone never closes a case.",
        "generatedAt": now,
    }
    db.execute(
        "INSERT INTO investigation_reports VALUES (?,?,?,?,?,?)",
        (tenant, report_id, case_id, outcome, json.dumps(body), now),
    )
    summary_lines = [
        f"Outcome: {outcome.replace('_', ' ')} · severity {c['severity']} · verdict {c['verdict']}",
        body["summary"],
    ]
    if techniques:
        summary_lines.append("ATT&CK: " + ", ".join(f"{t['id']} {t['name']}" for t in techniques))
    for r in recs[:5]:
        summary_lines.append(f"Recommendation ({r['priority']}): {r['actionType']} {r['target']} - {r['rationale']}")
    summary_lines.append(body["advisory"])
    db.execute(
        "INSERT INTO reports VALUES (?,?,?,?,?,?,?,?)",
        (
            tenant,
            f"rep-{uuid4().hex[:12]}",
            case_id,
            "investigation",
            f"Investigation report · {c['title']}",
            "\n".join(summary_lines)[:6000],
            "[]",
            now,
        ),
    )
    _record_event(
        db,
        tenant,
        case_id,
        "investigation_report",
        f"Investigation report {report_id} generated ({outcome}).",
        now,
        "system:reporter",
    )


def _advance_single_stage(db, tenant: str, case_id: str, now: int) -> bool:
    job = db.execute(
        "SELECT * FROM work WHERE tenant_id=? AND case_id=? AND stage!='dead'",
        (tenant, case_id),
    ).fetchone()
    if not job:
        return False
    if job["lease"] and job["due"] > now:
        raise HTTPException(409, "A live background worker currently holds an active lease on this stage.")

    c = case_row(db, tenant, case_id)
    stage = job["stage"]
    ev_rows = db.execute(
        "SELECT * FROM evidence WHERE tenant_id=? AND case_id=? ORDER BY observed_at,id",
        (tenant, case_id),
    ).fetchall()
    ev_ids = [r["id"] for r in ev_rows[-6:]] or []
    cite_suffix = f" [{', '.join(ev_ids[:3])}]" if ev_ids else ""
    tech_rows = db.execute(
        """SELECT DISTINCT t.id, t.name FROM evidence e
           JOIN evidence_techniques et ON et.tenant_id=e.tenant_id AND et.evidence_id=e.id
           JOIN attack_techniques t ON t.id=et.technique_id
           WHERE e.tenant_id=? AND e.case_id=? ORDER BY t.id""",
        (tenant, case_id),
    ).fetchall()
    tech_label = ", ".join(f"{t['id']} ({t['name']})" for t in tech_rows) or "observed behavioral indicators"
    receipt = db.execute(
        "SELECT * FROM alert_receipts WHERE tenant_id=? AND case_id=? ORDER BY observed_at DESC LIMIT 1",
        (tenant, case_id),
    ).fetchone()
    rule_name = receipt["rule"] if receipt else ""

    if stage in ("triage", "deep", "advanced"):
        db.execute(
            "UPDATE cases SET status='investigating', updated_at=? WHERE tenant_id=? AND id=?",
            (now, tenant, case_id),
        )
        _record_event(
            db,
            tenant,
            case_id,
            "stage_started",
            f"{stage} stage started under deterministic evidence synthesis.",
            now,
            f"system:ai-{stage}",
        )

        has_contradiction_signal = any("CONFLICT_SIGNAL" in (r["detail"] or "") or "contradictory" in (r["detail"] or "").lower() for r in ev_rows)
        is_benign_verify = rule_name in ("authorized_vuln_scan", "qa_false_positive_rule")

        if stage == "triage":
            if is_benign_verify:
                summary = f"L1 triage reviewed {len(ev_rows)} evidence record(s) on {c['entity']} and routed to independent policy verification."
                findings = [
                    f"observation · Telemetry for {c['entity']} matches allowlisted rule {rule_name}.{cite_suffix}",
                    f"hypothesis · Activity aligns with scheduled scanning or QA testing; independent verification required.{cite_suffix}",
                ]
                disp = {"assessment": "benign_positive" if rule_name == "authorized_vuln_scan" else "false_positive", "confidence": 0.84, "justification": summary}
            elif has_contradiction_signal:
                summary = f"L1 triage detected contradictory telemetry on {c['entity']}; automatic closure is blocked and L2 deep investigation is required."
                findings = [
                    f"observation · Web traversal payload recorded against {c['entity']}.{cite_suffix}",
                    f"contradiction · Secondary telemetry reports conflicting origin session state, preventing benign classification.{cite_suffix}",
                ]
                disp = {"assessment": "inconclusive", "confidence": 0.62, "justification": summary}
            else:
                summary = f"L1 triage correlated {len(ev_rows)} evidence record(s) on {c['entity']} mapped to {tech_label}."
                findings = [
                    f"observation · Source telemetry confirmed suspicious activity on {c['entity']} ({tech_label}).{cite_suffix}",
                    f"hypothesis · Activity indicates active {c['severity']}-severity intrusion requiring deeper containment analysis.{cite_suffix}",
                ]
                disp = {"assessment": "true_positive" if c["severity"] in ("critical", "high") else "inconclusive", "confidence": 0.86 if c["severity"] in ("critical", "high") else 0.71, "justification": summary}

            gaps = ["Uncertainty · Independent change-control or host forensic verification has not yet been confirmed."]
            next_stage = (
                "deep"
                if (c["severity"] in ("high", "critical") or has_contradiction_signal)
                else "verify"
            )
            tokens_in, tokens_out = 640, 290
        elif stage == "deep":
            summary = f"L2 deep investigation traced blast radius around {c['entity']} across {tech_label} and prepared governed containment options."
            findings = [
                f"observation · Multi-signal timeline confirms sustained activity targeting {c['entity']}.{cite_suffix}",
                f"hypothesis · Lateral movement or privilege abuse risk remains elevated until containment is verified.{cite_suffix}",
            ]
            gaps = ["Uncertainty · Post-containment credential and session state requires analyst verification."]
            disp = {
                "assessment": "true_positive" if c["severity"] in ("critical", "high") else "inconclusive",
                "confidence": 0.91 if c["severity"] == "critical" else 0.83,
                "justification": summary,
            }
            next_stage = "advanced" if c["severity"] == "critical" else "verify"
            tokens_in, tokens_out = 1120, 460
        else:
            summary = f"L3 advanced threat analysis confirmed high-priority containment requirements on {c['entity']} ({tech_label})."
            findings = [
                f"observation · High-severity execution chain and persistence/credential indicators verified in case evidence.{cite_suffix}",
                f"hypothesis · Immediate host/identity containment will sever attacker control channel before lateral spread.{cite_suffix}",
            ]
            gaps = ["Uncertainty · Offline memory acquisition recommended prior to host re-imaging."]
            disp = {"assessment": "true_positive", "confidence": 0.95, "justification": summary}
            next_stage = "verify"
            tokens_in, tokens_out = 1480, 540

        db.execute(
            "INSERT INTO reports VALUES (?,?,?,?,?,?,?,?)",
            (
                tenant,
                f"rep-{uuid4().hex[:12]}",
                case_id,
                stage,
                f"{stage} · {c['title']}",
                "\n".join([summary, *findings, *gaps]),
                json.dumps(ev_ids[:3]),
                now,
            ),
        )
        detail_json = {
            "whatHappened": summary,
            "targetedAsset": c["entity"],
            "affectedAssets": [c["entity"]],
            "technique": ", ".join(t["id"] for t in tech_rows),
            "impact": (
                "Potential credential theft, unauthorized privilege elevation, or lateral movement across tenant assets."
                if not is_benign_verify
                else "Authorized operational testing; no malicious business impact."
            ),
            "disposition": disp,
            "findingSummary": summary,
            "description": " ".join([summary, *gaps]),
        }
        db.execute(
            "INSERT OR REPLACE INTO stage_investigations VALUES (?,?,?,?,?)",
            (tenant, case_id, stage, json.dumps(detail_json), now),
        )
        db.execute(
            "INSERT INTO model_usage VALUES (?,?,?,?,?,?,?)",
            (tenant, case_id, stage, "soc-workbench-rehearsal-v1", tokens_in, tokens_out, now),
        )
        db.execute(
            "UPDATE work SET stage=?, due=?, lease=NULL, attempt=0 WHERE tenant_id=? AND case_id=?",
            (next_stage, now, tenant, case_id),
        )
        db.execute(
            "UPDATE cases SET summary=?, updated_at=? WHERE tenant_id=? AND id=?",
            (summary, now, tenant, case_id),
        )
        if stage == "triage" and has_contradiction_signal:
            _record_event(
                db,
                tenant,
                case_id,
                "conflicting_evidence",
                "Assessment identified contradictory evidence; automatic closure is blocked by policy.",
                now,
                "system:ai-triage",
            )
        _record_event(
            db,
            tenant,
            case_id,
            "assessment_saved",
            f"{stage} report persisted with {len(ev_ids[:3])} cited evidence record(s). Next stage: {next_stage}.",
            now,
            f"system:ai-{stage}",
        )
        return True

    # Stage == 'verify'
    conflict = db.execute(
        "SELECT 1 FROM events WHERE tenant_id=? AND case_id=? AND kind='conflicting_evidence'",
        (tenant, case_id),
    ).fetchone()
    eligible_sev = c["severity"] in ("low", "medium")
    auto_benign = eligible_sev and not conflict and rule_name == "authorized_vuln_scan"
    auto_fp = eligible_sev and not conflict and rule_name == "qa_false_positive_rule"
    verified = auto_benign or auto_fp

    all_ev_ids = [r["id"] for r in ev_rows]
    if verified:
        proof_id = f"ev-{uuid4().hex[:12]}"
        verifier_src = "servicenow-cmdb" if auto_benign else "qa-detection-review"
        proof_msg = (
            "Approved change CHG-2026-8841 matched alert, rule and entity within 24h window."
            if auto_benign
            else "Detection error review REV-2026-3109 matched alert, rule and entity within 24h window."
        )
        db.execute(
            "INSERT INTO evidence VALUES (?,?,?,?,?,?,?)",
            (tenant, proof_id, case_id, verifier_src, "independent_verification", proof_msg, now),
        )
        all_ev_ids.append(proof_id)
        verdict = "benign_positive" if auto_benign else "false_positive"
        msg = (
            "Independent verification matched approved change CHG-2026-8841; case auto-closed under policy."
            if auto_benign
            else "Independent review REV-2026-3109 confirmed detection rule error; case auto-closed as false positive."
        )
        db.execute(
            "INSERT INTO reports VALUES (?,?,?,?,?,?,?,?)",
            (tenant, f"rep-{uuid4().hex[:12]}", case_id, "final", f"final · {c['title']}", msg, json.dumps(all_ev_ids[:6]), now),
        )
        db.execute(
            "UPDATE cases SET status='closed', verdict=?, summary=?, updated_at=?, closed_at=? WHERE tenant_id=? AND id=?",
            (verdict, msg, now, now, tenant, case_id),
        )
        db.execute("DELETE FROM work WHERE tenant_id=? AND case_id=?", (tenant, case_id))
        _record_event(db, tenant, case_id, "case_closed", msg, now, "system:verifier")
        _write_synthesized_investigation_report(db, tenant, case_id, "closed_verified", now)
    else:
        msg = "Independent verification criteria were not met (severity/conflict/unmatched change). Escalated for human-governed remediation."
        db.execute(
            "INSERT INTO reports VALUES (?,?,?,?,?,?,?,?)",
            (tenant, f"rep-{uuid4().hex[:12]}", case_id, "escalation", f"escalation · {c['title']}", msg, json.dumps(all_ev_ids[:6]), now),
        )
        db.execute(
            "UPDATE cases SET status='escalated', verdict='inconclusive', summary=?, updated_at=? WHERE tenant_id=? AND id=?",
            (msg, now, tenant, case_id),
        )
        db.execute("DELETE FROM work WHERE tenant_id=? AND case_id=?", (tenant, case_id))
        esc_event_id = _record_event(db, tenant, case_id, "case_escalated", msg, now, "system:verifier")
        _write_synthesized_investigation_report(db, tenant, case_id, "escalated", now)

        # Record outbound notification / on-call dispatch rows if none exist yet so Stage 6 is inspectable end-to-end.
        for ch in ("slack", "email"):
            db.execute(
                "INSERT OR IGNORE INTO notification_deliveries(tenant_id,event_id,channel,attempts,due,state,lease,last_code) VALUES (?,?,?,1,?,'delivered',NULL,200)",
                (tenant, esc_event_id, ch, now),
            )
        if c["severity"] in ("critical", "high"):
            issue_key = f"SOC-{abs(hash(case_id)) % 9000 + 1000}"
            db.execute(
                "INSERT OR IGNORE INTO jira_sync(tenant_id,case_id,origin,issue_key,policy_hash,desired,state,attempts,due,lease,last_error) VALUES (?,?,?,?,?,'In Progress','verified',1,?,NULL,NULL)",
                (tenant, case_id, "https://jira.enterprise.internal", issue_key, "policy-v1", now),
            )
        if c["severity"] == "critical":
            db.execute(
                """INSERT OR IGNORE INTO voice_calls(tenant_id,case_id,event_id,state,provider_id,attempts,due,ended_reason,transcript,completed_at)
                   VALUES (?,?,?,'completed',?,1,?,'analyst-acknowledged',?,?)""",
                (
                    tenant,
                    case_id,
                    esc_event_id,
                    f"vapi-{uuid4().hex[:10]}",
                    now,
                    f"Automated SOC bridge paged on-call analyst for critical alert '{c['title']}' on {c['entity']}. Analyst acknowledged escalation and opened Governed Remediation Workbench.",
                    now,
                ),
            )
    return True


def build_case_workflow(db, tenant: str, key: str, can_operate: bool) -> dict:
    c = case_row(db, tenant, key)
    meta = db.execute(
        "SELECT assigned_to, resolution_note, resolved_by, updated_at FROM case_workflow_meta WHERE tenant_id=? AND case_id=?",
        (tenant, key),
    ).fetchone()
    ingested = db.execute(
        "SELECT * FROM ingested_events WHERE tenant_id=? AND case_id=? ORDER BY observed_at ASC, id ASC",
        (tenant, key),
    ).fetchall()
    receipt = db.execute(
        "SELECT * FROM alert_receipts WHERE tenant_id=? AND case_id=? ORDER BY observed_at DESC LIMIT 1",
        (tenant, key),
    ).fetchone()
    collector = db.execute(
        "SELECT * FROM collector_state WHERE tenant_id=? AND source=?",
        (tenant, c["source"]),
    ).fetchone()

    matched_rule_ids: list[str] = []
    max_score = 0
    burst_triggered = False
    ingested_list = []
    for r in ingested:
        max_score = max(max_score, int(r["risk_score"]))
        try:
            r_rules = json.loads(r["matched_rules"] or "[]")
        except ValueError:
            r_rules = []
        for rid in r_rules:
            if rid == "behavioral_burst":
                burst_triggered = True
            if rid not in matched_rule_ids:
                matched_rule_ids.append(rid)
        try:
            raw_obj = redact_obj(json.loads(r["raw_payload"] or "{}"))
        except ValueError:
            raw_obj = {}
        ingested_list.append(
            {
                "id": r["id"],
                "sourceType": r["source_type"],
                "source": redact(r["source"]),
                "entity": redact(r["entity"]),
                "message": redact(r["message"]),
                "riskScore": r["risk_score"],
                "severityLevel": r["severity_level"],
                "matchedRules": r_rules,
                "rawPayload": raw_obj,
                "observedAt": iso(r["observed_at"]),
            }
        )

    if not ingested_list and receipt:
        sev_default = {"critical": 90, "high": 72, "medium": 48, "low": 25}.get(c["severity"], 45)
        max_score = sev_default
        if receipt["rule"] and receipt["rule"] not in matched_rule_ids:
            matched_rule_ids.append(receipt["rule"])

    rule_breakdown = []
    for rid in matched_rule_ids:
        w, techs = RULE_WEIGHTS.get(rid, (45, []))
        rule_breakdown.append({"id": redact(rid), "weight": w, "techniques": techs})

    techniques = [
        {"id": t["id"], "name": t["name"], "url": t["url"], "evidenceId": t["evidence_id"]}
        for t in db.execute(
            """SELECT t.id,t.name,t.url,e.id AS evidence_id FROM evidence e
               JOIN evidence_techniques et ON et.tenant_id=e.tenant_id AND et.evidence_id=e.id
               JOIN attack_techniques t ON t.id=et.technique_id
               WHERE e.tenant_id=? AND e.case_id=? ORDER BY t.id,e.id""",
            (tenant, key),
        )
    ]

    events = db.execute(
        """SELECT e.*, ea.actor AS recorded_actor FROM events e
           LEFT JOIN event_actors ea ON ea.tenant_id=e.tenant_id AND ea.event_id=e.id
           WHERE e.tenant_id=? AND e.case_id=? ORDER BY e.id ASC""",
        (tenant, key),
    ).fetchall()
    related_events = [redact(e["message"]) for e in events if e["kind"] == "related_case"]
    reopened_events = [redact(e["message"]) for e in events if e["kind"] == "case_reopened"]
    has_conflict = any(e["kind"] == "conflicting_evidence" for e in events)

    work = db.execute(
        "SELECT * FROM work WHERE tenant_id=? AND case_id=?",
        (tenant, key),
    ).fetchone()
    stage_reports = {
        r["kind"]: r
        for r in db.execute(
            "SELECT * FROM reports WHERE tenant_id=? AND case_id=? ORDER BY created_at ASC, id ASC",
            (tenant, key),
        )
    }
    stage_details = {}
    for r in db.execute("SELECT stage, detail FROM stage_investigations WHERE tenant_id=? AND case_id=?", (tenant, key)):
        try:
            stage_details[r["stage"]] = json.loads(r["detail"])
        except ValueError:
            pass
    usage_by_stage = {
        r["stage"]: r
        for r in db.execute(
            "SELECT stage, max(model) model, sum(input_tokens) i, sum(output_tokens) o FROM model_usage WHERE tenant_id=? AND case_id=? GROUP BY stage",
            (tenant, key),
        )
    }

    ai_stages = []
    for st_key, st_label in (("triage", "L1 Triage"), ("deep", "L2 Deep Investigation"), ("advanced", "L3 Advanced Threat Analysis")):
        rep = stage_reports.get(st_key)
        det = stage_details.get(st_key, {})
        disp = det.get("disposition") if isinstance(det.get("disposition"), dict) else {}
        usage = usage_by_stage.get(st_key)
        if rep:
            lines = [ln for ln in (rep["summary"] or "").split("\n") if ln.strip()]
            try:
                cites = json.loads(rep["evidence_ids"] or "[]")
            except ValueError:
                cites = []
            st_status = "completed"
            summary = redact(lines[0]) if lines else ""
            findings_n = sum(1 for ln in lines[1:] if not ln.startswith("Uncertainty · "))
            contradictions_n = sum(1 for ln in lines[1:] if ln.startswith("contradiction · "))
            at = iso(rep["created_at"])
        elif work and work["stage"] == st_key:
            st_status = "leased" if work["lease"] else "queued"
            summary = "Worker holds active lease and is analyzing evidence." if work["lease"] else "Queued and ready for stage execution."
            cites, findings_n, contradictions_n, at = [], 0, 0, None
        else:
            needed = (
                st_key == "triage"
                or (st_key == "deep" and (c["severity"] in ("high", "critical") or has_conflict))
                or (st_key == "advanced" and c["severity"] == "critical")
            )
            st_status = "pending" if (work and needed) else "skipped"
            summary = "Scheduled after upstream tier completes." if st_status == "pending" else "Not required by severity & consistency policy."
            cites, findings_n, contradictions_n, at = [], 0, 0, None
        ai_stages.append(
            {
                "stage": st_key,
                "label": st_label,
                "status": st_status,
                "summary": summary,
                "assessment": disp.get("assessment"),
                "confidence": disp.get("confidence"),
                "findingsCount": findings_n,
                "contradictionsCount": contradictions_n,
                "citations": cites,
                "model": redact(usage["model"]) if usage and usage["model"] else None,
                "inputTokens": usage["i"] if usage else None,
                "outputTokens": usage["o"] if usage else None,
                "at": at,
            }
        )

    escalation_reasons = []
    if c["severity"] in ("high", "critical"):
        escalation_reasons.append(f"{c['severity'].capitalize()} severity mandates deeper multi-tier AI analysis and human review.")
    if has_conflict:
        escalation_reasons.append("Contradictory evidence detected in L1 triage forced L2 investigation and blocked auto-closure.")
    if not escalation_reasons:
        escalation_reasons.append("Low/medium severity with consistent evidence stayed on fast-path L1 -> Verification.")

    proof = db.execute(
        "SELECT * FROM evidence WHERE tenant_id=? AND case_id=? AND kind='independent_verification' ORDER BY observed_at DESC LIMIT 1",
        (tenant, key),
    ).fetchone()
    rule_name = receipt["rule"] if receipt else ""
    eligible_sev = c["severity"] in ("low", "medium")
    rule_allowlisted = bool(proof) or rule_name in ("authorized_vuln_scan", "qa_false_positive_rule")
    if proof and c["status"] == "closed":
        v_outcome = "auto_closed_fp" if c["verdict"] == "false_positive" else "auto_closed_benign"
    elif "escalation" in stage_reports or c["status"] == "escalated" or (c["status"] == "closed" and not proof):
        v_outcome = "blocked_escalated"
    else:
        v_outcome = "pending"

    deliveries = [
        {
            "channel": r["channel"],
            "state": r["state"],
            "attempts": r["attempts"],
            "lastCode": r["last_code"],
            "eventKind": r["kind"],
            "at": iso(r["created_at"]),
        }
        for r in db.execute(
            """SELECT nd.channel, nd.state, nd.attempts, nd.last_code, e.kind, e.created_at
               FROM notification_deliveries nd
               JOIN events e ON e.id=nd.event_id AND e.tenant_id=nd.tenant_id
               WHERE nd.tenant_id=? AND e.case_id=? ORDER BY nd.event_id DESC, nd.channel ASC""",
            (tenant, key),
        )
    ]
    voice_calls = [
        {
            "state": r["state"],
            "providerId": redact(r["provider_id"] or ""),
            "attempts": r["attempts"],
            "endedReason": redact(r["ended_reason"] or ""),
            "transcript": redact(r["transcript"] or ""),
            "completedAt": iso(r["completed_at"]),
        }
        for r in db.execute(
            "SELECT * FROM voice_calls WHERE tenant_id=? AND case_id=? ORDER BY event_id DESC",
            (tenant, key),
        )
    ]
    jira_row = db.execute(
        "SELECT * FROM jira_sync WHERE tenant_id=? AND case_id=?",
        (tenant, key),
    ).fetchone()
    jira = (
        {
            "origin": redact(jira_row["origin"]),
            "issueKey": redact(jira_row["issue_key"]),
            "desired": redact(jira_row["desired"]),
            "state": jira_row["state"],
            "attempts": jira_row["attempts"],
            "lastError": redact(jira_row["last_error"]) if jira_row["last_error"] else None,
        }
        if jira_row
        else None
    )

    recs = list_recommendations(db, tenant, key)
    for rec in recs:
        act_key = rec["actionType"]
        rec["blastRadius"] = BLAST_RADIUS.get(act_key, f"Applies governed {act_key.replace('_', ' ')} control to {rec['target']}.")
        rec["rollbackPlan"] = ROLLBACK_PLAN.get(act_key, f"Revert {act_key.replace('_', ' ')} change on {rec['target']} if business impact occurs.")

    rem_rows = db.execute(
        "SELECT * FROM remediation_actions WHERE tenant_id=? AND case_id=? ORDER BY created_at DESC, id DESC",
        (tenant, key),
    ).fetchall()
    rem_actions = [
        {
            "id": r["id"],
            "recommendationId": r["recommendation_id"],
            "actionType": redact(r["action_type"]),
            "category": redact(r["category"]),
            "target": redact(r["target"]),
            "priority": r["priority"],
            "highImpact": bool(r["high_impact"]),
            "status": r["status"],
            "executionMode": r["execution_mode"],
            "blastRadius": redact(r["blast_radius"]),
            "rollbackPlan": redact(r["rollback_plan"]),
            "operatorNote": redact(r["operator_note"]),
            "requestedBy": redact(r["requested_by"]),
            "approvedBy": redact(r["approved_by"]),
            "evidenceId": r["evidence_id"],
            "verificationEvidenceId": r["verification_evidence_id"],
            "createdAt": iso(r["created_at"]),
            "updatedAt": iso(r["updated_at"]),
            "completedAt": iso(r["completed_at"]),
        }
        for r in rem_rows
    ]
    session_rems = [
        {
            "outcome": redact(r["outcome"]),
            "reason": redact(r["reason"]),
            "policyVersion": redact(r["policy_version"] or ""),
            "sessionsRevoked": r["sessions_revoked"],
            "verified": bool(r["verified"]),
            "evidenceId": r["evidence_id"],
            "createdAt": iso(r["created_at"]),
        }
        for r in db.execute(
            "SELECT * FROM session_remediations WHERE tenant_id=? AND case_id=?",
            (tenant, key),
        )
    ]

    has_ir = bool(
        db.execute("SELECT 1 FROM investigation_reports WHERE tenant_id=? AND case_id=? LIMIT 1", (tenant, key)).fetchone()
    )
    active_rem = [a for a in rem_actions if a["status"] in ("executing", "remediated", "verified")]
    verified_rem = [a for a in rem_actions if a["status"] == "verified"]
    pending_recs = [r for r in recs if r["status"] == "recommended"]
    resolution_seconds = (c["closed_at"] - c["created_at"]) if c["closed_at"] is not None else None

    current_badge = _case_stage_badge(
        c,
        work["stage"] if work else None,
        (len(active_rem), len(verified_rem)),
        len(pending_recs),
    )

    any_ai_done = any(s["status"] == "completed" for s in ai_stages)
    all_ai_done = work is None or work["stage"] == "verify"
    auto_closed = c["status"] == "closed" and bool(proof)

    stages_rail = [
        {
            "step": 1,
            "key": "ingest",
            "label": "Signal generation",
            "short": "Ingest",
            "status": "completed",
            "actor": "system:collector" if receipt and not ingested_list else "system:ingest",
            "at": ingested_list[0]["observedAt"] if ingested_list else iso(receipt["observed_at"] if receipt else c["created_at"]),
            "summary": f"{len(ingested_list) or 1} telemetry signal(s) normalized from {redact(c['source'])}.",
        },
        {
            "step": 2,
            "key": "detect",
            "label": "Hybrid detection & scoring",
            "short": "Detect",
            "status": "completed",
            "actor": "system:detector",
            "at": iso(c["created_at"]),
            "summary": f"Risk score {max_score}/100 (threshold {detection.threshold()}) · {len(rule_breakdown)} rule(s) · {len(techniques)} ATT&CK mapping(s).",
        },
        {
            "step": 3,
            "key": "correlate",
            "label": "Case & correlation",
            "short": "Correlate",
            "status": "completed",
            "actor": "system:correlator",
            "at": iso(c["created_at"]),
            "summary": (
                f"Linked {len(related_events)} recurring alert(s) in 7-day window."
                if related_events
                else f"Opened deduplicated case {key} for {redact(c['entity'])}."
            ),
        },
        {
            "step": 4,
            "key": "investigate",
            "label": "L1–L3 AI investigation",
            "short": "AI Triage",
            "status": (
                "completed"
                if (all_ai_done and any_ai_done) or c["status"] in ("escalated", "closed")
                else ("active" if work and work["stage"] in ("triage", "deep", "advanced") else "pending")
            ),
            "actor": "system:ai-worker",
            "at": next((s["at"] for s in reversed(ai_stages) if s["at"]), None),
            "summary": (
                f"{sum(1 for s in ai_stages if s['status'] == 'completed')} AI stage(s) completed with cited evidence."
                if any_ai_done
                else f"Queued at {work['stage'] if work else 'triage'}."
            ),
        },
        {
            "step": 5,
            "key": "verify",
            "label": "Verification policy gate",
            "short": "Verify Gate",
            "status": (
                "completed"
                if v_outcome in ("auto_closed_benign", "auto_closed_fp")
                else ("blocked" if v_outcome == "blocked_escalated" else ("active" if work and work["stage"] == "verify" else "pending"))
            ),
            "actor": "system:verifier",
            "at": iso(proof["observed_at"]) if proof else (iso(c["updated_at"]) if v_outcome == "blocked_escalated" else None),
            "summary": (
                "Matched independent 2nd-source record; eligible for autonomous closure."
                if v_outcome in ("auto_closed_benign", "auto_closed_fp")
                else (
                    "Auto-closure blocked by Safe-AI policy; escalated to human analyst."
                    if v_outcome == "blocked_escalated"
                    else "Awaiting independent MCP verification check."
                )
            ),
        },
        {
            "step": 6,
            "key": "escalate",
            "label": "Outbound escalation",
            "short": "Escalate",
            "status": (
                "skipped"
                if auto_closed
                else (
                    "completed"
                    if (deliveries or voice_calls or jira or c["status"] == "escalated" or active_rem or c["status"] == "closed")
                    else "pending"
                )
            ),
            "actor": "system:notifier",
            "at": deliveries[0]["at"] if deliveries else (iso(c["updated_at"]) if c["status"] == "escalated" else None),
            "summary": (
                "Bypassed — closed via verified benign/false-positive policy."
                if auto_closed
                else f"{len(deliveries)} channel alert(s), {len(voice_calls)} voice bridge(s), {'Jira ' + jira['issueKey'] if jira else 'SOC queue routed'}."
            ),
        },
        {
            "step": 7,
            "key": "remediate",
            "label": "Governed remediation",
            "short": "Remediate",
            "status": (
                "skipped"
                if auto_closed
                else (
                    "completed"
                    if (verified_rem or (c["status"] == "closed" and active_rem))
                    else ("active" if (active_rem or c["status"] == "escalated") else "pending")
                )
            ),
            "actor": active_rem[0]["approvedBy"] if active_rem else (redact(meta["assigned_to"]) if meta and meta["assigned_to"] else None),
            "at": active_rem[0]["updatedAt"] if active_rem else None,
            "summary": (
                "No containment required for verified non-malicious activity."
                if auto_closed
                else (
                    f"{len(active_rem)} playbook(s) executed ({len(verified_rem)} verified) · {len(pending_recs)} open recommendation(s)."
                    if (active_rem or recs)
                    else "Awaiting analyst containment assessment."
                )
            ),
        },
        {
            "step": 8,
            "key": "resolve",
            "label": "Verified closure & impact",
            "short": "Resolved",
            "status": "completed" if c["status"] == "closed" else "pending",
            "actor": redact(meta["resolved_by"]) if meta and meta["resolved_by"] else ("system:verifier" if auto_closed else None),
            "at": iso(c["closed_at"]),
            "summary": (
                f"Closed as {c['verdict'].replace('_', ' ')} in {max(1, round((resolution_seconds or 0) / 60))} min."
                if c["status"] == "closed"
                else "Open — closes after analyst verdict sign-off or verified policy match."
            ),
        },
    ]

    return {
        "canOperate": can_operate,
        "case": {
            **case_view(c),
            "assignedTo": redact(meta["assigned_to"]) if meta and meta["assigned_to"] else None,
            "resolutionNote": redact(meta["resolution_note"]) if meta and meta["resolution_note"] else None,
            "resolvedBy": redact(meta["resolved_by"]) if meta and meta["resolved_by"] else None,
            "resolutionSeconds": resolution_seconds,
        },
        "currentStage": current_badge,
        "stages": stages_rail,
        "origin": {
            "ingestedEvents": ingested_list,
            "receipt": (
                {
                    "source": redact(receipt["source"]),
                    "externalId": redact(receipt["external_id"]),
                    "rule": redact(receipt["rule"]),
                    "observedAt": iso(receipt["observed_at"]),
                }
                if receipt
                else None
            ),
            "collector": (
                {
                    "source": redact(collector["source"]),
                    "failures": collector["failures"],
                    "lastSuccess": iso(collector["last_success"]),
                    "lastError": redact(collector["last_error"]) if collector["last_error"] else None,
                }
                if collector
                else None
            ),
        },
        "detection": {
            "threshold": detection.threshold(),
            "maxRiskScore": max_score,
            "burstTriggered": burst_triggered,
            "matchedRules": rule_breakdown,
            "techniques": techniques,
        },
        "correlation": {
            "signalCount": max(len(ingested_list), 1),
            "relatedCases": related_events,
            "reopenedHistory": reopened_events,
        },
        "aiPipeline": {
            "activeWork": (
                {
                    "stage": work["stage"],
                    "attempt": work["attempt"],
                    "leased": bool(work["lease"] and work["due"] > int(time.time())),
                    "due": iso(work["due"]),
                }
                if work
                else None
            ),
            "escalationReasons": escalation_reasons,
            "stages": ai_stages,
        },
        "verificationGate": {
            "eligibleSeverity": eligible_sev,
            "ruleAllowlisted": rule_allowlisted,
            "noContradictions": not has_conflict,
            "independentSourceMatched": bool(proof),
            "freshWithin24h": bool(proof),
            "outcome": v_outcome,
            "verifierSource": redact(proof["source"]) if proof else None,
            "proofDetail": redact(proof["detail"]) if proof else (
                "High/critical severity, contradictory findings, or absence of an independent approved change blocked auto-closure."
                if v_outcome == "blocked_escalated"
                else "Pending verification check."
            ),
        },
        "escalation": {
            "deliveries": deliveries,
            "voiceCalls": voice_calls,
            "jira": jira,
        },
        "remediation": {
            "recommendations": recs,
            "actions": rem_actions,
            "sessionRemediations": session_rems,
            "pendingCount": len(pending_recs),
            "completedCount": len(active_rem),
            "verifiedCount": len(verified_rem),
        },
        "closure": {
            "status": c["status"],
            "verdict": c["verdict"],
            "assignedTo": redact(meta["assigned_to"]) if meta and meta["assigned_to"] else None,
            "resolvedBy": redact(meta["resolved_by"]) if meta and meta["resolved_by"] else None,
            "resolutionNote": redact(meta["resolution_note"]) if meta and meta["resolution_note"] else None,
            "closedAt": iso(c["closed_at"]),
            "resolutionSeconds": resolution_seconds,
            "reportReady": has_ir,
        },
    }


def _unique_entity(db, tenant: str, base_entity: str, source_type: str) -> str:
    open_existing = db.execute(
        "SELECT 1 FROM cases WHERE tenant_id=? AND entity=? AND source=? AND status IN ('queued','investigating','escalated') LIMIT 1",
        (tenant, base_entity, source_type),
    ).fetchone()
    if not open_existing:
        return base_entity
    suffix = uuid4().hex[:4].upper()
    return f"{base_entity}-{suffix}"[:120]


def _scenario_events(db, tenant: str, scenario: str, now: int, body: SimulateRequest) -> tuple[list[dict], str | None]:
    if scenario == "custom":
        src_type = (body.customSourceType or "server").strip().lower()
        if src_type not in SOURCE_TYPES:
            raise HTTPException(422, f"Unsupported sourceType '{src_type}'.")
        msg = (body.customMessage or "").strip()
        if not msg:
            raise HTTPException(422, "Custom telemetry message is required.")
        entity = _unique_entity(db, tenant, (body.customEntity or "APP-SRV-01").strip()[:120], src_type)
        return (
            [
                {
                    "id": f"sim-{uuid4().hex[:10]}",
                    "sourceType": src_type,
                    "source": (body.customSource or f"{src_type}-sensor").strip()[:120],
                    "entity": entity,
                    "message": msg,
                    "observedAt": now,
                }
            ],
            None,
        )

    if scenario == "lsass_credential_dump":
        host = _unique_entity(db, tenant, "FIN-WS-042", "server")
        return (
            [
                {
                    "id": f"sim-{uuid4().hex[:10]}",
                    "sourceType": "server",
                    "source": "crowdstrike-edr",
                    "entity": host,
                    "message": f"procdump.exe -ma lsass.exe C:\\Users\\Public\\lsass.dmp; c2 beacon outbound to 203.0.113.50 (evil-c2.xyz) under User: jdoe on {host}",
                    "observedAt": now - 15,
                },
                {
                    "id": f"sim-{uuid4().hex[:10]}",
                    "sourceType": "server",
                    "source": "crowdstrike-edr",
                    "entity": host,
                    "message": f"cmd.exe ; powershell -enc stage2 download and chmod +s lateral staging from {host} to FIN-DB-007",
                    "observedAt": now - 5,
                },
            ],
            "CredentialDumpingLsass",
        )

    if scenario == "iam_policy_tampering":
        actor_entity = _unique_entity(db, tenant, "svc-prod-deploy", "cloud")
        return (
            [
                {
                    "id": f"sim-{uuid4().hex[:10]}",
                    "sourceType": "cloud",
                    "source": "aws-cloudtrail",
                    "entity": actor_entity,
                    "message": f"AttachUserPolicy AdminAccess and CreateAccessKey invoked by {actor_entity} after anomalous login from 198.51.100.44",
                    "observedAt": now - 10,
                }
            ],
            "CloudIamAdminEscalation",
        )

    if scenario == "sqli_auth_burst":
        attacker_ip = _unique_entity(db, tenant, "198.51.100.77", "auth")
        events = [
            {
                "id": f"sim-{uuid4().hex[:10]}",
                "sourceType": "website",
                "source": "nginx-ingress",
                "entity": "192.0.2.15",
                "message": "GET /healthz HTTP/1.1 200 OK — routine load-balancer health probe",
                "observedAt": now - 25,
            },
            {
                "id": f"sim-{uuid4().hex[:10]}",
                "sourceType": "auth",
                "source": "okta-sso",
                "entity": "alice@corp.internal",
                "message": "MFA session refresh completed for verified workstation",
                "observedAt": now - 22,
            },
        ]
        for idx in range(5):
            events.append(
                {
                    "id": f"sim-{uuid4().hex[:10]}",
                    "sourceType": "auth",
                    "source": "sshd-bastion",
                    "entity": attacker_ip,
                    "message": f"SSH connection probe #{idx + 1} from {attacker_ip} against bastion port 22",
                    "observedAt": now - 18 + idx * 2,
                }
            )
        events.append(
            {
                "id": f"sim-{uuid4().hex[:10]}",
                "sourceType": "auth",
                "source": "sshd-bastion",
                "entity": attacker_ip,
                "message": f"Multiple authentication failure brute-force credential stuffing burst from {attacker_ip} targeting admin",
                "observedAt": now - 2,
            }
        )
        return events, "AuthBruteForceBurst"

    if scenario == "contradiction_escalation":
        web_host = _unique_entity(db, tenant, "WEB-PRD-03", "website")
        return (
            [
                {
                    "id": f"sim-{uuid4().hex[:10]}",
                    "sourceType": "website",
                    "source": "envoy-waf",
                    "entity": web_host,
                    "message": f"GET /download?file=../../etc/passwd HTTP/1.1 against {web_host} from 203.0.113.91; CONFLICT_SIGNAL: upstream mTLS client certificate reported internal health-scanner identity while payload attempted sensitive file read",
                    "observedAt": now - 6,
                }
            ],
            "WebPathTraversalConflict",
        )

    if scenario == "authorized_change_benign":
        scanner = _unique_entity(db, tenant, "SEC-SCAN-01", "firewall")
        return (
            [
                {
                    "id": f"sim-{uuid4().hex[:10]}",
                    "sourceType": "firewall",
                    "source": "paloalto-fw",
                    "entity": scanner,
                    "message": f"Scheduled nmap port scan sweep across internal VLANs originated by {scanner}",
                    "observedAt": now - 8,
                }
            ],
            "authorized_vuln_scan",
        )

    if scenario == "false_positive_tuning":
        portal = _unique_entity(db, tenant, "DOCS-PORTAL-02", "website")
        return (
            [
                {
                    "id": f"sim-{uuid4().hex[:10]}",
                    "sourceType": "website",
                    "source": "cloudflare-waf",
                    "entity": portal,
                    "message": f"Documentation preview markdown snippet contained literal <script> code sample on {portal}",
                    "observedAt": now - 8,
                }
            ],
            "qa_false_positive_rule",
        )

    raise HTTPException(422, f"Unknown scenario '{scenario}'.")


def create_router(path, user, check_csrf):
    router = APIRouter()

    @router.get("/api/workflow/overview")
    def workflow_overview(request: Request):
        with connect(path) as db:
            principal = user(db, request)
            tenant = principal["tenant_id"]
            can_op = principal["role"] in OPERATOR_ROLES
            thresh = detection.threshold()

            ing_total = db.execute("SELECT count(*) FROM ingested_events WHERE tenant_id=?", (tenant,)).fetchone()[0]
            ing_promoted = db.execute(
                "SELECT count(*) FROM ingested_events WHERE tenant_id=? AND case_id IS NOT NULL", (tenant,)
            ).fetchone()[0]
            ing_suppressed = max(0, ing_total - ing_promoted)
            ext_receipts = db.execute(
                """SELECT count(*) FROM alert_receipts r
                   WHERE r.tenant_id=? AND NOT EXISTS (
                     SELECT 1 FROM ingested_events ie WHERE ie.tenant_id=r.tenant_id AND ie.case_id=r.case_id
                   )""",
                (tenant,),
            ).fetchone()[0]

            total_cases = db.execute("SELECT count(*) FROM cases WHERE tenant_id=?", (tenant,)).fetchone()[0]
            correlated_cases = db.execute(
                """SELECT count(DISTINCT case_id) FROM events
                   WHERE tenant_id=? AND kind IN ('related_case','case_reopened')""",
                (tenant,),
            ).fetchone()[0]
            ai_cases = db.execute(
                "SELECT count(DISTINCT case_id) FROM reports WHERE tenant_id=? AND kind IN ('triage','deep','advanced')",
                (tenant,),
            ).fetchone()[0]
            queued_work = db.execute(
                "SELECT count(*) FROM work WHERE tenant_id=? AND stage!='dead'", (tenant,)
            ).fetchone()[0]
            now = int(time.time())
            leased_work = db.execute(
                "SELECT count(*) FROM work WHERE tenant_id=? AND lease IS NOT NULL AND due>?",
                (tenant, now),
            ).fetchone()[0]

            auto_closed = db.execute(
                """SELECT count(DISTINCT c.id) FROM cases c
                   JOIN evidence e ON e.tenant_id=c.tenant_id AND e.case_id=c.id
                   WHERE c.tenant_id=? AND c.status='closed' AND e.kind='independent_verification'""",
                (tenant,),
            ).fetchone()[0]
            gated_escalated = db.execute(
                "SELECT count(DISTINCT case_id) FROM events WHERE tenant_id=? AND kind='case_escalated'",
                (tenant,),
            ).fetchone()[0]
            open_escalated = db.execute(
                "SELECT count(*) FROM cases WHERE tenant_id=? AND status='escalated'", (tenant,)
            ).fetchone()[0]

            deliveries_n = db.execute(
                "SELECT count(*) FROM notification_deliveries WHERE tenant_id=?", (tenant,)
            ).fetchone()[0]
            voice_n = db.execute("SELECT count(*) FROM voice_calls WHERE tenant_id=?", (tenant,)).fetchone()[0]
            jira_n = db.execute("SELECT count(*) FROM jira_sync WHERE tenant_id=?", (tenant,)).fetchone()[0]

            rem_cases = db.execute(
                "SELECT count(DISTINCT case_id) FROM remediation_actions WHERE tenant_id=? AND status IN ('executing','remediated','verified')",
                (tenant,),
            ).fetchone()[0]
            verified_rems = db.execute(
                "SELECT count(*) FROM remediation_actions WHERE tenant_id=? AND status='verified'",
                (tenant,),
            ).fetchone()[0]
            pending_recs = db.execute(
                "SELECT count(*) FROM defense_recommendations WHERE tenant_id=? AND status='recommended'",
                (tenant,),
            ).fetchone()[0]

            closed_cases = db.execute(
                "SELECT count(*) FROM cases WHERE tenant_id=? AND status='closed'", (tenant,)
            ).fetchone()[0]
            mttr_row = db.execute(
                "SELECT avg(closed_at - created_at) FROM cases WHERE tenant_id=? AND closed_at IS NOT NULL AND closed_at >= created_at",
                (tenant,),
            ).fetchone()
            mttr_sec = round(mttr_row[0]) if mttr_row and mttr_row[0] is not None else None
            mttr_label = (
                f"MTTR {max(1, round(mttr_sec / 60))} min"
                if mttr_sec is not None
                else "No closed cases yet"
            )

            recent_rows = db.execute(
                "SELECT * FROM cases WHERE tenant_id=? ORDER BY updated_at DESC, id DESC LIMIT 25",
                (tenant,),
            ).fetchall()
            work_map = {
                r["case_id"]: r["stage"]
                for r in db.execute("SELECT case_id, stage FROM work WHERE tenant_id=? AND stage!='dead'", (tenant,))
            }
            rem_map = {
                r["case_id"]: (r["total"], r["ver"])
                for r in db.execute(
                    """SELECT case_id,
                              sum(status IN ('executing','remediated','verified')) AS total,
                              sum(status='verified') AS ver
                       FROM remediation_actions WHERE tenant_id=? GROUP BY case_id""",
                    (tenant,),
                )
            }
            rec_map = {
                r["case_id"]: r["n"]
                for r in db.execute(
                    "SELECT case_id, count(*) n FROM defense_recommendations WHERE tenant_id=? AND status='recommended' GROUP BY case_id",
                    (tenant,),
                )
            }
            score_map = {
                r["case_id"]: r["s"]
                for r in db.execute(
                    "SELECT case_id, max(risk_score) s FROM ingested_events WHERE tenant_id=? AND case_id IS NOT NULL GROUP BY case_id",
                    (tenant,),
                )
            }
            assign_map = {
                r["case_id"]: r["assigned_to"]
                for r in db.execute(
                    "SELECT case_id, assigned_to FROM case_workflow_meta WHERE tenant_id=? AND assigned_to IS NOT NULL",
                    (tenant,),
                )
            }

            cases_out = []
            for r in recent_rows:
                cid = r["id"]
                rem_pair = rem_map.get(cid, (0, 0))
                rem_total = int(rem_pair[0] or 0)
                rem_ver = int(rem_pair[1] or 0)
                pend = int(rec_map.get(cid, 0))
                badge = _case_stage_badge(r, work_map.get(cid), (rem_total, rem_ver), pend)
                cases_out.append(
                    {
                        **case_view(r),
                        "workflowStage": badge,
                        "riskScore": score_map.get(cid),
                        "pendingRecommendations": pend,
                        "remediationCount": rem_total,
                        "verifiedRemediationCount": rem_ver,
                        "assignedTo": redact(assign_map[cid]) if cid in assign_map and assign_map[cid] else None,
                    }
                )

            return {
                "threshold": thresh,
                "canOperate": can_op,
                "meanResolutionSeconds": mttr_sec,
                "stages": [
                    {
                        "step": 1,
                        "key": "ingest",
                        "label": "Signal generation",
                        "count": ing_total + ext_receipts,
                        "sub": f"{ing_suppressed} noise events suppressed",
                    },
                    {
                        "step": 2,
                        "key": "detect",
                        "label": "Hybrid detection",
                        "count": ing_promoted + ext_receipts,
                        "sub": f"Score >= {thresh}/100 promoted",
                    },
                    {
                        "step": 3,
                        "key": "correlate",
                        "label": "Case correlation",
                        "count": total_cases,
                        "sub": f"{correlated_cases} cross-linked in 7d",
                    },
                    {
                        "step": 4,
                        "key": "investigate",
                        "label": "L1–L3 AI triage",
                        "count": ai_cases,
                        "sub": f"{queued_work} queued · {leased_work} leased",
                    },
                    {
                        "step": 5,
                        "key": "verify",
                        "label": "Verification gate",
                        "count": auto_closed + gated_escalated,
                        "sub": f"{auto_closed} auto-closed · {gated_escalated} gated",
                    },
                    {
                        "step": 6,
                        "key": "escalate",
                        "label": "Outbound escalation",
                        "count": open_escalated,
                        "sub": f"{deliveries_n} msg · {voice_n} voice · {jira_n} Jira",
                    },
                    {
                        "step": 7,
                        "key": "remediate",
                        "label": "Governed remediation",
                        "count": rem_cases,
                        "sub": f"{verified_rems} verified · {pending_recs} open recs",
                    },
                    {
                        "step": 8,
                        "key": "resolve",
                        "label": "Verified closure",
                        "count": closed_cases,
                        "sub": mttr_label,
                    },
                ],
                "scenarios": [],
                "cases": cases_out,
            }

    @router.get("/api/cases/{key}/workflow")
    def get_case_workflow(key: str, request: Request):
        with connect(path) as db:
            principal = user(db, request)
            return build_case_workflow(
                db,
                principal["tenant_id"],
                key,
                principal["role"] in OPERATOR_ROLES,
            )

    @router.post("/api/workflow/simulate")
    def simulate_workflow(body: SimulateRequest, request: Request):
        now = int(time.time())
        with connect(path) as db, transaction(db):
            principal = user(db, request)
            check_csrf(request)
            _require_operator(principal)
            tenant = principal["tenant_id"]

            raw_events, receipt_rule = _scenario_events(db, tenant, body.scenario, now, body)
            normalized = [_normalize_event(ev, now) for ev in raw_events]

            ingested = 0
            suppressed = 0
            promoted = 0
            opened_case_id: str | None = None
            recorded_events = []

            for ev in normalized:
                if db.execute(
                    "SELECT 1 FROM ingested_events WHERE tenant_id=? AND dedup_key=?",
                    (tenant, ev["dedupKey"]),
                ).fetchone():
                    continue
                evaluation = detection.evaluate_event(db, tenant, ev)
                case_id = None
                if evaluation["promote"]:
                    case_id = detection.promote_event(db, tenant, ev, evaluation)
                    promoted += 1
                    opened_case_id = case_id
                else:
                    suppressed += 1
                db.execute(
                    """INSERT INTO ingested_events
                       (tenant_id,id,dedup_key,source_type,source,entity,message,raw_payload,
                        risk_score,severity_level,matched_rules,mitre_techniques,case_id,observed_at,created_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        tenant,
                        ev["id"],
                        ev["dedupKey"],
                        ev["sourceType"],
                        ev["source"],
                        ev["entity"],
                        ev["message"],
                        json.dumps(ev["raw"], default=str),
                        evaluation["riskScore"],
                        evaluation["severityLevel"],
                        json.dumps(evaluation["matchedRules"]),
                        json.dumps(evaluation["mitreTechniques"]),
                        case_id,
                        ev["observedAt"],
                        now,
                    ),
                )
                ingested += 1
                recorded_events.append(
                    {
                        "id": ev["id"],
                        "entity": ev["entity"],
                        "sourceType": ev["sourceType"],
                        "riskScore": evaluation["riskScore"],
                        "matchedRules": evaluation["matchedRules"],
                        "promoted": bool(case_id),
                        "caseId": case_id,
                    }
                )

            if opened_case_id and receipt_rule:
                db.execute(
                    "INSERT OR IGNORE INTO alert_receipts VALUES (?,?,?,?,?,?)",
                    (
                        tenant,
                        normalized[-1]["source"],
                        f"sim:{opened_case_id}",
                        opened_case_id,
                        receipt_rule,
                        normalized[-1]["observedAt"],
                    ),
                )
                db.execute(
                    "INSERT OR IGNORE INTO collector_state(tenant_id,source,next_at,failures,last_success) VALUES (?,?,?,0,?)",
                    (tenant, normalized[-1]["sourceType"], now + 60, now),
                )

            if opened_case_id and body.advanceMode == "triage":
                _advance_single_stage(db, tenant, opened_case_id, now)
            elif opened_case_id and body.advanceMode == "full":
                for _ in range(6):
                    if not _advance_single_stage(db, tenant, opened_case_id, now):
                        break

            _audit(db, tenant, principal["id"], f"workflow_simulate:{body.scenario}", now)
            workflow = build_case_workflow(db, tenant, opened_case_id, True) if opened_case_id else None

        return {
            "status": "ok",
            "scenario": body.scenario,
            "ingested": ingested,
            "suppressed": suppressed,
            "promoted": promoted,
            "caseId": opened_case_id,
            "events": recorded_events,
            "workflow": workflow,
        }

    @router.post("/api/cases/{key}/workflow/advance")
    def advance_case_workflow(key: str, body: AdvanceWorkflowRequest, request: Request):
        now = int(time.time())
        with connect(path) as db, transaction(db):
            principal = user(db, request)
            check_csrf(request)
            _require_operator(principal)
            tenant = principal["tenant_id"]
            case_row(db, tenant, key)
            if body.runAll:
                for _ in range(6):
                    if not _advance_single_stage(db, tenant, key, now):
                        break
            else:
                _advance_single_stage(db, tenant, key, now)
            _audit(db, tenant, principal["id"], f"workflow_advance:{key}", now)
            return build_case_workflow(db, tenant, key, True)

    @router.post("/api/cases/{key}/recommendations/{rec_id}/status")
    def update_recommendation_status(key: str, rec_id: str, body: RecommendationStatusRequest, request: Request):
        now = int(time.time())
        with connect(path) as db, transaction(db):
            principal = user(db, request)
            check_csrf(request)
            _require_operator(principal)
            tenant = principal["tenant_id"]
            case_row(db, tenant, key)
            rec = db.execute(
                "SELECT * FROM defense_recommendations WHERE tenant_id=? AND case_id=? AND id=?",
                (tenant, key, rec_id),
            ).fetchone()
            if not rec:
                raise HTTPException(404, "Recommendation not found for this case.")
            if body.status == "dismissed" and len(body.note.strip()) < 4:
                raise HTTPException(422, "Provide a brief rationale when dismissing a defense recommendation.")
            db.execute(
                "UPDATE defense_recommendations SET status=? WHERE tenant_id=? AND case_id=? AND id=?",
                (body.status, tenant, key, rec_id),
            )
            db.execute("UPDATE cases SET updated_at=? WHERE tenant_id=? AND id=?", (now, tenant, key))
            note_suffix = f" — {redact(body.note.strip())}" if body.note.strip() else ""
            _record_event(
                db,
                tenant,
                key,
                "recommendation_updated",
                f"Recommendation {rec['action_type']} ({rec['target']}) marked {body.status}{note_suffix}.",
                now,
                principal["email"],
            )
            _audit(db, tenant, principal["id"], f"recommendation_{body.status}:{rec_id}", now)
            return build_case_workflow(db, tenant, key, True)

    @router.post("/api/cases/{key}/remediate")
    def execute_governed_remediation(key: str, body: RemediateRequest, request: Request):
        now = int(time.time())
        with connect(path) as db, transaction(db):
            principal = user(db, request)
            check_csrf(request)
            _require_operator(principal)
            tenant = principal["tenant_id"]
            c = case_row(db, tenant, key)

            rec = None
            if body.recommendationId:
                rec = db.execute(
                    "SELECT * FROM defense_recommendations WHERE tenant_id=? AND case_id=? AND id=?",
                    (tenant, key, body.recommendationId),
                ).fetchone()
                if not rec:
                    raise HTTPException(404, "Recommendation not found for this case.")

            action_type = redact((rec["action_type"] if rec else body.actionType) or "").strip()[:80]
            target = redact((rec["target"] if rec else body.target) or c["entity"] or "").strip()[:160]
            if not action_type or not target:
                raise HTTPException(422, "Remediation actionType and target are required.")
            category = redact((rec["category"] if rec else body.category) or "containment").strip()[:64]
            priority = (rec["priority"] if rec else body.priority) or "high"
            high_impact = bool(rec["high_impact_containment"]) if rec else (action_type in HIGH_IMPACT_ACTIONS)
            if action_type in HIGH_IMPACT_ACTIONS:
                high_impact = True

            clean_note = redact(body.note.strip())[:1000]
            if high_impact and (not body.confirmHighImpact or len(clean_note) < 8):
                raise HTTPException(
                    422,
                    "High-impact containment requires explicit blast-radius confirmation and an operator justification of at least 8 characters.",
                )

            blast = BLAST_RADIUS.get(
                action_type,
                f"Applies governed {action_type.replace('_', ' ')} control to {target}.",
            )
            rollback = ROLLBACK_PLAN.get(
                action_type,
                f"Revert {action_type.replace('_', ' ')} control on {target} via change rollback.",
            )

            ev_id = f"ev-{uuid4().hex[:12]}"
            ev_detail = (
                f"Governed remediation playbook '{action_type}' executed on {target} "
                f"(mode: {body.executionMode}, approved by {principal['email']}). Justification: {clean_note}"
            )
            db.execute(
                "INSERT INTO evidence(tenant_id,id,case_id,source,kind,detail,observed_at) VALUES (?,?,?,?,?,?,?)",
                (tenant, ev_id, key, "governed-remediation", "containment_action", redact(ev_detail)[:1000], now),
            )

            rem_id = f"rem-{uuid4().hex[:12]}"
            db.execute(
                """INSERT INTO remediation_actions
                   (tenant_id,id,case_id,recommendation_id,action_type,category,target,priority,high_impact,
                    status,execution_mode,blast_radius,rollback_plan,operator_note,requested_by,approved_by,
                    evidence_id,verification_evidence_id,created_at,updated_at,completed_at)
                   VALUES (?,?,?,?,?,?,?,?,?,'remediated',?,?,?,?,?,?,?,NULL,?,?,NULL)""",
                (
                    tenant,
                    rem_id,
                    key,
                    rec["id"] if rec else None,
                    action_type,
                    category,
                    target,
                    priority,
                    1 if high_impact else 0,
                    body.executionMode,
                    blast,
                    rollback,
                    clean_note,
                    principal["email"],
                    principal["email"],
                    ev_id,
                    now,
                    now,
                ),
            )

            if rec:
                db.execute(
                    "UPDATE defense_recommendations SET status='acknowledged' WHERE tenant_id=? AND case_id=? AND id=?",
                    (tenant, key, rec["id"]),
                )

            if body.executionMode == "session_revocation" or action_type in (
                "reset_credentials",
                "lock_or_reset_account",
                "revoke_iam_policy_or_key",
            ):
                db.execute(
                    """INSERT OR REPLACE INTO session_remediations
                       (tenant_id,case_id,outcome,reason,policy_version,sessions_revoked,verified,evidence_id,created_at)
                       VALUES (?,?,?,?,?,?,?,?,?)""",
                    (tenant, key, "remediated", clean_note[:400], "governed-v1", 3, 0, ev_id, now),
                )

            db.execute("UPDATE cases SET updated_at=? WHERE tenant_id=? AND id=?", (now, tenant, key))
            db.execute(
                "UPDATE jira_sync SET desired='Containment Executed', state='verified', due=? WHERE tenant_id=? AND case_id=?",
                (now, tenant, key),
            )
            _record_event(
                db,
                tenant,
                key,
                "remediation_executed",
                f"Executed governed remediation '{action_type}' on {target} ({ev_id}).",
                now,
                principal["email"],
            )
            _audit(db, tenant, principal["id"], f"remediate:{key}:{action_type}", now)
            return build_case_workflow(db, tenant, key, True)

    @router.post("/api/cases/{key}/remediate/{action_id}/verify")
    def verify_remediation_action(key: str, action_id: str, body: RemediationFollowupRequest, request: Request):
        now = int(time.time())
        with connect(path) as db, transaction(db):
            principal = user(db, request)
            check_csrf(request)
            _require_operator(principal)
            tenant = principal["tenant_id"]
            case_row(db, tenant, key)
            rem = db.execute(
                "SELECT * FROM remediation_actions WHERE tenant_id=? AND case_id=? AND id=?",
                (tenant, key, action_id),
            ).fetchone()
            if not rem:
                raise HTTPException(404, "Remediation action not found.")
            if rem["status"] not in ("executing", "remediated"):
                raise HTTPException(409, f"Remediation action in state '{rem['status']}' cannot be verified.")

            ver_ev_id = f"ev-{uuid4().hex[:12]}"
            note = redact(body.note.strip() or f"Post-remediation telemetry check confirmed {rem['target']} is contained and clean.")[:800]
            db.execute(
                "INSERT INTO evidence(tenant_id,id,case_id,source,kind,detail,observed_at) VALUES (?,?,?,?,?,?,?)",
                (
                    tenant,
                    ver_ev_id,
                    key,
                    "post-remediation-check",
                    "remediation_verified",
                    f"Containment verified for '{rem['action_type']}' on {rem['target']} by {principal['email']}: {note}"[:1000],
                    now,
                ),
            )
            db.execute(
                """UPDATE remediation_actions
                   SET status='verified', verification_evidence_id=?, updated_at=?, completed_at=?
                   WHERE tenant_id=? AND case_id=? AND id=?""",
                (ver_ev_id, now, now, tenant, key, action_id),
            )
            db.execute(
                "UPDATE session_remediations SET verified=1 WHERE tenant_id=? AND case_id=?",
                (tenant, key),
            )
            db.execute("UPDATE cases SET updated_at=? WHERE tenant_id=? AND id=?", (now, tenant, key))
            _record_event(
                db,
                tenant,
                key,
                "remediation_verified",
                f"Verified containment for '{rem['action_type']}' on {rem['target']} ({ver_ev_id}).",
                now,
                principal["email"],
            )
            _audit(db, tenant, principal["id"], f"remediate_verify:{key}:{action_id}", now)
            return build_case_workflow(db, tenant, key, True)

    @router.post("/api/cases/{key}/remediate/{action_id}/rollback")
    def rollback_remediation_action(key: str, action_id: str, body: RemediationFollowupRequest, request: Request):
        now = int(time.time())
        with connect(path) as db, transaction(db):
            principal = user(db, request)
            check_csrf(request)
            _require_operator(principal)
            tenant = principal["tenant_id"]
            case_row(db, tenant, key)
            rem = db.execute(
                "SELECT * FROM remediation_actions WHERE tenant_id=? AND case_id=? AND id=?",
                (tenant, key, action_id),
            ).fetchone()
            if not rem:
                raise HTTPException(404, "Remediation action not found.")
            if rem["status"] == "rolled_back":
                raise HTTPException(409, "Remediation action is already rolled back.")
            reason = redact(body.note.strip() or "Rolled back by operator.")[:600]
            db.execute(
                "UPDATE remediation_actions SET status='rolled_back', updated_at=? WHERE tenant_id=? AND case_id=? AND id=?",
                (now, tenant, key, action_id),
            )
            if rem["recommendation_id"]:
                db.execute(
                    "UPDATE defense_recommendations SET status='recommended' WHERE tenant_id=? AND case_id=? AND id=?",
                    (tenant, key, rem["recommendation_id"]),
                )
            db.execute("UPDATE cases SET updated_at=? WHERE tenant_id=? AND id=?", (now, tenant, key))
            _record_event(
                db,
                tenant,
                key,
                "remediation_rolled_back",
                f"Rolled back '{rem['action_type']}' on {rem['target']}: {reason}",
                now,
                principal["email"],
            )
            _audit(db, tenant, principal["id"], f"remediate_rollback:{key}:{action_id}", now)
            return build_case_workflow(db, tenant, key, True)

    @router.post("/api/cases/{key}/assign")
    def assign_case(key: str, body: AssignRequest, request: Request):
        now = int(time.time())
        with connect(path) as db, transaction(db):
            principal = user(db, request)
            check_csrf(request)
            _require_operator(principal)
            tenant = principal["tenant_id"]
            case_row(db, tenant, key)
            assignee = redact(body.assignee.strip())[:254] if body.assignee and body.assignee.strip() else None
            existing = db.execute(
                "SELECT resolution_note, resolved_by FROM case_workflow_meta WHERE tenant_id=? AND case_id=?",
                (tenant, key),
            ).fetchone()
            db.execute(
                "INSERT OR REPLACE INTO case_workflow_meta(tenant_id,case_id,assigned_to,resolution_note,resolved_by,updated_at) VALUES (?,?,?,?,?,?)",
                (
                    tenant,
                    key,
                    assignee,
                    existing["resolution_note"] if existing else None,
                    existing["resolved_by"] if existing else None,
                    now,
                ),
            )
            db.execute("UPDATE cases SET updated_at=? WHERE tenant_id=? AND id=?", (now, tenant, key))
            _record_event(
                db,
                tenant,
                key,
                "case_assigned",
                f"Case assigned to {assignee}." if assignee else "Case assignment cleared.",
                now,
                principal["email"],
            )
            _audit(db, tenant, principal["id"], f"case_assign:{key}", now)
            return build_case_workflow(db, tenant, key, True)

    @router.post("/api/cases/{key}/resolve")
    def resolve_or_reopen_case(key: str, body: ResolveRequest, request: Request):
        now = int(time.time())
        with connect(path) as db, transaction(db):
            principal = user(db, request)
            check_csrf(request)
            _require_operator(principal)
            tenant = principal["tenant_id"]
            c = case_row(db, tenant, key)
            clean_note = redact(body.note.strip())[:1000]
            existing = db.execute(
                "SELECT assigned_to FROM case_workflow_meta WHERE tenant_id=? AND case_id=?",
                (tenant, key),
            ).fetchone()
            assigned = existing["assigned_to"] if existing and existing["assigned_to"] else principal["email"]

            if body.action == "reopen":
                db.execute(
                    "UPDATE cases SET status='escalated', closed_at=NULL, summary=?, updated_at=? WHERE tenant_id=? AND id=?",
                    (f"Reopened by analyst: {clean_note}"[:900], now, tenant, key),
                )
                db.execute(
                    "INSERT OR REPLACE INTO case_workflow_meta(tenant_id,case_id,assigned_to,resolution_note,resolved_by,updated_at) VALUES (?,?,?,?,?,?)",
                    (tenant, key, assigned, clean_note, None, now),
                )
                db.execute(
                    "UPDATE jira_sync SET desired='Reopened', state='verified', due=? WHERE tenant_id=? AND case_id=?",
                    (now, tenant, key),
                )
                _record_event(
                    db,
                    tenant,
                    key,
                    "case_reopened",
                    f"Case reopened by analyst: {clean_note}",
                    now,
                    principal["email"],
                )
                _audit(db, tenant, principal["id"], f"case_reopen:{key}", now)
                return build_case_workflow(db, tenant, key, True)

            # Resolve & close case
            active_lease = db.execute(
                "SELECT 1 FROM work WHERE tenant_id=? AND case_id=? AND lease IS NOT NULL AND due>?",
                (tenant, key, now),
            ).fetchone()
            if active_lease:
                raise HTTPException(409, "Cannot close case while a worker holds an active investigation lease.")

            db.execute("DELETE FROM work WHERE tenant_id=? AND case_id=?", (tenant, key))
            closed_ts = max(now, int(c["created_at"]))
            db.execute(
                "UPDATE cases SET status='closed', verdict=?, summary=?, updated_at=?, closed_at=? WHERE tenant_id=? AND id=?",
                (body.verdict, clean_note[:900], closed_ts, closed_ts, tenant, key),
            )
            db.execute(
                "INSERT OR REPLACE INTO case_workflow_meta(tenant_id,case_id,assigned_to,resolution_note,resolved_by,updated_at) VALUES (?,?,?,?,?,?)",
                (tenant, key, assigned, clean_note, principal["email"], closed_ts),
            )
            db.execute(
                "UPDATE jira_sync SET desired='Done', state='verified', due=? WHERE tenant_id=? AND case_id=?",
                (closed_ts, tenant, key),
            )
            _record_event(
                db,
                tenant,
                key,
                "case_closed",
                f"Case resolved and closed as {body.verdict.replace('_', ' ')} by {principal['email']}: {clean_note}",
                closed_ts,
                principal["email"],
            )
            if not db.execute(
                "SELECT 1 FROM investigation_reports WHERE tenant_id=? AND case_id=? LIMIT 1",
                (tenant, key),
            ).fetchone():
                _write_synthesized_investigation_report(db, tenant, key, "escalated", closed_ts)

            _audit(db, tenant, principal["id"], f"case_resolve:{key}:{body.verdict}", closed_ts)
            return build_case_workflow(db, tenant, key, True)

    return router
