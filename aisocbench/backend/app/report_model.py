"""Structured (v2) presentation model for automated investigation reports.

`structured_report(view)` returns the pipeline's `structured` block when present, filled in from the v1 view for any
missing parts, so the PDF renders the same layout for new and old reports. The derivation never invents numbers:
confidence stays None ("Not measured") unless the pipeline recorded one, and sections without data are marked skipped.
Mirrors frontend/src/reportModel.ts.
"""
import re
from datetime import datetime, timezone

from .attack_graph import tactic as tactic_key

TACTICS = {
    "reconnaissance": ("TA0043", "Reconnaissance"), "resource-development": ("TA0042", "Resource Development"),
    "initial-access": ("TA0001", "Initial Access"), "execution": ("TA0002", "Execution"),
    "persistence": ("TA0003", "Persistence"), "privilege-escalation": ("TA0004", "Privilege Escalation"),
    "defense-evasion": ("TA0005", "Defense Evasion"), "credential-access": ("TA0006", "Credential Access"),
    "discovery": ("TA0007", "Discovery"), "lateral-movement": ("TA0008", "Lateral Movement"),
    "collection": ("TA0009", "Collection"), "command-and-control": ("TA0011", "Command and Control"),
    "exfiltration": ("TA0010", "Exfiltration"), "impact": ("TA0040", "Impact"),
}
ASSESSMENT_LABEL = {"true_positive": "True positive", "false_positive": "False positive",
                    "benign_positive": "Benign positive", "inconclusive": "Inconclusive"}
ANALYSES = (("historical", "Historical alert analysis", "historical alert"),
            ("threat_intel", "Threat intelligence analysis", "threat intelligence"),
            ("primary_activity", "Primary activity analysis", "primary activity"),
            ("vulnerability", "Vulnerability analysis", "vulnerability"),
            ("identity", "User and identity analysis", "user or identity"),
            ("mitre", "MITRE ATT&CK analysis", "MITRE ATT&CK"))
DISCLAIMER = ("This report was generated with AI-assisted analysis to support analyst decision making. Findings must be "
              "reviewed and validated by a security analyst before any action. Recommendations are advisory; no "
              "remediation or containment action was executed.")
PLAYBOOK = (
    (r"isolat|quarantin|contain",
     "In the CrowdStrike Falcon console open Host setup and management > Host management, select the host and choose "
     "Network contain. Confirm with the asset owner, record the containment in the case and keep the host contained "
     "until forensic collection is complete."),
    (r"credential|password|mfa|reset|revok|disable.*account|account",
     "In the identity provider, reset the affected account's password, revoke active sessions and refresh tokens, and "
     "require MFA re-registration. Review recent sign-ins and check for new MFA devices, mailbox rules or API keys."),
    (r"block|domain|firewall|indicator|deny|sinkhole",
     "Add the indicator to the perimeter firewall, DNS filtering and EDR custom IOC list in detect-and-block mode. "
     "Search historical DNS, proxy and EDR telemetry for other hosts that contacted it."),
    (r"kill|terminat|process|malware|remove",
     "Use the EDR real-time response session to stop the process and quarantine the binary. Capture its hash, parent "
     "process and command line first, then hunt for the same hash across the fleet."),
    (r"forensic|memory|collect|image",
     "Collect a triage package (memory image, processes, network connections, autoruns, relevant logs) before any "
     "cleanup, store it with chain-of-custody notes and attach the collection ID to the case."),
    (r"patch|harden|configur|update|upgrade|backup",
     "Identify the affected configuration or software version, apply the vendor fix or hardened baseline through "
     "change management, and verify the control afterwards with a scan or configuration check."),
    (r"detection|rule|logging|log|script.?block|monitor",
     "Create or tune a SIEM detection for this behaviour, test it against the evidence in this case and route its "
     "alerts to the SOC queue. Make sure the required log source is enabled on the affected hosts."),
    (r"review|investigat|analy|hunt|verify|audit|rate.?limit",
     "Review the related telemetry for the entity across the incident window, confirm whether the activity was "
     "authorised, and document the conclusion and supporting record IDs in the case."),
)
PRIORITY = {"critical": "high", "high": "high", "medium": "medium", "low": "low"}


def human(value) -> str:
    value = str(value or "")
    return value.replace("_", " ").replace("-", " ").capitalize() if value else ""


def playbook(action) -> str:
    text = str(action or "")
    return next((how for pattern, how in PLAYBOOK if re.search(pattern, text, re.I)), "")


def tactic_for(technique):
    key = tactic_key(technique or "")
    return TACTICS.get(key) if key else None


def _uniq(items):
    seen, out = set(), []
    for item in items:
        k = str(item or "").strip().lower()
        if k and k not in seen:
            seen.add(k)
            out.append(item)
    return out


def _parse(ts):
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None


def _assessment_text(view, stage, last):
    if not stage:
        return ""
    parts = [stage.get("summary") or ""]
    if stage.get("uncertainty"):
        parts.append("Open question: " + str(stage["uncertainty"][0]))
    if view.get("outcome") == "escalated" and stage is last:
        parts.append("The pipeline could not rule out malicious activity, so the case was escalated for analyst review.")
    return " ".join(p for p in parts if p)


def derive(view, now=None):
    now = now or datetime.now(timezone.utc)
    stages = [s for s in view.get("stages") or [] if isinstance(s, dict)]
    triage = next((s for s in stages if s.get("stage") == "triage"), None)
    last = stages[-1] if stages else None
    findings = [f for s in stages for f in s.get("findings") or []]
    evidence = [e for e in view.get("evidence") or [] if e.get("kind") != "independent_verification"]
    times = sorted(str(e.get("observedAt")) for e in evidence if e.get("observedAt"))
    techniques = view.get("techniques") or []
    mitre = []
    for t in techniques:
        tac = tactic_for(t.get("id"))
        mitre.append(dict(technique=t.get("id"), name=t.get("name") or "", tactic=tac[1] if tac else None,
                          tacticId=tac[0] if tac else None))
    related = [t for t in view.get("timeline") or [] if t.get("kind") == "related_case"]
    users = [i for i in view.get("iocs") or [] if i.get("type") == "user"]

    def skipped(key):
        title, noun = next((t, n) for k, t, n in ANALYSES if k == key)
        return dict(key=key, title=title, status="skipped", confidence=None,
                    justification=f"No {noun} data is available for this alert, so this section was skipped.",
                    details=[], citations=[])

    analyses = [
        dict(key="historical", title="Historical alert analysis", status="completed", confidence=None,
             justification=f"{len(related)} related case(s) were linked to this alert by the workbench.",
             details=[t.get("message") for t in related], citations=[]) if related else skipped("historical"),
        skipped("threat_intel"),
        dict(key="primary_activity", title="Primary activity analysis", status="completed", confidence=None,
             justification=last.get("summary") or "",
             details=_uniq([x for x in [
                 view.get("whatHappened") and "What happened: " + view["whatHappened"],
                 view.get("impact") and "Potential impact: " + view["impact"],
                 view.get("targetedAsset") and "Targeted asset: " + view["targetedAsset"],
                 *[("" if f.get("type") == "observation" else human(f.get("type")) + ": ") + str(f.get("text") or "")
                   for f in findings],
                 *["Open question: " + str(u) for s in stages for u in s.get("uncertainty") or []]] if x]),
             citations=_uniq([i for f in findings for i in f.get("evidenceIds") or []] +
                             [i for s in stages for i in s.get("evidenceIds") or []]))
        if last else skipped("primary_activity"),
        skipped("vulnerability"),
        dict(key="identity", title="User and identity analysis", status="completed", confidence=None,
             justification=f"{len(users)} user account(s) appear in the evidence for this alert.",
             details=[f"Account {u.get('value')} observed in {len(u.get('evidenceIds') or [])} evidence record(s)."
                      for u in users],
             citations=_uniq([i for u in users for i in u.get("evidenceIds") or []])) if users else skipped("identity"),
        dict(key="mitre", title="MITRE ATT&CK analysis", status="completed", confidence=None,
             justification=("Techniques mapped from the source alert telemetry."
                            if any(t.get("source") != "ai_inferred" for t in techniques)
                            else "Techniques suggested by the AI investigation; not confirmed by source telemetry."),
             details=[f"{m['technique']} - {m['name']}" + (f" ({m['tacticId']} - {m['tactic']})" if m["tactic"] else "")
                      for m in mitre],
             citations=_uniq([i for t in techniques for i in t.get("evidenceIds") or []])) if mitre else skipped("mitre"),
    ]
    recommendations = []
    for r in view.get("recommendations") or []:
        action = human(r.get("actionType")) + (f" - {r['target']}" if r.get("target") else "")
        how = playbook(f"{r.get('actionType')} {r.get('category')}")
        recommendations.append(dict(action=action, howTo=how, genericHowTo=bool(how), justification=r.get("rationale") or "",
                                    priority=PRIORITY.get(r.get("priority"), "medium"),
                                    highImpact=bool(r.get("highImpactContainment"))))
    base = "inconclusive"
    if view.get("outcome") == "closed_verified" and view.get("verdict") in ("false_positive", "benign_positive"):
        base = view["verdict"]
    opened = _parse(view.get("openedAt"))
    ver = view.get("verification") or {}
    alert = view.get("alert") or {}
    return dict(
        version=2,
        alert=dict(id=alert.get("externalId") or view.get("caseId"), caseId=view.get("caseId"), title=view.get("title"),
                   severity=view.get("severity"), status=view.get("status"), source=view.get("source"),
                   entity=view.get("entity"), rule=alert.get("rule"),
                   firstSeen=(times[0] if times else None) or alert.get("observedAt") or view.get("openedAt"),
                   lastSeen=(times[-1] if times else None) or view.get("generatedAt") or view.get("openedAt"),
                   ageDays=max(0, (now - opened).days) if opened else None,
                   eventSummary=view.get("whatHappened") or (evidence[0].get("detail") if evidence else "")
                   or view.get("summary") or ""),
        mitre=mitre,
        triage=dict(assessment=base, confidence=None, justification=_assessment_text(view, triage, last)) if triage else None,
        investigation=dict(assessment=base, confidence=None, justification=_assessment_text(view, last, last)) if last else None,
        findingSummary=view.get("summary") or "",
        description=" ".join(_uniq([view.get("whatHappened") or "",
                                    ("Potential impact: " + view["impact"]) if view.get("impact") else ""])) or
        (view.get("summary") or ""),
        analyses=analyses, recommendations=recommendations, outcome=view.get("outcome"),
        verification=dict(status="verified" if ver.get("verified") else "not_verified", summary=ver.get("detail") or "")
        if (ver.get("detail") or ver.get("verified")) else None,
        disclaimer=DISCLAIMER,
    )


def structured_report(view, now=None):
    derived = derive(view, now)
    s = view.get("structured")
    if not isinstance(s, dict):
        return derived
    out = {**derived, **{k: v for k, v in s.items() if v not in (None, "", [])}}
    out["alert"] = {**derived["alert"], **{k: v for k, v in (s.get("alert") or {}).items() if v not in (None, "")}}
    given = {a.get("key"): a for a in s.get("analyses") or [] if isinstance(a, dict)}
    out["analyses"] = [given.get(k) or next(a for a in derived["analyses"] if a["key"] == k) for k, _, _ in ANALYSES] + \
        [a for key, a in given.items() if key not in {k for k, _, _ in ANALYSES}]
    for a in out["analyses"]:
        a.setdefault("details", [])
        a.setdefault("citations", [])
        a.setdefault("status", "completed")
        a.setdefault("confidence", None)
    recs = []
    for r in out.get("recommendations") or []:
        how = r.get("howTo") or playbook(r.get("action"))
        recs.append({**r, "howTo": how, "genericHowTo": r.get("genericHowTo", not r.get("howTo")) and bool(how)})
    out["recommendations"] = recs
    out["version"] = 2
    return out


def pct(value):
    return round(max(0.0, min(1.0, float(value))) * 100) if isinstance(value, (int, float)) else None
