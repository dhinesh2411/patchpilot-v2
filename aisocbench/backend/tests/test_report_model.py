from app.report_model import structured_report
from app.report_pdf import render_investigation_pdf

VIEW = {
    "id": "r1", "caseId": "c1", "title": "LSASS access", "severity": "critical", "status": "escalated",
    "verdict": "inconclusive", "outcome": "escalated", "entity": "FIN-WS-042", "source": "crowdstrike",
    "openedAt": "2026-12-01T10:00:00Z", "generatedAt": "2026-12-01T10:05:00Z", "summary": "LSASS was read.",
    "whatHappened": "procdump read LSASS.", "impact": "Credential theft.", "targetedAsset": "FIN-WS-042",
    "alert": {"rule": "CredDump", "externalId": "cid:1", "observedAt": "2026-12-01T09:59:00Z"},
    "stages": [{"stage": "triage", "label": "L1 triage", "summary": "Credential access.", "findings": [],
                "uncertainty": [], "evidenceIds": []}],
    "techniques": [{"id": "T1003.001", "name": "LSASS Memory", "url": "", "evidenceIds": ["e1"], "source": "alert"}],
    "iocs": [{"type": "user", "value": "jdoe", "evidenceIds": ["e1"], "firstSeen": "2026-12-01T09:59:00Z"}],
    "recommendations": [{"priority": "critical", "category": "containment", "actionType": "isolate_host",
                         "target": "FIN-WS-042", "rationale": "Stop spread.", "highImpactContainment": True}],
    "verification": {"verified": False, "detail": ""}, "evidence": [], "timeline": [], "models": [], "tokens": {},
}


def test_derived_report_never_invents_confidence_and_skips_missing_sections():
    s = structured_report(VIEW)
    assert s["triage"]["assessment"] == "inconclusive" and s["triage"]["confidence"] is None
    assert s["mitre"][0]["tacticId"] == "TA0006"
    status = {a["key"]: a["status"] for a in s["analyses"]}
    assert status == {"historical": "skipped", "threat_intel": "skipped", "primary_activity": "completed",
                      "vulnerability": "skipped", "identity": "completed", "mitre": "completed"}
    rec = s["recommendations"][0]
    assert rec["priority"] == "high" and rec["highImpact"] and "Network contain" in rec["howTo"] and rec["genericHowTo"]


def test_pipeline_structured_wins_and_partial_data_is_filled():
    view = dict(VIEW, structured={"version": 2, "investigation": {"assessment": "true_positive", "confidence": 0.92,
                                                                  "justification": "Confirmed."},
                                  "analyses": [{"key": "threat_intel", "title": "Threat intelligence analysis",
                                                "status": "completed", "confidence": 0.7, "justification": "Known TTP.",
                                                "details": ["APT reports"], "citations": []}]})
    s = structured_report(view)
    assert s["investigation"]["confidence"] == 0.92
    assert [a["key"] for a in s["analyses"]][:6] == ["historical", "threat_intel", "primary_activity", "vulnerability",
                                                    "identity", "mitre"]
    assert s["analyses"][1]["confidence"] == 0.7 and s["analyses"][0]["status"] == "skipped"
    assert render_investigation_pdf(view).startswith(b"%PDF-")
