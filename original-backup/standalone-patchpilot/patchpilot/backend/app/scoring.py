"""Deterministic, explainable vulnerability risk and priority scoring."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

PRIORITY_ORDER = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
CRITICALITY_WEIGHT = {"critical": 12, "high": 8, "medium": 4, "low": 1}
SLA_DAYS = {"critical": 7, "high": 14, "medium": 30, "low": 60}


def _parse(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def age_days(detected_at: str | None) -> float:
    dt = _parse(detected_at)
    if not dt:
        return 0.0
    return max(0.0, (datetime.now(timezone.utc) - dt).total_seconds() / 86400)


def sla_due_for(severity: str, kev: int, exposure: str, detected_at: str | None) -> str:
    days = SLA_DAYS.get(severity, 30)
    if kev:
        days = min(days, 3)
    if exposure == "internet" and severity == "critical":
        days = min(days, 5)
    base = _parse(detected_at) or datetime.now(timezone.utc)
    return (base + timedelta(days=days)).isoformat(timespec="seconds").replace("+00:00", "Z")


def score(asset: dict[str, Any], vuln: dict[str, Any], finding: dict[str, Any], patch: dict[str, Any] | None = None) -> dict[str, Any]:
    cvss = float(vuln.get("cvss") or 0)
    epss = float(vuln.get("epss") or 0)
    kev = int(vuln.get("kev") or 0)
    exploit = int(vuln.get("exploit_available") or 0)
    exposure = (finding.get("exposure") or asset.get("exposure") or "internal").lower()
    criticality = (asset.get("criticality") or "medium").lower()
    severity = (vuln.get("severity") or "medium").lower()
    age = age_days(finding.get("detected_at"))
    no_patch = not patch
    eol = int(finding.get("eol") or 0) or (1 if "EOL" in (asset.get("os") or "") else 0)

    detected = _parse(finding.get("detected_at"))
    sla_days = SLA_DAYS.get(severity, 30)
    if kev:
        sla_days = min(sla_days, 3)
    if exposure == "internet" and severity == "critical":
        sla_days = min(sla_days, 5)
    due = (detected + timedelta(days=sla_days)) if detected else datetime.now(timezone.utc)
    hours_left = (due - datetime.now(timezone.utc)).total_seconds() / 3600

    severity_points = round(cvss / 10 * 30, 2)
    threat_points = round(min(35.0, epss * 20 + kev * 10 + exploit * 5 + (3 if (kev and exploit) else 0)), 2)
    exposure_points = 10 if exposure == "internet" else 2
    criticality_points = CRITICALITY_WEIGHT.get(criticality, 4)
    age_points = round(min(8.0, age * 0.25), 2)
    sla_points = 8 if hours_left < 0 else 4 if hours_left <= 24 else 2 if hours_left <= 72 else 0
    mitigation_points = 3 if no_patch else 0
    eol_points = 4 if eol else 0

    raw = severity_points + threat_points + exposure_points + criticality_points + age_points + sla_points + mitigation_points + eol_points
    risk = round(min(100.0, raw), 1)

    if (kev and risk >= 82) or risk >= 88 or (criticality == "critical" and exposure == "internet" and kev):
        priority = "P0"
    elif risk >= 68:
        priority = "P1"
    elif risk >= 48:
        priority = "P2"
    else:
        priority = "P3"

    reasons = [f"CVSS {cvss:.1f} ({severity})"]
    if kev:
        reasons.append("CISA KEV listed")
    if epss >= 0.5:
        reasons.append(f"EPSS {epss * 100:.1f}% exploitation likelihood")
    if exploit:
        reasons.append("Public exploit available")
    if kev and exploit:
        reasons.append("Active exploitation observed in the wild")
    if exposure == "internet":
        reasons.append("Internet-facing exposure")
    reasons.append(f"{criticality.title()} business asset")
    if age >= 7:
        reasons.append(f"{int(age)} days exposed")
    if no_patch:
        reasons.append("No vendor patch available")
    if eol:
        reasons.append("End-of-life platform")
    if hours_left < 0:
        reasons.append("SLA breached")
    elif hours_left <= 24:
        reasons.append("SLA due within 24h")

    breakdown = [
        {"label": "Severity (CVSS)", "value": severity_points, "max": 30},
        {"label": "Threat intel (EPSS/KEV/exploit)", "value": threat_points, "max": 35},
        {"label": "Exposure", "value": exposure_points, "max": 10},
        {"label": "Asset criticality", "value": criticality_points, "max": 12},
        {"label": "Vulnerability age", "value": age_points, "max": 8},
        {"label": "SLA pressure", "value": sla_points, "max": 8},
        {"label": "Mitigation urgency", "value": mitigation_points, "max": 3},
        {"label": "End-of-life", "value": eol_points, "max": 4},
    ]

    return {
        "risk_score": risk,
        "priority": priority,
        "sla_due": (due.isoformat(timespec="seconds").replace("+00:00", "Z")),
        "sla_days": sla_days,
        "sla_hours_left": round(hours_left, 1),
        "sla_status": "breached" if hours_left < 0 else "due_soon" if hours_left <= 24 else "ok",
        "age_days": round(age, 1),
        "breakdown": breakdown,
        "reasons": reasons,
    }
