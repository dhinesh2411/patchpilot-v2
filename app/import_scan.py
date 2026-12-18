"""Import external scanner / platform reports into PatchPilot.

Supports Trivy, Grype, OSV-Scanner, Nuclei, generic JSON, and CrowdStrike / Tenable /
Rapid7 / Qualys exports (JSON or Qualys XML), always into the real findings store + graph.
"""
from __future__ import annotations

import json
from collections import Counter
from typing import Any

from .config import AppConfig
from .db import Database
from .kg import KnowledgeGraph
from .normalize import (normalize_generic_findings, normalize_grype, normalize_nuclei, normalize_osv,
                        normalize_trivy, parse_json_tolerant)
from .tools.platforms import normalize_platform_export

SCANNERS = ("auto", "trivy", "grype", "osv", "nuclei", "generic", "crowdstrike", "tenable", "rapid7", "qualys")


def detect_scanner(data: Any) -> str:
    """Best-effort scanner detection from a parsed report (data may be dict/list/str)."""
    if isinstance(data, str):
        s = data.strip()
        if s.startswith("{") or s.startswith("["):
            try:
                data = parse_json_tolerant(s)
            except Exception:
                return "nuclei" if "template-id" in s else "generic"
        elif s:
            if "<DETECTION" in s or "<HOST_LIST" in s or "<RESPONSE" in s:
                return "qualys"
            if "{" in s:
                return "nuclei"
            return "generic"
    if isinstance(data, dict):
        if isinstance(data.get("resources"), list):
            head = data["resources"][0] if data["resources"] else {}
            if isinstance(head, dict) and ("cve" in head or "apps" in head or "device_id" in head or "aid" in head):
                return "crowdstrike"
            return "crowdstrike"
        if "matches" in data and "source" in data:
            return "grype"
        if isinstance(data.get("results"), list) and any(isinstance(r, dict) and "packages" in r for r in data.get("results") or []):
            return "osv"
        if any(k in data for k in ("Results", "ArtifactName", "SchemaVersion")) or isinstance(data.get("report"), dict):
            return "trivy"
        if "template-id" in data or "templateID" in data:
            return "nuclei"
        if isinstance(data.get("assets"), list):
            return "rapid7"
        if any(k in data for k in ("findings", "items", "vulnerabilities", "results", "records")):
            return "generic"
        if "pluginID" in data or "pluginName" in data or "vulnerability" in data:
            return "tenable"
    if isinstance(data, list) and data:
        if all(isinstance(x, dict) and ("template-id" in x or "templateID" in x) for x in data):
            return "nuclei"
        if any(isinstance(x, dict) and "pluginID" in x for x in data):
            return "tenable"
        if all(isinstance(x, dict) for x in data):
            return "generic"
    return "generic"


def import_scan_report(config: AppConfig, db: Database, kg: KnowledgeGraph, *, scanner: str, text: str,
                       target_id: str | None = None) -> dict[str, Any]:
    scanner = str(scanner or "auto").strip().lower()
    raw_text = text if isinstance(text, str) else str(text or "")
    try:
        if scanner in {"auto", ""}:
            parsed_for_detect = parse_json_tolerant(raw_text) if raw_text.strip().startswith(("{", "[")) else raw_text
            scanner = detect_scanner(parsed_for_detect if parsed_for_detect is not None else raw_text)
        if scanner == "trivy":
            raw = parse_json_tolerant(raw_text)
            norm = normalize_trivy(raw, target_id=target_id, source_label="trivy-import")
        elif scanner == "grype":
            raw = parse_json_tolerant(raw_text)
            norm = normalize_grype(raw, target_id=target_id, source_label="grype-import")
        elif scanner == "osv":
            raw = parse_json_tolerant(raw_text)
            norm = normalize_osv(raw, target_id=target_id, source_label="osv-import")
        elif scanner == "nuclei":
            raw = raw_text
            norm = normalize_nuclei(raw_text, target_id=target_id, source_label="nuclei-import")
        elif scanner in {"crowdstrike", "tenable", "rapid7", "qualys"}:
            if scanner == "qualys":
                raw = raw_text
            else:
                raw = parse_json_tolerant(raw_text)
            norm = normalize_platform_export(scanner, raw, target_id=target_id)
            # re-label import source for clarity
            for f in norm.findings:
                f.source = f"{scanner}-import"
        elif scanner == "generic":
            raw = parse_json_tolerant(raw_text)
            norm = normalize_generic_findings(raw, target_id=target_id, source="generic-import")
        else:
            return {"ok": False, "error": f"unsupported scanner '{scanner}' ({', '.join(SCANNERS)}). Use auto to detect."}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {str(exc)[:300]}"}
    snap = db.save_snapshot(None, None, None, target_id, f"import_{scanner}", raw_text,
                            raw if isinstance(raw, (dict, list)) else None)
    if norm.findings:
        db.upsert_findings(None, norm.findings, raw_ref=snap)
        kg.record_findings(norm.findings)
    by_sev = Counter(f.severity for f in norm.findings)
    return {
        "ok": True, "scanner": scanner, "targetId": target_id, "rawKind": norm.rawKind,
        "total": len(norm.findings), "bySeverity": dict(by_sev), "warnings": norm.warnings[:30],
        "snapshotId": snap, "findingIds": [f.id for f in norm.findings[:200]],
    }
