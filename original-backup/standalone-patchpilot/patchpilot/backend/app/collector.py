"""Read-only collectors and scanner ingestion.

The neighbouring projects (``aisocbench-main`` and ``Agentic_SOC-main``) are read-only
inputs here: SQLite is opened with ``mode=ro`` and HTTP calls are GETs. PatchPilot never
writes to either store.
"""
from __future__ import annotations

import json
import secrets
import sqlite3
from datetime import datetime, timezone
from typing import Any

import httpx

from . import adapters, config, db, scoring


# --------------------------------------------------------------------------- neighbours
def aisocbench_status() -> dict[str, Any]:
    path = config.AISOCBENCH_DB
    info: dict[str, Any] = {
        "name": "aisocbench-main", "role": "primary SOC investigation workbench (source of truth for exposure context)",
        "db": str(path), "db_found": path.is_file(), "api": config.AISOCBENCH_API,
        "tenant": config.AISOCBENCH_TENANT, "connected": False, "access": "read-only",
    }
    if not path.is_file():
        return info
    try:
        conn = sqlite3.connect("file:" + str(path).replace("\\", "/") + "?mode=ro", uri=True, timeout=2)
        conn.row_factory = sqlite3.Row
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        counts = {}
        for t in ("cases", "evidence", "application_assets", "detection_opportunities", "research_reports"):
            if t in tables:
                counts[t] = conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
        apps = []
        if "application_assets" in tables:
            for r in conn.execute("SELECT * FROM application_assets LIMIT 25"):
                apps.append({"tenant_id": r["tenant_id"], "application_id": r["application_id"], "name": r["name"],
                             "criticality": r["criticality"], "environment": r["environment"],
                             "host_identifiers": r["host_identifiers"]})
        info.update({"connected": True, "counts": counts, "applications": apps, "tables": len(tables)})
        conn.close()
    except Exception as exc:  # pragma: no cover - environment dependent
        info["error"] = str(exc)
    return info


def pull_aisocbench(actor: str = "ingest") -> dict[str, Any]:
    status = aisocbench_status()
    if not status.get("connected"):
        return {"ok": False, "error": status.get("error") or "aisocbench database not found", "status": status}
    created = 0
    updated = []
    ts = db.now_iso()
    with db.locked_session() as conn:
        for app in status.get("applications", []):
            aid = f"app-{app['tenant_id']}-{app['application_id']}"
            host = app["application_id"]
            row = conn.execute("SELECT id FROM assets WHERE id=?", (aid,)).fetchone()
            if row:
                conn.execute("UPDATE assets SET last_seen=?, owner=? WHERE id=?", (ts, "aisocbench application registry", aid))
                updated.append(aid)
                continue
            conn.execute(
                """INSERT INTO assets (id,hostname,ip,os,os_family,os_version,package_manager,environment,criticality,
                   business_unit,owner,exposure,tags,source,application_id,last_seen)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (aid, host, None, "aisocbench application scope", "application", "", "app",
                 (app.get("environment") or "production"), (app.get("criticality") or "medium"),
                 app.get("name") or host, "aisocbench application registry", "internal",
                 json.dumps(["aisocbench", f"tenant:{app.get('tenant_id')}", f"app:{app.get('application_id')}"]),
                 "aisocbench", app.get("application_id"), ts),
            )
            created += 1
        db.log_event(conn, "system", "ingest", actor, "ingest.aisocbench",
                     {"source": "aisocbench-main (read-only)", "connected": True, "applications": len(status.get("applications", [])),
                      "assets_created": created, "counts": status.get("counts")})
    return {"ok": True, "created": created, "updated": len(updated), "applications": len(status.get("applications", [])), "counts": status.get("counts")}


def agentic_soc_status() -> dict[str, Any]:
    info: dict[str, Any] = {"name": "Agentic_SOC-main", "role": "autonomous alert triage & containment console (ticket/alert context)",
                            "api": config.AGENTIC_SOC_API, "connected": False, "access": "read-only"}
    try:
        res = httpx.get(f"{config.AGENTIC_SOC_API}/api/meta", timeout=1.2)
        if res.status_code == 200:
            data = res.json()
            info.update({"connected": True, "llm": (data.get("llm") or {}).get("label") or (data.get("llm") or {}).get("mode") or "unknown"})
    except Exception as exc:  # pragma: no cover - environment dependent
        info["error"] = str(exc)[:200]
    return info


def pull_agentic_soc(actor: str = "ingest") -> dict[str, Any]:
    status = agentic_soc_status()
    if not status.get("connected"):
        return {"ok": False, "error": status.get("error") or "Agentic SOC API unreachable", "status": status}
    snapshot: dict[str, Any] = {"fetched_at": db.now_iso(), "meta": None, "cases": 0, "by_status": {}}
    try:
        meta = httpx.get(f"{config.AGENTIC_SOC_API}/api/meta", timeout=2.0)
        snapshot["meta"] = meta.json() if meta.status_code == 200 else None
        cases = httpx.get(f"{config.AGENTIC_SOC_API}/api/cases", timeout=2.0)
        if cases.status_code == 200:
            data = cases.json()
            items = data if isinstance(data, list) else (data.get("items") or data.get("cases") or [])
            snapshot["cases"] = len(items)
            for c in items:
                st = (c.get("status") or "unknown") if isinstance(c, dict) else "unknown"
                snapshot["by_status"][st] = snapshot["by_status"].get(st, 0) + 1
            snapshot["recent"] = [{"id": c.get("id"), "title": c.get("title") or c.get("summary"), "status": c.get("status"), "verdict": c.get("verdict")}
                                  for c in items[:10] if isinstance(c, dict)]
    except Exception as exc:  # pragma: no cover
        snapshot["error"] = str(exc)[:200]
    with db.locked_session() as conn:
        conn.execute("INSERT OR REPLACE INTO meta (key,value) VALUES ('agentic_soc_snapshot',?)", (json.dumps(snapshot),))
        db.log_event(conn, "system", "ingest", actor, "ingest.agentic_soc", {"source": "Agentic_SOC (read-only)", "cases": snapshot["cases"], "by_status": snapshot["by_status"]})
    return {"ok": True, "snapshot": snapshot}


# --------------------------------------------------------------------------- scanner ingestion
def _next_finding_id(conn: sqlite3.Connection) -> str:
    row = conn.execute("SELECT MAX(CAST(substr(id, 3) AS INTEGER)) FROM findings WHERE id LIKE 'f-%'").fetchone()
    n = int((row[0] or 0) or 0) + 1
    return f"f-{n:03d}"


SUPPORTED_UPLOAD_HINT = (
    "Unrecognised vulnerability JSON. Supported shapes: a Trivy report (raw or {\"asset\": {...}, \"report\": {...}}), "
    "a PatchPilot envelope {\"source\": \"tenable|rapid7|crowdstrike|trivy|generic\", \"payload\": ...}, "
    "Tenable/Rapid7/Falcon exports, or {\"findings\": [{cve, hostname, package, installed_version, fixed_version?, cvss?, environment?, criticality?, exposure?}]}."
)


def ingest_auto(data: Any, filename: str | None = None, actor: str = "upload", asset: dict[str, Any] | None = None) -> dict[str, Any]:
    """Ingest an uploaded JSON document, detecting the scanner shape automatically."""
    source, payload = adapters.detect_shape(data)
    if not source:
        raise ValueError(SUPPORTED_UPLOAD_HINT)
    hints = {k: str(v).strip() for k, v in (asset or {}).items() if v not in (None, "")}
    if source == "trivy" and hints:
        if isinstance(payload, dict) and isinstance(payload.get("report"), dict):
            merged = dict(payload.get("asset") or {})
            merged.update({k: v for k, v in hints.items() if k not in merged or not merged.get(k)})
            payload = {"asset": merged, "report": payload["report"]}
        elif isinstance(payload, dict):
            payload = {"asset": hints, "report": payload}
    summary = ingest_scanner(source, payload, actor=actor, )
    summary["detected_source"] = source
    if filename:
        summary["filename"] = filename
    db.event("system", "ingest", actor, "ingest.uploaded",
             {"filename": filename, "source": source, "received": summary["received"], "created": summary["created"],
              "updated": summary["updated"], "assets_created": summary["assets_created"], "finding_ids": summary["finding_ids"]})
    return summary


def ingest_scanner(source: str, payload: Any, actor: str = "ingest") -> dict[str, Any]:
    records = adapters.normalize(source, payload)
    now = db.now_iso()
    summary = {"source": source, "received": len(records), "created": 0, "updated": 0, "assets_created": 0, "finding_ids": []}
    if not records:
        return summary
    with db.locked_session() as conn:
        patches = {(r["cve"], r["package"], r["package_manager"]): dict(r) for r in conn.execute("SELECT * FROM patches")}
        for rec in records:
            # asset by hostname
            asset_row = conn.execute("SELECT * FROM assets WHERE lower(hostname)=lower(?)", (rec["hostname"],)).fetchone()
            if asset_row:
                aid = asset_row["id"]
                if rec.get("environment") or rec.get("criticality") or rec.get("exposure"):
                    # never weaken the asset's exposure label: internet wins over internal
                    conn.execute(
                        "UPDATE assets SET environment=COALESCE(?,environment), criticality=COALESCE(?,criticality), "
                        "exposure=CASE WHEN exposure='internet' OR ?='internet' THEN 'internet' ELSE COALESCE(?,exposure) END, last_seen=? WHERE id=?",
                        (rec.get("environment"), rec.get("criticality"), rec.get("exposure"), rec.get("exposure"), now, aid),
                    )
            else:
                aid = f"asset-{secrets.token_hex(3)}"
                conn.execute(
                    """INSERT INTO assets (id,hostname,ip,os,os_family,os_version,package_manager,environment,criticality,
                       business_unit,owner,exposure,tags,source,application_id,last_seen)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (aid, rec["hostname"], rec.get("ip"), rec.get("os") or "Unknown Linux", rec.get("os_family") or "linux", "",
                     rec.get("package_manager") or "apt", rec.get("environment") or "production", rec.get("criticality") or "medium",
                     "Discovered by scanner", "unassigned@corp", rec.get("exposure") or "internal",
                     json.dumps(["scanner-discovered", source]), f"scanner:{source}", None, now),
                )
                summary["assets_created"] += 1

            # vulnerability intelligence row
            vuln_row = conn.execute("SELECT * FROM vulns WHERE id=?", (rec["cve"],)).fetchone()
            if not vuln_row:
                conn.execute(
                    """INSERT INTO vulns (id,cve,title,description,cvss,severity,epss,kev,threat_actor,exploit_available,published,cwe,source)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (rec["cve"], rec["cve"], rec["title"], rec["description"], rec["cvss"], rec["severity"],
                     float(rec.get("epss") or 0), int(rec.get("kev") or 0), "", 0, now[:10], "", f"scanner:{source}"),
                )
            else:
                conn.execute("UPDATE vulns SET cvss=MAX(cvss, ?), epss=MAX(epss, ?), kev=MAX(kev, ?) WHERE id=?",
                             (rec["cvss"], float(rec.get("epss") or 0), int(rec.get("kev") or 0), rec["cve"]))

            patch = patches.get((rec["cve"], rec["package"], rec["package_manager"])) or patches.get((rec["cve"], rec["package"], "app"))
            if patch is None and rec.get("fixed_version"):
                # Scanner-reported fixed version (e.g. Trivy FixedVersion): register it as patch intelligence.
                scan_fixed = str(rec["fixed_version"]).strip()[:120]
                row = conn.execute(
                    "SELECT * FROM patches WHERE cve=? AND package=? AND package_manager=? AND fixed_version=?",
                    (rec["cve"], rec["package"], rec["package_manager"], scan_fixed),
                ).fetchone()
                if not row:
                    import hashlib
                    pid = "patch-scan-" + hashlib.sha1(f"{rec['cve']}|{rec['package']}|{rec['package_manager']}|{scan_fixed}".encode()).hexdigest()[:12]
                    kind = "application" if rec["package_manager"] == "app" else "package"
                    conn.execute(
                        """INSERT INTO patches (id,cve,cves,package,package_manager,fixed_version,kind,reboot_required,
                           size_mb,supersedes,eol,source,notes,alt_remediation,restart_service)
                           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (pid, rec["cve"], json.dumps([rec["cve"]]), rec["package"], rec["package_manager"], scan_fixed,
                         kind, 0, 0.0, "", 0, f"scanner:{source}", f"Fixed version {scan_fixed} reported by {source} scanner.",
                         "Escalate to the vendor fix; apply compensating controls until verified.", ""),
                    )
                    row = conn.execute("SELECT * FROM patches WHERE id=?", (pid,)).fetchone()
                patch = dict(row)
            patch_available = 1 if patch else 0
            fixed = patch["fixed_version"] if patch else None
            manager = patch["package_manager"] if patch else rec["package_manager"]
            existing = conn.execute(
                "SELECT * FROM findings WHERE asset_id=? AND cve=? AND package=?", (aid, rec["cve"], rec["package"])
            ).fetchone()
            if existing:
                conn.execute("UPDATE findings SET installed_version=?, fixed_version=?, patch_available=?, package_manager=?, updated_at=? WHERE id=?",
                             (rec["installed_version"], fixed, patch_available, manager, now, existing["id"]))
                fid = existing["id"]
                summary["updated"] += 1
            else:
                fid = _next_finding_id(conn)
                conn.execute(
                    """INSERT INTO findings (id,asset_id,cve,package,installed_version,fixed_version,package_manager,
                       patch_available,eol,exposure,status,risk_score,priority,detected_at,updated_at,alt_remediation)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (fid, aid, rec["cve"], rec["package"], rec["installed_version"], fixed, manager,
                     patch_available, 0, rec.get("exposure") or ("internet" if (rec.get("hostname") or "").startswith("web-prod") else "internal"),
                     "open", 0, "P3", now, now, (patch or {}).get("alt_remediation", "")),
                )
                summary["created"] += 1
            # recompute score with the unified scoring engine
            finding = dict(conn.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone())
            asset = dict(conn.execute("SELECT * FROM assets WHERE id=?", (finding["asset_id"],)).fetchone())
            vuln = dict(conn.execute("SELECT * FROM vulns WHERE id=?", (finding["cve"],)).fetchone())
            result = scoring.score(asset, vuln, finding, patch)
            conn.execute("UPDATE findings SET risk_score=?, priority=?, sla_due=? WHERE id=?",
                         (result["risk_score"], result["priority"], result["sla_due"], fid))
            summary["finding_ids"].append(fid)
        db.log_event(conn, "system", "ingest", actor, "ingest.scanner",
                     {k: summary[k] for k in ("source", "received", "created", "updated", "assets_created")})
    return summary
