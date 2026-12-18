"""Real vulnerability-platform integrations: CrowdStrike Falcon, Tenable.io, Rapid7 InsightVM, Qualys VMDR.

Each platform has a small HTTPS client (OAuth/API-key/Basic auth as the vendor requires),
a tolerant normaliser into canonical findings, and an agent tool to pull live vulnerabilities
and ingest them (DB + knowledge graph + evidence snapshot). Credentials come from Settings
(write-only secret files/env); nothing is simulated.
"""
from __future__ import annotations

import json
import re
import time
import xml.etree.ElementTree as ET
from collections import Counter
from typing import Any
from urllib.parse import urlencode

import httpx

from ..config import AppConfig
from ..models import Component, FindingTarget, NormalizationResult, NormalizedFinding, ToolResult, stable_id
from ..normalize import (_CVE_RE, _as_float, _as_str, _extract_cvss, _extract_fixed_versions, normalize_severity,
                         parse_json_tolerant)
from .base import ToolContext, ToolFailure, ToolSpec

_SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}


def _merge_into(store: dict[str, NormalizedFinding], finding: NormalizedFinding) -> None:
    existing = store.get(finding.id)
    if existing is None:
        store[finding.id] = finding
        return
    if _SEV_ORDER[finding.severity] > _SEV_ORDER[existing.severity]:
        existing.severity = finding.severity
    if finding.cvssScore is not None and (existing.cvssScore is None or finding.cvssScore > existing.cvssScore):
        existing.cvssScore = finding.cvssScore
    for v in finding.component.fixedVersions:
        if v not in existing.component.fixedVersions:
            existing.component.fixedVersions.append(v)
    for c in finding.cveIds:
        if c not in existing.cveIds:
            existing.cveIds.append(c)


def _cve_ids(*values: Any) -> list[str]:
    out: list[str] = []
    for v in values:
        if v is None:
            continue
        if isinstance(v, (list, tuple)):
            for item in v:
                out.extend(_cve_ids(item))
            continue
        for m in _CVE_RE.findall(str(v)):
            c = m.upper()
            if c not in out:
                out.append(c)
    return out


# --------------------------------------------------------------------------- normalisers
def normalize_crowdstrike(payload: Any, *, target_id: str | None = None, source_label: str = "crowdstrike") -> NormalizationResult:
    warnings: list[str] = []
    findings: dict[str, NormalizedFinding] = {}
    try:
        if isinstance(payload, str):
            payload = parse_json_tolerant(payload)
        resources: list[Any] = []
        if isinstance(payload, dict):
            resources = payload.get("resources") or payload.get("items") or []
        elif isinstance(payload, list):
            resources = payload
        for idx, res in enumerate(resources or []):
            if not isinstance(res, dict):
                warnings.append(f"skipped non-object crowdstrike resource #{idx}")
                continue
            try:
                cve = res.get("cve") if isinstance(res.get("cve"), dict) else {}
                cve_ids = _cve_ids(cve.get("id") or res.get("cve_id") or res.get("cveId"))
                vid = _as_str(cve.get("id") or (cve_ids[0] if cves else "") or res.get("id"), 100).upper()
                apps = res.get("apps") if isinstance(res.get("apps"), list) else []
                host = _as_str(res.get("domain") or res.get("hostname") or res.get("device_id") or res.get("aid"), 200) or None
                device = _as_str(res.get("device_id") or res.get("aid"), 120) or None
                sev = normalize_severity(cve.get("severity") or res.get("severity"),
                                         _as_float(cve.get("cvss_score") or cve.get("cvssScore")))
                score = _as_float(cve.get("cvss_score") or cve.get("cvssScore"))
                vector = _as_str(cve.get("cvss_vector"), 200) or None
                desc = _as_str(cve.get("description") or res.get("description"), 6000)
                title = _as_str(cve.get("title") or res.get("title") or vid, 400)
                refs = [r for r in [_as_str(u, 500) for u in (cve.get("reference") or [])] if r]
                # one finding per affected app/package, or a single host-level finding
                packages: list[tuple[str, str | None]] = []
                for app in apps:
                    if not isinstance(app, dict):
                        continue
                    pname = _as_str(app.get("product_name_version") or app.get("package_name") or app.get("name"), 200)
                    if not pname:
                        continue
                    ver_full = pname
                    m = re.search(r"(.+?)[\s_\-/v]+(\d[^\s]*)$", pname)
                    name = m.group(1).strip() if m else pname
                    installed = m.group(2).strip() if m else _as_str(app.get("version"), 80) or None
                    packages.append((name or pname, installed))
                if not packages:
                    packages = [(_as_str(res.get("package") or res.get("product") or "crowdstrike-host", 200), None)]
                for pkg_name, installed in packages:
                    fid = stable_id(target_id or host or device, source_label, tuple(cve_ids) or vid, pkg_name, installed)
                    f = NormalizedFinding(
                        id=fid, source=source_label, sourceId=vid or None, cveIds=cve_ids, title=title, description=desc,
                        severity=sev, cvssScore=score, cvssVector=vector,
                        component=Component(ecosystem="app", packageManager="crowdstrike", name=pkg_name,
                                            installedVersion=installed, fixedVersions=_extract_fixed_versions(res.get("fixed_version") or cve.get("fixed_version"))),
                        target=FindingTarget(targetId=target_id, host=host, container=device if device != host else None, location=None),
                        references=refs, metadata={"scanner": "crowdstrike", "deviceId": device, "domain": res.get("domain"),
                                                  "status": _as_str(res.get("status"), 60) or None, "firstSeen": res.get("first_seen"),
                                                  "site": res.get("site")},
                    )
                    _merge_into(findings, f)
            except Exception as exc:
                warnings.append(f"skipped malformed crowdstrike resource #{idx}: {type(exc).__name__}")
        return NormalizationResult(findings=list(findings.values()), warnings=warnings[:100], rawKind="crowdstrike-spotlight")
    except Exception as exc:
        return NormalizationResult(findings=[], warnings=[f"normalisation error: {type(exc).__name__}"], rawKind="error")


def normalize_tenable(payload: Any, *, target_id: str | None = None, source_label: str = "tenable") -> NormalizationResult:
    warnings: list[str] = []
    findings: dict[str, NormalizedFinding] = {}
    try:
        if isinstance(payload, str):
            payload = parse_json_tolerant(payload)
        items: list[Any] = []
        if isinstance(payload, list):
            items = payload
        elif isinstance(payload, dict):
            items = payload.get("results") or payload.get("items") or payload.get("vulnerabilities") or []
        for idx, item in enumerate(items or []):
            if not isinstance(item, dict):
                warnings.append(f"skipped non-object tenable entry #{idx}")
                continue
            try:
                vuln = item.get("vulnerability") if isinstance(item.get("vulnerability"), dict) else item
                asset = item.get("asset") if isinstance(item.get("asset"), dict) else {}
                plugin_id = _as_str(item.get("pluginID") or vuln.get("pluginID") or vuln.get("id"), 60)
                title = _as_str(vuln.get("name") or vuln.get("title") or item.get("pluginName"), 400)
                sev_text = vuln.get("severity")
                score = _as_float(vuln.get("cvssv3_base_score") or vuln.get("cvssBaseScore") or vuln.get("cvss_score"))
                if isinstance(sev_text, (int, float)):
                    sev = normalize_severity(None, float(sev_text) if float(sev_text) <= 10 else None)
                else:
                    sev = normalize_severity(sev_text, score)
                cves = _cve_ids(vuln.get("cve") or vuln.get("cve_ids") or item.get("cve") or item.get("cveIds"))
                host = _as_str(asset.get("hostname") or asset.get("fqdn") or item.get("host") or item.get("dnsName"), 200) or None
                ip = _as_str(asset.get("ipAddress") or asset.get("ip") or item.get("ip"), 80) or None
                # package hint from plugin output / title; fall back to plugin name
                pkg = _as_str(vuln.get("package") or item.get("package"), 200) or title[:120] or plugin_id or "tenable-plugin"
                installed = _as_str(vuln.get("installed_version") or item.get("installedVersion"), 80) or None
                fixed = _extract_fixed_versions(vuln.get("fixed_version") or vuln.get("fixedVersion"))
                fid = stable_id(target_id or host or ip, source_label, tuple(cves) or plugin_id, pkg, installed)
                f = NormalizedFinding(
                    id=fid, source=source_label, sourceId=plugin_id or (cves[0] if cves else None), cveIds=cves,
                    title=title, description=_as_str(vuln.get("description") or vuln.get("synopsis"), 6000),
                    severity=sev, cvssScore=score,
                    epss=_as_float(vuln.get("epss")),
                    component=Component(ecosystem="app", packageManager="tenable", name=pkg, installedVersion=installed,
                                        fixedVersions=fixed),
                    target=FindingTarget(targetId=target_id, host=host, location=ip),
                    metadata={"scanner": "tenable", "pluginID": plugin_id, "port": item.get("port"),
                              "protocol": item.get("protocol"), "solution": _as_str(vuln.get("solution"), 500) or None},
                )
                _merge_into(findings, f)
            except Exception as exc:
                warnings.append(f"skipped malformed tenable entry #{idx}: {type(exc).__name__}")
        return NormalizationResult(findings=list(findings.values()), warnings=warnings[:100], rawKind="tenable-export")
    except Exception as exc:
        return NormalizationResult(findings=[], warnings=[f"normalisation error: {type(exc).__name__}"], rawKind="error")


def _rapid7_vuln_records(vuln: Any) -> dict[str, Any]:
    if not isinstance(vuln, dict):
        return {}
    inner = vuln.get("vulnerability") if isinstance(vuln.get("vulnerability"), dict) else vuln
    return inner


def normalize_rapid7(payload: Any, *, target_id: str | None = None, source_label: str = "rapid7") -> NormalizationResult:
    warnings: list[str] = []
    findings: dict[str, NormalizedFinding] = {}
    try:
        if isinstance(payload, str):
            payload = parse_json_tolerant(payload)
        records: list[tuple[Any, dict[str, Any]]] = []  # (asset, vuln)
        if isinstance(payload, dict):
            assets = payload.get("assets") if isinstance(payload.get("assets"), list) else None
            if assets is not None:
                for asset in assets:
                    if not isinstance(asset, dict):
                        warnings.append("skipped non-object rapid7 asset")
                        continue
                    for v in (asset.get("vulnerabilities") or []):
                        records.append((asset, v))
            else:
                vulns = payload.get("vulnerabilities") or payload.get("resources") or payload.get("items") or []
                for v in vulns:
                    inner = _rapid7_vuln_records(v)
                    asset = inner.get("asset") if isinstance(inner.get("asset"), dict) else (
                        v.get("asset") if isinstance(v.get("asset"), dict) else {})
                    records.append((asset, v))
        elif isinstance(payload, list):
            for v in payload:
                records.append(({}, v))
        for idx, (asset, vuln_raw) in enumerate(records):
            if not isinstance(vuln_raw, dict):
                warnings.append(f"skipped non-object rapid7 vulnerability #{idx}")
                continue
            try:
                v = _rapid7_vuln_records(vuln_raw)
                host = _as_str((asset or {}).get("hostname") or (asset or {}).get("hostName") or v.get("hostname"), 200) or None
                ip = _as_str((asset or {}).get("ipAddress") or (asset or {}).get("ip"), 80) or None
                cves = _cve_ids(v.get("cveId") or v.get("cve_id") or v.get("cve") or v.get("id"))
                vid = _as_str(v.get("id") or (cves[0] if cves else ""), 100)
                title = _as_str(v.get("title") or v.get("name") or vid, 400)
                score = _as_float(v.get("cvssV3Score") or v.get("cvss_score") or v.get("severityScore") or v.get("riskScore"))
                sev = normalize_severity(v.get("severity") or v.get("severityLevel"), score)
                pkg = _as_str(v.get("package") or v.get("component") or title[:120] or "rapid7-vulnerability", 200)
                installed = _as_str(v.get("installedVersion") or v.get("version"), 80) or None
                fixed = _extract_fixed_versions(v.get("fixedVersion") or v.get("fixed_version") or v.get("solution"))
                fid = stable_id(target_id or host or ip, source_label, tuple(cves) or vid, pkg, installed)
                f = NormalizedFinding(
                    id=fid, source=source_label, sourceId=vid or None, cveIds=cves, title=title,
                    description=_as_str(v.get("description"), 6000), severity=sev, cvssScore=score,
                    epss=_as_float(v.get("epss")),
                    component=Component(ecosystem="app", packageManager="rapid7", name=pkg, installedVersion=installed,
                                        fixedVersions=fixed),
                    target=FindingTarget(targetId=target_id, host=host or ip, location=ip),
                    metadata={"scanner": "rapid7", "riskScore": v.get("riskScore"), "exploitabilityScore": v.get("exploitabilityScore")},
                )
                _merge_into(findings, f)
            except Exception as exc:
                warnings.append(f"skipped malformed rapid7 entry #{idx}: {type(exc).__name__}")
        return NormalizationResult(findings=list(findings.values()), warnings=warnings[:100], rawKind="rapid7-insightvm")
    except Exception as exc:
        return NormalizationResult(findings=[], warnings=[f"normalisation error: {type(exc).__name__}"], rawKind="error")


def normalize_qualys(payload: Any, *, target_id: str | None = None, source_label: str = "qualys") -> NormalizationResult:
    warnings: list[str] = []
    findings: dict[str, NormalizedFinding] = {}
    try:
        text = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False)
        cves_in_text = _cve_ids(text)
        try:
            root_el = ET.fromstring(text)
        except Exception:
            root_el = None
        sev_map = {"5": "critical", "4": "high", "3": "medium", "2": "low", "1": "low", "0": "unknown"}
        if root_el is not None:
            for host_el in root_el.iter("HOST"):
                def _txt(parent: Any, tag: str) -> str:
                    el = parent.find(tag) if parent is not None else None
                    return (el.text or "").strip() if el is not None and el.text else ""

                ip = _txt(host_el, "IP")
                dns = _txt(host_el, "DNS")
                os_name = _txt(host_el, "OPERATING_SYSTEM")
                host = dns or ip or None
                for det in host_el.iter("DETECTION"):
                    try:
                        qid = _txt(det, "QID")
                        sev_num = _txt(det, "SEVERITY")
                        title_el = det.find("VULN_INFO/TITLE")
                        cve_el = det.find("VULN_INFO/CVE_ID")
                        cve_id = (cve_el.text or "").strip() if cve_el is not None and cve_el.text else ""
                        if not cve_id:
                            # CVE_ID may be a direct child or embedded in RESULTS
                            cve_id = _txt(det, "CVE_ID")
                        result_text = _txt(det, "RESULT")
                        if not cve_id:
                            found = _cve_ids(result_text)
                            cve_id = found[0] if found else ""
                        cves = _cve_ids(cve_id) or _cve_ids(result_text)
                        title = ((title_el.text or "").strip() if title_el is not None and title_el.text else "") or result_text.splitlines()[0][:300] if result_text else ""
                        sev = sev_map.get(sev_num, "unknown")
                        fid = stable_id(target_id or host or ip, source_label, tuple(cves) or qid, title[:80] or qid)
                        f = NormalizedFinding(
                            id=fid, source=source_label, sourceId=qid or (cves[0] if cves else None), cveIds=cves,
                            title=_as_str(title or qid or "Qualys detection", 400), description=_as_str(result_text, 6000),
                            severity=sev,
                            component=Component(ecosystem="app", packageManager="qualys", name=title[:120] or qid or "qualys-qid",
                                                installedVersion=None, fixedVersions=[]),
                            target=FindingTarget(targetId=target_id, host=host, location=ip),
                            metadata={"scanner": "qualys", "qid": qid, "os": os_name, "severityNumber": sev_num},
                        )
                        _merge_into(findings, f)
                    except Exception as exc:
                        warnings.append(f"skipped malformed qualys detection: {type(exc).__name__}")
        else:
            # Non-XML fallback: treat embedded CVE mentions as generic findings (still real text, no invention)
            for cve in cves_in_text[:100]:
                fid = stable_id(target_id, source_label, cve, "qualys-text")
                findings[fid] = NormalizedFinding(
                    id=fid, source=source_label, sourceId=cve, cveIds=[cve], title=cve, description="",
                    severity="unknown", component=Component(ecosystem="app", packageManager="qualys", name=cve),
                    target=FindingTarget(targetId=target_id))
        return NormalizationResult(findings=list(findings.values()), warnings=warnings[:100], rawKind="qualys-vmdr")
    except Exception as exc:
        return NormalizationResult(findings=[], warnings=[f"normalisation error: {type(exc).__name__}"], rawKind="error")


def normalize_platform_export(platform: str, payload: Any, *, target_id: str | None = None) -> NormalizationResult:
    name = str(platform or "").strip().lower()
    if name == "crowdstrike":
        return normalize_crowdstrike(payload, target_id=target_id, source_label="crowdstrike-import")
    if name == "tenable":
        return normalize_tenable(payload, target_id=target_id, source_label="tenable-import")
    if name == "rapid7":
        return normalize_rapid7(payload, target_id=target_id, source_label="rapid7-import")
    if name == "qualys":
        return normalize_qualys(payload if isinstance(payload, str) else json.dumps(payload), target_id=target_id, source_label="qualys-import")
    return NormalizationResult(warnings=[f"unsupported platform export: {platform}"], rawKind="invalid")


# --------------------------------------------------------------------------- HTTP clients
class CrowdStrikeClient:
    def __init__(self, base_url: str, client_id: str, client_secret: str, *, max_results: int = 500,
                 transport: httpx.BaseTransport | None = None, timeout: float = 60.0):
        self.base_url = (base_url or "https://api.crowdstrike.com").rstrip("/")
        self.client_id, self.client_secret = client_id, client_secret
        self.max_results = max(1, min(int(max_results or 500), 5000))
        self.http = httpx.Client(base_url=self.base_url, timeout=timeout, follow_redirects=True, transport=transport)

    def _token(self) -> str:
        try:
            r = self.http.post("/oauth2/token", data={"grant_type": "client_credentials",
                                                      "client_id": self.client_id, "client_secret": self.client_secret},
                               headers={"Content-Type": "application/x-www-form-urlencoded"})
        except Exception as exc:
            raise ToolFailure(f"CrowdStrike token request failed: {type(exc).__name__}: {str(exc)[:300]}") from None
        if r.status_code >= 400:
            raise ToolFailure(f"CrowdStrike OAuth HTTP {r.status_code}: {r.text[:400]}")
        tok = (r.json() or {}).get("access_token")
        if not tok:
            raise ToolFailure("CrowdStrike OAuth response missing access_token")
        return str(tok)

    def fetch(self) -> dict[str, Any]:
        token = self._token()
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        resources: list[Any] = []
        offset = 0
        limit = 100
        while len(resources) < self.max_results:
            try:
                r = self.http.get("/spotlight/combined/vulnerabilities/v1", params={"limit": limit, "offset": offset}, headers=headers)
            except Exception as exc:
                raise ToolFailure(f"CrowdStrike Spotlight request failed: {type(exc).__name__}: {str(exc)[:300]}") from None
            if r.status_code >= 400:
                raise ToolFailure(f"CrowdStrike Spotlight HTTP {r.status_code}: {r.text[:400]}")
            data = r.json() or {}
            batch = data.get("resources") or []
            if not isinstance(batch, list) or not batch:
                break
            resources.extend(batch[: self.max_results - len(resources)])
            total = (((data.get("meta") or {}).get("pagination") or {}).get("total")) or 0
            offset += len(batch)
            if len(batch) < limit or (isinstance(total, int) and total and offset >= total):
                break
        return {"resources": resources}


class TenableClient:
    def __init__(self, base_url: str, access_key: str, secret_key: str, *, max_results: int = 500,
                 transport: httpx.BaseTransport | None = None, timeout: float = 60.0, poll_timeout: float = 180.0):
        self.base_url = (base_url or "https://cloud.tenable.com").rstrip("/")
        self.headers = {"X-ApiKeys": f"accessKey={access_key};secretKey={secret_key}", "Accept": "application/json"}
        self.max_results = max(1, min(int(max_results or 500), 5000))
        self.poll_timeout = float(poll_timeout or 180)
        self.http = httpx.Client(base_url=self.base_url, timeout=timeout, follow_redirects=True, transport=transport)

    def _request(self, method: str, path: str, **kw: Any) -> httpx.Response:
        try:
            return self.http.request(method, path, headers=self.headers, **kw)
        except Exception as exc:
            raise ToolFailure(f"Tenable {method} {path} failed: {type(exc).__name__}: {str(exc)[:300]}") from None

    def fetch(self) -> Any:
        r = self._request("POST", "/vulns/export", json={"format": "json", "num_assets": 1000,
                                                         "filters": {"asset.severity": {"operator": "gt", "value": "0"}}})
        if r.status_code >= 400:
            # fall back to the simple vulns list endpoint
            r2 = self._request("GET", "/vulns", params={"size": self.max_results})
            if r2.status_code >= 400:
                raise ToolFailure(f"Tenable export HTTP {r.status_code}: {r.text[:300]}; list HTTP {r2.status_code}: {r2.text[:300]}")
            return r2.json()
        try:
            export_uuid = str((r.json() or {}).get("export_uuid") or "")
        except Exception:
            export_uuid = ""
        if not export_uuid:
            raise ToolFailure("Tenable export response missing export_uuid")
        deadline = time.monotonic() + self.poll_timeout
        while time.monotonic() < deadline:
            s = self._request("GET", f"/vulns/export/{export_uuid}/status")
            if s.status_code >= 400:
                raise ToolFailure(f"Tenable export status HTTP {s.status_code}: {s.text[:300]}")
            status = str((s.json() or {}).get("status") or "")
            if status == "finished":
                break
            if status in {"error", "failed"}:
                raise ToolFailure(f"Tenable export failed with status '{status}'")
            time.sleep(2.0)
        else:
            raise ToolFailure("Tenable export timed out waiting for completion")
        d = self._request("GET", f"/vulns/export/{export_uuid}/download")
        if d.status_code >= 400:
            raise ToolFailure(f"Tenable export download HTTP {d.status_code}: {d.text[:300]}")
        try:
            data = d.json()
        except Exception:
            data = parse_json_tolerant(d.text)
        if isinstance(data, list):
            return data[: self.max_results]
        if isinstance(data, dict):
            return data
        raise ToolFailure("Tenable export download did not return JSON")


class Rapid7Client:
    def __init__(self, base_url: str, username: str, password: str, *, max_results: int = 500,
                 transport: httpx.BaseTransport | None = None, timeout: float = 60.0):
        self.base_url = (base_url or "").rstrip("/")
        self.auth = (username, password)
        self.max_results = max(1, min(int(max_results or 500), 5000))
        self.http = httpx.Client(base_url=self.base_url, timeout=timeout, follow_redirects=True, transport=transport)

    def _assets_with_vulns(self) -> dict[str, Any]:
        assets_out: list[Any] = []
        page = 0
        size = 100
        total_vulns = 0
        while len(assets_out) < self.max_results:
            r = self.http.get("/api/3/assets", params={"size": size, "index": page * size}, auth=self.auth)
            if r.status_code >= 400:
                raise ToolFailure(f"Rapid7 assets HTTP {r.status_code}: {r.text[:400]}")
            data = r.json() or {}
            assets = data.get("resources") or data.get("assets") or []
            if not isinstance(assets, list) or not assets:
                break
            for asset in assets:
                if total_vulns >= self.max_results:
                    break
                aid = asset.get("id")
                vulns: list[Any] = []
                if aid is not None:
                    vr = self.http.get(f"/api/3/assets/{aid}/vulnerabilities", params={"size": 100}, auth=self.auth)
                    if vr.status_code < 400:
                        vdata = vr.json() or {}
                        vulns = vdata.get("resources") or vdata.get("vulnerabilities") or []
                total_vulns += len(vulns) if isinstance(vulns, list) else 0
                assets_out.append({**asset, "vulnerabilities": vulns})
            pr = data.get("page") or {}
            total = pr.get("totalResources") or pr.get("total") or 0
            page += 1
            if isinstance(total, int) and total and page * size >= total:
                break
            if len(assets) < size:
                break
        return {"assets": assets_out}

    def fetch(self) -> dict[str, Any]:
        return self._assets_with_vulns()


class QualysClient:
    def __init__(self, base_url: str, username: str, password: str, *, max_results: int = 500,
                 transport: httpx.BaseTransport | None = None, timeout: float = 120.0):
        self.base_url = (base_url or "https://qualysapi.qualys.com").rstrip("/")
        self.auth = (username, password)
        self.max_results = max(1, min(int(max_results or 500), 5000))
        self.http = httpx.Client(base_url=self.base_url, timeout=timeout, follow_redirects=True, transport=transport)

    def fetch(self) -> str:
        texts: list[str] = []
        page = 1
        collected = 0
        while page <= 20 and collected < self.max_results:
            params = {"action": "list", "echo_search": "1", "show_asset_ref": "1",
                      "process_vm_scan_results": "1", "page": page}
            try:
                r = self.http.get("/api/2/vm/detection/", params=params, auth=self.auth)
            except Exception as exc:
                raise ToolFailure(f"Qualys VMDR request failed: {type(exc).__name__}: {str(exc)[:300]}") from None
            if r.status_code >= 400:
                raise ToolFailure(f"Qualys VMDR HTTP {r.status_code}: {r.text[:400]}")
            text = r.text
            texts.append(text)
            dets = text.count("<DETECTION>")
            collected += dets
            if dets == 0 or "has_more=\"0\"" in text[:2000] or "has_more='0'" in text[:2000]:
                break
            page += 1
        return "\n".join(texts)


# --------------------------------------------------------------------------- tools
def _ingest(ctx: ToolContext, target_id: str | None, raw: Any, norm: NormalizationResult, kind: str) -> dict[str, Any]:
    snap = ctx.snapshot(target_id, kind, raw, raw if isinstance(raw, (dict, list)) else None)
    if norm.findings:
        ctx.db.upsert_findings(ctx.run_id, norm.findings, raw_ref=snap)
        ctx.kg.record_findings(norm.findings)
    by_sev = Counter(f.severity for f in norm.findings)
    ctx.db.add_event(ctx.run_id, ctx.agent_id, "platform.ingested",
                     {"platform": kind, "targetId": target_id, "findings": len(norm.findings), "snapshotId": snap})
    briefs = []
    for f in sorted(norm.findings, key=lambda x: -_SEV_ORDER.get(x.severity, 0))[:200]:
        d = f.model_dump(mode="json")
        briefs.append({"id": d["id"], "severity": d["severity"], "cvss": d.get("cvssScore"), "cveIds": d.get("cveIds"),
                       "title": d.get("title"), "component": d.get("component"), "target": d.get("target")})
    return {"platform": kind, "targetId": target_id, "total": len(norm.findings), "bySeverity": dict(by_sev),
            "warnings": norm.warnings[:20], "rawRef": snap, "findings": briefs}


def _require_enabled(config: AppConfig, name: str, section: Any) -> None:
    if not getattr(section, "enabled", False):
        raise ToolFailure(f"{name} platform is disabled in Settings. Enable it and configure credentials first.")


def build_platform_tools(config: AppConfig) -> list[ToolSpec]:
    def crowdstrike_pull(ctx: ToolContext, target_id: str | None = None) -> ToolResult:
        cs = config.platforms.crowdstrike
        _require_enabled(config, "CrowdStrike", cs)
        secret = config.platform_secret("crowdstrike", cs.clientSecret, file=cs.clientSecretFile, env=cs.clientSecretEnv)
        if not cs.clientId or not secret:
            raise ToolFailure("CrowdStrike client ID/secret are not configured in Settings.")
        raw = CrowdStrikeClient(cs.baseUrl, cs.clientId, secret, max_results=cs.maxResults).fetch()
        norm = normalize_crowdstrike(raw, target_id=target_id, source_label="crowdstrike")
        return ToolResult(ok=True, data=_ingest(ctx, target_id, raw, norm, "crowdstrike"))

    def tenable_pull(ctx: ToolContext, target_id: str | None = None) -> ToolResult:
        tn = config.platforms.tenable
        _require_enabled(config, "Tenable", tn)
        access = config.platform_secret("tenable", tn.accessKey, file=tn.accessKeyFile, env=tn.accessKeyEnv)
        secret = config.platform_secret("tenable", tn.secretKey, file=tn.secretKeyFile, env=tn.secretKeyEnv)
        if not access or not secret:
            raise ToolFailure("Tenable access/secret keys are not configured in Settings.")
        raw = TenableClient(tn.baseUrl, access, secret, max_results=tn.maxResults).fetch()
        norm = normalize_tenable(raw, target_id=target_id, source_label="tenable")
        return ToolResult(ok=True, data=_ingest(ctx, target_id, raw, norm, "tenable"))

    def rapid7_pull(ctx: ToolContext, target_id: str | None = None) -> ToolResult:
        r7 = config.platforms.rapid7
        _require_enabled(config, "Rapid7", r7)
        password = config.platform_secret("rapid7", r7.password, file=r7.passwordFile, env=r7.passwordEnv)
        if not r7.username or not password:
            raise ToolFailure("Rapid7 username/password are not configured in Settings.")
        raw = Rapid7Client(r7.baseUrl, r7.username, password, max_results=r7.maxResults).fetch()
        norm = normalize_rapid7(raw, target_id=target_id, source_label="rapid7")
        return ToolResult(ok=True, data=_ingest(ctx, target_id, raw, norm, "rapid7"))

    def qualys_pull(ctx: ToolContext, target_id: str | None = None) -> ToolResult:
        ql = config.platforms.qualys
        _require_enabled(config, "Qualys", ql)
        password = config.platform_secret("qualys", ql.password, file=ql.passwordFile, env=ql.passwordEnv)
        if not ql.username or not password:
            raise ToolFailure("Qualys username/password are not configured in Settings.")
        raw = QualysClient(ql.baseUrl, ql.username, password, max_results=ql.maxResults).fetch()
        norm = normalize_qualys(raw, target_id=target_id, source_label="qualys")
        return ToolResult(ok=True, data=_ingest(ctx, target_id, raw, norm, "qualys"))

    base = {"type": "object", "properties": {"target_id": {"type": "string"}}}
    return [
        ToolSpec(name="crowdstrike_pull_vulnerabilities",
                 description="Pull live CrowdStrike Falcon Spotlight vulnerabilities (OAuth2 client credentials) and ingest normalised findings + graph.",
                 parameters=base, fn=crowdstrike_pull, mutating=False, tags=["platform"]),
        ToolSpec(name="tenable_pull_vulnerabilities",
                 description="Pull live Tenable.io vulnerabilities via the export API (X-ApiKeys) and ingest normalised findings + graph.",
                 parameters=base, fn=tenable_pull, mutating=False, tags=["platform"]),
        ToolSpec(name="rapid7_pull_vulnerabilities",
                 description="Pull live Rapid7 InsightVM asset vulnerabilities (Basic auth) and ingest normalised findings + graph.",
                 parameters=base, fn=rapid7_pull, mutating=False, tags=["platform"]),
        ToolSpec(name="qualys_pull_vulnerabilities",
                 description="Pull live Qualys VMDR detections (XML API, Basic auth) and ingest normalised findings + graph.",
                 parameters=base, fn=qualys_pull, mutating=False, tags=["platform"]),
    ]
