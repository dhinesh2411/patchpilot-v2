"""Tolerant output normalisation.

Everything entering PatchPilot v2 from the outside world (Trivy / generic scanners, shell probes,
Docker/Kubernetes JSON, PowerShell output) is normalised here into canonical shapes. Parsers are
deliberately forgiving: malformed entries become warnings, never crashes, and raw payloads stay
addressable through the snapshot store.
"""
from __future__ import annotations

import json
import math
import re
from typing import Any

from .models import Component, FindingTarget, NormalizationResult, NormalizedFinding, stable_id

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
_SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}

_OS_PM = {
    "debian": "apt", "ubuntu": "apt", "raspbian": "apt",
    "redhat": "rpm", "red hat": "rpm", "centos": "rpm", "rocky": "rpm", "almalinux": "rpm",
    "oracle": "rpm", "amazon": "rpm", "fedora": "rpm", "rhel": "rpm", "opensuse": "rpm", "suse": "rpm",
    "alpine": "apk", "wolfi": "apk", "chainguard": "apk",
    "windows": "windows", "microsoft": "windows",
    "arch": "pacman",
}
_LANG_ECO = {
    "npm": "npm", "yarn": "npm", "pnpm": "npm", "bun": "npm", "node": "npm",
    "pip": "pip", "pipenv": "pip", "poetry": "pip", "uv": "pip", "python": "pip", "python-pkg": "pip",
    "gomod": "go", "go": "go", "gobinary": "go",
    "cargo": "cargo", "rust": "cargo",
    "composer": "composer", "php": "composer",
    "nuget": "nuget", "dotnet": "nuget",
    "jar": "maven", "gradle": "maven", "maven": "maven", "pom": "maven",
    "gem": "gem", "ruby": "gem",
    "conda": "conda", "swift": "swift", "pub": "pub", "hex": "hex", "cocoapods": "cocoapods",
    "conan": "conan", "vcpkg": "vcpkg", "terraform": "terraform",
}


def normalize_severity(value: Any, cvss: float | None = None) -> str:
    if isinstance(value, (int, float)):
        return _severity_from_cvss(float(value))
    s = str(value or "").strip().lower()
    if s in {"critical", "crit"}:
        return "critical"
    if s in {"high", "important"}:
        return "high"
    if s in {"medium", "moderate"}:
        return "medium"
    if s in {"low", "minor", "negligible"}:
        return "low"
    if cvss is not None:
        return _severity_from_cvss(cvss)
    return "unknown"


def _severity_from_cvss(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "unknown"


def _as_float(value: Any) -> float | None:
    try:
        if value is None or isinstance(value, bool):
            return None
        f = float(value)
        if f != f:  # NaN
            return None
        return f
    except (TypeError, ValueError):
        return None


def _as_str(value: Any, limit: int = 4000) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        try:
            s = json.dumps(value, ensure_ascii=False, default=str)
        except Exception:
            s = str(value)
    else:
        s = str(value)
    return s.strip()[:limit]


def _str_list(value: Any, limit: int = 50) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        parts = [p.strip() for p in re.split(r"[,\s]+", value) if p.strip()]
        return parts[:limit]
    if isinstance(value, (list, tuple, set)):
        return [_as_str(v, 300) for v in list(value)[:limit] if _as_str(v, 300)]
    return []


def _extract_cvss(vuln: dict[str, Any]) -> tuple[float | None, str | None]:
    score: float | None = None
    vector: str | None = None
    direct = _as_float(vuln.get("CVSSScore") or vuln.get("cvss") or vuln.get("cvss_score") or vuln.get("score"))
    if direct is not None:
        score = direct
    cvss_obj = vuln.get("CVSS")
    if isinstance(cvss_obj, dict):
        for key, entry in cvss_obj.items():
            if not isinstance(entry, dict):
                continue
            candidate = None
            for k in ("V3Score", "V2Score", "Score", "score", "baseScore"):
                if k in entry:
                    candidate = _as_float(entry.get(k))
                    if candidate is not None:
                        break
            if candidate is not None and (score is None or candidate > score):
                score = candidate
                v = entry.get("V3Vector") or entry.get("V2Vector") or entry.get("vector")
                if v and not vector:
                    vector = _as_str(v, 200)
    vec = vuln.get("CVSSVector") or vuln.get("cvss_vector") or vuln.get("vector")
    if vec and not vector:
        vector = _as_str(vec, 200)
    if score is not None and score < 0:
        score = None
    if score is not None and score > 10:
        score = None
    return score, vector


def _extract_fixed_versions(value: Any) -> list[str]:
    out: list[str] = []
    if isinstance(value, list):
        for v in value:
            out.extend(_extract_fixed_versions(v))
    elif isinstance(value, str):
        for part in re.split(r"[,;]\s*", value):
            part = part.strip()
            if part and part.lower() not in {"n/a", "none", "-"} and part not in out:
                out.append(part[:120])
    elif value is not None:
        s = _as_str(value, 120)
        if s:
            out.append(s)
    return out[:20]


def _ecosystem_for(trivy_class: str, trivy_type: str, target_name: str = "", os_name: str = "") -> tuple[str, str, str]:
    """Return (ecosystem, packageManager, normalizedType)."""
    cls = (trivy_class or "").lower()
    typ = (trivy_type or "").lower().strip()
    tnorm = typ.split(":")[0].strip() if typ else ""
    if typ in _LANG_ECO:
        eco = _LANG_ECO[typ]
        return eco, typ, eco
    if cls == "lang-pkgs":
        eco = _LANG_ECO.get(tnorm) or (tnorm or "app")
        return eco, tnorm or eco, eco
    if cls in {"os-pkgs", "os-pkg", "ospkg"} or (not cls and tnorm in _OS_PM):
        key = tnorm or _guess_os_key(os_name or target_name)
        pm = _OS_PM.get(key, _OS_PM.get(_guess_os_key(os_name or target_name), "os"))
        return pm, pm, pm
    # fallback: known type anywhere
    if tnorm in _OS_PM:
        return _OS_PM[tnorm], _OS_PM[tnorm], _OS_PM[tnorm]
    if tnorm in _LANG_ECO:
        return _LANG_ECO[tnorm], tnorm, _LANG_ECO[tnorm]
    key = _guess_os_key(os_name or target_name)
    if key in _OS_PM:
        return _OS_PM[key], _OS_PM[key], _OS_PM[key]
    return tnorm or "unknown", tnorm or "unknown", tnorm or "unknown"


def _guess_os_key(text: str) -> str:
    t = (text or "").lower()
    for k in sorted(_OS_PM, key=len, reverse=True):
        if k in t:
            return k
    return ""


def normalize_trivy(payload: Any, *, target_id: str | None = None, source_label: str = "trivy") -> NormalizationResult:
    """Normalise any Trivy JSON shape (image/rootfs/fs/repo/k8s, raw or enveloped)."""
    warnings: list[str] = []
    findings: dict[str, NormalizedFinding] = {}
    try:
        if isinstance(payload, str):
            payload = parse_json_tolerant(payload)
        if not isinstance(payload, dict):
            return NormalizationResult(warnings=["trivy payload is not a JSON object"], rawKind="invalid")
        if isinstance(payload.get("report"), dict):
            envelope = payload
            report = payload["report"]
            asset = payload.get("asset") if isinstance(payload.get("asset"), dict) else {}
        else:
            envelope = {}
            report = payload
            asset = payload.get("asset") if isinstance(payload.get("asset"), dict) else {}
        artifact = _as_str(report.get("ArtifactName") or asset.get("image") or asset.get("hostname"), 300)
        artifact_type = _as_str(report.get("ArtifactType"), 80)
        raw_kind = "k8s" if isinstance(report.get("Resources"), list) else ("image" if artifact_type in {"container_image", "image"} or artifact else "filesystem")

        # collect (results, target-overrides) groups
        groups: list[tuple[list[Any], dict[str, Any]]] = []
        results = report.get("Results")
        if isinstance(results, list):
            groups.append((results, {}))
        resources = report.get("Resources")
        if isinstance(resources, list):
            for res in resources:
                if not isinstance(res, dict):
                    warnings.append("skipped non-object k8s resource")
                    continue
                res_results = res.get("Results")
                if isinstance(res_results, list):
                    groups.append((res_results, res))
                else:
                    # some k8s exports embed Vulnerabilities at resource level via results named differently
                    alt = res.get("Vulnerabilities")
                    if isinstance(alt, list):
                        groups.append(([{"Vulnerabilities": alt, "Target": _as_str(res.get("Name"), 200)}], res))
        if not groups:
            warnings.append("no Results/Vulnerabilities collection found")

        for results_list, res in groups:
            ns = _as_str(res.get("Namespace"), 100) or None
            wl_kind = _as_str(res.get("Kind"), 100) or None
            wl_name = _as_str(res.get("Name"), 200) or None
            for result in results_list:
                if not isinstance(result, dict):
                    warnings.append("skipped non-object result entry")
                    continue
                cls = _as_str(result.get("Class"), 40)
                rtype = _as_str(result.get("Type"), 60)
                rtarget = _as_str(result.get("Target") or result.get("TargetFile"), 300)
                os_hint = asset.get("os") or (rtarget if cls.lower() == "os-pkgs" else "")
                eco, pm, ntype = _ecosystem_for(cls, rtype, rtarget, os_hint)
                vulns = result.get("Vulnerabilities")
                if vulns is None and isinstance(result.get("Vulnerabilities"), dict):
                    vulns = list(result.values())
                if not isinstance(vulns, list):
                    continue
                for v in vulns:
                    if not isinstance(v, dict):
                        warnings.append("skipped non-object vulnerability entry")
                        continue
                    try:
                        vid = _as_str(v.get("VulnerabilityID") or v.get("CVE") or v.get("ID") or v.get("id"), 100).upper()
                        pkg = _as_str(v.get("PkgName") or v.get("Package") or v.get("PackageName") or v.get("name"), 200) or "unknown-package"
                        installed = _as_str(v.get("InstalledVersion") or v.get("Version") or v.get("installed_version"), 120) or None
                        fixed = _extract_fixed_versions(v.get("FixedVersion") or v.get("fixed_version") or v.get("fixedVersions"))
                        score, vector = _extract_cvss(v)
                        sev = normalize_severity(v.get("Severity") or v.get("severity"), score)
                        cve_ids = []
                        for candidate in [vid] + _str_list(v.get("CveIDs") or v.get("cveIds") or v.get("Aliases"), 20):
                            for m in _CVE_RE.findall(str(candidate)):
                                c = m.upper()
                                if c not in cve_ids:
                                    cve_ids.append(c)
                        if not vid and cve_ids:
                            vid = cve_ids[0]
                        refs = []
                        prim = v.get("PrimaryURL")
                        if prim:
                            refs.append(_as_str(prim, 500))
                        for r in _str_list(v.get("References"), 30):
                            if r not in refs:
                                refs.append(r)
                        purl = _as_str((v.get("PkgIdentifier") or {}).get("PURL") if isinstance(v.get("PkgIdentifier"), dict) else v.get("Purl"), 300) or None
                        target_ref = FindingTarget(
                            targetId=target_id,
                            host=_as_str(asset.get("hostname") or (rtarget if raw_kind != "image" else ""), 200) or None,
                            image=artifact or (asset.get("image") if isinstance(asset.get("image"), str) else None),
                            digest=_as_str(asset.get("digest") or report.get("ArtifactID"), 200) or None,
                            namespace=ns, workloadKind=wl_kind, workloadName=wl_name, location=rtarget or None,
                        )
                        component = Component(ecosystem=eco, packageManager=pm, name=pkg, installedVersion=installed,
                                              fixedVersions=fixed, purl=purl, path=rtarget or None)
                        fid = stable_id(target_id or target_ref.host or artifact, "trivy", tuple(cve_ids) or vid, pkg, installed, rtarget,
                                        ns, wl_kind, wl_name)
                        finding = NormalizedFinding(
                            id=fid, source=source_label, sourceId=vid or None, cveIds=cve_ids,
                            title=_as_str(v.get("Title") or v.get("title") or vid or pkg, 400),
                            description=_as_str(v.get("Description") or v.get("description"), 6000),
                            severity=sev, cvssScore=score, cvssVector=vector,
                            epss=_as_float(v.get("EPSS") or v.get("epss")),
                            kev=(bool(v.get("KEV")) if v.get("KEV") is not None else None),
                            component=component, target=target_ref, location=rtarget or None,
                            references=refs, rawRef=None,
                            metadata={"trivyClass": cls or None, "trivyType": rtype or None, "artifactType": artifact_type or None,
                                      "dataSource": _as_str(v.get("DataSource"), 300) or None, "status": _as_str(v.get("Status"), 60) or None},
                        )
                        findings[fid] = _merge_finding(findings.get(fid), finding)
                    except Exception as exc:  # never let one malformed entry break a scan
                        warnings.append(f"skipped malformed vulnerability entry: {type(exc).__name__}")
        return NormalizationResult(findings=list(findings.values()), warnings=warnings[:100], rawKind=raw_kind)
    except Exception as exc:  # defensive: normalisation must never crash ingestion
        warnings.append(f"normalisation error: {type(exc).__name__}: {str(exc)[:200]}")
        return NormalizationResult(findings=[], warnings=warnings, rawKind="error")


def _merge_finding(existing: NormalizedFinding | None, new: NormalizedFinding) -> NormalizedFinding:
    if existing is None:
        return new
    if _SEV_ORDER[new.severity] > _SEV_ORDER[existing.severity]:
        existing.severity = new.severity
    if new.cvssScore is not None and (existing.cvssScore is None or new.cvssScore > existing.cvssScore):
        existing.cvssScore = new.cvssScore
        existing.cvssVector = new.cvssVector or existing.cvssVector
    for f in new.component.fixedVersions:
        if f not in existing.component.fixedVersions:
            existing.component.fixedVersions.append(f)
    for c in new.cveIds:
        if c not in existing.cveIds:
            existing.cveIds.append(c)
    for r in new.references:
        if r not in existing.references:
            existing.references.append(r)
    if not existing.description and new.description:
        existing.description = new.description
    if not existing.title and new.title:
        existing.title = new.title
    return existing


def normalize_generic_findings(payload: Any, *, target_id: str | None = None, source: str = "generic") -> NormalizationResult:
    """Normalise simple scanner/API finding lists (Tenable/Rapid7/generic/adapter outputs)."""
    warnings: list[str] = []
    findings: dict[str, NormalizedFinding] = {}
    try:
        if isinstance(payload, str):
            payload = parse_json_tolerant(payload)
        items: list[Any]
        if isinstance(payload, list):
            items = payload
        elif isinstance(payload, dict):
            items = []
            for k in ("findings", "items", "vulnerabilities", "results", "records"):
                if isinstance(payload.get(k), list):
                    items = payload[k]
                    break
            if not items and any(k in payload for k in ("cve", "CVE", "VulnerabilityID", "id")):
                items = [payload]
        else:
            items = []
        for idx, item in enumerate(items):
            if not isinstance(item, dict):
                warnings.append(f"entry {idx} is not an object")
                continue
            try:
                ident = _as_str(item.get("cve") or item.get("CVE") or item.get("VulnerabilityID") or item.get("id"), 100).upper()
                cves = sorted({m.upper() for m in _CVE_RE.findall(ident + " " + " ".join(_str_list(item.get("cveIds") or item.get("cve_ids") or item.get("aliases"), 10)))})
                pkg = _as_str(item.get("package") or item.get("PkgName") or item.get("packageName") or item.get("component") or item.get("name"), 200) or "unknown-package"
                installed = _as_str(item.get("installed_version") or item.get("installedVersion") or item.get("version"), 120) or None
                fixed = _extract_fixed_versions(item.get("fixed_version") or item.get("fixedVersion") or item.get("fixed_versions") or item.get("fixedVersions"))
                eco_raw = _as_str(item.get("ecosystem") or item.get("package_manager") or item.get("packageManager") or item.get("type") or "unknown", 60).lower()
                eco = _LANG_ECO.get(eco_raw, _OS_PM.get(eco_raw, eco_raw))
                score = _as_float(item.get("cvss") or item.get("cvss_score") or item.get("cvssScore"))
                sev = normalize_severity(item.get("severity") or item.get("Severity"), score)
                host = _as_str(item.get("hostname") or item.get("host") or item.get("asset"), 200) or None
                fid = stable_id(target_id or host, source, tuple(cves) or ident, pkg, installed, item.get("location") or item.get("path"))
                f = NormalizedFinding(
                    id=fid, source=source, sourceId=ident or None, cveIds=cves,
                    title=_as_str(item.get("title") or item.get("Title") or ident or pkg, 400),
                    description=_as_str(item.get("description") or item.get("Description"), 6000),
                    severity=sev, cvssScore=score,
                    epss=_as_float(item.get("epss") or item.get("EPSS")),
                    kev=(bool(item.get("kev") or item.get("KEV")) if ("kev" in item or "KEV" in item) else None),
                    component=Component(ecosystem=eco, packageManager=eco, name=pkg, installedVersion=installed,
                                        fixedVersions=fixed, purl=_as_str(item.get("purl"), 300) or None,
                                        path=_as_str(item.get("location") or item.get("path"), 300) or None),
                    target=FindingTarget(targetId=target_id, host=host, image=_as_str(item.get("image"), 300) or None,
                                         container=_as_str(item.get("container"), 200) or None,
                                         namespace=_as_str(item.get("namespace"), 100) or None,
                                         workloadKind=_as_str(item.get("kind"), 80) or None,
                                         workloadName=_as_str(item.get("workload"), 200) or None,
                                         location=_as_str(item.get("location") or item.get("path"), 300) or None),
                    location=_as_str(item.get("location") or item.get("path"), 300) or None,
                    references=_str_list(item.get("references") or item.get("url"), 20),
                    metadata={"raw": item},
                )
                findings[fid] = f
            except Exception as exc:
                warnings.append(f"entry {idx}: {type(exc).__name__}")
        return NormalizationResult(findings=list(findings.values()), warnings=warnings[:100], rawKind=source)
    except Exception as exc:
        return NormalizationResult(findings=[], warnings=[f"normalisation error: {type(exc).__name__}"], rawKind="error")


# --------------------------------------------------------------------------- tolerant parsers
def parse_json_tolerant(text: Any) -> Any:
    """Parse JSON from noisy command output (banners/warnings around a single JSON object/array)."""
    if isinstance(text, (dict, list)):
        return text
    if text is None:
        return None
    s = str(text).replace("\ufeff", "").strip()
    if not s:
        return None
    try:
        return json.loads(s)
    except Exception:
        pass
    # Try line-wise JSON objects (e.g. docker --format '{{json .}}'), ignoring leading banner lines
    lines = [ln.strip() for ln in s.splitlines() if ln.strip()]
    first_json = next((i for i, ln in enumerate(lines) if ln.startswith("{") or ln.startswith("[")), None)
    if first_json is not None:
        parsed_lines: list[Any] = []
        line_ok = True
        for ln in lines[first_json:]:
            try:
                parsed_lines.append(json.loads(ln))
            except Exception:
                line_ok = False
                break
        if line_ok and parsed_lines:
            return parsed_lines[0] if len(parsed_lines) == 1 else parsed_lines
    # Find first JSON object/array via decoder raw_decode
    decoder = json.JSONDecoder()
    for i, ch in enumerate(s):
        if ch in "[{":
            try:
                obj, _end = decoder.raw_decode(s[i:])
                return obj
            except Exception:
                continue
    return None


def parse_kv_lines(text: Any) -> list[dict[str, Any]]:
    """Parse Trivy-style tabular lines or key:value lines into dicts."""
    out: list[dict[str, Any]] = []
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "\t" in line:
            parts = [p.strip() for p in line.split("\t")]
            out.append({"value": parts[0], "fields": parts[1:]})
        elif ":" in line:
            k, v = line.split(":", 1)
            out.append({"key": k.strip(), "value": v.strip()})
    return out


def parse_dpkg_query(text: Any) -> dict[str, str]:
    pkgs: dict[str, str] = {}
    for line in str(text or "").splitlines():
        if "\t" in line:
            name, ver = line.split("\t", 1)
        elif " " in line.strip():
            parts = line.strip().split(None, 1)
            name, ver = parts[0], parts[1] if len(parts) > 1 else ""
        else:
            continue
        name = name.strip().split(":")[0]
        if name:
            pkgs[name] = ver.strip()
    return pkgs


def parse_rpm_query(text: Any) -> dict[str, str]:
    pkgs: dict[str, str] = {}
    for line in str(text or "").splitlines():
        if "\t" in line:
            name, ver = line.split("\t", 1)
        elif " " in line.strip():
            name, ver = line.strip().split(None, 1)
        else:
            continue
        if name:
            pkgs[name.strip()] = ver.strip()
    return pkgs


def parse_apk_info(text: Any) -> dict[str, str]:
    pkgs: dict[str, str] = {}
    for line in str(text or "").splitlines():
        s = line.strip()
        if not s:
            continue
        m = re.match(r"^([A-Za-z0-9_.+\-]+)-(\d[^\s]*)$", s)
        if m:
            pkgs.setdefault(m.group(1), m.group(2))
        elif " " in s:
            parts = s.split()
            if len(parts) >= 2:
                pkgs[parts[0].split("-")[0]] = parts[1]
    return pkgs


def parse_docker_json_lines(text: Any) -> list[dict[str, Any]]:
    if isinstance(text, list):
        return [d for d in text if isinstance(d, dict)]
    out: list[dict[str, Any]] = []
    for line in str(text or "").splitlines():
        s = line.strip()
        if not (s.startswith("{") and s.endswith("}")):
            continue
        try:
            obj = json.loads(s)
            if isinstance(obj, dict):
                out.append(obj)
        except Exception:
            continue
    if out:
        return out
    data = parse_json_tolerant(text)
    if isinstance(data, dict):
        return [data]
    return []


def find_cves_in_text(text: str) -> list[str]:
    return sorted({m.upper() for m in _CVE_RE.findall(text or "")})


# --------------------------------------------------------------------------- multi-scanner normalisers
_GRYPE_TYPES = {
    "deb": "apt", "debian": "apt", "ubuntu": "apt", "rpm": "rpm", "redhat": "rpm", "red hat": "rpm",
    "centos": "rpm", "rocky": "rpm", "alma": "rpm", "oracle": "rpm", "amazon": "rpm", "fedora": "rpm",
    "alpine": "apk", "apk": "apk", "wolfi": "apk", "chainguard": "apk",
    "npm": "npm", "node": "npm", "yarn": "npm", "pnpm": "npm", "bun": "npm",
    "python": "pip", "pip": "pip", "python-pkg": "pip", "pipenv": "pip", "poetry": "pip", "uv": "pip",
    "go-module": "go", "go": "go", "golang": "go",
    "java-archive": "maven", "jar": "maven", "maven": "maven", "gradle": "maven",
    "gem": "gem", "ruby": "gem", "php-composer": "composer", "composer": "composer",
    "rust": "cargo", "cargo": "cargo", "dotnet": "nuget", "nuget": "nuget",
    "github-action": "github-action", "github-actions": "github-action", "wordpress-plugin": "wordpress",
    "windows": "windows", "msrc": "windows",
}
_OSV_ECOSYSTEMS = {
    "npm": "npm", "pypi": "pip", "pip": "pip", "go": "go", "maven": "maven", "crates.io": "cargo",
    "packagist": "composer", "rubygems": "gem", "nuget": "nuget", "debian": "apt", "ubuntu": "apt",
    "alpine": "apk", "red hat": "rpm", "redhat": "rpm", "rocky linux": "rpm", "almalinux": "rpm",
    "wolfi": "apk", "chainguard": "apk", "github actions": "github-action", "linux": "unknown",
    "android": "unknown", "pub": "pub", "hex": "hex", "swifturl": "swift", "cocoapods": "cocoapods",
    "conancenter": "conan", "bitnami": "unknown", "magic": "unknown", "kubernetes": "unknown",
}


def _eco_for(name: str, mapping: dict[str, str]) -> str:
    key = str(name or "").strip().lower()
    if key in mapping:
        return mapping[key]
    if key in _LANG_ECO:
        return _LANG_ECO[key]
    if key in _OS_PM:
        return _OS_PM[key]
    return key or "unknown"


def cvss3_vector_score(vector: Any) -> float | None:
    """Compute the CVSS v3.x base score from a vector string (returns None if unparsable)."""
    try:
        s = str(vector or "").strip()
        if not s.upper().startswith("CVSS:3"):
            return None
        metrics = {}
        for part in s.split("/")[1:]:
            if ":" in part:
                k, v = part.split(":", 1)
                metrics[k.upper()] = v.upper()
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[metrics["AV"]]
        ac = {"L": 0.77, "H": 0.44}[metrics["AC"]]
        ui = {"N": 0.85, "R": 0.62}[metrics["UI"]]
        scope_changed = metrics.get("S") == "C"
        pr_map = {"N": 0.85, "L": 0.62 if scope_changed else 0.68, "H": 0.5 if scope_changed else 0.27}
        pr = pr_map[metrics["PR"]]
        cia = {k: {"H": 0.56, "L": 0.22, "N": 0.0}[metrics[k]] for k in ("C", "I", "A")}
        iss = 1 - (1 - cia["C"]) * (1 - cia["I"]) * (1 - cia["A"])
        if scope_changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
        else:
            impact = 6.42 * iss
        if impact <= 0:
            return 0.0
        exploitability = 8.22 * av * ac * pr * ui
        if scope_changed:
            score = min(1.08 * (impact + exploitability), 10.0)
        else:
            score = min(impact + exploitability, 10.0)
        return float(math.ceil(score * 10) / 10)
    except Exception:
        return None


def _extract_fix_versions_from_grype(match: dict[str, Any]) -> list[str]:
    out: list[str] = []
    sources = [((match.get("vulnerability") or {}).get("fix") or {}).get("versions")]
    for md in (match.get("matchDetails") or []):
        if isinstance(md, dict):
            sources.append(((md.get("fix") or {}).get("versions") if isinstance(md.get("fix"), dict) else None))
    for src in sources:
        for v in _extract_fixed_versions(src):
            if v not in out:
                out.append(v)
    return out


def normalize_grype(payload: Any, *, target_id: str | None = None, source_label: str = "grype") -> NormalizationResult:
    """Normalise Anchore Grype JSON (image/dir/sbom scans)."""
    warnings: list[str] = []
    findings: dict[str, NormalizedFinding] = {}
    try:
        if isinstance(payload, str):
            payload = parse_json_tolerant(payload)
        if not isinstance(payload, dict):
            return NormalizationResult(warnings=["grype payload is not a JSON object"], rawKind="invalid")
        source = payload.get("source") if isinstance(payload.get("source"), dict) else {}
        stype = _as_str(source.get("type"), 60)
        target_obj = source.get("target") if isinstance(source.get("target"), dict) else {}
        image = _as_str(target_obj.get("userInput") or target_obj.get("imageID") or target_obj.get("repo") or "", 300) or None
        distro = payload.get("distro") if isinstance(payload.get("distro"), dict) else {}
        matches = payload.get("matches")
        if not isinstance(matches, list):
            warnings.append("grype report has no 'matches' list")
            matches = []
        for idx, match in enumerate(matches):
            if not isinstance(match, dict):
                warnings.append(f"skipped non-object match #{idx}")
                continue
            try:
                vuln = match.get("vulnerability") if isinstance(match.get("vulnerability"), dict) else {}
                artifact = match.get("artifact") if isinstance(match.get("artifact"), dict) else {}
                md0 = (match.get("matchDetails") or [{}])[0] if isinstance(match.get("matchDetails"), list) else {}
                search = md0.get("search") if isinstance(md0, dict) and isinstance(md0.get("search"), dict) else {}
                spkg = search.get("package") if isinstance(search.get("package"), dict) else {}
                vid = _as_str(vuln.get("id") or vuln.get("vulnerabilityID"), 100).upper()
                pkg = _as_str(artifact.get("name") or vuln.get("packageName") or spkg.get("name"), 200) or "unknown-package"
                installed = _as_str(artifact.get("version") or spkg.get("version") or vuln.get("installedVersion"), 120) or None
                ptype = _as_str(artifact.get("type") or spkg.get("type") or ((distro.get("id") if distro else "")), 80)
                eco = _eco_for(ptype, _GRYPE_TYPES)
                fixed = _extract_fix_versions_from_grype(match)
                cvss_entries = vuln.get("cvss") if isinstance(vuln.get("cvss"), list) else []
                score: float | None = None
                vector: str | None = None
                for ce in cvss_entries:
                    if not isinstance(ce, dict):
                        continue
                    metrics = ce.get("metrics") if isinstance(ce.get("metrics"), dict) else ce
                    cand = _as_float(metrics.get("baseScore") or metrics.get("score"))
                    if cand is not None and (score is None or cand > score):
                        score = cand
                        vector = _as_str(metrics.get("vector") or ce.get("vector"), 200) or vector
                sev = normalize_severity(vuln.get("severity"), score)
                cves = []
                for cand in [vid] + _str_list([((rv or {}).get("id") if isinstance(rv, dict) else rv)
                                               for rv in (match.get("relatedVulnerabilities") or [])], 30):
                    for m in _CVE_RE.findall(str(cand)):
                        c = m.upper()
                        if c not in cves:
                            cves.append(c)
                locs = artifact.get("locations") if isinstance(artifact.get("locations"), list) else []
                loc_paths = [str(l.get("path")) for l in locs if isinstance(l, dict) and l.get("path")]
                location = loc_paths[0] if loc_paths else _as_str(search.get("path"), 300) or None
                purl = _as_str(artifact.get("purl"), 300) or None
                fid = stable_id(target_id or image, source_label, vid, tuple(cves), pkg, installed, location)
                comp = Component(ecosystem=eco, packageManager=ptype or eco, name=pkg, installedVersion=installed,
                                 fixedVersions=fixed, purl=purl, path=location)
                tref = FindingTarget(targetId=target_id, image=image, host=target_id if not image and target_id else None,
                                     location=location)
                f = NormalizedFinding(
                    id=fid, source=source_label, sourceId=vid or None, cveIds=cves,
                    title=_as_str(vuln.get("title") or f"{vid or pkg} in {pkg}", 400),
                    description=_as_str(vuln.get("description"), 6000), severity=sev, cvssScore=score,
                    cvssVector=vector, component=comp, target=tref, location=location,
                    references=[_as_str(vuln.get("dataSource"), 500)] if vuln.get("dataSource") else [],
                    metadata={"scanner": "grype", "sourceType": stype, "distro": distro, "locations": loc_paths,
                              "matcher": _as_str(md0.get("matcher") if isinstance(md0, dict) else "", 100) or None},
                )
                findings[fid] = _merge_finding(findings.get(fid), f)
            except Exception as exc:
                warnings.append(f"skipped malformed grype match #{idx}: {type(exc).__name__}")
        return NormalizationResult(findings=list(findings.values()), warnings=warnings[:100], rawKind=f"grype-{stype or 'report'}")
    except Exception as exc:
        return NormalizationResult(findings=[], warnings=[f"normalisation error: {type(exc).__name__}"], rawKind="error")


def _osv_fixed_versions(vuln: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for aff in (vuln.get("affected") or []):
        if not isinstance(aff, dict):
            continue
        for rng in (aff.get("ranges") or []):
            if not isinstance(rng, dict):
                continue
            for ev in (rng.get("events") or []):
                if isinstance(ev, dict) and ev.get("fixed"):
                    val = _as_str(ev.get("fixed"), 120)
                    if val and val not in out:
                        out.append(val)
    return out[:20]


def _osv_severity(vuln: dict[str, Any]) -> tuple[str, float | None, str | None]:
    score: float | None = None
    vector: str | None = None
    for sev in (vuln.get("severity") or []):
        if not isinstance(sev, dict):
            continue
        val = sev.get("score")
        if isinstance(val, (int, float)):
            cand = _as_float(val)
            if cand is not None and (score is None or cand > score):
                score = cand
        elif isinstance(val, str):
            if "CVSS:" in val.upper():
                cand = cvss3_vector_score(val)
                if cand is not None and (score is None or cand > score):
                    score = cand
                    vector = val
            else:
                cand = _as_float(val)
                if cand is not None and (score is None or cand > score):
                    score = cand
    detail = vuln.get("database_specific") if isinstance(vuln.get("database_specific"), dict) else {}
    sev_text = detail.get("severity") or vuln.get("severity_text") or vuln.get("severity")
    if isinstance(sev_text, list):
        sev_text = sev_text[0] if sev_text else None
    sev = normalize_severity(sev_text, score)
    return sev, score, vector


def normalize_osv(payload: Any, *, target_id: str | None = None, source_label: str = "osv-scanner") -> NormalizationResult:
    """Normalise OSV-Scanner JSON (v1 and v2 result shapes)."""
    warnings: list[str] = []
    findings: dict[str, NormalizedFinding] = {}
    try:
        if isinstance(payload, str):
            payload = parse_json_tolerant(payload)
        if not isinstance(payload, dict):
            return NormalizationResult(warnings=["osv payload is not a JSON object"], rawKind="invalid")
        results = payload.get("results")
        if not isinstance(results, list):
            warnings.append("osv report has no 'results' list")
            results = []
        for ri, result in enumerate(results):
            if not isinstance(result, dict):
                warnings.append(f"skipped non-object result #{ri}")
                continue
            src = result.get("source") if isinstance(result.get("source"), dict) else (
                result.get("packageSource") if isinstance(result.get("packageSource"), dict) else {})
            path = _as_str(src.get("path") or result.get("path"), 300) or None
            for pkg_entry in (result.get("packages") or []):
                if not isinstance(pkg_entry, dict):
                    warnings.append("skipped non-object package entry")
                    continue
                pkg = pkg_entry.get("package") if isinstance(pkg_entry.get("package"), dict) else {}
                name = _as_str(pkg.get("name"), 200) or "unknown-package"
                version = _as_str(pkg.get("version"), 120) or None
                eco_raw = _as_str(pkg.get("ecosystem"), 80)
                eco = _eco_for(eco_raw, _OSV_ECOSYSTEMS)
                for vuln in (pkg_entry.get("vulnerabilities") or []):
                    if not isinstance(vuln, dict):
                        warnings.append("skipped non-object vulnerability")
                        continue
                    try:
                        vid = _as_str(vuln.get("id"), 100).upper()
                        aliases = _str_list(vuln.get("aliases"), 30)
                        cves = []
                        for cand in [vid] + aliases:
                            for m in _CVE_RE.findall(str(cand)):
                                c = m.upper()
                                if c not in cves:
                                    cves.append(c)
                        fixed = _osv_fixed_versions(vuln)
                        sev, score, vector = _osv_severity(vuln)
                        refs = []
                        for r in (vuln.get("references") or []):
                            if isinstance(r, dict) and r.get("url"):
                                refs.append(_as_str(r.get("url"), 500))
                            elif isinstance(r, str):
                                refs.append(_as_str(r, 500))
                        fid = stable_id(target_id, source_label, vid or tuple(cves), name, version, path)
                        comp = Component(ecosystem=eco, packageManager=eco, name=name, installedVersion=version,
                                         fixedVersions=fixed, path=path)
                        tref = FindingTarget(targetId=target_id, host=target_id if target_id else None, location=path)
                        f = NormalizedFinding(
                            id=fid, source=source_label, sourceId=vid or (cves[0] if cves else None), cveIds=cves,
                            title=_as_str(vuln.get("summary") or vuln.get("details") or vid or name, 400),
                            description=_as_str(vuln.get("details") or vuln.get("summary"), 6000),
                            severity=sev, cvssScore=score, cvssVector=vector, component=comp, target=tref,
                            location=path, references=refs[:30],
                            metadata={"scanner": "osv", "osvId": vid, "aliases": aliases,
                                      "published": vuln.get("published"), "modified": vuln.get("modified"),
                                      "sourcePath": path},
                        )
                        findings[fid] = _merge_finding(findings.get(fid), f)
                    except Exception as exc:
                        warnings.append(f"skipped malformed osv vulnerability: {type(exc).__name__}")
        return NormalizationResult(findings=list(findings.values()), warnings=warnings[:100], rawKind="osv")
    except Exception as exc:
        return NormalizationResult(findings=[], warnings=[f"normalisation error: {type(exc).__name__}"], rawKind="error")


def normalize_nuclei(payload: Any, *, target_id: str | None = None, source_label: str = "nuclei") -> NormalizationResult:
    """Normalise Nuclei JSONL / JSON output (live web application findings)."""
    warnings: list[str] = []
    findings: dict[str, NormalizedFinding] = {}
    items: list[Any] = []
    try:
        if isinstance(payload, str):
            for ln in payload.splitlines():
                s = ln.strip()
                if not s:
                    continue
                if not s.startswith("{"):
                    warnings.append("skipped non-JSON nuclei line")
                    continue
                try:
                    items.append(json.loads(s))
                except Exception:
                    warnings.append("skipped invalid JSON nuclei line")
        elif isinstance(payload, list):
            items = payload
        elif isinstance(payload, dict):
            for k in ("results", "items", "findings"):
                if isinstance(payload.get(k), list):
                    items = payload[k]
                    break
            if not items and ("template-id" in payload or "templateID" in payload):
                items = [payload]
        for idx, item in enumerate(items):
            if not isinstance(item, dict):
                warnings.append("skipped non-object nuclei entry")
                continue
            try:
                tid = _as_str(item.get("template-id") or item.get("templateID") or item.get("id"), 150)
                info = item.get("info") if isinstance(item.get("info"), dict) else {}
                cls = info.get("classification") if isinstance(info.get("classification"), dict) else {}
                cves = []
                cve_field = cls.get("cve-id") or cls.get("cve_id") or item.get("cve-id")
                cve_candidates = _str_list(cve_field, 20) if not isinstance(cve_field, str) else [cve_field]
                for cand in cve_candidates + [tid, " ".join(_str_list(info.get("tags"), 20))]:
                    for m in _CVE_RE.findall(str(cand)):
                        c = m.upper()
                        if c not in cves:
                            cves.append(c)
                score = _as_float(cls.get("cvss-score") or cls.get("cvss_score") or info.get("cvss-score"))
                vector = _as_str(cls.get("cvss-metrics") or cls.get("cvss_metrics"), 200) or None
                if score is None and vector:
                    score = cvss3_vector_score(vector)
                sev = normalize_severity(info.get("severity"), score)
                matched_at = _as_str(item.get("matched-at") or item.get("matched") or item.get("host"), 500)
                host_url = _as_str(item.get("host") or matched_at, 500)
                host_only = host_url
                try:
                    from urllib.parse import urlparse as _urlparse
                    parsed = _urlparse(host_url if "://" in host_url else "http://" + host_url)
                    host_only = parsed.hostname or host_url
                except Exception:
                    pass
                matcher = _as_str(item.get("matcher-name") or item.get("matcher_name"), 120) or None
                refs = info.get("reference")
                ref_list = _str_list(refs, 30) if not isinstance(refs, str) else [refs.strip()[:500]] if refs.strip() else []
                extracted = item.get("extracted-results") or []
                fid = stable_id(target_id or host_only, source_label, tuple(cves) or tid, tid, matched_at, matcher)
                comp = Component(ecosystem="web", packageManager="nuclei", name=tid or "nuclei-template",
                                 installedVersion=None, fixedVersions=[], path=matched_at or None)
                tref = FindingTarget(targetId=target_id, host=host_only, location=matched_at or None)
                f = NormalizedFinding(
                    id=fid, source=source_label, sourceId=tid or None, cveIds=cves,
                    title=_as_str(info.get("name") or tid or "Nuclei finding", 400),
                    description=_as_str(info.get("description") or info.get("remediation"), 6000),
                    severity=sev, cvssScore=score, cvssVector=vector, component=comp, target=tref,
                    location=matched_at or None, references=ref_list[:30],
                    metadata={"scanner": "nuclei", "templateId": tid, "tags": _str_list(info.get("tags"), 30),
                              "matcherName": matcher, "matchedAt": matched_at, "host": host_url,
                              "extractedResults": extracted[:20] if isinstance(extracted, list) else [],
                              "curlCommand": _as_str(item.get("curl-command"), 1000) or None,
                              "timestamp": item.get("timestamp"), "templatePath": item.get("template-path"),
                              "type": item.get("type")},
                )
                findings[fid] = _merge_finding(findings.get(fid), f)
            except Exception as exc:
                warnings.append(f"skipped malformed nuclei entry #{idx}: {type(exc).__name__}")
        return NormalizationResult(findings=list(findings.values()), warnings=warnings[:100], rawKind="nuclei")
    except Exception as exc:
        return NormalizationResult(findings=[], warnings=[f"normalisation error: {type(exc).__name__}"], rawKind="error")
