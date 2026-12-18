"""Scanner payload normalisers (CrowdStrike Spotlight, Rapid7, Tenable) → common finding shape."""
from __future__ import annotations

from typing import Any


def _sev_from_cvss(cvss: float) -> str:
    if cvss >= 9.0:
        return "critical"
    if cvss >= 7.0:
        return "high"
    if cvss >= 4.0:
        return "medium"
    return "low"


def _os_family(os_name: str | None) -> str:
    text = (os_name or "").lower()
    if "windows" in text:
        return "windows"
    if any(k in text for k in ("ubuntu", "debian", "linux", "centos", "red hat", "rhel", "fedora", "amzn")):
        return "linux"
    return "linux"


def _package_manager(os_name: str | None, explicit: str | None = None) -> str:
    if explicit:
        return explicit
    text = (os_name or "").lower()
    if "windows" in text:
        return "windows"
    if any(k in text for k in ("ubuntu", "debian")):
        return "apt"
    if any(k in text for k in ("centos", "red hat", "rhel", "fedora", "rocky", "alma")):
        return "dnf"
    return "apt"


def _record(cve: str, title: str, cvss: float, description: str, severity: str | None,
            hostname: str, os_name: str | None, package: str, installed: str, **extra: Any) -> dict[str, Any]:
    return {
        "cve": cve.strip().upper(),
        "title": (title or cve)[:200],
        "cvss": float(cvss or 0),
        "severity": (severity or _sev_from_cvss(float(cvss or 0))).lower(),
        "description": (description or "")[:1500],
        "hostname": (hostname or "unknown-host")[:120],
        "os": os_name,
        "os_family": _os_family(os_name),
        "ip": extra.get("ip"),
        "environment": (extra.get("environment") or "production").lower() if extra.get("environment") else None,
        "criticality": (extra.get("criticality") or "").lower() or None,
        "exposure": (extra.get("exposure") or "").lower() or None,
        "package": package or "unknown-package",
        "installed_version": installed or "0",
        "package_manager": _package_manager(os_name, extra.get("package_manager")),
        "epss": extra.get("epss"),
        "kev": extra.get("kev"),
    }


def normalize_crowdstrike_spotlight(payload: dict[str, Any]) -> list[dict[str, Any]]:
    records = []
    for res in payload.get("resources", []):
        cve = res.get("cve", {}) if isinstance(res.get("cve"), dict) else {"id": res.get("cve")}
        host = res.get("host_info") or {}
        apps = res.get("apps") or []
        if apps:
            package = apps[0].get("product_name_version", "app-package").split(" ")[0]
            installed = apps[0].get("installed_version", "0")
        else:
            package = res.get("package", "system")
            installed = res.get("installed_version", "0")
        records.append(_record(
            cve=cve.get("id") or res.get("cve_id", ""),
            title=cve.get("description", "")[:120] or cve.get("id", ""),
            cvss=float(cve.get("base_score") or 0),
            description=cve.get("description", ""),
            severity=cve.get("severity"),
            hostname=host.get("hostname") or res.get("aid") or "unknown-host",
            os_name=host.get("os_version") or host.get("platform") or "Linux",
            package=package, installed=installed,
            ip=host.get("local_ip"), environment=res.get("environment"), criticality=res.get("criticality"),
            exposure=res.get("exposure"),
        ))
    return records


def normalize_rapid7(payload: Any) -> list[dict[str, Any]]:
    items = payload.get("resources") if isinstance(payload, dict) else payload
    if isinstance(items, dict):
        items = [items]
    records = []
    for item in items or []:
        vuln = item.get("vulnerability") or {}
        asset = item.get("asset") or {}
        cves = vuln.get("cve") or vuln.get("cves") or []
        cve = cves[0] if isinstance(cves, list) and cves else (cves if isinstance(cves, str) else "")
        records.append(_record(
            cve=cve, title=vuln.get("title", ""), cvss=float(vuln.get("severity_score") or vuln.get("cvss") or 0),
            description=vuln.get("description", ""), severity=vuln.get("severity"),
            hostname=asset.get("host_name") or asset.get("hostname") or "unknown-host",
            os_name=asset.get("os_name") or "Linux", package=item.get("package", "unknown-package"),
            installed=item.get("installed_version", "0"), ip=asset.get("ip"),
            environment=asset.get("environment"), criticality=asset.get("criticality"), exposure=asset.get("exposure"),
        ))
    return [r for r in records if r["cve"]]


def normalize_tenable(payload: dict[str, Any]) -> list[dict[str, Any]]:
    records = []
    for item in payload.get("vulnerabilities", []):
        plugin = item.get("plugin") or {}
        asset = item.get("asset") or {}
        cves = plugin.get("cve") or []
        cve = cves[0] if isinstance(cves, list) and cves else (cves if isinstance(cves, str) else "")
        records.append(_record(
            cve=cve, title=plugin.get("plugin_name") or plugin.get("synopsis", ""),
            cvss=float(plugin.get("cvss3_base_score") or plugin.get("cvss_base_score") or 0),
            description=plugin.get("description") or plugin.get("synopsis", ""), severity=plugin.get("severity"),
            hostname=asset.get("hostname") or "unknown-host", os_name=asset.get("operating_system") or "Linux",
            package=item.get("package", "unknown-package"), installed=item.get("installed_version", "0"),
            ip=asset.get("ipv4"), environment=asset.get("environment"), criticality=asset.get("criticality"),
            exposure=asset.get("exposure"),
        ))
    return [r for r in records if r["cve"]]


def normalize_generic(payload: Any) -> list[dict[str, Any]]:
    items = payload if isinstance(payload, list) else (payload.get("findings") or payload.get("vulnerabilities") or payload.get("items") or [])
    records = []
    for item in items or []:
        if not isinstance(item, dict):
            continue
        rec = _record(
            cve=item.get("cve", ""), title=item.get("title", ""), cvss=float(item.get("cvss") or 0),
            description=item.get("description", ""), severity=item.get("severity"),
            hostname=item.get("hostname") or item.get("host") or item.get("asset") or "unknown-host", os_name=item.get("os", "Linux"),
            package=item.get("package", "unknown-package"), installed=item.get("installed_version", "0"),
            environment=item.get("environment"), criticality=item.get("criticality"), exposure=item.get("exposure"),
            package_manager=item.get("package_manager"), epss=item.get("epss"), kev=item.get("kev"),
        )
        fixed = item.get("fixed_version") or item.get("fixedVersion")
        if fixed:
            rec["fixed_version"] = str(fixed).strip()[:120]
        records.append(rec)
    return [r for r in records if r["cve"]]


def detect_shape(data: Any) -> tuple[str | None, Any]:
    """Best-effort detection of an uploaded JSON document → (source, payload).

    Supported shapes: PatchPilot scanner envelope ``{"source": ..., "payload": ...}``;
    raw or asset-wrapped Trivy reports (``Results`` / ``{"asset": ..., "report": ...}``);
    Tenable/Nessus exports (``vulnerabilities`` with plugin objects); Rapid7 exports
    (``resources`` with ``vulnerability`` + ``asset``); CrowdStrike Spotlight resources;
    generic finding lists or ``{"findings": [...]}``.
    """
    if isinstance(data, dict) and isinstance(data.get("source"), str) and "payload" in data:
        return data["source"].strip().lower() or None, data["payload"]
    if isinstance(data, dict) and isinstance(data.get("Results"), list):
        return "trivy", data
    if isinstance(data, dict) and isinstance(data.get("report"), dict):
        return "trivy", data
    if isinstance(data, dict):
        vulns = data.get("vulnerabilities")
        if isinstance(vulns, list) and vulns:
            first = vulns[0]
            if isinstance(first, dict) and ("plugin" in first or "asset" in first):
                return "tenable", data
            if isinstance(first, dict) and ("cve" in first or "title" in first):
                return "generic", data
        resources = data.get("resources")
        if isinstance(resources, list) and resources and isinstance(resources[0], dict):
            first = resources[0]
            if isinstance(first.get("vulnerability"), dict):
                return "rapid7", data
            if isinstance(first.get("cve"), dict) or "host_info" in first or isinstance(first.get("cve"), str):
                return "crowdstrike", data
        if isinstance(data.get("findings"), list):
            return "generic", data
        if isinstance(data.get("items"), list):
            return "generic", data
    if isinstance(data, list):
        return "generic", data
    return None, data


_TRIVY_PM = {
    "ubuntu": "apt", "debian": "apt", "raspbian": "apt", "alpine": "apk", "redhat": "dnf", "centos": "yum",
    "rocky": "dnf", "almalinux": "dnf", "oracle": "dnf", "ol": "dnf", "amazon": "dnf", "fedora": "dnf", "suse": "zypper",
}
_TRIVY_SEV_SCORE = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 2.5, "unknown": 5.0}


def _trivy_cvss(v: dict[str, Any]) -> float:
    best = 0.0
    cvss = v.get("CVSS") or {}
    if isinstance(cvss, dict):
        for src in cvss.values():
            if isinstance(src, dict):
                for k in ("V3Score", "V2Score", "Score"):
                    try:
                        best = max(best, float(src.get(k) or 0))
                    except (TypeError, ValueError):
                        pass
    for k in ("CVSS3Score", "CVSSScore"):
        try:
            best = max(best, float(v.get(k) or 0))
        except (TypeError, ValueError):
            pass
    if best <= 0:
        best = _TRIVY_SEV_SCORE.get(str(v.get("Severity") or "").lower(), 5.0)
    return round(min(best, 10.0), 1)


def _clean_hostname(value: Any) -> str:
    text = str(value or "").strip().replace("\\", "/")
    if "/" in text:
        text = text.rstrip("/").split("/")[-1]
    cleaned = "".join(ch if (ch.isalnum() or ch in "._-") else "-" for ch in text).strip("-")
    return cleaned[:80]


def normalize_trivy(payload: Any) -> list[dict[str, Any]]:
    """Normalise a Trivy JSON report.

    Accepts either the raw ``trivy ... --format json`` document (uses ``ArtifactName`` as hostname)
    or an envelope ``{"asset": {hostname, os, environment, criticality, exposure, ip}, "report": <raw>}``.
    Only CVE-style IDs are kept (``CVE-YYYY-NNNN``); vendor advisories without a CVE are skipped.
    ``FixedVersion`` is carried on the record so ingestion can create a patch-intel entry when the
    demo catalog has no entry for the package.
    """
    if not isinstance(payload, dict):
        return []
    asset_meta: dict[str, Any] = {}
    report: dict[str, Any] = payload
    if "Results" not in payload and isinstance(payload.get("report"), dict):
        report = payload["report"]
        meta = payload.get("asset") or {}
        asset_meta = meta if isinstance(meta, dict) else {}
        for k in ("hostname", "os", "environment", "criticality", "exposure", "ip"):
            if payload.get(k) and not asset_meta.get(k):
                asset_meta[k] = payload[k]
    hostname = _clean_hostname(asset_meta.get("hostname") or report.get("ArtifactName") or "trivy-host") or "trivy-host"
    seen: dict[tuple, dict[str, Any]] = {}
    for result in report.get("Results") or []:
        if not isinstance(result, dict):
            continue
        cls = str(result.get("Class") or "").lower()
        rtype = str(result.get("Type") or "").lower()
        target = str(result.get("Target") or "")
        os_name = asset_meta.get("os") or (target if cls == "os-pkgs" and target else None) or "Linux"
        if cls == "lang-pkgs" or rtype in {"pip", "pipenv", "poetry", "npm", "yarn", "pnpm", "gomod", "cargo", "composer", "nuget", "jar", "gradle", "gem", "bun"}:
            pm = "app"
        else:
            pm = _TRIVY_PM.get(rtype) or _package_manager(os_name)
        for v in result.get("Vulnerabilities") or []:
            if not isinstance(v, dict):
                continue
            cve = str(v.get("VulnerabilityID") or "").strip().upper()
            if not cve.startswith("CVE-"):
                continue
            package = str(v.get("PkgName") or "unknown-package")[:120]
            installed = str(v.get("InstalledVersion") or "0")[:80]
            fixed = str(v.get("FixedVersion") or "").split(",")[0].strip()[:80] or None
            sev = str(v.get("Severity") or "").strip().lower() or None
            rec = _record(
                cve=cve,
                title=str(v.get("Title") or v.get("PkgName") or cve)[:200],
                cvss=_trivy_cvss(v),
                description=str(v.get("Description") or "")[:1500],
                severity=sev if sev in {"critical", "high", "medium", "low"} else None,
                hostname=hostname,
                os_name=os_name,
                package=package,
                installed=installed,
                environment=asset_meta.get("environment"),
                criticality=asset_meta.get("criticality"),
                exposure=asset_meta.get("exposure"),
                ip=asset_meta.get("ip"),
                package_manager=pm,
            )
            rec["fixed_version"] = fixed
            key = (cve, package, installed)
            if key in seen:
                if rec["cvss"] > seen[key]["cvss"]:
                    seen[key]["cvss"] = rec["cvss"]
                if rec["fixed_version"] and not seen[key].get("fixed_version"):
                    seen[key]["fixed_version"] = rec["fixed_version"]
            else:
                seen[key] = rec
    return list(seen.values())


def demo_trivy_payload() -> dict[str, Any]:
    """An asset-wrapped Trivy JSON report used by the 'Ingest demo Trivy scan' lab button."""
    return {
        "asset": {"hostname": "payment-api-03", "os": "Ubuntu 22.04 LTS", "environment": "production",
                  "criticality": "high", "exposure": "internet", "ip": "10.20.8.23"},
        "report": {
            "SchemaVersion": 2, "ArtifactName": "payment-api-03", "ArtifactType": "filesystem",
            "Results": [
                {
                    "Target": "ubuntu 22.04", "Class": "os-pkgs", "Type": "ubuntu",
                    "Vulnerabilities": [
                        {"VulnerabilityID": "CVE-2024-6387", "PkgName": "openssh-server", "InstalledVersion": "1:8.9p1-3ubuntu0.6",
                         "FixedVersion": "1:9.6p1-3ubuntu1", "Severity": "HIGH",
                         "Title": "openssh: regreSSHion: RCE in OpenSSH server",
                         "Description": "Signal handler race condition in OpenSSH sshd allows unauthenticated remote code execution.",
                         "CVSS": {"nvd": {"V3Score": 8.1}, "redhat": {"V3Score": 8.1}}},
                        {"VulnerabilityID": "CVE-2024-1086", "PkgName": "linux-image-generic", "InstalledVersion": "6.5.0-27.28",
                         "FixedVersion": "6.5.0-35.35", "Severity": "HIGH",
                         "Title": "kernel: nf_tables: use-after-free",
                         "Description": "Use-after-free in netfilter nf_tables allows local privilege escalation to root.",
                         "CVSS": {"nvd": {"V3Score": 7.8}}},
                    ],
                },
                {
                    "Target": "app/package-lock.json", "Class": "lang-pkgs", "Type": "npm",
                    "Vulnerabilities": [
                        {"VulnerabilityID": "CVE-2024-29041", "PkgName": "express", "InstalledVersion": "4.18.2",
                         "FixedVersion": "4.19.2", "Severity": "MEDIUM",
                         "Title": "express: Open Redirect in res.location / res.redirect",
                         "Description": "url.parse() handling in express can be abused for open redirect when untrusted input reaches res.location/res.redirect.",
                         "CVSS": {"nvd": {"V3Score": 6.1}}},
                    ],
                },
            ],
        },
    }


def normalize(source: str, payload: Any) -> list[dict[str, Any]]:
    source = (source or "generic").lower()
    if source in {"trivy", "aqua-trivy"}:
        return normalize_trivy(payload)
    if source in {"crowdstrike", "crowdstrike-spotlight", "falcon"}:
        return normalize_crowdstrike_spotlight(payload)
    if source in {"rapid7", "insightvm", "nexpose"}:
        return normalize_rapid7(payload)
    if source in {"tenable", "nessus"}:
        return normalize_tenable(payload)
    return normalize_generic(payload)


def demo_tenable_payload() -> dict[str, Any]:
    """A small Tenable-shaped scan used by the 'Ingest demo scan' button."""
    return {
        "scan": {"id": "tenable-demo-2026-12", "name": "Weekly credentialed scan"},
        "vulnerabilities": [
            {
                "plugin": {"cve": ["CVE-2021-44228"], "plugin_name": "Log4Shell in Apache Log4j 2 (reporting-portal)",
                            "cvss3_base_score": 10.0, "severity": "critical",
                            "description": "Log4j 2 JNDI lookup remote code execution."},
                "asset": {"hostname": "reporting-portal", "operating_system": "Ubuntu 22.04 LTS", "ipv4": "10.20.8.11",
                          "environment": "production", "criticality": "high", "exposure": "internet"},
                "package": "log4j-core", "installed_version": "2.14.1",
            },
            {
                "plugin": {"cve": ["CVE-2024-1086"], "plugin_name": "Linux kernel nf_tables local privilege escalation",
                            "cvss3_base_score": 7.8, "severity": "high",
                            "description": "Use-after-free in netfilter nf_tables."},
                "asset": {"hostname": "ci-runner-02", "operating_system": "Ubuntu 22.04 LTS", "ipv4": "10.20.9.72",
                          "environment": "development", "criticality": "low"},
                "package": "linux-image-generic", "installed_version": "6.5.0-27.28",
            },
        ],
    }


def demo_rapid7_payload() -> dict[str, Any]:
    """A Rapid7-shaped scan adding one new internet-facing production finding (CVE-2024-6387)."""
    return {
        "resources": [
            {
                "vulnerability": {"cve": "CVE-2024-6387", "title": "regreSSHion: OpenSSH unauthenticated RCE",
                                  "severity_score": 8.1, "severity": "high",
                                  "description": "Signal handler race in OpenSSH sshd."},
                "asset": {"host_name": "web-prod-02", "os_name": "Ubuntu 22.04 LTS", "ip": "10.20.1.12",
                          "environment": "production", "criticality": "high", "exposure": "internet"},
                "package": "openssh-server", "installed_version": "1:8.9p1-3ubuntu0.6",
            }
        ]
    }
