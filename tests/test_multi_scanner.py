from __future__ import annotations

import json

from app.db import Database
from app.kg import KnowledgeGraph
from app.normalize import (cvss3_vector_score, normalize_grype, normalize_nuclei, normalize_osv)
from app.tools import build_registry
from app.tools.base import ToolContext

from conftest import FakeSSHTransport, FakeWinRMTransport


def _ctx(cfg, tmp_path, ssh=None, winrm=None, dry_run=False):
    db = Database(tmp_path / "data" / "multi.db")
    kg = KnowledgeGraph(db)
    reg = build_registry(cfg, ssh_transport=ssh or FakeSSHTransport(lambda c, k: {}),
                         winrm_transport=winrm or FakeWinRMTransport(lambda s, k: {}))
    run_id = db.create_run("multi-scanner test", mode=cfg.mode, dry_run=dry_run)
    ctx = ToolContext(run_id=run_id, agent_id=None, config=cfg, db=db, kg=kg, dry_run=dry_run)
    return reg, ctx, db, kg


def _call(reg, ctx, tool_name, **args):
    return reg.call(tool_name, ctx, args)


GRYPE_SAMPLE = {
    "source": {"type": "image", "target": {"userInput": "bkimminich/juice-shop:old"}},
    "distro": {"id": "debian", "version": "11"},
    "matches": [
        {
            "vulnerability": {
                "id": "CVE-2023-1111", "severity": "High", "description": "lodash issue",
                "fix": {"versions": ["1.2.3"]},
                "cvss": [{"version": "3.1", "metrics": {"baseScore": 7.5, "vector": "CVSS:3.1/AV:N"}}],
                "dataSource": "https://nvd.example/CVE-2023-1111",
            },
            "relatedVulnerabilities": [{"id": "CVE-2023-9999"}],
            "artifact": {"name": "lodash", "version": "4.17.15", "type": "npm",
                         "locations": [{"path": "/app/node_modules/lodash/package.json"}],
                         "purl": "pkg:npm/lodash@4.17.15"},
            "matchDetails": [{"matcher": "javascript-matcher",
                              "search": {"package": {"name": "lodash", "version": "4.17.15", "type": "npm"},
                                         "path": "/app/package-lock.json"},
                              "fix": {"versions": ["4.17.21"]}}],
        },
        "not-a-dict",
    ],
}

OSV_SAMPLE = {
    "results": [
        {
            "source": {"path": "package-lock.json", "type": "lockfile"},
            "packages": [
                {
                    "package": {"name": "lodash", "version": "4.17.15", "ecosystem": "npm"},
                    "vulnerabilities": [
                        {
                            "id": "GHSA-xxxx-yyyy-zzzz",
                            "aliases": ["CVE-2021-23337"],
                            "summary": "Command injection in lodash",
                            "details": "Detailed description",
                            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
                            "database_specific": {"severity": "HIGH"},
                            "affected": [{"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}],
                            "references": [{"type": "ADVISORY", "url": "https://osv.dev/vulnerability/GHSA-xxxx-yyyy-zzzz"}],
                        }
                    ],
                }
            ],
        }
    ]
}

NUCLEI_SAMPLE = "\n".join([
    "not-json-line",
    json.dumps({
        "template-id": "CVE-2021-44228", "template-path": "http/cves/2021/CVE-2021-44228.yaml",
        "info": {"name": "Apache Log4j RCE", "author": ["pdteam"], "tags": ["cve", "rce", "log4j"],
                 "description": "JNDI injection", "reference": ["https://nvd.example/CVE-2021-44228"],
                 "severity": "critical",
                 "classification": {"cve-id": ["cve-2021-44228"], "cvss-score": 10.0, "cvss-metrics": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}},
        "type": "http", "host": "http://10.20.50.12:3000", "matched-at": "http://10.20.50.12:3000/api/login",
        "ip": "10.20.50.12", "matcher-name": "jndi", "extracted-results": ["payload"], "timestamp": "2026-01-01T00:00:00Z",
    }),
    json.dumps({
        "template-id": "tech-detect", "info": {"name": "Technology Detection", "severity": "info", "tags": ["tech"]},
        "type": "http", "host": "http://10.20.50.12:3000", "matched-at": "http://10.20.50.12:3000/",
    }),
])


def test_grype_normalizer():
    res = normalize_grype(GRYPE_SAMPLE, target_id="lab-docker", source_label="grype-image")
    assert len(res.findings) == 1
    assert res.rawKind == "grype-image"
    assert any("non-object match" in w for w in res.warnings)
    f = res.findings[0]
    assert f.component.name == "lodash" and f.component.ecosystem == "npm" and f.component.installedVersion == "4.17.15"
    assert set(f.component.fixedVersions) == {"1.2.3", "4.17.21"}
    assert f.severity == "high" and f.cvssScore == 7.5 and f.cvssVector == "CVSS:3.1/AV:N"
    assert "CVE-2023-1111" in f.cveIds and "CVE-2023-9999" in f.cveIds
    assert f.target.targetId == "lab-docker" and f.target.image == "bkimminich/juice-shop:old"
    assert f.location == "/app/node_modules/lodash/package.json"
    assert f.metadata["matcher"] == "javascript-matcher"
    assert normalize_grype("garbage").findings == []
    # duplicates dedupe by id
    res2 = normalize_grype(GRYPE_SAMPLE, target_id="lab-docker", source_label="grype-image")
    assert res2.findings[0].id == f.id


def test_osv_normalizer_and_v1_shape():
    res = normalize_osv(OSV_SAMPLE, target_id="lab-web", source_label="osv-scanner")
    assert len(res.findings) == 1
    f = res.findings[0]
    assert f.sourceId == "GHSA-XXXX-YYYY-ZZZZ"
    assert f.cveIds == ["CVE-2021-23337"]
    assert f.component.name == "lodash" and f.component.ecosystem == "npm" and f.component.installedVersion == "4.17.15"
    assert f.component.fixedVersions == ["4.17.21"]
    assert f.cvssScore == 9.8 and f.severity == "high"  # database_specific HIGH overrides, score computed from vector
    assert f.location == "package-lock.json" and f.target.targetId == "lab-web"
    assert f.title == "Command injection in lodash"
    assert f.references == ["https://osv.dev/vulnerability/GHSA-xxxx-yyyy-zzzz"]
    v1 = {"results": [{"packageSource": {"path": "requirements.txt", "type": "lockfile"},
                       "packages": [{"package": {"name": "requests", "version": "2.19.0", "ecosystem": "PyPI"},
                                     "vulnerabilities": [{"id": "PYSEC-2018-1", "aliases": ["CVE-2018-18074"],
                                                          "summary": "requests info leak", "details": "d",
                                                          "database_specific": {"severity": "MODERATE"}}]}]}]}
    res1 = normalize_osv(v1, target_id="lab-linux")
    assert len(res1.findings) == 1
    f1 = res1.findings[0]
    assert f1.component.ecosystem == "pip" and f1.severity == "medium"
    assert f1.cveIds == ["CVE-2018-18074"] and f1.sourceId == "PYSEC-2018-1"
    assert normalize_osv("not json").findings == []
    assert normalize_osv({"results": [None, {"packages": "bad"}]}).findings == []


def test_nuclei_normalizer():
    res = normalize_nuclei(NUCLEI_SAMPLE, target_id="lab-web", source_label="nuclei")
    assert len(res.findings) == 2
    assert any("non-JSON" in w for w in res.warnings)
    by_src = {f.sourceId: f for f in res.findings}
    log4j = by_src["CVE-2021-44228"]
    assert log4j.severity == "critical" and log4j.cvssScore == 10.0
    assert log4j.cveIds == ["CVE-2021-44228"]
    assert log4j.component.ecosystem == "web" and log4j.component.name == "CVE-2021-44228"
    assert log4j.target.host == "10.20.50.12" and log4j.target.targetId == "lab-web"
    assert log4j.location == "http://10.20.50.12:3000/api/login"
    assert log4j.metadata["matcherName"] == "jndi" and log4j.metadata["tags"] == ["cve", "rce", "log4j"]
    assert normalize_nuclei("").findings == []
    assert normalize_nuclei({"results": [None, 1]}).warnings


def test_cvss3_vector_score():
    assert cvss3_vector_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss3_vector_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0
    assert cvss3_vector_score("bad") is None
    assert cvss3_vector_score(None) is None


def test_multi_scanner_tools_local(cfg, tmp_path, monkeypatch):
    import app.tools.scanner as scanner_mod

    class Completed:
        def __init__(self, stdout="", stderr="", returncode=0):
            self.stdout, self.stderr, self.returncode = stdout, stderr, returncode

    calls = []

    def fake_run(args, **kwargs):
        calls.append(args)
        if "grype" in args[0]:
            return Completed(stdout=json.dumps(GRYPE_SAMPLE))
        if "osv-scanner" in args[0]:
            if args[1:3] == ["scan", "source"]:
                return Completed(stdout="", stderr="unknown command scan source", returncode=1)
            return Completed(stdout=json.dumps(OSV_SAMPLE))
        if "nuclei" in args[0]:
            return Completed(stdout=NUCLEI_SAMPLE)
        return Completed(stdout="{}")

    monkeypatch.setattr(scanner_mod.subprocess, "run", fake_run)
    reg, ctx, db, kg = _ctx(cfg, tmp_path)

    caps = _call(reg, ctx, "scanner_capabilities")
    assert caps.ok and [e["scanner"] for e in caps.data["enabledScanners"]] == ["trivy", "grype", "osv", "nuclei"]
    assert "nuclei" in caps.data["scanModes"]

    g = _call(reg, ctx, "grype_scan_image", image="bkimminich/juice-shop:old")
    assert g.ok, g.error
    assert g.data["total"] == 1 and g.data["scanner"] == "grype" and g.data["bySeverity"] == {"high": 1}
    assert g.data["findings"][0]["component"]["name"] == "lodash"
    assert any(a[:2] == ["grype", "bkimminich/juice-shop:old"] for a in calls)

    gd = _call(reg, ctx, "grype_scan_dir", path="/var/lib/app")
    assert gd.ok and gd.data["scanKind"] == "grype-dir"
    assert any("dir:/var/lib/app" in " ".join(a) for a in calls)

    o = _call(reg, ctx, "osv_scan_dir", path=".")
    assert o.ok, o.error
    assert o.data["total"] == 1 and o.data["scanner"] == "osv"
    assert o.data["command"].startswith("osv-scanner scan --format json")  # first v2 variant failed -> second succeeded
    assert sum(1 for a in calls if "osv-scanner" in a[0]) == 2

    n = _call(reg, ctx, "nuclei_scan_url", url="http://10.20.50.12:3000")
    assert n.ok, n.error
    assert n.data["total"] == 2 and n.data["bySeverity"] == {"critical": 1, "unknown": 1}
    assert n.data["scanner"] == "nuclei"
    assert any("-jsonl" in a for a in calls if "nuclei" in a[0])

    rows = db.list_findings(limit=100)
    assert len(rows) == 5
    assert {r["source"] for r in rows} == {"grype-image", "grype-dir", "osv-scanner", "nuclei"}
    assert kg.stats()["byKind"]["finding"] >= 5


def test_scanner_tools_remote_target_overrides(cfg, tmp_path):
    cfg.targets[1].scannerPaths = {"grype": "/opt/grype", "nuclei": "/opt/nuclei"}
    calls = []

    def ssh_handler(command, info):
        calls.append(command)
        if "grype" in command:
            return {"stdout": json.dumps(GRYPE_SAMPLE)}
        if "nuclei" in command:
            return {"stdout": NUCLEI_SAMPLE}
        return {"stdout": ""}

    ssh = FakeSSHTransport(ssh_handler)
    reg, ctx, db, kg = _ctx(cfg, tmp_path, ssh=ssh)
    g = _call(reg, ctx, "grype_scan_image", image="bkimminich/juice-shop:old", target_id="lab-docker")
    assert g.ok and g.data["executedOn"] == "lab-docker"
    assert any(c.startswith("/opt/grype ") for c in calls)
    n = _call(reg, ctx, "nuclei_scan_url", target_id="lab-docker", url="http://10.20.50.12:3000")
    assert n.ok and n.data["executedOn"] == "lab-docker"
    assert any(c.startswith("/opt/nuclei ") for c in calls)
