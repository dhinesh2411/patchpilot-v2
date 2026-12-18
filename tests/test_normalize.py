from __future__ import annotations

from app.normalize import (normalize_generic_findings, normalize_severity, normalize_trivy,
                           parse_apk_info, parse_docker_json_lines, parse_dpkg_query, parse_json_tolerant,
                           parse_rpm_query)


def _trivy_image_report():
    return {
        "SchemaVersion": 2,
        "ArtifactName": "bkimminich/juice-shop:old-tag",
        "ArtifactType": "container_image",
        "Metadata": {"RepoDigests": ["bkimminich/juice-shop@sha256:abc"]},
        "Results": [
            {
                "Target": "bkimminich/juice-shop:old-tag (debian 11.6)",
                "Class": "os-pkgs",
                "Type": "debian",
                "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-2023-1234", "PkgName": "openssl", "InstalledVersion": "1.1.1n-0+deb11u1",
                     "FixedVersion": "1.1.1n-0+deb11u5, 1.1.1w-0+deb11u1", "Severity": "HIGH",
                     "Title": "openssl issue", "Description": "desc",
                     "CVSS": {"nvd": {"V3Score": 7.5, "V3Vector": "CVSS:3.1/AV:N"}, "redhat": {"V3Score": 8.1}},
                     "PrimaryURL": "https://avd.example/CVE-2023-1234"},
                    {"VulnerabilityID": "CVE-2023-1234", "PkgName": "openssl", "InstalledVersion": "1.1.1n-0+deb11u1",
                     "FixedVersion": "1.1.1n-0+deb11u5", "Severity": "HIGH", "Title": "openssl issue"},  # duplicate
                    "not-a-dict-entry",
                ],
            },
            {
                "Target": "app/package-lock.json",
                "Class": "lang-pkgs",
                "Type": "npm",
                "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-2024-9999", "PkgName": "lodash", "InstalledVersion": "4.17.15",
                     "FixedVersion": "4.17.21", "Severity": "CRITICAL", "Title": "prototype pollution",
                     "CVSS": {"nvd": {"V3Score": 9.8}}},
                    {"VulnerabilityID": "GHSA-xxxx-yyyy-zzzz", "PkgName": "minimist", "InstalledVersion": "1.2.0",
                     "FixedVersion": "", "Severity": "unknown", "Title": "minimist issue"},
                    {"VulnerabilityID": "CVE-2024-0001", "PkgName": "nodemon", "InstalledVersion": "1.0.0",
                     "FixedVersion": "2.0.0", "Severity": "weird", "CVSS": {"nvd": {"V3Score": 5.5}}},
                ],
            },
            {"Target": "empty", "Class": "lang-pkgs", "Type": "npm", "Vulnerabilities": None},
            {"Class": "lang-pkgs", "Type": "npm", "Vulnerabilities": {"bad": "shape"}},
        ],
    }


def test_trivy_image_normalisation_is_tolerant_and_accurate():
    res = normalize_trivy(_trivy_image_report(), target_id="lab-web", source_label="trivy-image")
    assert res.rawKind == "image"
    assert len(res.findings) == 4  # duplicate CVE collapsed; malformed skipped
    assert any("non-object vulnerability" in w for w in res.warnings)
    by_pkg = {}
    for f in res.findings:
        by_pkg.setdefault(f.component.name, []).append(f)
    ssl = by_pkg["openssl"][0]
    assert ssl.severity == "high"
    assert ssl.cvssScore == 8.1  # max of vendor scores
    assert ssl.component.ecosystem == "apt" and ssl.component.packageManager == "apt"
    assert ssl.component.fixedVersions == ["1.1.1n-0+deb11u5", "1.1.1w-0+deb11u1"]
    assert ssl.cveIds == ["CVE-2023-1234"]
    assert ssl.target.targetId == "lab-web"
    assert ssl.target.image == "bkimminich/juice-shop:old-tag"
    lodash = by_pkg["lodash"][0]
    assert lodash.severity == "critical" and lodash.cvssScore == 9.8
    assert lodash.component.ecosystem == "npm"
    assert lodash.target.location == "app/package-lock.json"
    minimist = by_pkg["minimist"][0]
    assert minimist.severity == "unknown" and minimist.component.fixedVersions == []
    nodemon = by_pkg["nodemon"][0]
    assert nodemon.severity == "medium"  # derived from CVSS 5.5
    # stable ids
    res2 = normalize_trivy(_trivy_image_report(), target_id="lab-web", source_label="trivy-image")
    assert {f.id for f in res.findings} == {f.id for f in res2.findings}


def test_trivy_k8s_resources_and_envelope():
    k8s = {
        "ClusterName": "lab",
        "Resources": [
            {"Namespace": "lab", "Kind": "Deployment", "Name": "juice-shop",
             "Results": [{"Target": "juice-shop (debian 11)", "Class": "os-pkgs", "Type": "debian",
                          "Vulnerabilities": [{"VulnerabilityID": "CVE-2023-0002", "PkgName": "libc6",
                                               "InstalledVersion": "2.31-13", "FixedVersion": "2.31-13+deb11u5",
                                               "Severity": "HIGH"}]}]},
            {"Namespace": "lab", "Kind": "Pod", "Name": "broken-pod", "Results": "not-a-list"},
        ],
    }
    res = normalize_trivy(k8s, target_id="lab-k8s")
    assert res.rawKind == "k8s"
    assert len(res.findings) == 1
    f = res.findings[0]
    assert f.target.namespace == "lab" and f.target.workloadKind == "Deployment" and f.target.workloadName == "juice-shop"
    assert f.target.targetId == "lab-k8s"
    assert f.component.ecosystem == "apt"

    env = {"asset": {"hostname": "web-01", "os": "Ubuntu 22.04"}, "report": {
        "Results": [{"Target": "Ubuntu 22.04", "Class": "os-pkgs", "Type": "ubuntu",
                     "Vulnerabilities": [{"VulnerabilityID": "CVE-2024-6387", "PkgName": "openssh-server",
                                          "InstalledVersion": "1:8.9p1-3ubuntu0.4", "FixedVersion": "1:8.9p1-3ubuntu0.6",
                                          "Severity": "critical"}]}]}}
    res = normalize_trivy(env, target_id="lab-linux")
    assert len(res.findings) == 1 and res.findings[0].target.host == "web-01"
    assert res.findings[0].severity == "critical"


def test_trivy_never_crashes_on_garbage():
    for garbage in (None, 42, "not json", [], {"Results": "bad"}, {"Resources": [None, 1, "x"]},
                    {"Results": [{"Vulnerabilities": [{"VulnerabilityID": None, "PkgName": None}]}]}):
        res = normalize_trivy(garbage)
        assert res.findings == [] or res.findings[0].component.name == "unknown-package"
    # JSON string input
    res = normalize_trivy('{"Results":[{"Class":"lang-pkgs","Type":"npm","Vulnerabilities":[{"VulnerabilityID":"CVE-2024-1111","PkgName":"a","InstalledVersion":"1","FixedVersion":"2","Severity":"high"}]}]}')
    assert len(res.findings) == 1


def test_generic_findings_and_severity():
    payload = {"findings": [
        {"cve": "CVE-2024-6387", "package": "openssh-server", "installed_version": "1.0", "fixed_version": "1.1",
         "package_manager": "apt", "hostname": "web-01", "cvss": 8.1, "severity": "high"},
        {"cveIds": ["CVE-2024-6387"], "package": "openssh-server", "installed_version": "1.0", "package_manager": "apt",
         "hostname": "web-01"},
        "garbage",
    ]}
    res = normalize_generic_findings(payload, target_id="lab-linux", source="generic")
    assert len(res.findings) == 1
    assert res.findings[0].cveIds == ["CVE-2024-6387"]
    assert any("not an object" in w for w in res.warnings)
    assert normalize_severity("MODERATE") == "medium"
    assert normalize_severity(9.5) == "critical"
    assert normalize_severity("nonsense") == "unknown"


def test_parsers_tolerant():
    assert parse_json_tolerant('WARN banner\n{"a": 1}\ntrailing') == {"a": 1}
    assert parse_json_tolerant('warning\n{"Names":"a"}\n{"Names":"b"}') == [{"Names": "a"}, {"Names": "b"}]
    assert parse_json_tolerant("garbage") is None
    assert parse_dpkg_query("openssl\t3.0.2-0ubuntu1\nnginx:amd64\t1.18.0-6\nbadline\n") == {"openssl": "3.0.2-0ubuntu1", "nginx": "1.18.0-6"}
    assert parse_rpm_query("openssl\t1.1.1k-7.el8\nbash 4.4.20-1\n") == {"openssl": "1.1.1k-7.el8", "bash": "4.4.20-1"}
    assert parse_apk_info("nginx-1.24.0-r15\nmusl-1.2.4-r2\n") == {"nginx": "1.24.0-r15", "musl": "1.2.4-r2"}
    lines = parse_docker_json_lines('{"Names":"juice-shop","Image":"img:1"}\nWARN x\n{"Names":"b","Image":"img:2"}')
    assert [x["Names"] for x in lines] == ["juice-shop", "b"]
