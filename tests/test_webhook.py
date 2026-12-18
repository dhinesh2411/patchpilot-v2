from __future__ import annotations

import json

import yaml
from fastapi.testclient import TestClient

from app.api import create_app
from app.config import load_config

TRIVY_SAMPLE = {
    "SchemaVersion": 2, "ArtifactName": "lab-linux",
    "Results": [{
        "Target": "debian", "Class": "os-pkgs", "Type": "debian",
        "Vulnerabilities": [{
            "VulnerabilityID": "CVE-2024-6387", "PkgName": "openssh-server",
            "InstalledVersion": "1:8.9p1-3ubuntu0.4", "FixedVersion": "1:8.9p1-3ubuntu0.6",
            "Severity": "HIGH", "Title": "OpenSSH regreSSHion signal handler race condition",
        }],
    }],
}

GRYPE_SAMPLE = {
    "matches": [{
        "vulnerability": {"id": "CVE-2024-0001", "severity": "High", "fixedInVersion": "4.17.21",
                          "description": "lodash prototype pollution"},
        "artifact": {"name": "lodash", "version": "4.17.15", "type": "npm"},
    }],
    "source": {"type": "image", "target": "juice-shop:old"},
}

CS_SAMPLE = {
    "resources": [{
        "id": "r1", "domain": "web-01", "device_id": "dev-1", "severity": "critical", "status": "open",
        "cve": {"id": "CVE-2024-0002", "severity": "critical", "cvss_score": 9.8, "description": "lodash RCE"},
        "apps": [{"product_name_version": "lodash 4.17.15"}],
    }],
    "meta": {"pagination": {"offset": 0, "limit": 100, "total": 1}},
}

QUALYS_SAMPLE = (
    '<RESPONSE has_more="0"><HOST_LIST><HOST><IP>10.0.0.11</IP><DNS>web-01.example.com</DNS>'
    "<OPERATING_SYSTEM>Ubuntu 22.04 LTS</OPERATING_SYSTEM><DETECTION_LIST><DETECTION>"
    "<QID>19584</QID><SEVERITY>5</SEVERITY><STATUS>Active</STATUS><RESULT>Apache 2.4.49 vulnerable</RESULT>"
    "<VULN_INFO><TITLE>Apache HTTP Server RCE</TITLE><CVE_ID>CVE-2021-41773</CVE_ID></VULN_INFO>"
    "</DETECTION></DETECTION_LIST></HOST></HOST_LIST></RESPONSE>"
)


def test_webhook_requires_token_and_persists_findings(tmp_path, cfg):
    cfg.webhooks.enabled = True
    cfg.webhooks.token = "wh-test-secret"
    cfg.webhooks.tokenFile = None
    app = create_app(cfg)
    with TestClient(app) as c:
        # token is mandatory
        r = c.post("/api/webhooks/ingest?target_id=lab-linux", content=json.dumps(TRIVY_SAMPLE),
                   headers={"Content-Type": "application/json"})
        assert r.status_code == 401
        r = c.post("/api/webhooks/ingest", content=json.dumps(TRIVY_SAMPLE), headers={"X-Webhook-Token": "wrong"})
        assert r.status_code == 401

        # raw Trivy JSON via X-Webhook-Token -> auto-detect, target from query, stored + graph + event
        r = c.post("/api/webhooks/ingest?target_id=lab-linux", content=json.dumps(TRIVY_SAMPLE),
                   headers={"X-Webhook-Token": "wh-test-secret", "Content-Type": "application/json",
                            "X-Source": "ci-nightly"})
        assert r.status_code == 200, r.text
        j = r.json()
        assert j["ok"] is True and j["via"] == "webhook" and j["scanner"] == "trivy"
        assert j["total"] == 1 and j["targetId"] == "lab-linux" and j["snapshotId"]
        items = c.get("/api/findings").json()["items"]
        assert len(items) == 1
        assert items[0]["cve"] == "CVE-2024-6387" and items[0]["hostname"] == "lab-linux"
        assert items[0]["package"] == "openssh-server"
        assert c.get("/api/graph/stats").json()["nodes"] >= 4
        evs = c.get("/api/events").json()["events"]
        wh_ev = [e for e in evs if e["type"] == "webhook.ingested"]
        assert wh_ev and wh_ev[-1]["payload"]["scanner"] == "trivy" and wh_ev[-1]["payload"]["total"] == 1

        # Bearer auth + CrowdStrike auto-detect
        r = c.post("/api/webhooks/ingest", content=json.dumps(CS_SAMPLE),
                   headers={"Authorization": "Bearer wh-test-secret", "Content-Type": "application/json"})
        assert r.status_code == 200 and r.json()["scanner"] == "crowdstrike" and r.json()["total"] == 1

        # path variant for explicit scanner (Qualys XML)
        r = c.post("/api/webhooks/ingest/qualys", content=QUALYS_SAMPLE,
                   headers={"X-Webhook-Token": "wh-test-secret", "Content-Type": "text/xml"})
        assert r.status_code == 200 and r.json()["scanner"] == "qualys" and r.json()["total"] == 1

        # query scanner + X-Target-Id header (Grype JSON)
        r = c.post("/api/webhooks/ingest?scanner=grype", content=json.dumps(GRYPE_SAMPLE),
                   headers={"X-Webhook-Token": "wh-test-secret", "X-Target-Id": "lab-docker"})
        assert r.status_code == 200 and r.json()["scanner"] == "grype" and r.json()["total"] == 1
        assert r.json()["targetId"] == "lab-docker"

        # malformed / empty / bad scanner payloads are rejected cleanly
        assert c.post("/api/webhooks/ingest", content=b"", headers={"X-Webhook-Token": "wh-test-secret"}).status_code == 400
        assert c.post("/api/webhooks/ingest", content=b"   ", headers={"X-Webhook-Token": "wh-test-secret"}).status_code == 400
        assert c.post("/api/webhooks/ingest?scanner=bogus", content="{}", headers={"X-Webhook-Token": "wh-test-secret"}).status_code == 422

        # duplicate push is de-duplicated by stable id
        r = c.post("/api/webhooks/ingest?target_id=lab-linux", content=json.dumps(TRIVY_SAMPLE),
                   headers={"X-Webhook-Token": "wh-test-secret"})
        assert r.status_code == 200
        linux_items = c.get("/api/findings?target_id=lab-linux").json()["items"]
        assert len([x for x in linux_items if x["cve"] == "CVE-2024-6387" and x["package"] == "openssh-server"]) == 1


def test_webhook_disabled_and_unconfigured_token(tmp_path, cfg):
    # no token configured -> 503 with clear message
    cfg.webhooks.enabled = True
    cfg.webhooks.token = None
    cfg.webhooks.tokenFile = None
    cfg.webhooks.tokenEnv = None
    app = create_app(cfg)
    with TestClient(app) as c:
        r = c.post("/api/webhooks/ingest", content=json.dumps(TRIVY_SAMPLE), headers={"X-Webhook-Token": "anything"})
        assert r.status_code == 503 and "token" in r.json()["detail"].lower()
    # disabled -> 403 even with the right token
    cfg.webhooks.enabled = False
    cfg.webhooks.token = "wh-test-secret"
    app2 = create_app(cfg)
    with TestClient(app2) as c:
        r = c.post("/api/webhooks/ingest", content=json.dumps(TRIVY_SAMPLE), headers={"X-Webhook-Token": "wh-test-secret"})
        assert r.status_code == 403


def test_settings_webhook_token_write_only_and_ingest(tmp_path, config_data):
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(config_data, sort_keys=False), encoding="utf-8")
    cfg = load_config(path)
    app = create_app(cfg)
    with TestClient(app) as c:
        # before a token exists the webhook rejects pushes
        assert c.post("/api/webhooks/ingest", content=json.dumps(TRIVY_SAMPLE)).status_code == 503

        # generate a token: returned once, stored write-only in secrets/webhook.token
        r = c.put("/api/config/webhooks", json={"enabled": True, "generateToken": True})
        assert r.status_code == 200, r.text
        token = r.json()["token"]
        assert isinstance(token, str) and len(token) >= 24
        assert (tmp_path / "secrets" / "webhook.token").read_text(encoding="utf-8").strip() == token
        saved = path.read_text(encoding="utf-8")
        assert token not in saved
        got = c.get("/api/config").json()
        blob = json.dumps(got)
        assert token not in blob
        assert got["webhooks"]["enabled"] is True and got["webhooks"]["tokenConfigured"] is True

        # push with the generated token works
        r = c.post("/api/webhooks/ingest?target_id=lab-linux", content=json.dumps(TRIVY_SAMPLE),
                   headers={"X-Webhook-Token": token})
        assert r.status_code == 200 and r.json()["total"] == 1

        # custom token replaces the generated one (write-only; not echoed in config)
        r = c.put("/api/config/webhooks", json={"token": "custom-webhook-token-123"})
        assert r.status_code == 200 and "token" not in r.json()
        assert c.post("/api/webhooks/ingest", content=json.dumps(TRIVY_SAMPLE), headers={"X-Webhook-Token": token}).status_code == 401
        r = c.post("/api/webhooks/ingest", content=json.dumps(TRIVY_SAMPLE),
                   headers={"Authorization": "Bearer custom-webhook-token-123"})
        assert r.status_code == 200

        # disabling blocks pushes
        assert c.put("/api/config/webhooks", json={"enabled": False}).status_code == 200
        assert c.post("/api/webhooks/ingest", content=json.dumps(TRIVY_SAMPLE),
                      headers={"X-Webhook-Token": "custom-webhook-token-123"}).status_code == 403

        # payload limit is enforced
        assert c.put("/api/config/webhooks", json={"enabled": True, "maxPayloadKb": 1}).status_code == 200
        big = json.dumps({"findings": [{"cve": "CVE-2024-0001", "package": "x", "note": "A" * 3000}]})
        r = c.post("/api/webhooks/ingest?scanner=generic", content=big,
                   headers={"X-Webhook-Token": "custom-webhook-token-123"})
        assert r.status_code == 413
