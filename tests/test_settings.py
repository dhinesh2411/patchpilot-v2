from __future__ import annotations

import json
import os
import time

import pytest
import yaml
from fastapi.testclient import TestClient

from app.api import create_app
from app.config import load_config
from app.tools.ssh import generate_ssh_keypair

from conftest import ScriptedLLM, final_response


def _make_app(tmp_path, config_data):
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(config_data, sort_keys=False), encoding="utf-8")
    cfg = load_config(path)
    app = create_app(cfg, llm=ScriptedLLM([final_response("ok")]))
    return app, cfg, path


def _raw(path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def test_safe_config_api(tmp_path, config_data):
    app, cfg, path = _make_app(tmp_path, config_data)
    with TestClient(app) as c:
        cfg_json = c.get("/api/config").json()
        assert [t["id"] for t in cfg_json["targets"]] == ["lab-linux", "lab-docker", "lab-k8s", "lab-win"]
        blob = json.dumps(cfg_json)
        for secret in ("sk-test-secret", "ghp_test_token", "glpat_test_token", '"pw"', "password\": \"pw"):
            assert secret not in blob
        linux = next(t for t in cfg_json["targets"] if t["id"] == "lab-linux")
        assert linux["ssh"]["username"] == "patchpilot" and linux["ssh"]["port"] == 22 and linux["ssh"]["useSudo"] is True
        assert linux["ssh"]["hasPassword"] is True and linux["ssh"]["authType"] == "password"
        win = next(t for t in cfg_json["targets"] if t["id"] == "lab-win")
        assert win["kind"] == "windows" and win["winrm"]["username"] == "LAB\\patchpilot" and win["winrm"]["hasPassword"] is True
        assert cfg_json["llm"]["model"] == "test-model" and cfg_json["llm"]["apiKeyConfigured"] is True
        assert cfg_json["ci"]["github"]["enabled"] is True and cfg_json["ci"]["github"]["tokenConfigured"] is True
        assert set(cfg_json["scanner"]["enabled"]) == {"trivy", "grype", "osv", "nuclei"}


def test_target_crud_ssh_winrm_kubernetes_and_secret_files(tmp_path, config_data):
    app, cfg, path = _make_app(tmp_path, config_data)
    with TestClient(app) as c:
        # 1) new linux target with generated SSH key
        r = c.post("/api/config/targets", json={
            "id": "new-linux", "kind": "linux", "host": "10.0.0.50", "description": "new host", "tags": ["prod", "web"],
            "ssh": {"username": "patchpilot", "port": 2222, "authMode": "generate", "useSudo": True, "knownHostsFile": "secrets/known_hosts"},
            "scannerPaths": {"trivy": "/usr/local/bin/trivy", "grype": "/usr/local/bin/grype"},
            "services": [{"name": "nginx", "url": "http://10.0.0.50:80", "healthPath": "/", "expectStatus": "200,204"}],
        })
        assert r.status_code == 200, r.text
        res = r.json()
        assert res["ok"] and res["target"]["id"] == "new-linux" and res["target"]["kind"] == "linux"
        assert res["publicKey"].startswith("ssh-ed25519 ")
        key_file = tmp_path / "secrets" / "new-linux_ed25519"
        assert key_file.is_file() and key_file.with_name("new-linux_ed25519.pub").is_file()
        raw = _raw(path)
        raw_t = next(t for t in raw["targets"] if t["id"] == "new-linux")
        assert raw_t["ssh"]["privateKeyFile"] == "secrets/new-linux_ed25519" and "privateKey" not in raw_t["ssh"]
        assert raw_t["ssh"]["port"] == 2222 and raw_t["ssh"]["useSudo"] is True
        assert raw_t["scannerPaths"] == {"trivy": "/usr/local/bin/trivy", "grype": "/usr/local/bin/grype"}
        assert raw_t["services"][0]["expectStatus"] == [200, 204]
        # in-memory config reloaded
        t = cfg.target("new-linux")
        assert t is not None and t.ssh.port == 2222 and t.ssh.useSudo is True
        # existing inline target passwords were migrated out of the saved file
        saved_text = path.read_text(encoding="utf-8")
        assert "password: pw" not in saved_text and "passwordFile" in saved_text
        # safe view has no key material
        cj = c.get("/api/config").json()
        safe_new = next(x for x in cj["targets"] if x["id"] == "new-linux")
        assert safe_new["ssh"]["hasPrivateKey"] is True and "PRIVATE KEY" not in json.dumps(safe_new)
        assert "privateKey" not in safe_new["ssh"]

        # 2) edit without changing credentials (authMode keep) keeps key and updates services/useSudo
        r = c.post("/api/config/targets", json={
            "id": "new-linux", "kind": "linux", "host": "10.0.0.50", "description": "edited", "tags": [],
            "ssh": {"username": "patchpilot", "port": 2222, "authMode": "keep", "useSudo": False},
            "services": [],
        })
        assert r.status_code == 200, r.text
        t = cfg.target("new-linux")
        assert t.ssh.useSudo is False and t.ssh.privateKeyFile and "new-linux_ed25519" in t.ssh.privateKeyFile
        assert t.services == []

        # 3) paste private key text
        tmp_key = generate_ssh_keypair(tmp_path / "tmpkey" / "k1")
        key_text = (tmp_path / "tmpkey" / "k1").read_text(encoding="utf-8")
        r = c.post("/api/config/targets", json={
            "id": "pasted-linux", "kind": "linux", "host": "10.0.0.51",
            "ssh": {"username": "patchpilot", "authMode": "keytext", "privateKey": key_text, "useSudo": True},
        })
        assert r.status_code == 200, r.text
        assert "publicKey" not in r.json() or not r.json().get("publicKey")
        assert (tmp_path / "secrets" / "pasted-linux_ed25519").read_text(encoding="utf-8").strip().startswith("-----BEGIN")
        assert cfg.target("pasted-linux").ssh.privateKeyFile == "secrets/pasted-linux_ed25519"

        # 4) SSH password auth -> file, never plaintext in config.yaml / GET
        r = c.post("/api/config/targets", json={
            "id": "pw-linux", "kind": "linux", "host": "10.0.0.52",
            "ssh": {"username": "patchpilot", "authMode": "password", "password": "S3cretSsh!"},
        })
        assert r.status_code == 200, r.text
        assert (tmp_path / "secrets" / "pw-linux_ssh.pw").read_text(encoding="utf-8").strip() == "S3cretSsh!"
        assert "S3cretSsh!" not in path.read_text(encoding="utf-8")
        assert "S3cretSsh!" not in json.dumps(c.get("/api/config").json())

        # 5) Windows WinRM target + keep password on edit
        r = c.post("/api/config/targets", json={
            "id": "win-01", "kind": "windows", "host": "10.0.0.60",
            "winrm": {"username": "LAB\\patchpilot", "port": 5986, "useHttps": True, "transport": "ntlm",
                      "insecureTls": True, "password": "WinPass!42"},
            "services": [{"name": "w3svc", "url": "http://10.0.0.60:80", "healthPath": "/"}],
        })
        assert r.status_code == 200, r.text
        assert (tmp_path / "secrets" / "win-01_winrm.pw").read_text(encoding="utf-8").strip() == "WinPass!42"
        raw = _raw(path)
        rw = next(t for t in raw["targets"] if t["id"] == "win-01")
        assert rw["winrm"]["passwordFile"] == "secrets/win-01_winrm.pw" and "password" not in rw["winrm"]
        assert "WinPass!42" not in path.read_text(encoding="utf-8")
        r = c.post("/api/config/targets", json={
            "id": "win-01", "kind": "windows", "host": "10.0.0.60",
            "winrm": {"username": "LAB\\patchpilot", "port": 5986, "useHttps": False, "transport": "ntlm", "insecureTls": False, "password": ""},
        })
        assert r.status_code == 200, r.text
        t = cfg.target("win-01")
        assert t.winrm.useHttps is False and t.winrm.passwordFile == "secrets/win-01_winrm.pw"

        # 6) Docker host + Kubernetes target
        r = c.post("/api/config/targets", json={
            "id": "dock-01", "kind": "docker-host", "host": "10.0.0.61",
            "ssh": {"username": "patchpilot", "authMode": "generate", "useSudo": True},
        })
        assert r.status_code == 200 and r.json()["target"]["docker"]["via"] == "ssh"
        r = c.post("/api/config/targets", json={
            "id": "k8s-01", "kind": "kubernetes", "host": "10.0.0.62",
            "ssh": {"username": "patchpilot", "authMode": "generate", "useSudo": True},
            "kubernetes": {"kubeconfigFile": "/home/patchpilot/.kube/config", "context": "default", "namespace": "lab"},
        })
        assert r.status_code == 200 and r.json()["target"]["kubernetes"]["namespace"] == "lab"
        assert cfg.target("k8s-01").kubernetes.kubeconfigFile == "/home/patchpilot/.kube/config"

        # 7) validation errors
        assert c.post("/api/config/targets", json={"id": "bad kind", "kind": "linux", "host": "x"}).status_code == 422
        assert c.post("/api/config/targets", json={"id": "badhost", "kind": "linux", "host": "", "ssh": {"username": "u", "authMode": "generate"}}).status_code == 422
        assert c.post("/api/config/targets", json={"id": "badauth", "kind": "linux", "host": "h", "ssh": {"username": "u", "authMode": "password", "password": ""}}).status_code == 422
        assert c.post("/api/config/targets", json={"id": "badwin", "kind": "windows", "host": "h", "winrm": {"username": "u"}}).status_code == 422
        assert c.post("/api/config/targets", json={"id": "badkind", "kind": "router", "host": "h"}).status_code == 422

        # 8) delete
        assert c.delete("/api/config/targets/new-linux").status_code == 200
        assert cfg.target("new-linux") is None
        assert all(t["id"] != "new-linux" for t in c.get("/api/config").json()["targets"])
        assert c.delete("/api/config/targets/new-linux").status_code == 404
        # persisted file is reloadable by fresh config loader
        reloaded = load_config(path)
        assert reloaded.target("win-01") is not None and reloaded.target("k8s-01") is not None


def test_update_scanner_ci_llm(tmp_path, config_data):
    app, cfg, path = _make_app(tmp_path, config_data)
    with TestClient(app) as c:
        # scanner
        r = c.put("/api/config/scanner", json={"enabled": ["trivy", "grype"], "grypePath": "/opt/grype", "trivyPath": "/opt/trivy",
                                               "timeoutSeconds": 120, "extraArgs": ["--severity", "HIGH"]})
        assert r.status_code == 200, r.text
        sc = c.get("/api/config").json()["scanner"]
        assert sc["enabled"] == ["trivy", "grype"] and sc["grypePath"] == "/opt/grype" and sc["timeoutSeconds"] == 120
        assert sc["extraArgs"] == ["--severity", "HIGH"]
        assert c.put("/api/config/scanner", json={"enabled": ["nasm"]}).status_code == 422

        # CI
        r = c.put("/api/config/ci", json={
            "github": {"enabled": True, "apiUrl": "https://api.github.com", "token": "ghp_brand_new_token",
                       "repositories": [{"id": "gh1", "owner": "acme", "name": "juice", "defaultBranch": "main"}]},
            "gitlab": {"enabled": True, "apiUrl": "https://gitlab.example.com/api/v4", "token": "glpat_brand_new",
                       "repositories": [{"id": "gl1", "projectPath": "team/juice", "defaultBranch": "develop"}]},
        })
        assert r.status_code == 200, r.text
        assert (tmp_path / "secrets" / "github.token").read_text(encoding="utf-8").strip() == "ghp_brand_new_token"
        assert (tmp_path / "secrets" / "gitlab.token").read_text(encoding="utf-8").strip() == "glpat_brand_new"
        saved = path.read_text(encoding="utf-8")
        assert "ghp_brand_new_token" not in saved and "glpat_brand_new" not in saved
        cij = c.get("/api/config").json()["ci"]
        assert cij["github"]["enabled"] and cij["github"]["tokenConfigured"] and cij["github"]["repositories"][0]["name"] == "juice"
        assert cij["gitlab"]["enabled"] and cij["gitlab"]["apiUrl"] == "https://gitlab.example.com/api/v4"
        assert cij["gitlab"]["repositories"][0]["projectPath"] == "team/juice"
        # second save without tokens keeps existing token files
        r = c.put("/api/config/ci", json={
            "github": {"enabled": True, "apiUrl": "https://api.github.com",
                       "repositories": [{"id": "gh2", "owner": "acme", "name": "other"}]},
            "gitlab": {"enabled": False, "apiUrl": "https://gitlab.com/api/v4", "repositories": []},
        })
        assert r.status_code == 200, r.text
        cij = c.get("/api/config").json()["ci"]
        assert cij["github"]["tokenConfigured"] is True and cij["github"]["repositories"][0]["id"] == "gh2"
        assert cij["gitlab"]["enabled"] is False
        assert cfg.ci_token("github") == "ghp_brand_new_token"
        # bad repo config rejected
        assert c.put("/api/config/ci", json={"github": {"enabled": True, "repositories": [{"id": "bad"}]}}).status_code == 422

        # LLM
        r = c.put("/api/config/llm", json={"provider": "openai", "baseUrl": "https://new-llm.example/v1", "model": "new-model",
                                           "apiKey": "sk-new-secret-key", "timeoutSeconds": 45, "maxRetries": 2})
        assert r.status_code == 200, r.text
        assert (tmp_path / "secrets" / "llm.key").read_text(encoding="utf-8").strip() == "sk-new-secret-key"
        assert "sk-new-secret-key" not in path.read_text(encoding="utf-8")
        lj = c.get("/api/config").json()["llm"]
        assert lj["baseUrl"] == "https://new-llm.example/v1" and lj["model"] == "new-model" and lj["apiKeyConfigured"] is True
        assert cfg.llm.model == "new-model" and cfg.llm_api_key() == "sk-new-secret-key"
        # keep key when omitted
        r = c.put("/api/config/llm", json={"provider": "openai", "baseUrl": "https://new-llm.example/v1", "model": "new-model-2"})
        assert r.status_code == 200 and cfg.llm.model == "new-model-2" and cfg.llm_api_key() == "sk-new-secret-key"


def test_target_test_endpoint_and_cross_process_reload(tmp_path, config_data, monkeypatch):
    app, cfg, path = _make_app(tmp_path, config_data)
    calls = []

    def fake_test(config, target_id, *, fix=False, check_network=True):
        calls.append({"targetId": target_id, "fix": fix, "network": check_network})
        return {"ok": True, "targetId": target_id, "checks": [
            {"name": "target.connectivity", "targetId": target_id, "ok": True, "required": True, "detail": "SSH ok", "hint": None, "kind": "access"}]}

    import app.api as api_mod
    monkeypatch.setattr(api_mod, "doctor_test_target", fake_test)
    with TestClient(app) as c:
        r = c.post("/api/config/targets/lab-linux/test", json={"fixHostKey": True})
        assert r.status_code == 200 and r.json()["ok"] is True and r.json()["checks"][0]["detail"] == "SSH ok"
        assert calls[-1] == {"targetId": "lab-linux", "fix": True, "network": True}
        assert c.post("/api/config/targets/unknown/test", json={}).status_code == 404

        # simulate another server process / user editing the YAML file externally
        raw = _raw(path)
        raw["targets"].append({"id": "external-added", "kind": "windows", "host": "10.0.0.99",
                               "winrm": {"port": 5986, "useHttps": True, "username": "LAB\\patchpilot", "passwordFile": "secrets/lab-win.pw"}})
        (tmp_path / "secrets").mkdir(exist_ok=True)
        (tmp_path / "secrets" / "lab-win.pw").write_text("pw\n", encoding="utf-8")
        path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
        st = path.stat()
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 2_000_000_000))
        got = c.get("/api/config").json()["targets"]
        assert any(t["id"] == "external-added" for t in got)
        assert cfg.target("external-added") is not None
