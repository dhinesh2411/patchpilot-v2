from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.config import ConfigError, load_config


def test_defaults_are_live_and_not_dry_run(config_data, tmp_path):
    cfg = load_config(data=config_data, base_dir=tmp_path)
    assert cfg.mode == "live"
    assert cfg.dryRun is False
    assert cfg.version == 2
    assert [t.id for t in cfg.targets] == ["lab-linux", "lab-docker", "lab-k8s", "lab-win"]


def test_example_config_loads_and_builds_all_tools(tmp_path):
    root = Path(__file__).resolve().parents[1]
    from app.db import Database
    from app.harness import AgentRuntime
    from app.tools import build_registry
    from conftest import ScriptedLLM, final_response
    cfg = load_config(root / "config.example.yaml")
    cfg._base_dir = tmp_path
    cfg.dataDir = str(tmp_path / "data")
    assert cfg.mode == "live"
    assert cfg.ci.github.enabled and cfg.ci.gitlab.enabled
    assert {t.kind for t in cfg.targets} == {"linux", "docker-host", "kubernetes", "windows"}
    rt = AgentRuntime(cfg, Database(tmp_path / "data" / "t.db"), ScriptedLLM([final_response("ok")]))
    names = rt.registry.names()
    for required in ("spawn_agent", "discover_target", "trivy_scan_image", "trivy_scan_host", "linux_apply_upgrade",
                     "windows_install_updates", "docker_update_container_image", "k8s_set_image", "http_probe",
                     "ci_get_file", "ci_commit_files", "ci_open_change_request", "kg_blast_radius"):
        assert required in names, required
    assert len(names) >= 50


def test_invalid_configs_rejected(config_data, tmp_path):
    d = json.loads(json.dumps(config_data))
    d["version"] = 1
    with pytest.raises(ConfigError):
        load_config(data=d, base_dir=tmp_path)

    d = json.loads(json.dumps(config_data))
    d["targets"][0]["kind"] = "linux"
    del d["targets"][0]["ssh"]
    with pytest.raises(ConfigError):
        load_config(data=d, base_dir=tmp_path)

    d = json.loads(json.dumps(config_data))
    d["targets"].append(json.loads(json.dumps(d["targets"][0])))
    with pytest.raises(ConfigError):
        load_config(data=d, base_dir=tmp_path)

    d = json.loads(json.dumps(config_data))
    d["ci"]["gitlab"]["repositories"][0]["id"] = "lab-gh"
    with pytest.raises(ConfigError):
        load_config(data=d, base_dir=tmp_path)

    d = json.loads(json.dumps(config_data))
    d["mode"] = "simulated"
    with pytest.raises(ConfigError):
        load_config(data=d, base_dir=tmp_path)


def test_secret_resolution_and_redaction(config_data, tmp_path, monkeypatch):
    sec = tmp_path / "secrets"
    sec.mkdir()
    (sec / "llm.key").write_text("file-secret-key\n", encoding="utf-8")
    (sec / "pw.txt").write_text("winrm-password-from-file\n", encoding="utf-8")
    d = json.loads(json.dumps(config_data))
    d["llm"]["apiKey"] = None
    d["llm"]["apiKeyEnv"] = None
    d["llm"]["apiKeyFile"] = "secrets/llm.key"
    d["targets"][3]["winrm"]["password"] = None
    d["targets"][3]["winrm"]["passwordFile"] = "secrets/pw.txt"
    cfg = load_config(data=d, base_dir=tmp_path)
    assert cfg.llm_api_key() == "file-secret-key"
    assert cfg.winrm_auth(cfg.targets[3])["password"] == "winrm-password-from-file"
    red = json.dumps(cfg.redacted())
    for secret in ("sk-test-secret", "ghp_test_token", "glpat_test_token", "file-secret-key", "winrm-password-from-file", '"pw"'):
        assert secret not in red
    assert cfg.redacted()["llm"]["apiKeyConfigured"] is True
    assert cfg.redacted()["ci"]["github"]["tokenConfigured"] is True


def test_env_expansion_and_yaml_file(tmp_path, monkeypatch):
    monkeypatch.setenv("PP_TEST_TOKEN", "env-token-123")
    yaml_text = """
version: 2
mode: live
dataDir: ./data
llm:
  baseUrl: https://llm.invalid/v1
  model: m1
  apiKey: ${PP_TEST_TOKEN}
targets: []
ci:
  github:
    enabled: true
    token: ${MISSING_VAR:-fallback-token}
    repositories:
      - id: r1
        owner: o
        name: n
"""
    p = tmp_path / "config.yaml"
    p.write_text(yaml_text, encoding="utf-8")
    cfg = load_config(p)
    assert cfg.llm_api_key() == "env-token-123"
    assert cfg.ci_token("github") == "fallback-token"
    assert cfg.data_path() == (tmp_path / "data").resolve()


def test_missing_config_file_raises(tmp_path):
    with pytest.raises(ConfigError):
        load_config(tmp_path / "does-not-exist.yaml")


def test_missing_secret_file_does_not_crash_status_or_redaction(config_data, tmp_path):
    d = json.loads(json.dumps(config_data))
    d["llm"]["apiKey"] = None
    d["llm"]["apiKeyEnv"] = None
    d["llm"]["apiKeyFile"] = "secrets/does-not-exist.key"
    d["ci"]["github"]["token"] = None
    d["ci"]["github"]["tokenFile"] = "secrets/missing-gh.token"
    cfg = load_config(data=d, base_dir=tmp_path)
    ok, err = cfg.llm_api_key_status()
    assert ok is False and err and "cannot read secret file" in err
    red = cfg.redacted()
    assert red["llm"]["apiKeyConfigured"] is False and "apiKeyError" in red["llm"]
    assert red["ci"]["github"]["tokenConfigured"] is False and "tokenError" in red["ci"]["github"]
    with pytest.raises(ConfigError):
        cfg.llm_api_key()   # actual use still fails explicitly, never falls back
