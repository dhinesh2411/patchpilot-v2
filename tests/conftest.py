"""Shared test helpers: no production mocks — tests inject scripted LLM/fake transports explicitly."""
from __future__ import annotations

import copy
import sys
import threading
from pathlib import Path
from typing import Any, Callable

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.config import AppConfig, load_config  # noqa: E402
from app.models import AgentToolCall, LLMResponse  # noqa: E402


def base_config_data(tmp_path: Path) -> dict[str, Any]:
    return {
        "version": 2,
        "mode": "live",
        "dryRun": False,
        "dataDir": "data",
        "llm": {"provider": "openai", "baseUrl": "https://llm.invalid/v1", "model": "test-model",
                "apiKey": "sk-test-secret", "maxRetries": 0, "timeoutSeconds": 5},
        "agent": {"maxSteps": 8, "subagentMaxSteps": 5, "maxDepth": 2, "maxSubagents": 4,
                  "maxParallelToolCalls": 4, "maxParallelAgents": 4},
        "autoRun": {"enabled": False, "analyzeOnTargetSave": True, "patchOnFindings": True},
        "scanner": {"engine": "trivy", "trivyPath": "trivy", "timeoutSeconds": 30},
        "targets": [
            {
                "id": "lab-linux", "kind": "linux", "host": "10.0.0.11", "description": "linux test target",
                "tags": ["infra"],
                "ssh": {"port": 22, "username": "patchpilot", "password": "pw", "useSudo": True},
                "services": [{"name": "nginx", "url": "http://10.0.0.11:80", "healthPath": "/"}],
            },
            {
                "id": "lab-docker", "kind": "docker-host", "host": "10.0.0.12", "tags": ["web", "docker"],
                "ssh": {"port": 22, "username": "patchpilot", "password": "pw"},
                "docker": {"via": "ssh"},
                "services": [{"name": "juice-shop", "container": "juice-shop", "url": "http://10.0.0.12:3000", "healthPath": "/"}],
            },
            {
                "id": "lab-k8s", "kind": "kubernetes", "host": "10.0.0.13", "tags": ["kubernetes"],
                "ssh": {"port": 22, "username": "patchpilot", "password": "pw"},
                "kubernetes": {"kubeconfigFile": "/etc/rancher/k3s/k3s.yaml", "namespace": "lab"},
            },
            {
                "id": "lab-win", "kind": "windows", "host": "10.0.0.14", "tags": ["windows"],
                "winrm": {"port": 5986, "useHttps": True, "username": "LAB\\patchpilot", "password": "pw",
                          "transport": "ntlm", "insecureTls": False},
            },
        ],
        "ci": {
            "github": {"enabled": True, "apiUrl": "https://api.github.com", "token": "ghp_test_token",
                       "repositories": [{"id": "lab-gh", "owner": "acme", "name": "juice-shop", "defaultBranch": "main"}]},
            "gitlab": {"enabled": True, "apiUrl": "https://gitlab.com/api/v4", "token": "glpat_test_token",
                       "repositories": [{"id": "lab-gl", "projectPath": "acme/juice-shop", "defaultBranch": "main"}]},
        },
    }


@pytest.fixture
def config_data(tmp_path: Path) -> dict[str, Any]:
    return base_config_data(tmp_path)


@pytest.fixture
def cfg(tmp_path: Path, config_data: dict[str, Any]) -> AppConfig:
    return load_config(data=config_data, base_dir=tmp_path)


def tool_response(*calls: tuple[str, dict[str, Any]], text: str = "") -> LLMResponse:
    """Build an LLMResponse with tool calls."""
    tcs = []
    for i, (name, args) in enumerate(calls):
        tcs.append(AgentToolCall(id=f"call_{i}_{name}", name=name, arguments=args, rawArguments=None))
    return LLMResponse(text=text, toolCalls=tcs)


def final_response(text: str) -> LLMResponse:
    return LLMResponse(text=text, toolCalls=[])


class ScriptedLLM:
    """Test double implementing .chat(messages, tools) -> LLMResponse with a script function or list."""

    def __init__(self, script: Callable[[list[dict[str, Any]], list[dict[str, Any]] | None], LLMResponse] | list[LLMResponse]):
        self._script = script if callable(script) else None
        self._responses = list(script) if not callable(script) else []
        self.calls: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> LLMResponse:
        with self._lock:
            self.calls.append({"messages": copy.deepcopy(messages), "tools": copy.deepcopy(tools)})
            if self._script is not None:
                return self._script(copy.deepcopy(messages), tools)
            if not self._responses:
                return final_response("script exhausted")
            return self._responses.pop(0)


class FakeSSHTransport:
    """Deterministic fake SSH transport for unit tests; maps command patterns to responses or callables."""

    def __init__(self, handler: Callable[[str, dict[str, Any]], dict[str, Any]]):
        self.handler = handler
        self.calls: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def exec(self, target: Any, command: str, *, sudo: bool = False, timeout: float | None = None,
             stdin: str | None = None) -> dict[str, Any]:
        with self._lock:
            self.calls.append({"target": target.id, "command": command, "sudo": sudo, "timeout": timeout})
        res = self.handler(command, {"target": target, "sudo": sudo, "timeout": timeout})
        base = {"exitCode": 0, "stdout": "", "stderr": "", "command": command, "sudo": sudo, "transport": "ssh", "durationMs": 1}
        base.update(res or {})
        return base

    def write_file(self, target: Any, path: str, content: str, *, sudo: bool = False) -> dict[str, Any]:
        return {"ok": True, "path": path, "bytes": len(content)}


class FakeWinRMTransport:
    def __init__(self, handler: Callable[[str, dict[str, Any]], dict[str, Any]]):
        self.handler = handler
        self.calls: list[str] = []

    def run_ps(self, target: Any, script: str, timeout: float | None = None) -> dict[str, Any]:
        self.calls.append(script)
        res = self.handler(script, {"target": target}) or {}
        return {**{"exitCode": 0, "stdout": "", "stderr": "", "transport": "winrm", "durationMs": 1}, **res}

    def run_ps_retry(self, target: Any, script: str, retries: int = 1, timeout: float | None = None) -> dict[str, Any]:
        return self.run_ps(target, script, timeout=timeout)
