"""Configuration loading, validation and secret resolution for PatchPilot v2.

Design rules:
* Default mode is ``live``. No simulated/mock fallback exists in the runtime.
* Secrets are never stored in SQLite or returned by the API; they are resolved
  from explicit config / files / environment variables only when a tool needs them.
* ``dryRun`` is a harness switch: discovery/read-only tools run for real, mutating
  tools are intercepted by the tool registry (never by hardcoded agent logic).
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, field_validator, model_validator


class ConfigError(ValueError):
    """Raised when configuration is missing/invalid or a secret cannot be resolved."""


_ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


def _expand_env(value: Any) -> Any:
    """Expand ``${VAR}`` / ``${VAR:-default}`` in strings, recursively."""
    if isinstance(value, str):
        def repl(m: re.Match[str]) -> str:
            name, default = m.group(1), m.group(2)
            found = os.environ.get(name)
            if found is not None and found != "":
                return found
            return default if default is not None else ""
        return _ENV_PATTERN.sub(repl, value)
    if isinstance(value, list):
        return [_expand_env(v) for v in value]
    if isinstance(value, dict):
        return {k: _expand_env(v) for k, v in value.items()}
    return value


def _read_secret_text(path: str, base_dir: Path | None) -> str:
    p = Path(path).expanduser()
    if not p.is_absolute() and base_dir is not None:
        p = base_dir / p
    try:
        return p.read_text(encoding="utf-8-sig").strip()
    except OSError as exc:
        raise ConfigError(f"cannot read secret file '{p}': {exc}") from None


def resolve_secret(value: str | None = None, *, file: str | None = None, env: str | None = None,
                   base_dir: Path | None = None) -> str | None:
    """Resolve a secret: explicit value > file > environment variable."""
    if value is not None and str(value).strip() != "":
        return str(value).strip()
    if file is not None and str(file).strip() != "":
        return _read_secret_text(str(file).strip(), base_dir)
    if env is not None and str(env).strip() != "":
        v = os.environ.get(str(env).strip())
        if v is not None and v.strip() != "":
            return v.strip()
    return None


def resolve_path(path: str | None, base_dir: Path | None) -> Path | None:
    if not path:
        return None
    p = Path(path).expanduser()
    if not p.is_absolute() and base_dir is not None:
        p = base_dir / p
    return p


class _Base(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True, protected_namespaces=())


class SSHConfig(_Base):
    port: int = 22
    username: str
    privateKeyFile: str | None = None
    privateKeyEnv: str | None = None
    privateKeyPassphraseFile: str | None = None
    passwordFile: str | None = None
    passwordEnv: str | None = None
    password: str | None = Field(default=None, repr=False)
    useSudo: bool = False
    sudoPasswordFile: str | None = None
    knownHostsFile: str | None = None
    insecureIgnoreHostKey: bool = False
    timeoutSeconds: float = 20.0
    connectRetries: int = 2
    maxOutputChars: int = 120000

    @model_validator(mode="after")
    def _auth_present(self) -> "SSHConfig":
        if not (self.privateKeyFile or self.privateKeyEnv or self.passwordFile or self.passwordEnv
                or self.password):
            raise ValueError("ssh requires privateKeyFile/privateKeyEnv or password/passwordFile/passwordEnv")
        if not self.username:
            raise ValueError("ssh.username is required")
        return self


class WinRMConfig(_Base):
    port: int = 5986
    useHttps: bool = True
    username: str
    passwordFile: str | None = None
    passwordEnv: str | None = None
    password: str | None = Field(default=None, repr=False)
    transport: Literal["ntlm", "basic", "kerberos", "certificate", "credssp", "plaintext"] = "ntlm"
    insecureTls: bool = False
    operationTimeoutSeconds: int = 120
    readTimeoutSeconds: int = 150

    @model_validator(mode="after")
    def _auth_present(self) -> "WinRMConfig":
        if not (self.passwordFile or self.passwordEnv or self.password):
            raise ValueError("winrm requires password/passwordFile/passwordEnv")
        return self


class DockerConfig(_Base):
    via: Literal["ssh", "socket"] = "ssh"
    socketPath: str = "/var/run/docker.sock"


class KubernetesConfig(_Base):
    kubeconfigFile: str | None = None  # path on the target host (or local when run locally)
    context: str | None = None
    namespace: str | None = None


class ServiceConfig(_Base):
    name: str
    container: str | None = None
    url: str | None = None
    healthPath: str = "/"
    method: str = "GET"
    expectStatus: list[int] | None = None
    namespace: str | None = None
    kind: str | None = None
    workload: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


TARGET_KINDS = ("linux", "windows", "docker-host", "kubernetes")


class TargetConfig(_Base):
    id: str
    kind: Literal["linux", "windows", "docker-host", "kubernetes"]
    host: str
    port: int | None = None
    description: str = ""
    tags: list[str] = Field(default_factory=list)
    ssh: SSHConfig | None = None
    winrm: WinRMConfig | None = None
    docker: DockerConfig | None = None
    kubernetes: KubernetesConfig | None = None
    services: list[ServiceConfig] = Field(default_factory=list)
    trivyPath: str | None = None
    scannerPaths: dict[str, str] = Field(default_factory=dict)  # optional per-target scanner binary paths (trivy/grype/osv/nuclei)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("id")
    @classmethod
    def _id_ok(cls, v: str) -> str:
        v = v.strip()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", v):
            raise ValueError("target id must match [A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
        return v

    @model_validator(mode="after")
    def _access_matches_kind(self) -> "TargetConfig":
        if not self.host.strip():
            raise ValueError(f"target '{self.id}': host is required")
        if self.kind in {"linux", "docker-host", "kubernetes"} and self.ssh is None:
            raise ValueError(f"target '{self.id}' ({self.kind}) requires an 'ssh' configuration block")
        if self.kind == "windows" and self.winrm is None:
            raise ValueError(f"target '{self.id}' (windows) requires a 'winrm' configuration block")
        if self.kind == "docker-host" and self.docker is None:
            self.docker = DockerConfig(via="ssh")
        return self


class LLMConfig(_Base):
    provider: str = "openai"
    baseUrl: str = "https://api.openai.com/v1"
    model: str
    apiKey: str | None = Field(default=None, repr=False)
    apiKeyEnv: str | None = "OPENAI_API_KEY"
    apiKeyFile: str | None = None
    timeoutSeconds: float = 120.0
    maxRetries: int = 3
    temperature: float = 0.1
    maxTokens: int | None = None
    extraHeaders: dict[str, str] = Field(default_factory=dict)
    # Optional operator-supplied USD prices per 1M tokens; cost metrics are computed
    # exactly from real provider-reported usage when both prices are configured.
    pricingPromptPerM: float | None = Field(default=None, ge=0)
    pricingCompletionPerM: float | None = Field(default=None, ge=0)

    @field_validator("baseUrl")
    @classmethod
    def _url_ok(cls, v: str) -> str:
        v = v.strip().rstrip("/")
        if not (v.startswith("http://") or v.startswith("https://")):
            raise ValueError("llm.baseUrl must start with http:// or https://")
        return v


class AgentConfig(_Base):
    maxSteps: int = Field(default=80, ge=1, le=1000)
    subagentMaxSteps: int = Field(default=40, ge=1, le=1000)
    maxDepth: int = Field(default=4, ge=0, le=12)
    maxSubagents: int = Field(default=24, ge=0, le=500)
    maxParallelToolCalls: int = Field(default=4, ge=1, le=32)
    maxParallelAgents: int = Field(default=4, ge=1, le=32)
    maxObservationChars: int = Field(default=60000, ge=1000)
    maxToolResultChars: int = Field(default=80000, ge=1000)


class ScannerConfig(_Base):
    engine: str = "trivy"
    trivyPath: str = "trivy"
    grypePath: str = "grype"
    osvPath: str = "osv-scanner"
    nucleiPath: str = "nuclei"
    enabled: list[str] = Field(default_factory=lambda: ["trivy", "grype", "osv", "nuclei"])
    # Where each scanner runs: auto (on target over SSH when a target is given, else local),
    # local (always on the PatchPilot host), remote (always on the selected target; error if none).
    execution: dict[str, str] = Field(default_factory=lambda: {"trivy": "auto", "grype": "auto", "osv": "auto", "nuclei": "auto"})
    timeoutSeconds: float = 600.0
    extraArgs: list[str] = Field(default_factory=list)

    @field_validator("execution")
    @classmethod
    def _execution_ok(cls, v: dict[str, str]) -> dict[str, str]:
        allowed_modes = {"auto", "local", "remote"}
        allowed_engines = {"trivy", "grype", "osv", "nuclei", "generic"}
        out: dict[str, str] = {}
        for k, mode in (v or {}).items():
            engine = str(k or "").strip().lower()
            m = str(mode or "").strip().lower()
            if engine not in allowed_engines:
                raise ValueError(f"unsupported scanner in execution map: {k!r}")
            if m not in allowed_modes:
                raise ValueError(f"scanner execution mode for '{engine}' must be auto|local|remote (got {mode!r})")
            out[engine] = m
        return out

    @field_validator("enabled")
    @classmethod
    def _enabled_ok(cls, v: list[str]) -> list[str]:
        allowed = {"trivy", "grype", "osv", "nuclei", "generic"}
        out = []
        for item in v:
            name = str(item or "").strip().lower()
            if name and name not in allowed:
                raise ValueError(f"unsupported scanner '{item}'; supported: {sorted(allowed)}")
            if name and name not in out:
                out.append(name)
        return out


class CIRepoConfig(_Base):
    id: str
    owner: str | None = None          # GitHub owner/org
    name: str | None = None           # GitHub repo name
    projectPath: str | None = None    # GitLab group/project
    projectId: str | int | None = None  # GitLab numeric id or URL-encoded id
    defaultBranch: str = "main"
    enabled: bool = True              # per-repository enable switch
    access: str = "write"             # read | write | admin (read-only repos reject mutating CI tools)
    apiUrl: str | None = None         # optional per-repo API base override
    token: str | None = Field(default=None, repr=False)
    tokenEnv: str | None = None
    tokenFile: str | None = None

    @field_validator("access")
    @classmethod
    def _access_ok(cls, v: str) -> str:
        a = str(v or "").strip().lower()
        if a not in {"read", "write", "admin"}:
            raise ValueError("ci repository access must be read|write|admin")
        return a

    @field_validator("apiUrl")
    @classmethod
    def _api_url_ok(cls, v: str | None) -> str | None:
        if v is None:
            return None
        s = str(v).strip().rstrip("/")
        if not (s.startswith("https://") or s.startswith("http://localhost") or s.startswith("http://127.0.0.1")):
            raise ValueError("ci repository apiUrl must be https:// (or localhost http:// for tests)")
        return s

    @property
    def writable(self) -> bool:
        return self.access in {"write", "admin"}

    @model_validator(mode="after")
    def _repo_shape(self) -> "CIRepoConfig":
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", self.id):
            raise ValueError("ci repository id must match [A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
        if not ((self.owner and self.name) or self.projectPath or self.projectId is not None):
            raise ValueError(f"ci repository '{self.id}' needs GitHub owner+name or GitLab projectPath/projectId")
        return self


class CIProviderConfig(_Base):
    enabled: bool = False
    apiUrl: str | None = None
    token: str | None = Field(default=None, repr=False)
    tokenEnv: str | None = None
    tokenFile: str | None = None
    repositories: list[CIRepoConfig] = Field(default_factory=list)
    sandboxEnabled: bool = True
    sandboxTimeoutSeconds: float = 900.0
    sandboxMaxFileBytes: int = 512 * 1024

    @field_validator("apiUrl")
    @classmethod
    def _api_url(cls, v: str | None) -> str | None:
        if v is not None:
            v = v.strip().rstrip("/")
            if not (v.startswith("https://") or v.startswith("http://localhost") or v.startswith("http://127.0.0.1")):
                raise ValueError("ci apiUrl must be https:// (or localhost http:// for tests)")
        return v


class CIConfig(_Base):
    github: CIProviderConfig = Field(default_factory=lambda: CIProviderConfig(apiUrl="https://api.github.com"))
    gitlab: CIProviderConfig = Field(default_factory=lambda: CIProviderConfig(apiUrl="https://gitlab.com/api/v4"))

    @model_validator(mode="after")
    def _unique_repo_ids(self) -> "CIConfig":
        ids: list[str] = []
        for prov in (self.github, self.gitlab):
            ids.extend(r.id for r in prov.repositories)
        if len(ids) != len(set(ids)):
            raise ValueError("ci repository ids must be unique across github and gitlab")
        return self


def _platform_url_ok(value: str | None) -> str | None:
    if value is None:
        return None
    s = str(value).strip().rstrip("/")
    if not (s.startswith("https://") or s.startswith("http://localhost") or s.startswith("http://127.0.0.1")):
        raise ValueError("platform baseUrl must be https:// (or localhost http:// for tests)")
    return s


class CrowdStrikeConfig(_Base):
    enabled: bool = False
    baseUrl: str = "https://api.crowdstrike.com"
    clientId: str | None = None
    clientSecret: str | None = Field(default=None, repr=False)
    clientSecretFile: str | None = None
    clientSecretEnv: str | None = None
    maxResults: int = Field(default=500, ge=1, le=5000)

    @field_validator("baseUrl")
    @classmethod
    def _url(cls, v: str) -> str:
        return _platform_url_ok(v) or "https://api.crowdstrike.com"


class TenableConfig(_Base):
    enabled: bool = False
    baseUrl: str = "https://cloud.tenable.com"
    accessKey: str | None = Field(default=None, repr=False)
    accessKeyFile: str | None = None
    accessKeyEnv: str | None = None
    secretKey: str | None = Field(default=None, repr=False)
    secretKeyFile: str | None = None
    secretKeyEnv: str | None = None
    maxResults: int = Field(default=500, ge=1, le=5000)

    @field_validator("baseUrl")
    @classmethod
    def _url(cls, v: str) -> str:
        return _platform_url_ok(v) or "https://cloud.tenable.com"


class Rapid7Config(_Base):
    enabled: bool = False
    baseUrl: str = "https://insightvm.example.com:3780"
    username: str | None = None
    password: str | None = Field(default=None, repr=False)
    passwordFile: str | None = None
    passwordEnv: str | None = None
    maxResults: int = Field(default=500, ge=1, le=5000)

    @field_validator("baseUrl")
    @classmethod
    def _url(cls, v: str) -> str:
        return _platform_url_ok(v) or "https://insightvm.example.com:3780"


class QualysConfig(_Base):
    enabled: bool = False
    baseUrl: str = "https://qualysapi.qualys.com"
    username: str | None = None
    password: str | None = Field(default=None, repr=False)
    passwordFile: str | None = None
    passwordEnv: str | None = None
    maxResults: int = Field(default=500, ge=1, le=5000)

    @field_validator("baseUrl")
    @classmethod
    def _url(cls, v: str) -> str:
        return _platform_url_ok(v) or "https://qualysapi.qualys.com"


class PlatformsConfig(_Base):
    crowdstrike: CrowdStrikeConfig = Field(default_factory=CrowdStrikeConfig)
    tenable: TenableConfig = Field(default_factory=TenableConfig)
    rapid7: Rapid7Config = Field(default_factory=Rapid7Config)
    qualys: QualysConfig = Field(default_factory=QualysConfig)


class AutoRunConfig(_Base):
    """Event-driven automation: start autonomous runs automatically when a target is configured or new
    vulnerability details arrive. Agents still decide how to analyse / fix / verify / report."""
    enabled: bool = True
    analyzeOnTargetSave: bool = True
    patchOnFindings: bool = True


class WebhookConfig(_Base):
    """Live push ingestion: external scanners / CI / platforms POST reports to /api/webhooks/ingest.

    A token is mandatory (X-Webhook-Token header or Authorization: Bearer <token>); if no token is
    configured the endpoint rejects requests with 503 until one is generated/set in Settings.
    """
    enabled: bool = True
    token: str | None = Field(default=None, repr=False)
    tokenFile: str | None = None
    tokenEnv: str | None = None
    maxPayloadKb: int = Field(default=20480, ge=1, le=204800)


class AppConfig(_Base):
    version: int = 2
    mode: Literal["live", "demo"] = "live"
    dryRun: bool = False
    dataDir: str = "./data"
    llm: LLMConfig
    agent: AgentConfig = Field(default_factory=AgentConfig)
    scanner: ScannerConfig = Field(default_factory=ScannerConfig)
    targets: list[TargetConfig] = Field(default_factory=list)
    ci: CIConfig = Field(default_factory=CIConfig)
    platforms: PlatformsConfig = Field(default_factory=PlatformsConfig)
    webhooks: WebhookConfig = Field(default_factory=WebhookConfig)
    autoRun: AutoRunConfig = Field(default_factory=AutoRunConfig)
    _base_dir: Path = PrivateAttr(default=Path.cwd())
    _source_path: Path | None = PrivateAttr(default=None)

    @field_validator("version")
    @classmethod
    def _version_ok(cls, v: int) -> int:
        if v != 2:
            raise ValueError("only PatchPilot config version 2 is supported")
        return v

    @field_validator("targets")
    @classmethod
    def _unique_target_ids(cls, v: list[TargetConfig]) -> list[TargetConfig]:
        ids = [t.id for t in v]
        if len(ids) != len(set(ids)):
            raise ValueError("target ids must be unique")
        return v

    def model_post_init(self, __context: Any) -> None:
        # forbid secrets embedded in demo mode? none needed; keep hook explicit.
        pass

    # ---- path / secret helpers -------------------------------------------------
    @property
    def base_dir(self) -> Path:
        return self._base_dir

    @property
    def source_path(self) -> Path | None:
        return self._source_path

    def resolve_path(self, path: str | None) -> Path | None:
        return resolve_path(path, self._base_dir)

    def data_path(self) -> Path:
        p = resolve_path(self.dataDir, self._base_dir) or Path.cwd() / "data"
        return p

    def target(self, target_id: str) -> TargetConfig | None:
        for t in self.targets:
            if t.id == target_id:
                return t
        return None

    def llm_api_key(self) -> str | None:
        return resolve_secret(self.llm.apiKey, file=self.llm.apiKeyFile, env=self.llm.apiKeyEnv,
                              base_dir=self._base_dir)

    def llm_api_key_status(self) -> tuple[bool, str | None]:
        """(configured, error) without raising, for status/validation endpoints."""
        try:
            return bool(self.llm_api_key()), None
        except ConfigError as exc:
            return False, str(exc)

    def ci_token_status(self, provider: str, repo_id: str | None = None) -> tuple[bool, str | None]:
        try:
            return bool(self.ci_token(provider, repo_id)), None
        except ConfigError as exc:
            return False, str(exc)

    def ssh_auth(self, target: TargetConfig) -> dict[str, Any]:
        """Resolve SSH credentials for a target. Raises ConfigError on failure."""
        ssh = target.ssh
        if ssh is None:
            raise ConfigError(f"target '{target.id}' has no ssh block")
        password = resolve_secret(ssh.password, file=ssh.passwordFile, env=ssh.passwordEnv,
                                  base_dir=self._base_dir)
        key_text: str | None = None
        key_path: Path | None = None
        if ssh.privateKeyFile:
            key_path = resolve_path(ssh.privateKeyFile, self._base_dir)
            if key_path is None or not key_path.is_file():
                raise ConfigError(f"SSH private key file not found for target '{target.id}': {key_path}")
        elif ssh.privateKeyEnv:
            raw = os.environ.get(ssh.privateKeyEnv)
            if raw:
                key_text = raw.replace("\\n", "\n")
        passphrase = resolve_secret(None, file=ssh.privateKeyPassphraseFile, base_dir=self._base_dir)
        known_hosts = self.resolve_path(ssh.knownHostsFile)
        sudo_password = resolve_secret(None, file=ssh.sudoPasswordFile, base_dir=self._base_dir)
        if not (key_path or key_text or password):
            raise ConfigError(f"no SSH credentials resolvable for target '{target.id}'")
        return {"host": target.host, "port": ssh.port, "username": ssh.username, "password": password,
                "key_path": key_path, "key_text": key_text, "passphrase": passphrase,
                "known_hosts": known_hosts, "sudo_password": sudo_password, "use_sudo": ssh.useSudo,
                "insecure_ignore_host_key": ssh.insecureIgnoreHostKey, "timeout": ssh.timeoutSeconds,
                "retries": ssh.connectRetries, "max_output_chars": ssh.maxOutputChars}

    def winrm_auth(self, target: TargetConfig) -> dict[str, Any]:
        w = target.winrm
        if w is None:
            raise ConfigError(f"target '{target.id}' has no winrm block")
        password = resolve_secret(w.password, file=w.passwordFile, env=w.passwordEnv,
                                  base_dir=self._base_dir)
        if not password:
            raise ConfigError(f"no WinRM password resolvable for target '{target.id}'")
        scheme = "https" if w.useHttps else "http"
        endpoint = f"{scheme}://{target.host}:{w.port}/wsman"
        return {"endpoint": endpoint, "username": w.username, "password": password,
                "transport": w.transport, "insecure_tls": w.insecureTls,
                "operation_timeout": w.operationTimeoutSeconds, "read_timeout": w.readTimeoutSeconds}

    def ci_token(self, provider: str, repo_id: str | None = None) -> str | None:
        prov = self.ci.github if provider == "github" else self.ci.gitlab
        repo = next((r for r in prov.repositories if r.id == repo_id), None) if repo_id else None
        candidates = []
        if repo is not None:
            candidates.append((repo.token, repo.tokenFile, repo.tokenEnv))
        candidates.append((prov.token, prov.tokenFile, prov.tokenEnv))
        for value, file, env in candidates:
            token = resolve_secret(value, file=file, env=env, base_dir=self._base_dir)
            if token:
                return token
        # conventional environment fallbacks (only if provider is enabled)
        fallback = "GITHUB_TOKEN" if provider == "github" else "GITLAB_TOKEN"
        v = os.environ.get(fallback)
        return v.strip() if v and v.strip() else None

    def ci_repo(self, repo_id: str) -> tuple[str, CIRepoConfig] | None:
        for prov_name, prov in (("github", self.ci.github), ("gitlab", self.ci.gitlab)):
            for r in prov.repositories:
                if r.id == repo_id:
                    return prov_name, r
        return None

    def platform_secret(self, provider: str, value: str | None = None, *, file: str | None = None,
                        env: str | None = None) -> str | None:
        return resolve_secret(value, file=file, env=env, base_dir=self._base_dir)

    def platform_secret_status(self, provider: str, value: str | None = None, *, file: str | None = None,
                               env: str | None = None) -> tuple[bool, str | None]:
        try:
            return bool(self.platform_secret(provider, value, file=file, env=env)), None
        except ConfigError as exc:
            return False, str(exc)

    def webhook_token(self) -> str | None:
        wh = self.webhooks
        return resolve_secret(wh.token, file=wh.tokenFile, env=wh.tokenEnv, base_dir=self._base_dir)

    def webhook_token_status(self) -> tuple[bool, str | None]:
        try:
            return bool(self.webhook_token()), None
        except ConfigError as exc:
            return False, str(exc)

    def redacted(self) -> dict[str, Any]:
        """JSON-safe config for status/API without any secret material."""
        d = self.model_dump(mode="json", exclude={"llm": {"apiKey"}, "ci": True,
                                                  "platforms": {"crowdstrike": {"clientSecret"}, "tenable": {"accessKey", "secretKey"},
                                                              "rapid7": {"password"}, "qualys": {"password"}},
                                                  "webhooks": {"token"},
                                                  "targets": {"__all__": {"ssh": {"password", "privateKeyPassphraseFile"}, "winrm": {"password"}}}})
        # manual clean for ci tokens; never let a missing secret file crash status/validation
        llm_ok, llm_err = self.llm_api_key_status()
        d["llm"]["apiKeyConfigured"] = llm_ok
        if llm_err:
            d["llm"]["apiKeyError"] = llm_err
        ci_out: dict[str, Any] = {}
        for prov_name, prov in (("github", self.ci.github), ("gitlab", self.ci.gitlab)):
            if not prov.enabled:
                ci_out[prov_name] = {"enabled": False, "apiUrl": prov.apiUrl, "tokenConfigured": False,
                                     "repositories": []}
                continue
            tok_ok, tok_err = self.ci_token_status(prov_name)
            repos = []
            if prov.enabled:
                for r in prov.repositories:
                    r_ok, r_err = self.ci_token_status(prov_name, r.id)
                    item = {"id": r.id, "owner": r.owner, "name": r.name, "projectPath": r.projectPath,
                            "projectId": r.projectId, "defaultBranch": r.defaultBranch, "enabled": r.enabled,
                            "access": r.access, "apiUrl": r.apiUrl, "tokenConfigured": r_ok}
                    if r_err and r_err != tok_err:
                        item["tokenError"] = r_err
                    repos.append(item)
            entry: dict[str, Any] = {"enabled": prov.enabled, "apiUrl": prov.apiUrl,
                                     "tokenConfigured": tok_ok, "repositories": repos}
            if tok_err:
                entry["tokenError"] = tok_err
            ci_out[prov_name] = entry
        d["ci"] = ci_out
        # platforms: secret-free view (configured flags only, never values)
        cs = self.platforms.crowdstrike
        cs_ok, cs_err = self.platform_secret_status("crowdstrike", cs.clientSecret, file=cs.clientSecretFile, env=cs.clientSecretEnv)
        tn = self.platforms.tenable
        tn_a_ok, tn_a_err = self.platform_secret_status("tenable", tn.accessKey, file=tn.accessKeyFile, env=tn.accessKeyEnv)
        tn_s_ok, tn_s_err = self.platform_secret_status("tenable", tn.secretKey, file=tn.secretKeyFile, env=tn.secretKeyEnv)
        r7 = self.platforms.rapid7
        r7_ok, r7_err = self.platform_secret_status("rapid7", r7.password, file=r7.passwordFile, env=r7.passwordEnv)
        ql = self.platforms.qualys
        ql_ok, ql_err = self.platform_secret_status("qualys", ql.password, file=ql.passwordFile, env=ql.passwordEnv)
        d["platforms"] = {
            "crowdstrike": {"enabled": cs.enabled, "baseUrl": cs.baseUrl, "clientId": cs.clientId,
                            "clientSecretConfigured": cs_ok, **({"error": cs_err} if cs_err else {}), "maxResults": cs.maxResults},
            "tenable": {"enabled": tn.enabled, "baseUrl": tn.baseUrl,
                        "accessKeyConfigured": tn_a_ok, "secretKeyConfigured": tn_s_ok,
                        **({"error": tn_a_err or tn_s_err} if (tn_a_err or tn_s_err) else {}), "maxResults": tn.maxResults},
            "rapid7": {"enabled": r7.enabled, "baseUrl": r7.baseUrl, "username": r7.username,
                       "passwordConfigured": r7_ok, **({"error": r7_err} if r7_err else {}), "maxResults": r7.maxResults},
            "qualys": {"enabled": ql.enabled, "baseUrl": ql.baseUrl, "username": ql.username,
                       "passwordConfigured": ql_ok, **({"error": ql_err} if ql_err else {}), "maxResults": ql.maxResults},
        }
        wh = self.webhooks
        wh_ok, wh_err = self.webhook_token_status()
        d["webhooks"] = {"enabled": wh.enabled, "tokenConfigured": wh_ok, "maxPayloadKb": wh.maxPayloadKb,
                         **({"error": wh_err} if wh_err and (wh.tokenFile or wh.tokenEnv) else {})}
        return d


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def load_config(path: str | os.PathLike[str] | None = None, *, data: dict[str, Any] | None = None,
                base_dir: str | os.PathLike[str] | None = None) -> AppConfig:
    """Load YAML/JSON config. Defaults mode=live. Expands ${ENV} references."""
    raw: dict[str, Any]
    if data is not None:
        raw = json.loads(json.dumps(data))  # deep copy
        bdir = Path(base_dir).resolve() if base_dir is not None else Path.cwd()
    else:
        if path is None:
            path = os.environ.get("PATCHPILOT_V2_CONFIG", "config.yaml")
        p = Path(path).expanduser()
        if not p.is_file():
            raise ConfigError(f"config file not found: {p}")
        bdir = p.resolve().parent
        try:
            text = p.read_text(encoding="utf-8-sig")
            raw = yaml.safe_load(text) if p.suffix.lower() not in {".json"} else json.loads(text)
        except Exception as exc:
            raise ConfigError(f"cannot parse config '{p}': {exc}") from None
        if not isinstance(raw, dict):
            raise ConfigError("config root must be a mapping")
    raw = _expand_env(raw)
    try:
        cfg = AppConfig.model_validate(raw)
    except Exception as exc:
        raise ConfigError(f"invalid configuration: {exc}") from None
    cfg._base_dir = bdir
    if data is None and path is not None:
        cfg._source_path = Path(path).expanduser().resolve()
    return cfg
