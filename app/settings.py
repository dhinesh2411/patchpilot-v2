"""Settings management: safe target/scanner/CI/LLM configuration with write-only secrets and live reload."""
from __future__ import annotations

import os
import re
import secrets as _secrets
import threading
from pathlib import Path
from typing import Any, Callable

import yaml

from .config import (AppConfig, ConfigError, load_config, resolve_path, resolve_secret)
from .tools.ssh import _load_private_key, generate_ssh_keypair

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
KINDS = ("linux", "windows", "docker-host", "kubernetes")
SCANNERS = ("trivy", "grype", "osv", "nuclei", "generic")


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def _write_secret(base_dir: Path, name: str, value: str) -> str:
    """Write a secret to secrets/<name> and return its config-relative POSIX path."""
    sec_dir = (base_dir / "secrets")
    sec_dir.mkdir(parents=True, exist_ok=True)
    p = sec_dir / name
    _atomic_write(p, value if value.endswith("\n") else value + "\n")
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass
    return p.relative_to(base_dir).as_posix()


def _rel(base_dir: Path, path: Path) -> str:
    try:
        return path.resolve().relative_to(base_dir.resolve()).as_posix()
    except Exception:
        return str(path)


def apply_config_in_place(target: AppConfig, new_cfg: AppConfig) -> None:
    """Replace fields of the shared config object so every closure/tool sees updated settings."""
    for name in type(new_cfg).model_fields:
        object.__setattr__(target, name, getattr(new_cfg, name))
    target._base_dir = new_cfg._base_dir
    target._source_path = new_cfg._source_path


class SettingsManager:
    def __init__(self, config: AppConfig, on_change: Callable[[], None] | None = None):
        self.config = config
        self.base_dir = config.base_dir
        self.path: Path = config.source_path or (self.base_dir / "config.yaml")
        self.on_change = on_change
        self._lock = threading.RLock()
        self._mtime_ns: int | None = self._stat_mtime()

    def _stat_mtime(self) -> int | None:
        try:
            return self.path.stat().st_mtime_ns
        except OSError:
            return None

    # ------------------------------------------------------------------ raw file
    def _read_raw(self) -> dict[str, Any]:
        if self.path.is_file():
            try:
                raw = yaml.safe_load(self.path.read_text(encoding="utf-8")) or {}
                if isinstance(raw, dict):
                    return raw
            except Exception:
                pass
        return self.config.model_dump(mode="json", exclude={"llm": {"apiKey"}, "ci": {"github": {"token"}, "gitlab": {"token"}}})

    def _sanitize_raw(self, raw: dict[str, Any]) -> dict[str, Any]:
        """Move inline secrets out of config.yaml into secrets/ files."""
        # targets SSH / WinRM passwords
        for t in raw.get("targets") or []:
            if not isinstance(t, dict):
                continue
            tid = str(t.get("id") or "target")
            ssh = t.get("ssh") if isinstance(t.get("ssh"), dict) else None
            if ssh and ssh.get("password"):
                ssh["passwordFile"] = _write_secret(self.base_dir, f"{tid}_ssh.pw", str(ssh.pop("password")))
            win = t.get("winrm") if isinstance(t.get("winrm"), dict) else None
            if win and win.get("password"):
                win["passwordFile"] = _write_secret(self.base_dir, f"{tid}_winrm.pw", str(win.pop("password")))
            if ssh:
                for k in ("passwordEnv",):
                    if ssh.get(k) and not ssh.get("passwordFile"):
                        ssh["passwordFile"] = _write_secret(self.base_dir, f"{tid}_ssh.pw", str(resolve_secret(None, env=ssh.get(k), base_dir=self.base_dir) or ""))
                        ssh.pop(k, None)
            if win:
                for k in ("passwordEnv",):
                    if win.get(k) and not win.get("passwordFile"):
                        win["passwordFile"] = _write_secret(self.base_dir, f"{tid}_winrm.pw", str(resolve_secret(None, env=win.get(k), base_dir=self.base_dir) or ""))
                        win.pop(k, None)
        # LLM inline key
        llm = raw.get("llm") if isinstance(raw.get("llm"), dict) else None
        if llm and llm.get("apiKey"):
            key_file = str(llm.get("apiKeyFile") or "secrets/llm.key")
            _write_secret(self.base_dir, Path(key_file).name, str(llm.pop("apiKey")))
            llm["apiKeyFile"] = key_file
        # CI inline tokens (provider-level and per-repository)
        ci = raw.get("ci") if isinstance(raw.get("ci"), dict) else None
        if isinstance(ci, dict):
            for prov_name in ("github", "gitlab"):
                prov = ci.get(prov_name)
                if isinstance(prov, dict) and prov.get("token"):
                    tok_file = str(prov.get("tokenFile") or f"secrets/{prov_name}.token")
                    _write_secret(self.base_dir, Path(tok_file).name, str(prov.pop("token")))
                    prov["tokenFile"] = tok_file
                for repo in (prov.get("repositories") or []) if isinstance(prov, dict) else []:
                    if isinstance(repo, dict) and repo.get("token"):
                        rid = str(repo.get("id") or "repo")
                        tok_file = str(repo.get("tokenFile") or f"secrets/{prov_name}-{rid}.token")
                        _write_secret(self.base_dir, Path(tok_file).name, str(repo.pop("token")))
                        repo["tokenFile"] = tok_file
        # vulnerability platform inline secrets
        plats = raw.get("platforms") if isinstance(raw.get("platforms"), dict) else None
        if isinstance(plats, dict):
            field_map = {"crowdstrike": [("clientSecret", "crowdstrike.secret", "clientSecretFile")],
                         "tenable": [("accessKey", "tenable.access", "accessKeyFile"), ("secretKey", "tenable.secret", "secretKeyFile")],
                         "rapid7": [("password", "rapid7.password", "passwordFile")],
                         "qualys": [("password", "qualys.password", "passwordFile")]}
            for pname, fields in field_map.items():
                sec = plats.get(pname)
                if not isinstance(sec, dict):
                    continue
                for inline_key, fname, file_key in fields:
                    if sec.get(inline_key):
                        sec[file_key] = _write_secret(self.base_dir, fname, str(sec.pop(inline_key)))
        # webhook ingestion inline token
        wh = raw.get("webhooks") if isinstance(raw.get("webhooks"), dict) else None
        if wh and wh.get("token"):
            tok_file = str(wh.get("tokenFile") or "secrets/webhook.token")
            _write_secret(self.base_dir, Path(tok_file).name, str(wh.pop("token")))
            wh["tokenFile"] = tok_file
        return raw

    def _validate_and_save(self, raw: dict[str, Any]) -> AppConfig:
        raw = self._sanitize_raw(raw)
        new_cfg = load_config(data=raw, base_dir=self.base_dir)
        new_cfg._source_path = self.path
        text = yaml.safe_dump(raw, sort_keys=False, allow_unicode=True)
        _atomic_write(self.path, text)
        apply_config_in_place(self.config, new_cfg)
        self._mtime_ns = self._stat_mtime()
        if self.on_change:
            try:
                self.on_change()
            except Exception:
                pass
        return new_cfg

    def maybe_reload(self) -> bool:
        """Reload config.yaml if another process/user changed it on disk."""
        with self._lock:
            m = self._stat_mtime()
            if m is None or m == self._mtime_ns:
                return False
            try:
                new_cfg = load_config(self.path)
            except Exception:
                return False
            apply_config_in_place(self.config, new_cfg)
            self.base_dir = self.config.base_dir
            self._mtime_ns = m
            if self.on_change:
                try:
                    self.on_change()
                except Exception:
                    pass
            return True

    # ------------------------------------------------------------------ safe views
    def safe_target(self, t: dict[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {"id": t.get("id"), "kind": t.get("kind"), "host": t.get("host"),
                               "description": t.get("description") or "", "tags": list(t.get("tags") or []),
                               "services": list(t.get("services") or [])}
        if t.get("port") is not None:
            out["port"] = t.get("port")
        if isinstance(t.get("ssh"), dict):
            s = t["ssh"]
            out["ssh"] = {"port": s.get("port", 22), "username": s.get("username"),
                          "useSudo": bool(s.get("useSudo")), "insecureIgnoreHostKey": bool(s.get("insecureIgnoreHostKey")),
                          "knownHostsFile": s.get("knownHostsFile") or "secrets/known_hosts",
                          "privateKeyFile": s.get("privateKeyFile"), "passwordFile": s.get("passwordFile"),
                          "authType": ("privateKeyFile" if s.get("privateKeyFile") else "password" if (s.get("passwordFile") or s.get("password")) else
                                       "privateKeyEnv" if s.get("privateKeyEnv") else "passwordEnv" if s.get("passwordEnv") else "none"),
                          "hasPrivateKey": bool(s.get("privateKeyFile") and (resolve_path(str(s.get("privateKeyFile")), self.base_dir) or Path()).is_file()),
                          "hasPassword": bool((s.get("passwordFile") and (resolve_path(str(s.get("passwordFile")), self.base_dir) or Path()).is_file()) or s.get("password"))}
        if isinstance(t.get("winrm"), dict):
            w = t["winrm"]
            out["winrm"] = {"port": w.get("port", 5986), "useHttps": bool(w.get("useHttps", True)),
                            "username": w.get("username"), "transport": w.get("transport", "ntlm"),
                            "insecureTls": bool(w.get("insecureTls")), "passwordFile": w.get("passwordFile"),
                            "hasPassword": bool((w.get("passwordFile") and (resolve_path(str(w.get("passwordFile")), self.base_dir) or Path()).is_file()) or w.get("password"))}
        if isinstance(t.get("docker"), dict):
            out["docker"] = {"via": t["docker"].get("via", "ssh")}
        if isinstance(t.get("kubernetes"), dict):
            out["kubernetes"] = {k: v for k, v in t["kubernetes"].items() if k in {"kubeconfigFile", "context", "namespace"} and v is not None}
        if isinstance(t.get("scannerPaths"), dict) and t["scannerPaths"]:
            out["scannerPaths"] = {str(k): str(v) for k, v in t["scannerPaths"].items() if v}
        if t.get("trivyPath"):
            out["trivyPath"] = t["trivyPath"]
        return out

    def safe_config(self) -> dict[str, Any]:
        with self._lock:
            raw = self._read_raw()
            targets_raw = [t for t in (raw.get("targets") or []) if isinstance(t, dict)]
            safe_targets = [self.safe_target(t) for t in targets_raw]
            red = self.config.redacted()
            return {
                "targets": safe_targets,
                "scanner": self.config.scanner.model_dump(mode="json"),
                "agent": self.config.agent.model_dump(mode="json"),
                "llm": {"provider": self.config.llm.provider, "baseUrl": self.config.llm.baseUrl,
                        "model": self.config.llm.model, "timeoutSeconds": self.config.llm.timeoutSeconds,
                        "maxRetries": self.config.llm.maxRetries,
                        "pricingPromptPerM": self.config.llm.pricingPromptPerM,
                        "pricingCompletionPerM": self.config.llm.pricingCompletionPerM,
                        "apiKeyConfigured": red["llm"]["apiKeyConfigured"]},
                "ci": {
                    pname: {"enabled": prov.enabled, "apiUrl": prov.apiUrl,
                            "tokenConfigured": red["ci"][pname]["tokenConfigured"],
                            "repositories": [
                                {"id": r.id, "owner": r.owner, "name": r.name, "projectPath": r.projectPath,
                                 "projectId": r.projectId, "defaultBranch": r.defaultBranch, "enabled": r.enabled,
                                 "access": r.access, "apiUrl": r.apiUrl,
                                 "tokenConfigured": next((x.get("tokenConfigured", False) for x in (red["ci"].get(pname) or {}).get("repositories", []) if x.get("id") == r.id), False)}
                                for r in prov.repositories]}
                    for pname, prov in (("github", self.config.ci.github), ("gitlab", self.config.ci.gitlab))
                },
                "platforms": red.get("platforms", {}),
                "webhooks": red.get("webhooks", {}),
                "mode": self.config.mode, "dryRun": self.config.dryRun,
            }

    # ------------------------------------------------------------------ targets
    def _clean_services(self, services: Any) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for s in services or []:
            if not isinstance(s, dict):
                continue
            name = str(s.get("name") or "").strip()
            if not name:
                continue
            item: dict[str, Any] = {"name": name}
            for k in ("container", "url", "method", "namespace", "kind", "workload"):
                v = str(s.get(k) or "").strip()
                if v:
                    item[k] = v
            hp = str(s.get("healthPath") or "").strip()
            item["healthPath"] = hp or "/"
            es = s.get("expectStatus")
            if isinstance(es, str):
                es = [int(x) for x in re.findall(r"\d+", es)] or None
            if isinstance(es, list) and es:
                item["expectStatus"] = [int(x) for x in es]
            out.append(item)
        return out

    def upsert_target(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            raw = self._read_raw()
            targets_raw: list[dict[str, Any]] = [t for t in (raw.get("targets") or []) if isinstance(t, dict)]
            tid = str(payload.get("id") or "").strip()
            if not _ID_RE.match(tid):
                raise ValueError("Target ID is required and must match [A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
            idx = next((i for i, t in enumerate(targets_raw) if str(t.get("id")) == tid), None)
            existing = dict(targets_raw[idx]) if idx is not None else {}
            kind = str(payload.get("kind") or existing.get("kind") or "").strip()
            if kind not in KINDS:
                raise ValueError(f"Kind must be one of: {', '.join(KINDS)}")
            host = str(payload.get("host") if payload.get("host") is not None else existing.get("host") or "").strip()
            if not host:
                raise ValueError("Host (IP or hostname) is required")
            tgt: dict[str, Any] = {
                "id": tid, "kind": kind, "host": host,
                "description": str(payload.get("description", existing.get("description") or "")),
                "tags": [str(x).strip() for x in (payload.get("tags") or existing.get("tags") or []) if str(x).strip()],
            }
            extra_public: dict[str, Any] = {}
            # ---- SSH based kinds
            if kind in {"linux", "docker-host", "kubernetes"}:
                ex_ssh = dict(existing.get("ssh") or {}) if isinstance(existing.get("ssh"), dict) else {}
                pssh = payload.get("ssh") if isinstance(payload.get("ssh"), dict) else {}
                username = str(pssh.get("username") or ex_ssh.get("username") or "").strip()
                if not username:
                    raise ValueError("SSH username is required")
                try:
                    port = int(pssh.get("port") or ex_ssh.get("port") or 22)
                except (TypeError, ValueError):
                    raise ValueError("SSH port must be a number") from None
                ssh: dict[str, Any] = {"port": port, "username": username}
                kh = pssh.get("knownHostsFile") if "knownHostsFile" in pssh else ex_ssh.get("knownHostsFile")
                ssh["knownHostsFile"] = str(kh).strip() if kh else "secrets/known_hosts"
                ssh["useSudo"] = bool(pssh.get("useSudo", ex_ssh.get("useSudo", False)))
                ssh["insecureIgnoreHostKey"] = bool(pssh.get("insecureIgnoreHostKey", ex_ssh.get("insecureIgnoreHostKey", False)))
                if pssh.get("timeoutSeconds") not in (None, ""):
                    ssh["timeoutSeconds"] = float(pssh["timeoutSeconds"])
                elif ex_ssh.get("timeoutSeconds") is not None:
                    ssh["timeoutSeconds"] = ex_ssh["timeoutSeconds"]
                if pssh.get("connectRetries") not in (None, ""):
                    ssh["connectRetries"] = int(pssh["connectRetries"])
                elif ex_ssh.get("connectRetries") is not None:
                    ssh["connectRetries"] = ex_ssh["connectRetries"]
                if pssh.get("sudoPassword"):
                    ssh["sudoPasswordFile"] = _write_secret(self.base_dir, f"{tid}_sudo.pw", str(pssh["sudoPassword"]))
                elif ex_ssh.get("sudoPasswordFile"):
                    ssh["sudoPasswordFile"] = ex_ssh["sudoPasswordFile"]
                auth_mode = str(pssh.get("authMode") or ("keep" if idx is not None else "generate")).lower()
                if auth_mode in {"generate", "generatekey", "newkey"}:
                    key_path = self.base_dir / "secrets" / f"{tid}_ed25519"
                    regenerate = bool(pssh.get("regenerate"))
                    if regenerate or not key_path.is_file():
                        info = generate_ssh_keypair(key_path, comment=f"patchpilot {tid}")
                    else:
                        pub = key_path.with_name(key_path.name + ".pub")
                        info = {"privateKeyFile": str(key_path), "publicKeyFile": str(pub),
                                "publicKey": pub.read_text(encoding="ascii").strip() if pub.is_file() else ""}
                    ssh["privateKeyFile"] = _rel(self.base_dir, key_path)
                    extra_public["publicKey"] = info["publicKey"]
                    extra_public["privateKeyFile"] = ssh["privateKeyFile"]
                elif auth_mode in {"keytext", "pastekey", "paste"}:
                    text = str(pssh.get("privateKey") or "").strip()
                    if not text:
                        raise ValueError("Paste the private key text (or choose another authentication method)")
                    try:
                        _load_private_key(None, text + "\n", pssh.get("passphrase") or None)
                    except Exception as exc:
                        raise ValueError(f"Invalid private key: {exc}") from None
                    key_path = self.base_dir / "secrets" / f"{tid}_ed25519"
                    _atomic_write(key_path, text + "\n")
                    try:
                        os.chmod(key_path, 0o600)
                    except OSError:
                        pass
                    ssh["privateKeyFile"] = _rel(self.base_dir, key_path)
                elif auth_mode in {"keyfile", "keypath"}:
                    kf = str(pssh.get("privateKeyFile") or "").strip()
                    if not kf:
                        raise ValueError("Private key file path is required")
                    kp = resolve_path(kf, self.base_dir)
                    if kp is None or not kp.is_file():
                        raise ValueError(f"Private key file not found: {kf}")
                    ssh["privateKeyFile"] = kf
                elif auth_mode in {"password", "pass"}:
                    pw = str(pssh.get("password") or "")
                    if not pw.strip():
                        raise ValueError("SSH password is required for password authentication")
                    ssh["passwordFile"] = _write_secret(self.base_dir, f"{tid}_ssh.pw", pw)
                elif auth_mode == "keep":
                    if not any(ex_ssh.get(k) for k in ("privateKeyFile", "privateKeyEnv", "password", "passwordFile", "passwordEnv")):
                        raise ValueError("SSH authentication is required: paste a key, provide a key file, set a password, or generate a key")
                    kept = False
                    for k in ("privateKeyFile", "privateKeyEnv", "password", "passwordFile", "passwordEnv", "privateKeyPassphraseFile"):
                        if ex_ssh.get(k):
                            ssh[k] = ex_ssh[k]
                            if k in ("privateKeyFile", "passwordFile"):
                                p = resolve_path(str(ex_ssh[k]), self.base_dir)
                                if p is None or not p.is_file():
                                    raise ValueError(f"Existing secret file not found: {ex_ssh[k]}")
                            kept = True
                    if not kept:
                        raise ValueError("SSH authentication is required")
                else:
                    raise ValueError(f"Unsupported SSH authentication method: {auth_mode}")
                tgt["ssh"] = ssh
                if kind == "docker-host":
                    tgt["docker"] = {"via": "ssh"}
                if kind == "kubernetes":
                    pk = payload.get("kubernetes") if isinstance(payload.get("kubernetes"), dict) else {}
                    exk = existing.get("kubernetes") if isinstance(existing.get("kubernetes"), dict) else {}
                    kub: dict[str, Any] = {}
                    for k in ("kubeconfigFile", "context", "namespace"):
                        val = pk.get(k) if k in pk else exk.get(k)
                        if val not in (None, ""):
                            kub[k] = str(val).strip()
                    if kub:
                        tgt["kubernetes"] = kub
            # ---- Windows / WinRM
            elif kind == "windows":
                ex_w = dict(existing.get("winrm") or {}) if isinstance(existing.get("winrm"), dict) else {}
                pw_in = payload.get("winrm") if isinstance(payload.get("winrm"), dict) else {}
                username = str(pw_in.get("username") or ex_w.get("username") or "").strip()
                if not username:
                    raise ValueError("WinRM username is required")
                try:
                    port = int(pw_in.get("port") or ex_w.get("port") or 5986)
                except (TypeError, ValueError):
                    raise ValueError("WinRM port must be a number") from None
                w: dict[str, Any] = {"port": port, "useHttps": bool(pw_in.get("useHttps", ex_w.get("useHttps", True))),
                                     "username": username,
                                     "transport": str(pw_in.get("transport") or ex_w.get("transport") or "ntlm"),
                                     "insecureTls": bool(pw_in.get("insecureTls", ex_w.get("insecureTls", False)))}
                if pw_in.get("password"):
                    w["passwordFile"] = _write_secret(self.base_dir, f"{tid}_winrm.pw", str(pw_in["password"]))
                elif pw_in.get("passwordFile"):
                    pf = str(pw_in["passwordFile"]).strip()
                    p = resolve_path(pf, self.base_dir)
                    if p is None or not p.is_file():
                        raise ValueError(f"WinRM password file not found: {pf}")
                    w["passwordFile"] = pf
                else:
                    have = {k: ex_w[k] for k in ("password", "passwordFile", "passwordEnv") if ex_w.get(k)}
                    if not have:
                        raise ValueError("WinRM password is required")
                    if have.get("passwordFile"):
                        p = resolve_path(str(have["passwordFile"]), self.base_dir)
                        if p is None or not p.is_file():
                            raise ValueError(f"Existing WinRM password file not found: {have['passwordFile']}")
                    w.update(have)
                tgt["winrm"] = w
            # ---- optional scanners/services metadata
            sp_in = payload.get("scannerPaths")
            if sp_in is None and idx is not None:
                sp_prev = existing.get("scannerPaths")
                sp_in = sp_prev if isinstance(sp_prev, dict) else {}
            if isinstance(sp_in, dict):
                sp = {str(k).strip(): str(v).strip() for k, v in sp_in.items() if str(v or "").strip()}
                if sp:
                    tgt["scannerPaths"] = sp
            if payload.get("trivyPath"):
                tgt["trivyPath"] = str(payload["trivyPath"]).strip()
            elif existing.get("trivyPath"):
                tgt["trivyPath"] = existing["trivyPath"]
            svcs_in = payload.get("services") if "services" in payload else existing.get("services")
            tgt["services"] = self._clean_services(svcs_in)
            if idx is None:
                targets_raw.append(tgt)
            else:
                targets_raw[idx] = tgt
            raw["targets"] = targets_raw
            self._validate_and_save(raw)
            return {"ok": True, "target": self.safe_target(tgt), **extra_public}

    def delete_target(self, target_id: str) -> bool:
        with self._lock:
            raw = self._read_raw()
            before = [t for t in (raw.get("targets") or []) if isinstance(t, dict)]
            after = [t for t in before if str(t.get("id")) != target_id]
            if len(after) == len(before):
                return False
            raw["targets"] = after
            self._validate_and_save(raw)
            return True

    # ------------------------------------------------------------------ scanner / CI / LLM
    def update_scanner(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            raw = self._read_raw()
            sc = dict(raw.get("scanner") or {})
            allowed = {"engine", "enabled", "trivyPath", "grypePath", "osvPath", "nucleiPath", "timeoutSeconds", "extraArgs", "execution"}
            for k, v in payload.items():
                if k not in allowed:
                    continue
                if k == "execution":
                    if not isinstance(v, dict):
                        raise ValueError("scanner execution must be an object like {\"trivy\": \"auto\"}")
                    sc[k] = {str(ek).strip().lower(): str(ev).strip().lower() for ek, ev in v.items()}
                elif k == "enabled":
                    if not isinstance(v, list):
                        raise ValueError("enabled scanners must be a list")
                    for s in v:
                        if str(s).strip().lower() not in SCANNERS:
                            raise ValueError(f"unsupported scanner '{s}'")
                    sc[k] = [str(s).strip().lower() for s in v]
                elif k == "extraArgs":
                    sc[k] = [str(x) for x in (v or []) if str(x).strip()]
                elif k == "timeoutSeconds":
                    sc[k] = float(v)
                else:
                    sc[k] = str(v).strip()
            raw["scanner"] = sc
            try:
                self._validate_and_save(raw)
            except ConfigError as exc:
                raise ValueError(str(exc)) from None
            return {"ok": True, "scanner": self.config.scanner.model_dump(mode="json")}

    def update_ci(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            raw = self._read_raw()
            ci = dict(raw.get("ci") or {})
            for prov_name in ("github", "gitlab"):
                if prov_name not in payload:
                    continue
                pin = payload.get(prov_name)
                if not isinstance(pin, dict):
                    raise ValueError(f"{prov_name} settings must be an object")
                ex = dict(ci.get(prov_name) or {}) if isinstance(ci.get(prov_name), dict) else {}
                entry: dict[str, Any] = {"enabled": bool(pin.get("enabled", ex.get("enabled", False)))}
                api_url = str(pin.get("apiUrl") if "apiUrl" in pin else ex.get("apiUrl") or
                              ("https://api.github.com" if prov_name == "github" else "https://gitlab.com/api/v4")).strip()
                if api_url:
                    entry["apiUrl"] = api_url
                token = str(pin.get("token") or "").strip()
                if token:
                    entry["tokenFile"] = _write_secret(self.base_dir, f"{prov_name}.token", token)
                else:
                    for k in ("tokenFile", "tokenEnv", "token"):
                        if ex.get(k):
                            entry[k] = ex[k]
                repos = pin.get("repositories") if "repositories" in pin else ex.get("repositories")
                existing_repos = {str(r.get("id")): r for r in (ex.get("repositories") or []) if isinstance(r, dict)}
                clean_repos = []
                for r in repos or []:
                    if not isinstance(r, dict):
                        continue
                    rid = str(r.get("id") or "").strip()
                    if not rid:
                        continue
                    ex_r = existing_repos.get(rid) or {}
                    item: dict[str, Any] = {"id": rid}
                    for k in ("owner", "name", "projectPath", "defaultBranch"):
                        v = str(r.get(k) if k in r else ex_r.get(k) or "").strip()
                        if v:
                            item[k] = v
                    pid = r.get("projectId") if "projectId" in r else ex_r.get("projectId")
                    if pid not in (None, ""):
                        item["projectId"] = pid
                    item["enabled"] = bool(r.get("enabled", ex_r.get("enabled", True)))
                    access = str(r.get("access") if "access" in r else ex_r.get("access") or "write").strip().lower()
                    if access not in {"read", "write", "admin"}:
                        raise ValueError(f"ci repository '{rid}' access must be read|write|admin")
                    item["access"] = access
                    api_url_r = str(r.get("apiUrl") if "apiUrl" in r else ex_r.get("apiUrl") or "").strip()
                    if api_url_r:
                        item["apiUrl"] = api_url_r
                    tok = str(r.get("token") or "").strip()
                    if tok:
                        item["tokenFile"] = _write_secret(self.base_dir, f"{prov_name}-{rid}.token", tok)
                    else:
                        for k in ("tokenFile", "tokenEnv", "token"):
                            if ex_r.get(k):
                                item[k] = ex_r[k]
                    item.setdefault("defaultBranch", "main")
                    clean_repos.append(item)
                entry["repositories"] = clean_repos
                ci[prov_name] = entry
            raw["ci"] = ci
            try:
                self._validate_and_save(raw)
            except ConfigError as exc:
                raise ValueError(str(exc)) from None
            return {"ok": True, "ci": self.safe_config()["ci"]}

    def update_llm(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            raw = self._read_raw()
            llm = dict(raw.get("llm") or {})
            for k in ("provider", "baseUrl", "model"):
                if k in payload and str(payload.get(k)).strip():
                    llm[k] = str(payload[k]).strip().rstrip("/") if k == "baseUrl" else str(payload[k]).strip()
            if payload.get("timeoutSeconds") not in (None, ""):
                llm["timeoutSeconds"] = float(payload["timeoutSeconds"])
            if payload.get("maxRetries") not in (None, ""):
                llm["maxRetries"] = int(payload["maxRetries"])
            for pk in ("pricingPromptPerM", "pricingCompletionPerM"):
                if pk in payload:
                    v = payload.get(pk)
                    if v in (None, ""):
                        llm.pop(pk, None)
                    else:
                        llm[pk] = float(v)
            api_key = str(payload.get("apiKey") or "").strip()
            if api_key:
                llm["apiKeyFile"] = _write_secret(self.base_dir, "llm.key", api_key)
                for k in ("apiKey", "apiKeyEnv"):
                    llm.pop(k, None)
            raw["llm"] = llm
            try:
                self._validate_and_save(raw)
            except ConfigError as exc:
                raise ValueError(str(exc)) from None
            return {"ok": True, "llm": self.safe_config()["llm"]}

    def update_webhook(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Update live webhook ingestion settings. The token is write-only (stored in secrets/webhook.token).

        generateToken=true creates a random token and returns it ONCE in the response (never in GET /api/config).
        """
        with self._lock:
            raw = self._read_raw()
            wh = dict(raw.get("webhooks") or {}) if isinstance(raw.get("webhooks"), dict) else {}
            if "enabled" in payload:
                wh["enabled"] = bool(payload["enabled"])
            if payload.get("maxPayloadKb") not in (None, ""):
                try:
                    wh["maxPayloadKb"] = max(1, min(204800, int(payload["maxPayloadKb"])))
                except (TypeError, ValueError):
                    raise ValueError("maxPayloadKb must be a number") from None
            issued: str | None = None
            token = str(payload.get("token") or "").strip()
            if payload.get("generateToken"):
                token = _secrets.token_urlsafe(32)
                issued = token
            if token:
                wh["tokenFile"] = _write_secret(self.base_dir, "webhook.token", token)
                wh.pop("token", None)
                wh.pop("tokenEnv", None)
            elif "removeToken" in payload and payload.get("removeToken"):
                for k in ("token", "tokenFile", "tokenEnv"):
                    wh.pop(k, None)
            raw["webhooks"] = wh
            try:
                self._validate_and_save(raw)
            except ConfigError as exc:
                raise ValueError(str(exc)) from None
            out: dict[str, Any] = {"ok": True, "webhooks": self.safe_config().get("webhooks", {})}
            if issued:
                out["token"] = issued
            return out

    def update_platforms(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Update CrowdStrike / Tenable / Rapid7 / Qualys settings. Secrets are write-only (files)."""
        with self._lock:
            raw = self._read_raw()
            plats_in = payload.get("platforms") if isinstance(payload.get("platforms"), dict) else payload
            if not isinstance(plats_in, dict):
                raise ValueError("platforms payload must be an object")
            plats = dict(raw.get("platforms") or {})
            text_fields = {"crowdstrike": ["baseUrl", "clientId"], "tenable": ["baseUrl"],
                           "rapid7": ["baseUrl", "username"], "qualys": ["baseUrl", "username"]}
            secret_fields = {"crowdstrike": [("clientSecret", "crowdstrike.secret", "clientSecretFile")],
                             "tenable": [("accessKey", "tenable.access", "accessKeyFile"),
                                         ("secretKey", "tenable.secret", "secretKeyFile")],
                             "rapid7": [("password", "rapid7.password", "passwordFile")],
                             "qualys": [("password", "qualys.password", "passwordFile")]}
            for pname in ("crowdstrike", "tenable", "rapid7", "qualys"):
                if pname not in plats_in:
                    continue
                pin = plats_in.get(pname)
                if not isinstance(pin, dict):
                    raise ValueError(f"{pname} settings must be an object")
                ex = dict(plats.get(pname) or {}) if isinstance(plats.get(pname), dict) else {}
                entry: dict[str, Any] = {}
                entry["enabled"] = bool(pin.get("enabled", ex.get("enabled", False)))
                for k in text_fields[pname]:
                    v = pin.get(k) if k in pin else ex.get(k)
                    if v not in (None, ""):
                        entry[k] = str(v).strip().rstrip("/") if k == "baseUrl" else str(v).strip()
                if pin.get("maxResults") not in (None, ""):
                    entry["maxResults"] = int(pin["maxResults"])
                elif ex.get("maxResults") is not None:
                    entry["maxResults"] = ex["maxResults"]
                for inline_key, fname, file_key in secret_fields[pname]:
                    val = str(pin.get(inline_key) or "").strip()
                    if val:
                        entry[file_key] = _write_secret(self.base_dir, fname, val)
                    else:
                        for k in (file_key, inline_key.replace("File", ""), inline_key + "Env"):
                            if ex.get(k):
                                entry[k] = ex[k]
                plats[pname] = entry
            raw["platforms"] = plats
            try:
                self._validate_and_save(raw)
            except ConfigError as exc:
                raise ValueError(str(exc)) from None
            return {"ok": True, "platforms": self.safe_config().get("platforms", {})}
