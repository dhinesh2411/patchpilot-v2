"""Real SSH transport (paramiko) + ssh tools."""
from __future__ import annotations

import io
import os
import shlex
import time
from pathlib import Path
from typing import Any

from ..config import AppConfig, TargetConfig
from ..models import ToolResult
from .base import ToolContext, ToolFailure, ToolSpec


def _truncate_output(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    head = limit * 3 // 4
    tail = limit - head
    return text[:head] + f"\n...[{len(text) - limit} chars omitted]...\n" + text[-tail:]


def _load_private_key(path: str | None, text: str | None, passphrase: str | None):
    import paramiko
    sources = []
    if path:
        sources.append(("file", path))
    if text:
        sources.append(("text", text))
    last: Exception | None = None
    for kind, src in sources:
        for key_cls in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey, getattr(paramiko, "DSSKey", None)):
            if key_cls is None:
                continue
            try:
                if kind == "file":
                    return key_cls.from_private_key_file(src, password=passphrase)
                return key_cls.from_private_key(io.StringIO(src), password=passphrase)
            except Exception as exc:
                last = exc
                continue
    raise ToolFailure(f"unable to load SSH private key: {type(last).__name__ if last else 'unknown'}: {last}")


class SSHTransport:
    def __init__(self, config: AppConfig):
        self.config = config

    def _connect(self, target: TargetConfig):
        import paramiko
        auth = self.config.ssh_auth(target)
        attempts = max(1, int(auth.get("retries") or 1) + 1)
        last_exc: Exception | None = None
        for attempt in range(attempts):
            client = paramiko.SSHClient()
            try:
                known_hosts = auth.get("known_hosts")
                if known_hosts is not None:
                    if not known_hosts.is_file():
                        raise ToolFailure(f"knownHostsFile not found for target '{target.id}': {known_hosts}")
                    client.load_host_keys(str(known_hosts))
                else:
                    try:
                        client.load_system_host_keys()
                    except Exception:
                        pass
                if auth.get("insecure_ignore_host_key"):
                    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                else:
                    client.set_missing_host_key_policy(paramiko.RejectPolicy())
                pkey = None
                if auth.get("key_path") or auth.get("key_text"):
                    pkey = _load_private_key(str(auth["key_path"]) if auth.get("key_path") else None,
                                             auth.get("key_text"), auth.get("passphrase"))
                client.connect(
                    hostname=auth["host"], port=int(auth["port"]), username=auth["username"],
                    password=auth.get("password"), pkey=pkey, timeout=float(auth["timeout"]),
                    banner_timeout=float(auth["timeout"]), auth_timeout=float(auth["timeout"]),
                    allow_agent=False, look_for_keys=False,
                )
                return client, auth
            except ToolFailure:
                try:
                    client.close()
                except Exception:
                    pass
                raise
            except Exception as exc:
                last_exc = exc
                try:
                    client.close()
                except Exception:
                    pass
                if attempt < attempts - 1:
                    time.sleep(0.5 * (attempt + 1))
        raise ToolFailure(f"SSH connection to {auth['host']}:{auth['port']} failed for target '{target.id}': "
                          f"{type(last_exc).__name__}: {str(last_exc)[:400]}")

    def exec(self, target: TargetConfig, command: str, *, sudo: bool = False, timeout: float | None = None,
             stdin: str | None = None) -> dict[str, Any]:
        auth = self.config.ssh_auth(target)
        effective = command
        input_data = stdin
        if sudo:
            sudo_pw = auth.get("sudo_password")
            if sudo_pw:
                if input_data is None:
                    input_data = sudo_pw + "\n"
                effective = f"sudo -S -p '' sh -lc {shlex.quote(command)}"
            elif auth.get("use_sudo"):
                effective = f"sudo -n sh -lc {shlex.quote(command)}"
            else:
                raise ToolFailure(f"sudo requested for target '{target.id}' but useSudo is false and no sudoPasswordFile is configured")
        started = time.perf_counter()
        client, _ = self._connect(target)
        try:
            chan = client.get_transport().open_session(timeout=float(timeout or auth["timeout"]))
            chan.settimeout(float(timeout or 120))
            chan.exec_command(effective)
            if input_data is not None:
                try:
                    chan.sendall(input_data.encode("utf-8"))
                    chan.shutdown_write()
                except Exception:
                    pass
            out_chunks: list[bytes] = []
            err_chunks: list[bytes] = []
            deadline = time.monotonic() + float(timeout or 120)
            while True:
                if chan.recv_ready():
                    out_chunks.append(chan.recv(65536))
                    continue
                if chan.recv_stderr_ready():
                    err_chunks.append(chan.recv_stderr(65536))
                    continue
                if chan.exit_status_ready():
                    # drain remaining
                    while chan.recv_ready():
                        out_chunks.append(chan.recv(65536))
                    while chan.recv_stderr_ready():
                        err_chunks.append(chan.recv_stderr(65536))
                    break
                if time.monotonic() > deadline:
                    try:
                        chan.close()
                    except Exception:
                        pass
                    raise ToolFailure(f"SSH command timed out after {timeout or 120}s on target '{target.id}': {command[:120]}")
                time.sleep(0.02)
            code = chan.recv_exit_status()
            chan.close()
            max_chars = int(auth.get("max_output_chars") or 120000)
            stdout = _truncate_output(b"".join(out_chunks).decode("utf-8", errors="replace"), max_chars)
            stderr = _truncate_output(b"".join(err_chunks).decode("utf-8", errors="replace"), max_chars)
            return {"exitCode": int(code), "stdout": stdout, "stderr": stderr, "command": command,
                    "sudo": bool(sudo), "transport": "ssh", "durationMs": int((time.perf_counter() - started) * 1000)}
        except ToolFailure:
            raise
        except Exception as exc:
            raise ToolFailure(f"SSH exec failed on target '{target.id}': {type(exc).__name__}: {str(exc)[:400]}") from None
        finally:
            try:
                client.close()
            except Exception:
                pass

    def write_file(self, target: TargetConfig, path: str, content: str, *, sudo: bool = False) -> dict[str, Any]:
        """Write a small text file atomically over SFTP (or via sudo tee)."""
        if not path or path.startswith("/") is False and ":" not in path:
            # relative paths are allowed; keep simple
            pass
        if sudo:
            import base64
            b64 = base64.b64encode(content.encode("utf-8")).decode("ascii")
            cmd = f"sh -c 'printf %s {b64} | base64 -d > {shlex.quote(path)}'"
            return self.exec(target, cmd, sudo=True)
        client, _ = self._connect(target)
        try:
            sftp = client.open_sftp()
            tmp = path + ".patchpilot.tmp"
            with sftp.open(tmp, "w") as f:
                f.write(content)
            try:
                sftp.posix_rename(tmp, path)
            except Exception:
                try:
                    sftp.remove(path)
                except Exception:
                    pass
                sftp.rename(tmp, path)
            sftp.close()
            return {"ok": True, "path": path, "bytes": len(content.encode("utf-8"))}
        except Exception as exc:
            raise ToolFailure(f"SSH write_file failed for '{path}' on target '{target.id}': {type(exc).__name__}: {str(exc)[:300]}") from None
        finally:
            try:
                client.close()
            except Exception:
                pass


def generate_ssh_keypair(path: str | "Path", comment: str = "patchpilot-v2") -> dict[str, str]:
    """Generate an Ed25519 key pair (OpenSSH format) at ``path`` and ``path.pub``."""
    from pathlib import Path
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    p = Path(path).expanduser()
    p.parent.mkdir(parents=True, exist_ok=True)
    key = ed25519.Ed25519PrivateKey.generate()
    private_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                    serialization.NoEncryption())
    public_line = key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode("ascii")
    public_line = f"{public_line} {comment}\n"
    p.write_bytes(private_pem)
    pub = p.with_name(p.name + ".pub")
    pub.write_text(public_line, encoding="ascii")
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass
    return {"privateKeyFile": str(p), "publicKeyFile": str(pub), "publicKey": public_line.strip()}


def scan_host_key(target: TargetConfig, timeout: float = 10.0) -> str:
    """Fetch the remote SSH server host key and return a known_hosts line."""
    import socket
    import paramiko
    host = target.host
    port = target.ssh.port if target.ssh else 22
    sock = socket.create_connection((host, int(port)), timeout=timeout)
    tr = None
    try:
        tr = paramiko.Transport(sock)
        tr.start_client(timeout=timeout)
        key = tr.get_remote_server_key()
        hostpart = host if int(port) == 22 else f"[{host}]:{port}"
        return f"{hostpart} {key.get_name()} {key.get_base64()}\n"
    except Exception as exc:
        raise ToolFailure(f"could not fetch SSH host key from {host}:{port}: {type(exc).__name__}: {str(exc)[:200]}") from None
    finally:
        try:
            if tr is not None:
                tr.close()
        except Exception:
            pass
        try:
            sock.close()
        except Exception:
            pass


def known_hosts_entry_present(path: "Path", host: str, port: int) -> bool:
    from pathlib import Path
    p = Path(path)
    if not p.is_file():
        return False
    hostpart = host if int(port) == 22 else f"[{host}]:{port}"
    try:
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if s.split()[0] == hostpart:
                return True
    except OSError:
        return False
    return False


def build_ssh_tools(config: AppConfig, transport: SSHTransport | None = None) -> list[ToolSpec]:
    transport = transport or SSHTransport(config)

    def port_for(t: TargetConfig) -> int:
        return t.port or (t.ssh.port if t.ssh else 22)

    def ssh_exec(ctx: ToolContext, target_id: str = "", command: str = "", timeout: float = 120.0,
                 sudo: bool = False, **extra: Any) -> ToolResult:
        t = ctx.target(target_id)
        if not str(command).strip():
            raise ToolFailure("command is required")
        res = transport.exec(t, str(command), sudo=bool(sudo), timeout=float(timeout or 120))
        if len(res.get("stdout", "")) > 20000 or len(res.get("stderr", "")) > 20000:
            snap = ctx.snapshot(t.id, "ssh_exec", res.get("stdout", "") + "\n--- STDERR ---\n" + res.get("stderr", ""), res)
            res["snapshotId"] = snap
        return ToolResult(ok=True, data=res)

    def ssh_write_file(ctx: ToolContext, target_id: str = "", path: str = "", content: str = "", sudo: bool = False, **extra: Any) -> ToolResult:
        t = ctx.target(target_id)
        if not path:
            raise ToolFailure("path is required")
        return ToolResult(ok=True, data=transport.write_file(t, path, str(content), sudo=bool(sudo)))

    return [
        ToolSpec(name="ssh_exec",
                 description="Run a shell command on a registered Linux/Docker/Kubernetes target over SSH and return exit code, stdout and stderr. Non-zero exit codes are reported in data.exitCode, not as tool errors.",
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "command": {"type": "string"},
                     "timeout": {"type": "number", "description": "Seconds (default 120)"},
                     "sudo": {"type": "boolean", "description": "Run through non-interactive sudo (target must allow it)"}},
                     "required": ["target_id", "command"]},
                 fn=ssh_exec, mutating=True, tags=["ssh"]),
        ToolSpec(name="ssh_write_file",
                 description="Write a UTF-8 text file on a target host over SFTP (or via sudo tee).",
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "path": {"type": "string"},
                     "content": {"type": "string"}, "sudo": {"type": "boolean"}},
                     "required": ["target_id", "path", "content"]},
                 fn=ssh_write_file, mutating=True, tags=["ssh"]),
    ]
