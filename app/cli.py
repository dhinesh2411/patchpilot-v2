"""CLI entry points for PatchPilot v2."""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from . import __version__
from .config import ConfigError, load_config


def _load(path: str):
    try:
        return load_config(path)
    except ConfigError as exc:
        print(f"CONFIG ERROR: {exc}", file=sys.stderr)
        raise SystemExit(2)


def cmd_validate(args: argparse.Namespace) -> int:
    cfg = _load(args.config)
    red = cfg.redacted()
    api_key_ok, api_key_err = cfg.llm_api_key_status()
    ci_ok = {name: red["ci"][name]["tokenConfigured"] for name in ("github", "gitlab") if red["ci"][name]["enabled"]}
    out = {
        "ok": True, "version": __version__, "mode": cfg.mode, "dryRun": cfg.dryRun,
        "dataDir": str(cfg.data_path()), "targets": [{"id": t.id, "kind": t.kind, "host": t.host} for t in cfg.targets],
        "llm": {"baseUrl": cfg.llm.baseUrl, "model": cfg.llm.model, "apiKeyConfigured": api_key_ok},
        "scanner": {"engine": cfg.scanner.engine, "enabled": cfg.scanner.enabled,
                    "paths": {"trivy": cfg.scanner.trivyPath, "grype": cfg.scanner.grypePath,
                              "osv": cfg.scanner.osvPath, "nuclei": cfg.scanner.nucleiPath}},
        "ciRepositories": red["ci"], "ciTokensConfigured": ci_ok,
        "warnings": [],
    }
    if cfg.mode != "live":
        out["warnings"].append(f"mode is '{cfg.mode}' (not the default live mode)")
    if not api_key_ok:
        detail = f" ({api_key_err})" if api_key_err else ""
        out["warnings"].append(f"LLM API key not resolvable (llm.apiKey / llm.apiKeyFile / env {cfg.llm.apiKeyEnv}){detail}; runs will fail explicitly")
    for pname in ("github", "gitlab"):
        err = red["ci"][pname].get("tokenError")
        if err:
            out["warnings"].append(f"{pname} token error: {err}")
    if not cfg.targets:
        out["warnings"].append("no targets configured")
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


def cmd_init_db(args: argparse.Namespace) -> int:
    cfg = _load(args.config)
    from .db import Database
    data_dir = cfg.data_path()
    data_dir.mkdir(parents=True, exist_ok=True)
    db = Database(data_dir / "patchpilot-v2.db")
    print(json.dumps({"ok": True, "db": str(db.path), "stats": db.stats()}, indent=2))
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    cfg = _load(args.config)
    try:
        import uvicorn
    except ImportError:
        print("uvicorn is not installed; pip install -r requirements.txt", file=sys.stderr)
        return 1
    from .api import create_app
    app = create_app(cfg)
    print(f"PatchPilot v2 {__version__} — mode={cfg.mode} dryRun={cfg.dryRun} — http://{args.host}:{args.port}/")
    uvicorn.run(app, host=args.host, port=args.port, log_level=args.log_level)
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    cfg = _load(args.config)
    from .db import Database
    from .harness import AgentRuntime
    from .kg import KnowledgeGraph
    from .llm import LLMClient, LLMError
    data_dir = cfg.data_path()
    data_dir.mkdir(parents=True, exist_ok=True)
    db = Database(data_dir / "patchpilot-v2.db")
    kg = KnowledgeGraph(db)
    try:
        llm = LLMClient.from_config(cfg)
    except LLMError as exc:
        print(f"LLM ERROR: {exc}", file=sys.stderr)
        return 3
    enabled_ci = any(prov.enabled and prov.repositories for prov in (cfg.ci.github, cfg.ci.gitlab))
    if not cfg.targets and not enabled_ci:
        print("CONFIG ERROR: no real targets or enabled CI repositories configured; nothing to run", file=sys.stderr)
        return 2
    rt = AgentRuntime(cfg, db, llm, kg=kg)
    dry = cfg.dryRun if args.dry_run is None else bool(args.dry_run)
    goal = (args.goal or "").strip() or None
    print(f"Starting run — mode={cfg.mode} dryRun={dry} targets={[t.id for t in cfg.targets]}")
    res = rt.run_goal(goal, dry_run=dry)
    out: dict[str, Any] = {
        "runId": res.get("id"), "status": res.get("status"), "error": res.get("error"),
        "summary": res.get("summary"), "metrics": (res.get("result") or {}).get("metrics"),
        "db": str(db.path),
    }
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0 if res.get("status") == "completed" else 1


def cmd_doctor(args: argparse.Namespace) -> int:
    cfg = _load(args.config)
    from .doctor import format_doctor_text, run_doctor
    result = run_doctor(cfg, fix=args.fix, check_network=not args.no_network, llm_ping=args.llm_ping)
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(format_doctor_text(result))
    return 0 if result["ok"] else 1


def cmd_init_keys(args: argparse.Namespace) -> int:
    cfg = _load(args.config)
    from .tools.ssh import generate_ssh_keypair
    targets = cfg.targets
    if args.target:
        t = cfg.target(args.target)
        if t is None:
            print(f"CONFIG ERROR: unknown target '{args.target}'", file=sys.stderr)
            return 2
        targets = [t]
    out = []
    for t in targets:
        if t.kind == "windows" or t.ssh is None:
            continue
        configured = t.ssh.privateKeyFile
        key_path = cfg.resolve_path(configured) if configured else (cfg.base_dir / "secrets" / f"{t.id}_ed25519")
        if key_path is None:
            key_path = cfg.base_dir / "secrets" / f"{t.id}_ed25519"
        exists = key_path.is_file()
        if exists and not args.force:
            pub = key_path.with_name(key_path.name + ".pub")
            out.append({"targetId": t.id, "created": False, "privateKeyFile": str(key_path),
                        "publicKeyFile": str(pub) if pub.is_file() else None,
                        "publicKey": pub.read_text(encoding="ascii").strip() if pub.is_file() else None,
                        "note": "key already exists (use --force to rotate)"})
            continue
        info = generate_ssh_keypair(key_path, comment=f"patchpilot-v2 {t.id}")
        out.append({"targetId": t.id, "created": True, **info,
                    "configHint": (None if configured else
                                   f"set targets[{t.id}].ssh.privateKeyFile: {key_path.as_posix()}")})
    if args.json:
        print(json.dumps({"keys": out}, indent=2, ensure_ascii=False))
    else:
        if not out:
            print("No SSH targets selected (Windows targets use WinRM passwords, not SSH keys).")
        for k in out:
            print(f"[{k['targetId']}] {'created' if k.get('created') else 'existing'}: {k.get('privateKeyFile')}")
            if k.get("publicKey"):
                print(f"  public key: {k['publicKey']}")
                print("  install on target: echo '<publicKey>' >> /home/<user>/.ssh/authorized_keys  (or use ssh-copy-id)")
            if k.get("configHint"):
                print(f"  config: {k['configHint']}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    cfg = _load(args.config)
    from .db import Database
    from .kg import KnowledgeGraph
    from .report import generate_run_reports
    db = Database(cfg.data_path() / "patchpilot-v2.db")
    if args.run_id:
        run_id = args.run_id
    else:
        runs = db.list_runs(limit=1)
        if not runs:
            print("CONFIG ERROR: no runs found in database", file=sys.stderr)
            return 2
        run_id = runs[0]["id"]
    if db.get_run(run_id) is None:
        print(f"CONFIG ERROR: run '{run_id}' not found", file=sys.stderr)
        return 2
    kg = KnowledgeGraph(db)
    out_dir = None
    if args.out:
        from pathlib import Path
        out_dir = Path(args.out).expanduser()
    res = generate_run_reports(cfg, db, kg, run_id, out_dir=out_dir)
    print(json.dumps({"runId": run_id, **res}, indent=2, ensure_ascii=False))
    return 0 if (res.get("html") or res.get("pdf") or res.get("error") is None) else 1


def cmd_import_scan(args: argparse.Namespace) -> int:
    cfg = _load(args.config)
    from pathlib import Path
    from .db import Database
    from .import_scan import import_scan_report
    from .kg import KnowledgeGraph
    db = Database(cfg.data_path() / "patchpilot-v2.db")
    kg = KnowledgeGraph(db)
    try:
        text = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"CONFIG ERROR: cannot read scan file: {exc}", file=sys.stderr)
        return 2
    res = import_scan_report(cfg, db, kg, scanner=args.scanner, text=text, target_id=args.target_id)
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("ok") else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="patchpilot-v2", description="PatchPilot v2 — live agentic patch management")
    p.add_argument("--version", action="version", version=f"PatchPilot v2 {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    d = sub.add_parser("doctor", help="Check real target/CI/LLM/scanner connectivity and configuration (works in any environment)")
    d.add_argument("--config", "-c", default="config.yaml")
    d.add_argument("--fix", action="store_true", help="Fetch missing SSH host keys into knownHostsFile")
    d.add_argument("--no-network", action="store_true", help="Skip network checks (config/secret checks only)")
    d.add_argument("--llm-ping", action="store_true", help="Send a tiny live LLM request to verify the endpoint")
    d.add_argument("--json", action="store_true")
    d.set_defaults(func=cmd_doctor)

    ik = sub.add_parser("init-keys", help="Generate SSH Ed25519 key pairs for configured SSH targets")
    ik.add_argument("--config", "-c", default="config.yaml")
    ik.add_argument("--target", default=None)
    ik.add_argument("--force", action="store_true")
    ik.add_argument("--json", action="store_true")
    ik.set_defaults(func=cmd_init_keys)

    rp = sub.add_parser("report", help="Generate HTML + PDF patch report for a run")
    rp.add_argument("--config", "-c", default="config.yaml")
    rp.add_argument("--run-id", default=None)
    rp.add_argument("--out", default=None)
    rp.set_defaults(func=cmd_report)

    im = sub.add_parser("import-scan", help="Import an external scanner report (trivy/grype/osv/nuclei/generic)")
    im.add_argument("--config", "-c", default="config.yaml")
    im.add_argument("--scanner", required=True, choices=["trivy", "grype", "osv", "nuclei", "generic"])
    im.add_argument("--file", required=True, help="Path to report file, or - for stdin")
    im.add_argument("--target-id", default=None)
    im.set_defaults(func=cmd_import_scan)

    v = sub.add_parser("validate-config", help="Validate config and show secret availability (no secrets printed)")
    v.add_argument("--config", "-c", default="config.yaml")
    v.set_defaults(func=cmd_validate)

    i = sub.add_parser("init-db", help="Initialise SQLite database")
    i.add_argument("--config", "-c", default="config.yaml")
    i.set_defaults(func=cmd_init_db)

    s = sub.add_parser("serve", help="Run API + dashboard")
    s.add_argument("--config", "-c", default="config.yaml")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8012)
    s.add_argument("--log-level", default="info")
    s.set_defaults(func=cmd_serve)

    r = sub.add_parser("run", help="Run one live agentic patching mission synchronously")
    r.add_argument("--config", "-c", default="config.yaml")
    r.add_argument("--goal", "-g", default=None)
    g = r.add_mutually_exclusive_group()
    g.add_argument("--dry-run", dest="dry_run", action="store_true", help="Force dryRun=true (real discovery/scanning, mutating tools blocked)")
    g.add_argument("--live", dest="dry_run", action="store_false", help="Force live execution (mutating tools enabled)")
    r.set_defaults(dry_run=None)
    r.set_defaults(func=cmd_run)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
