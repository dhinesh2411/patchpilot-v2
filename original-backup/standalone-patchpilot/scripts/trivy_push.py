#!/usr/bin/env python3
"""Run Trivy on this machine (or reuse an existing Trivy JSON report) and push the result to PatchPilot.

Standalone — Python 3.8+ standard library only, no PatchPilot checkout required on the scanner host.

Typical use (Linux server, scans the host OS packages with Trivy):

    python3 trivy_push.py --url http://patchpilot-host:8002 --token "$PATCHPILOT_INGEST_TOKEN" \
        --hostname web-prod-02 --environment production --criticality high --exposure internet

Other targets:
    --scan-type image --target myapp:1.4.2          # container image (trivy image)
    --scan-type fs    --target /opt/app             # filesystem / language deps (trivy fs)
    --report trivy-report.json                      # reuse a saved JSON report instead of running trivy
    --dry-run                                       # show what would be sent, do not POST

The payload posted to PatchPilot is:
    POST <url>/api/ingest/scanner   {"source": "trivy", "payload": {"asset": {...}, "report": <Trivy JSON>}}
PatchPilot normalises CVE findings, creates unknown CVEs/assets from the report and (when the
catalog has no entry for the package) registers Trivy's FixedVersion as patch intelligence.
Findings arrive un-decided; with autopilot enabled they are remediated automatically.
"""
from __future__ import annotations

import argparse
import json
import socket
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

try:  # avoid cp1252 console crashes on Windows when printing status lines
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

SCAN_TYPES = {"rootfs": "rootfs", "image": "image", "fs": "fs", "repo": "repo"}


def build_trivy_command(args: argparse.Namespace) -> list[str]:
    cmd = [args.trivy, SCAN_TYPES[args.scan_type], "--format", "json", "--quiet", "--scanners", args.scanners]
    if args.scan_type == "image":
        cmd += ["--image-src", args.image_src]
    if args.ignore_unfixed:
        cmd += ["--ignore-unfixed"]
    cmd.append(args.target)
    return cmd


def load_report(args: argparse.Namespace) -> dict:
    if args.report:
        path = Path(args.report)
        if not path.is_file():
            sys.exit(f"ERROR report file not found: {path}")
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            sys.exit(f"ERROR could not parse Trivy report {path}: {exc}")
    try:
        proc = subprocess.run(build_trivy_command(args), capture_output=True, text=True, timeout=args.scan_timeout)
    except FileNotFoundError:
        sys.exit(f"ERROR trivy binary not found ('{args.trivy}'). Install trivy or pass --report <file.json>.")
    except subprocess.TimeoutExpired:
        sys.exit(f"ERROR trivy timed out after {args.scan_timeout}s")
    if proc.returncode != 0:
        sys.exit(f"ERROR trivy exited {proc.returncode}:\n{(proc.stderr or proc.stdout)[-1500:]}")
    try:
        return json.loads(proc.stdout or "{}")
    except Exception as exc:
        sys.exit(f"ERROR trivy produced invalid JSON: {exc}")


def summarise(report: dict) -> tuple[int, int]:
    findings, result_blocks = 0, 0
    for res in report.get("Results") or []:
        vulns = [v for v in (res.get("Vulnerabilities") or []) if str(v.get("VulnerabilityID", "")).upper().startswith("CVE-")]
        if vulns:
            result_blocks += 1
            findings += len(vulns)
    return findings, result_blocks


def main() -> int:
    ap = argparse.ArgumentParser(description="Push Trivy vulnerability findings to PatchPilot.")
    ap.add_argument("--url", default="http://127.0.0.1:8002", help="PatchPilot base URL")
    ap.add_argument("--token", default=None, help="PATCHPILOT_INGEST_TOKEN value (sent as X-Ingest-Token); falls back to env")
    ap.add_argument("--hostname", default=socket.gethostname(), help="Asset hostname to register in PatchPilot")
    ap.add_argument("--os", default=None, help="Override OS label (defaults to Trivy's OS target for rootfs scans)")
    ap.add_argument("--environment", default="production", choices=["production", "development"])
    ap.add_argument("--criticality", default="medium", choices=["critical", "high", "medium", "low"])
    ap.add_argument("--exposure", default="internal", choices=["internal", "internet"])
    ap.add_argument("--ip", default=None)
    ap.add_argument("--scan-type", default="rootfs", choices=sorted(SCAN_TYPES))
    ap.add_argument("--target", default="/", help="Scan target: '/' for rootfs, image ref, or path")
    ap.add_argument("--image-src", default="docker", choices=["docker", "containerd", "podman", "remote"])
    ap.add_argument("--scanners", default="vuln", help="Trivy --scanners value")
    ap.add_argument("--ignore-unfixed", action="store_true", help="Skip vulnerabilities with no fixed version")
    ap.add_argument("--trivy", default="trivy", help="Path to the trivy binary")
    ap.add_argument("--report", default=None, help="Use an existing Trivy JSON report instead of running trivy")
    ap.add_argument("--scan-timeout", type=int, default=900)
    ap.add_argument("--timeout", type=int, default=60, help="HTTP timeout seconds")
    ap.add_argument("--dry-run", action="store_true", help="Print the payload summary without POSTing")
    ap.add_argument("--pretty", action="store_true", help="Print the full JSON payload")
    args = ap.parse_args()

    if args.scan_type != "rootfs" and args.target == "/":
        ap.error(f"--target is required for --scan-type {args.scan_type} (e.g. --target myapp:latest)")

    report = load_report(args)
    n_vuln, n_blocks = summarise(report)
    artifact = report.get("ArtifactName") or args.target
    print(f"Trivy report: {n_vuln} CVE finding(s) in {n_blocks} result block(s) · artifact: {artifact}")

    asset = {"hostname": args.hostname, "environment": args.environment, "criticality": args.criticality, "exposure": args.exposure}
    if args.os:
        asset["os"] = args.os
    if args.ip:
        asset["ip"] = args.ip
    body = {"source": "trivy", "payload": {"asset": asset, "report": report}}

    if args.dry_run:
        print(json.dumps(body, indent=2)[:4000] if args.pretty else f"[dry-run] would POST {len(json.dumps(body))} bytes to {args.url.rstrip('/')}/api/ingest/scanner")
        return 0

    token = args.token if args.token is not None else (__import__("os").environ.get("PATCHPILOT_INGEST_TOKEN") or "")
    headers = {"Content-Type": "application/json", "User-Agent": "patchpilot-trivy-push/1.0"}
    if token:
        headers["X-Ingest-Token"] = token
    req = urllib.request.Request(args.url.rstrip("/") + "/api/ingest/scanner", data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=args.timeout) as resp:
            result = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:500]
        print(f"ERROR PatchPilot returned HTTP {exc.code}: {detail}")
        return 1
    except urllib.error.URLError as exc:
        print(f"ERROR cannot reach PatchPilot at {args.url}: {exc.reason}")
        return 1

    s = result.get("summary") or {}
    print(f"Ingested into PatchPilot OK  created={s.get('created', 0)} updated={s.get('updated', 0)} assets_created={s.get('assets_created', 0)}")
    if s.get("finding_ids"):
        print("Findings:", ", ".join(s["finding_ids"]))
    print("Autopilot (if enabled) will score, decide and remediate these findings automatically.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
