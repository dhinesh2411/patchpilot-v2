#!/usr/bin/env python3
r"""Read-only probe for configured real PatchPilot targets (SSH / WinRM).

It connects to each target with the credentials from ``secrets/targets.json`` (or
``PATCHPILOT_TARGETS_FILE``), runs only read-only inventory commands (hostname, OS, package manager,
sudo check / OS caption) and prints the result. It never installs, restarts or changes anything.

Usage (from the patch-management folder, on the PatchPilot host):

    .\.venv\Scripts\python.exe scripts\check_targets.py                 # probe every target
    .\.venv\Scripts\python.exe scripts\check_targets.py --hostname web-prod-02
    .\.venv\Scripts\python.exe scripts\check_targets.py --list          # show config without connecting
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from app import remote  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description="Read-only connectivity probe for real PatchPilot targets.")
    ap.add_argument("--hostname", "--target", dest="key", default=None, help="probe one target key (hostname / asset id)")
    ap.add_argument("--list", action="store_true", help="list configured targets without connecting")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args()

    summary = remote.target_summary()
    if args.list:
        print(json.dumps(summary, indent=2))
        return 0
    if not summary["targets"]:
        print(f"No targets configured. File: {summary['targetsFile']} (exists={summary['targetsFileExists']})")
        if not summary["targetsFileExists"]:
            print(f"Copy secrets/targets.example.json to {Path(summary['targetsFile']).name} and fill in real hosts/credentials.")
        return 1

    keys = [args.key.lower()] if args.key else [t["key"] for t in summary["targets"]]
    results, failed = [], 0
    for key in keys:
        try:
            res = remote.probe_target(key)
            results.append(res)
            if not args.json:
                print(f"OK   [{res['protocol']}] {key}")
                if res["protocol"] == "ssh":
                    facts = res.get("facts") or []
                    for line in facts:
                        print(f"       {line}")
                    print(f"       sudo -n works: {res.get('sudoWorks')}")
                    if res.get("sudoWorks") is False:
                        print("       WARN: 'sudo -n id' did not return root - configure NOPASSWD sudoers or sudoPasswordFile before relying on real patching.")
                else:
                    for k, v in (res.get("facts") or {}).items():
                        print(f"       {k}: {v}")
        except Exception as exc:  # RemoteFailure or unexpected
            failed += 1
            fclass = getattr(exc, "failure_class", "probe_failed")
            detail = getattr(exc, "detail", str(exc))
            results.append({"key": key, "ok": False, "failure_class": fclass, "detail": detail})
            if not args.json:
                print(f"FAIL [{fclass}] {key}: {detail}")
    if args.json:
        print(json.dumps({"mode": summary["mode"], "results": results}, indent=2))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
