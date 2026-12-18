"""Send one clearly labelled TEST report to each configured Slack / Teams route.

    python scripts/notify_test.py --dry-run    # render only, no network
    python scripts/notify_test.py              # post the TEST message

Routes come from SOC_NOTIFICATION_ROUTES_FILE, or are built from SOC_SLACK_WEBHOOK_URL / SOC_TEAMS_WEBHOOK_URL
(and their _FILE variants) exactly as scripts/configure.py does. Webhook URLs are never printed.
"""
import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "integrations"))
sys.path.insert(0, str(ROOT / "scripts"))

import configure  # noqa: E402
import notifications  # noqa: E402

TEST_REPORT = {
    "version": 1, "id": "test-report", "caseId": "notification-test",
    "title": "[TEST] AISOCBench notification check - no action needed",
    "severity": "low", "status": "escalated", "verdict": "inconclusive", "outcome": "escalated",
    "entity": "TEST-HOST", "source": "notification-test",
    "alert": {"rule": "notification-test", "externalId": "test", "observedAt": 0},
    "summary": "This is a TEST message from AISOCBench to confirm this channel receives full investigation reports. "
               "No alert occurred and no action is needed.",
    "investigation": {"whatHappened": "An operator ran scripts/notify_test.py.", "targetedAsset": "TEST-HOST",
                      "impact": "None. This is a test.", "affectedAssets": []},
    "stages": [{"stage": "triage", "summary": "Test stage summary.", "findings": [], "uncertainty": []}],
    "techniques": [],
    "recommendations": [{"priority": "low", "category": "test", "actionType": "no_action", "target": "TEST-HOST",
                         "rationale": "Test message only.", "highImpactContainment": False}],
    "verification": {"verified": False, "detail": "Test message; no verification performed."},
    "advisory": "TEST message. No remediation or containment action was executed.",
}


def load_routes(env):
    path = env.get("SOC_NOTIFICATION_ROUTES_FILE")
    if path:
        return notifications.routes(path)
    console = (env.get("SOC_PUBLIC_ORIGIN") or "http://127.0.0.1:4190").rstrip("/")
    return configure.build_routes(env, configure.tenant_of(env, "SOC_NOTIFY_TENANT"), console, [], 0)


def render(cfg, link):
    if cfg["channel"] == "slack":
        return notifications.slack_report(TEST_REPORT, link)
    if cfg["channel"] == "teams":
        return notifications.teams_report(TEST_REPORT, link)
    return {"event": "test", "url": link, "report": TEST_REPORT}


def main(argv=None, env=None):
    parser = argparse.ArgumentParser(description="Send a TEST report to configured notification routes")
    parser.add_argument("--dry-run", action="store_true", help="render the payloads without sending")
    args = parser.parse_args(argv)
    env = configure.load_dotenv_map() if env is None else dict(env)
    routes = [r for r in load_routes(env) if r["channel"] in {"slack", "teams", "webhook"}]
    if not routes:
        print("No Slack/Teams route configured. Set SOC_SLACK_WEBHOOK_URL and/or SOC_TEAMS_WEBHOOK_URL in .env.")
        return 1
    failed = 0
    for cfg in routes:
        link = cfg["console"].rstrip("/") + "/#/reports"
        body = render(cfg, link)
        size = len(json.dumps(body).encode())
        if args.dry_run:
            print(f"[dry-run] {cfg['channel']:<6} tenant={cfg['tenant']} payload={size} bytes "
                  f"headline={TEST_REPORT['title']!r}")
            continue
        event = {"id": "test", "case_id": "notification-test", "severity": "low", "kind": "investigation_report",
                 "report": TEST_REPORT}
        code = notifications.deliver(cfg, event)
        ok = 200 <= code < 300
        failed += not ok
        print(f"{'OK  ' if ok else 'FAIL'} {cfg['channel']:<6} HTTP {code}")
    return 1 if failed else 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    sys.exit(main())
