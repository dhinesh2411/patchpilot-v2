"""Deterministic policy engine — the autonomous decision boundary.

The engine is deliberately plain Python: no model decides whether an action is
authorised. Every decision returns its policy reference and a human-readable rationale.

Two operating modes
-------------------
* **Zero-HITL (default, fully automatic)** — no human approvals exist. Any finding with a
  compatible vendor patch and an authorised reboot path is executed automatically under the
  active policy. Risk thresholds, approval ceilings and reboot-approval guards are ignored
  because there is nobody to ask. Hard boundaries that still apply: ``reboot_allowed``,
  ``allow_mitigation`` and ``enforce_window`` (those defer instead of escalating).
* **Human approval gate** (``hitl_enabled = true``) — the classic policy: risk below the
  autonomy floor defers, reboot rules and risk above the approval ceiling pause for an
  analyst decision.

The mode is a runtime setting stored in ``meta.hitl_enabled`` (default from env
``PATCHPILOT_HITL``; ``0`` = zero-HITL, ``1`` = approval gate on).
"""
from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any

from . import db


def hitl_enabled() -> bool:
    """True when the human approval gate is active. Default: False (fully autonomous)."""
    raw = db.get_setting("hitl_enabled")
    if raw is None:
        raw = os.getenv("PATCHPILOT_HITL", "0")
    return str(raw).strip().lower() in {"1", "true", "yes", "on"}


def match_policy(asset: dict[str, Any], policies: list[dict[str, Any]]) -> dict[str, Any] | None:
    env = (asset.get("environment") or "").lower()
    candidates = [p for p in policies if int(p.get("active") or 0) == 1 and (p.get("environment") == env or p.get("environment") == "*")]
    if not candidates:
        candidates = [p for p in policies if int(p.get("active") or 0) == 1 and p.get("environment") == "*"]
    if not candidates:
        return None
    # Prefer an environment-specific policy, then the highest autonomy threshold.
    candidates.sort(key=lambda p: (p.get("environment") == env, p.get("min_risk_autonomous", 0)), reverse=True)
    return candidates[0]


def _minutes(hhmm: str) -> int:
    try:
        h, m = hhmm.split(":")
        return int(h) * 60 + int(m)
    except Exception:
        return 0


def in_window(start: str, end: str, now: datetime | None = None) -> bool:
    now = now or datetime.now(timezone.utc)
    cur = now.hour * 60 + now.minute
    a, b = _minutes(start), _minutes(end)
    if a == b:
        return True
    if a < b:
        return a <= cur < b
    return cur >= a or cur < b  # overnight window


def decide(asset: dict[str, Any], finding: dict[str, Any], vuln: dict[str, Any], intel: dict[str, Any],
           policy: dict[str, Any] | None, hitl_enabled: bool | None = None) -> dict[str, Any]:
    """Return the deterministic decision for one finding.

    ``hitl_enabled`` defaults to the runtime setting (zero-HITL unless configured otherwise).
    """
    if hitl_enabled is None:
        hitl_enabled = globals()["hitl_enabled"]()
    risk = float(finding.get("risk_score") or 0)
    reboot = int(intel.get("reboot_required") or 0)
    if not policy:
        return {
            "decision": "defer",
            "rationale": "No active policy matches this environment; human review required.",
            "policy_id": None,
            "autonomous": 0,
            "approval_reason": "",
        }
    base = {"policy_id": policy["id"], "policy_name": policy["name"]}

    if not intel.get("available"):
        if int(policy.get("allow_mitigation") or 0):
            return {**base, "decision": "mitigate", "autonomous": 1,
                    "rationale": "No compatible vendor patch; policy authorises compensating controls (virtual patch / exposure reduction).",
                    "approval_reason": ""}
        return {**base, "decision": "defer", "autonomous": 0,
                "rationale": "No compatible patch and mitigation is disabled by policy.",
                "approval_reason": ""}

    if not hitl_enabled:
        # ------------------------------------------------------------ zero-HITL (fully automatic)
        if reboot and not int(policy.get("reboot_allowed") or 0):
            return {**base, "decision": "defer", "autonomous": 0,
                    "rationale": "Patch requires a reboot, which this policy does not authorise; zero-HITL mode cannot escalate for approval.",
                    "approval_reason": ""}
        if int(policy.get("enforce_window") or 0) and not in_window(policy.get("window_start", "00:00"), policy.get("window_end", "23:59")):
            return {**base, "decision": "defer", "autonomous": 0,
                    "rationale": f"Outside the authorised maintenance window {policy['window_start']}–{policy['window_end']} UTC; will run automatically inside the window.",
                    "approval_reason": ""}
        return {**base, "decision": "auto_remediate", "autonomous": 1,
                "rationale": f"Zero-HITL: no human approval required — policy {policy['name']} pre-authorises fully automatic execution "
                             f"(risk {risk:.1f}, {'reboot allowed' if reboot else 'no reboot'}).",
                "approval_reason": ""}

    # ---------------------------------------------------------------- human approval gate enabled
    if risk < float(policy.get("min_risk_autonomous") or 0):
        return {**base, "decision": "defer", "autonomous": 0,
                "rationale": f"Risk {risk:.1f} is below the autonomous threshold {policy['min_risk_autonomous']:.0f}; queued for the next window/review.",
                "approval_reason": ""}

    if reboot and not int(policy.get("reboot_allowed") or 0):
        return {**base, "decision": "needs_approval", "autonomous": 0,
                "rationale": "Patch requires a reboot, which this policy does not authorise.",
                "approval_reason": "reboot_not_authorised"}

    if reboot and int(policy.get("require_approval_on_reboot") or 0):
        return {**base, "decision": "needs_approval", "autonomous": 0,
                "rationale": "Reboot-requiring change matches the reboot-guard policy; human approval required.",
                "approval_reason": "reboot_requires_approval"}

    if risk >= float(policy.get("require_approval_above_risk") or 101):
        return {**base, "decision": "needs_approval", "autonomous": 0,
                "rationale": f"Risk {risk:.1f} exceeds the policy approval ceiling {policy['require_approval_above_risk']:.0f}; human sign-off required.",
                "approval_reason": "risk_above_approval_ceiling"}

    if int(policy.get("enforce_window") or 0) and not in_window(policy.get("window_start", "00:00"), policy.get("window_end", "23:59")):
        return {**base, "decision": "defer", "autonomous": 0,
                "rationale": f"Outside the authorised maintenance window {policy['window_start']}–{policy['window_end']} UTC.",
                "approval_reason": ""}

    return {**base, "decision": "auto_remediate", "autonomous": 1,
            "rationale": f"Risk {risk:.1f} is inside policy {policy['name']}; change is reversible, snapshot-backed and audit-logged.",
            "approval_reason": ""}


def policy_snapshot(policy: dict[str, Any] | None) -> dict[str, Any]:
    if not policy:
        return {}
    return {
        "id": policy["id"], "name": policy["name"],
        "min_risk_autonomous": policy["min_risk_autonomous"],
        "require_approval_above_risk": policy["require_approval_above_risk"],
        "reboot_allowed": policy["reboot_allowed"],
        "canary_enabled": policy["canary_enabled"],
        "max_concurrent": policy["max_concurrent"],
        "max_parallel_agents": policy["max_parallel_agents"],
        "window": f"{policy['window_start']}–{policy['window_end']} UTC",
        "retry_limit": policy["retry_limit"],
        "auto_rollback": policy["auto_rollback"],
    }
