import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { describe, expect, it } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { AlertWorkflow } from "../src/AlertWorkflow";
import {
  formatDurationSec,
  highImpactValidationError,
  LifecycleStepper,
  StagePill,
  stageSectionId,
} from "../src/WorkflowWorkbench";
import type { CaseWorkflow, Session } from "../src/api";

const sampleWorkflow: CaseWorkflow = {
  canOperate: true,
  case: {
    id: "case-wf-1",
    title: "LSASS credential dump on FIN-WS-042",
    entity: "FIN-WS-042",
    source: "server",
    severity: "critical",
    status: "escalated",
    verdict: "inconclusive",
    summary: "Escalated for governed containment.",
    createdAt: "2026-12-11T09:00:00Z",
    updatedAt: "2026-12-11T09:05:00Z",
    closedAt: null,
    assignedTo: "analyst@example.test",
    resolutionNote: null,
    resolvedBy: null,
    resolutionSeconds: null,
  },
  currentStage: {
    step: 7,
    key: "remediate",
    label: "Escalated · Awaiting remediation",
    state: "attention",
  },
  stages: [
    {
      step: 1,
      key: "ingest",
      label: "Signal generation",
      short: "Ingest",
      status: "completed",
      actor: "system:ingest",
      at: "2026-12-11T09:00:00Z",
      summary: "2 signals normalized.",
    },
    {
      step: 2,
      key: "detect",
      label: "Hybrid detection",
      short: "Detect",
      status: "completed",
      actor: "system:detector",
      at: "2026-12-11T09:00:01Z",
      summary: "Score 95/100.",
    },
    {
      step: 3,
      key: "correlate",
      label: "Case correlation",
      short: "Correlate",
      status: "completed",
      actor: "system:correlator",
      at: "2026-12-11T09:00:02Z",
      summary: "Opened case-wf-1.",
    },
    {
      step: 4,
      key: "investigate",
      label: "L1–L3 AI investigation",
      short: "AI Triage",
      status: "completed",
      actor: "system:ai-worker",
      at: "2026-12-11T09:02:00Z",
      summary: "3 stages completed.",
    },
    {
      step: 5,
      key: "verify",
      label: "Verification gate",
      short: "Verify Gate",
      status: "blocked",
      actor: "system:verifier",
      at: "2026-12-11T09:03:00Z",
      summary: "Auto-close blocked.",
    },
    {
      step: 6,
      key: "escalate",
      label: "Outbound escalation",
      short: "Escalate",
      status: "completed",
      actor: "system:notifier",
      at: "2026-12-11T09:03:05Z",
      summary: "Slack, voice & Jira.",
    },
    {
      step: 7,
      key: "remediate",
      label: "Governed remediation",
      short: "Remediate",
      status: "active",
      actor: "analyst@example.test",
      at: null,
      summary: "1 open recommendation.",
    },
    {
      step: 8,
      key: "resolve",
      label: "Verified closure",
      short: "Resolved",
      status: "pending",
      actor: null,
      at: null,
      summary: "Open.",
    },
  ],
  origin: { ingestedEvents: [], receipt: null, collector: null },
  detection: {
    threshold: 40,
    maxRiskScore: 95,
    burstTriggered: false,
    matchedRules: [],
    techniques: [],
  },
  correlation: { signalCount: 2, relatedCases: [], reopenedHistory: [] },
  aiPipeline: { activeWork: null, escalationReasons: [], stages: [] },
  verificationGate: {
    eligibleSeverity: false,
    ruleAllowlisted: false,
    noContradictions: true,
    independentSourceMatched: false,
    freshWithin24h: false,
    outcome: "blocked_escalated",
    verifierSource: null,
    proofDetail: "Critical severity blocked auto-closure.",
  },
  escalation: { deliveries: [], voiceCalls: [], jira: null },
  remediation: {
    recommendations: [],
    actions: [],
    sessionRemediations: [],
    pendingCount: 1,
    completedCount: 0,
    verifiedCount: 0,
  },
  closure: {
    status: "escalated",
    verdict: "inconclusive",
    assignedTo: "analyst@example.test",
    resolvedBy: null,
    resolutionNote: null,
    closedAt: null,
    resolutionSeconds: null,
    reportReady: true,
  },
};

describe("alert workflow helpers and components", () => {
  it("formats durations across seconds, minutes, hours, and unmeasured values", () => {
    expect(formatDurationSec(null)).toBe("Not measured");
    expect(formatDurationSec(35)).toBe("35 s");
    expect(formatDurationSec(420)).toBe("7 min");
    expect(formatDurationSec(7200)).toBe("2.0 h");
  });

  it("maps each lifecycle step to its inspector section anchor", () => {
    expect(stageSectionId(1)).toBe("wf-sec-origin");
    expect(stageSectionId(3)).toBe("wf-sec-origin");
    expect(stageSectionId(4)).toBe("wf-sec-ai");
    expect(stageSectionId(5)).toBe("wf-sec-verify");
    expect(stageSectionId(6)).toBe("wf-sec-escalate");
    expect(stageSectionId(7)).toBe("wf-sec-remediate");
    expect(stageSectionId(8)).toBe("wf-sec-resolve");
  });

  it("enforces blast-radius confirmation and minimum justification on high-impact containment", () => {
    expect(
      highImpactValidationError(true, false, "Isolate FIN-WS-042 immediately"),
    ).toMatch(/blast-radius/);
    expect(highImpactValidationError(true, true, "short")).toMatch(
      /at least 8/,
    );
    expect(
      highImpactValidationError(
        true,
        true,
        "Confirmed LSASS credential dump; isolating host.",
      ),
    ).toBe("");
    expect(highImpactValidationError(false, false, "ok")).toMatch(/at least 4/);
    expect(highImpactValidationError(false, false, "Rate limit applied")).toBe(
      "",
    );
  });

  it("renders all 8 stages in LifecycleStepper and marks the active step with aria-current", () => {
    const html = renderToStaticMarkup(
      createElement(LifecycleStepper, { workflow: sampleWorkflow }),
    );
    expect(html).toContain("01");
    expect(html).toContain("08");
    expect(html).toContain('aria-current="step"');
    expect(html).toContain("Remediate");
  });

  it("redacts secrets in StagePill labels", () => {
    const html = renderToStaticMarkup(
      createElement(StagePill, {
        badge: {
          step: 7,
          key: "remediate",
          label: "Bearer supersecret1234567890",
          state: "active",
        },
      }),
    );
    expect(html).not.toContain("supersecret1234567890");
  });

  it("renders AlertWorkflow without pre-canned demo scenario cards or Attack Surface copy", () => {
    const client = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    const session: Session = {
      csrfToken: "csrf-test",
      user: {
        email: "analyst@example.test",
        tenant: "default",
        role: "soc_analyst",
      },
    };
    const html = renderToStaticMarkup(
      createElement(
        QueryClientProvider,
        { client },
        createElement(AlertWorkflow, { session }),
      ),
    );
    expect(html).toContain("Alert workflow &amp; remediation studio");
    expect(html).toContain("4 ENDPOINT INGESTION STREAMS");
    expect(html).toContain("BEH");
    expect(html).toContain("Chaos Game");
    expect(html).toContain("UPG");
    expect(html).toContain("GitLab");
    expect(html).toContain("<animateMotion");
    expect(html).not.toContain("<feGaussianBlur");
    expect(html).not.toContain("wf-scenario-card");
    expect(html).not.toMatch(/attack surface|threat hunting/i);
  });
});
