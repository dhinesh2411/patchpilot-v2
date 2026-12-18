import { describe, expect, it } from "vitest";
import { deriveStructured, playbookFor, structuredReport, tacticFor } from "../src/reportModel";
import type { InvestigationReportView } from "../src/api";

const view = {
  id: "r1", caseId: "c1", title: "LSASS access", severity: "critical", status: "escalated", verdict: "inconclusive",
  outcome: "escalated", outcomeHeadline: "Escalated", outcomeMeaning: "", entity: "FIN-WS-042", source: "crowdstrike",
  openedAt: "2026-12-01T10:00:00Z", generatedAt: "2026-12-01T10:05:00Z", durationSeconds: 300,
  summary: "LSASS was read.", whatHappened: "procdump read LSASS.", impact: "Credential theft.", targetedAsset: "FIN-WS-042",
  alert: { rule: "CredDump", externalId: "cid:1", observedAt: "2026-12-01T09:59:00Z" },
  stages: [{ stage: "triage", label: "L1 triage", reportId: "t", summary: "Credential access.", findings: [], uncertainty: [], evidenceIds: [], at: null, model: null, tokens: null }],
  findingCounts: { observation: 0, hypothesis: 0, contradiction: 0 },
  techniques: [{ id: "T1003.001", name: "LSASS Memory", url: "", evidenceIds: ["e1"], source: "alert" }],
  affectedAssets: [], iocs: [], evidence: [], timeline: [], models: [], tokens: { input: null, output: null },
  recommendations: [{ id: "x", priority: "critical", category: "containment", actionType: "isolate_host", target: "FIN-WS-042", rationale: "Stop spread.", highImpactContainment: true }],
  verification: { verified: false, detail: "" }, advisory: "",
} as unknown as InvestigationReportView;

describe("report model", () => {
  it("maps techniques to ATT&CK tactics", () => {
    expect(tacticFor("T1078.004")).toEqual({ tactic: "Initial Access", tacticId: "TA0001" });
    expect(tacticFor("T9999")).toBeNull();
  });
  it("derives v2 without inventing confidence", () => {
    const s = deriveStructured(view, new Date("2026-12-03T00:00:00Z"));
    expect(s.triage?.confidence).toBeNull();
    expect(s.alert.ageDays).toBe(1);
    expect(s.analyses.map((a) => a.status)).toEqual(["skipped", "skipped", "completed", "skipped", "skipped", "completed"]);
    expect(s.recommendations[0]).toMatchObject({ priority: "high", highImpact: true, genericHowTo: true });
    expect(s.recommendations[0].howTo).toContain("Network contain");
  });
  it("prefers pipeline structured data and fills gaps", () => {
    const s = structuredReport({ ...view, structured: { investigation: { assessment: "true_positive", confidence: 0.92, justification: "x" } } });
    expect(s.investigation?.confidence).toBe(0.92);
    expect(s.analyses).toHaveLength(6);
    expect(playbookFor("reset_credentials")).toContain("MFA");
  });
});
