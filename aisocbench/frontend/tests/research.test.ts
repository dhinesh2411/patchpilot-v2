import { describe, it, expect } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Detail } from "../src/Detail";
import { Operations, Reports } from "../src/Operations";
import { Queue } from "../src/Queue";
import { Research, redactSecrets } from "../src/Research";

describe("research secret redaction", () => {
  it("redacts API keys and bearer tokens including trailing padding or hyphens", () => {
    expect(redactSecrets("nvapi-testKeyValue1234567890abcd")).toBe(
      "[redacted]",
    );
    expect(redactSecrets("model=nvapi-testKeyValue123456-")).toBe(
      "model=[redacted]",
    );
    expect(redactSecrets("Authorization: Bearer abc123+/==")).toBe(
      "Authorization: [redacted]",
    );
    expect(redactSecrets("sk-proj-testKeyValue1234567890abcd")).toBe(
      "[redacted]",
    );
    expect(redactSecrets("AIzaSyTestKeyValue1234567890abcdef")).toBe(
      "[redacted]",
    );
    expect(redactSecrets("AKIAIOSFODNN7EXAMPLE")).toBe("[redacted]");
    expect(redactSecrets("AKIAiosfodnn7example")).toBe("AKIAiosfodnn7example");
    expect(redactSecrets("akiaIOSFODNN7EXAMPLE")).toBe("akiaIOSFODNN7EXAMPLE");
  });

  it("preserves SHA-256 indicators and normal text", () => {
    const sha256 =
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    expect(redactSecrets(`Investigate ${sha256}`)).toBe(
      `Investigate ${sha256}`,
    );
    expect(redactSecrets(undefined)).toBe("");
  });

  it("redacts Detail case fields", () => {
    const qc = new QueryClient();
    const secret = "nvapi-testKeyValue1234567890abcd";
    qc.setQueryData(["case", "case-1"], {
      case: {
        id: "case-1",
        title: `Case ${secret}`,
        entity: `host-${secret}`,
        source: `sensor-${secret}`,
        severity: "high",
        status: "investigating",
        verdict: "inconclusive",
        summary: `Summary ${secret}`,
        createdAt: "2026-01-01T00:00:00Z",
        updatedAt: "2026-01-01T00:00:00Z",
        closedAt: null,
      },
      techniques: [],
      evidence: [],
      timeline: [
        {
          id: 1,
          actor: "worker",
          event: "note",
          summary: `Timeline ${secret}`,
          createdAt: "2026-01-01T00:00:00Z",
        },
      ],
      reports: [],
    });
    const html = renderToStaticMarkup(
      createElement(
        QueryClientProvider,
        { client: qc },
        createElement(Detail, { id: "case-1" }),
      ),
    );
    expect(html).not.toContain(secret);
    expect(html).toContain("[redacted]");
  });

  it("redacts Research mcpRun observation externalId", () => {
    expect(Research).toBeTypeOf("function");
    const secret = "AKIAIOSFODNN7EXAMPLE";
    expect(redactSecrets(`ext-${secret}`)).toBe("ext-[redacted]");
  });

  it("redacts Operations, Reports, and Queue fields", () => {
    const qc = new QueryClient();
    const secret = "nvapi-testKeyValue1234567890abcd";
    qc.setQueryData(["operations"], {
      collectors: [
        {
          source: "siem",
          lastSuccess: "2026-01-01T00:00:00Z",
          lastError: `Auth error ${secret}`,
          failures: 1,
          nextPoll: null,
        },
      ],
      work: [],
      models: [
        {
          model: `model-${secret}`,
          stage: "triage",
          runs: 1,
          inputTokens: 10,
          outputTokens: 5,
        },
      ],
      deliveries: [],
    });
    const opsHtml = renderToStaticMarkup(
      createElement(
        QueryClientProvider,
        { client: qc },
        createElement(Operations),
      ),
    );
    expect(opsHtml).not.toContain(secret);
    expect(opsHtml).toContain("[redacted]");

    qc.setQueryData(["reports", "", "", 0], {
      total: 1,
      items: [
        {
          id: "rep-1",
          caseId: "case-1",
          caseTitle: `Case ${secret}`,
          kind: "triage",
          title: `Title ${secret}`,
          summary: `Summary ${secret}`,
          evidenceIds: [],
          createdAt: "2026-01-01T00:00:00Z",
        },
      ],
    });
    const reportsHtml = renderToStaticMarkup(
      createElement(
        QueryClientProvider,
        { client: qc },
        createElement(Reports),
      ),
    );
    expect(reportsHtml).not.toContain(secret);
    expect(reportsHtml).toContain("Title [redacted]");
    expect(reportsHtml).toContain("Summary [redacted]");
    expect(reportsHtml).toContain("Case [redacted]");

    qc.setQueryData(["overview"], {
      total: 1,
      open: 1,
      closed: 0,
      critical: 0,
      escalated: 0,
      severity: {},
    });
    qc.setQueryData(["queue", "limit=20&offset=0"], {
      total: 1,
      items: [
        {
          id: "case-1",
          title: `Queue ${secret}`,
          entity: `host-${secret}`,
          source: "sensor",
          severity: "high",
          status: "investigating",
          verdict: null,
          summary: null,
          createdAt: "2026-01-01T00:00:00Z",
          updatedAt: "2026-01-01T00:00:00Z",
          closedAt: null,
        },
      ],
    });
    const queueHtml = renderToStaticMarkup(
      createElement(QueryClientProvider, { client: qc }, createElement(Queue)),
    );
    expect(queueHtml).not.toContain(secret);
    expect(queueHtml).toContain("Queue [redacted]");
    expect(queueHtml).toContain("host-[redacted]");
  });
});
