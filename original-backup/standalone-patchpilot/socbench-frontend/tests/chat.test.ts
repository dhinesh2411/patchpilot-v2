import { describe, it, expect, vi, afterEach } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  chatStreamUrl,
  fetchChatMessages,
  fetchIngestStatus,
  isHighPriorityAlert,
  mergeChatMessage,
  parseChatSseEvent,
  sendChatMessage,
  type ChatMessage,
} from "../src/api";
import { Detail } from "../src/Detail";
import { ChatDrawer } from "../src/ChatDrawer";

const originalFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = originalFetch;
});

describe("chat and ingest api helpers", () => {
  it("loads chat messages, alerts, and recommendations for a workspace or scoped case", async () => {
    const messages: ChatMessage[] = [
      {
        id: "msg-1",
        role: "assistant",
        content: "Credential stuffing spike detected",
        caseId: "case-1",
        evidenceIds: ["ev-1"],
        createdAt: "2026-01-01T00:00:00Z",
      },
    ];
    const alerts = [
      {
        caseId: "case-1",
        title: "Credential stuffing",
        severity: "critical",
        status: "investigating",
        entity: "auth-01",
        updatedAt: "2026-01-01T00:00:00Z",
      },
    ];
    const recommendations = [
      {
        id: "rec-1",
        caseId: "case-1",
        priority: "high",
        actionType: "block_source",
        target: "203.0.113.10",
        highImpactContainment: false,
        createdAt: "2026-01-01T00:00:00Z",
      },
    ];
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ messages, alerts, recommendations }),
          { status: 200 },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ messages: [], alerts: [], recommendations: [] }),
          { status: 200 },
        ),
      );
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    expect(await fetchChatMessages()).toEqual({
      messages,
      alerts,
      recommendations,
    });
    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      "/api/chat/messages",
      expect.objectContaining({ credentials: "same-origin", cache: "no-store" }),
    );

    expect(await fetchChatMessages("case/1")).toEqual({
      messages: [],
      alerts: [],
      recommendations: [],
    });
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      "/api/chat/messages?caseId=case%2F1",
      expect.any(Object),
    );
  });

  it("posts a chat question with CSRF token and returns user and assistant messages", async () => {
    const userMsg: ChatMessage = {
      id: "msg-1",
      role: "user",
      content: "What happened?",
      caseId: "case-1",
      evidenceIds: [],
      createdAt: "2026-01-01T00:01:00Z",
    };
    const reply: ChatMessage = {
      id: "msg-2",
      role: "assistant",
      content: "Source IP 203.0.113.10 targeted /login.",
      caseId: "case-1",
      evidenceIds: ["ev-1"],
      createdAt: "2026-01-01T00:01:00Z",
    };
    const fetchMock = vi.fn().mockResolvedValueOnce(
      new Response(JSON.stringify({ user: userMsg, assistant: reply }), {
        status: 200,
      }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const result = await sendChatMessage(
      { message: "What happened?", caseId: "case-1" },
      "csrf-token-123",
    );
    expect(result).toEqual({ user: userMsg, assistant: reply });
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/chat",
      expect.objectContaining({
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": "csrf-token-123",
        },
        body: JSON.stringify({ message: "What happened?", caseId: "case-1" }),
      }),
    );
  });

  it("fetches ingest status and exposes the chat SSE stream url", async () => {
    const status = {
      healthy: true,
      totalEvents: 42,
      suspiciousEvents: 3,
      casesCreated: 2,
      lastIngestedAt: "2026-01-01T00:00:00Z",
    };
    globalThis.fetch = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify(status), { status: 200 }),
      ) as unknown as typeof fetch;

    expect(await fetchIngestStatus()).toEqual(status);
    expect(chatStreamUrl()).toBe("/api/chat/stream");
  });
});

describe("chat SSE and alert helpers", () => {
  it("parses valid SSE update payloads and rejects malformed or incomplete frames", () => {
    expect(parseChatSseEvent("not json")).toBeNull();
    expect(parseChatSseEvent(JSON.stringify({ id: "1" }))).toBeNull();
    expect(
      parseChatSseEvent(
        JSON.stringify({
          alerts: [
            {
              caseId: "case-1",
              title: "High severity alert",
              severity: "high",
              status: "investigating",
              entity: "srv-01",
              updatedAt: "2026-01-01T00:00:00Z",
            },
          ],
          recommendations: [
            {
              id: "rec-1",
              caseId: "case-1",
              priority: "high",
              actionType: "isolate_host",
              target: "srv-01",
              highImpactContainment: true,
              createdAt: "2026-01-01T00:00:00Z",
            },
          ],
        }),
      ),
    ).toEqual({
      alerts: [
        {
          caseId: "case-1",
          title: "High severity alert",
          severity: "high",
          status: "investigating",
          entity: "srv-01",
          updatedAt: "2026-01-01T00:00:00Z",
        },
      ],
      recommendations: [
        {
          id: "rec-1",
          caseId: "case-1",
          priority: "high",
          actionType: "isolate_host",
          target: "srv-01",
          highImpactContainment: true,
          createdAt: "2026-01-01T00:00:00Z",
        },
      ],
    });
  });

  it("identifies high/critical non-user alerts and deduplicates merged messages", () => {
    expect(isHighPriorityAlert({ severity: "critical" })).toBe(true);
    expect(isHighPriorityAlert({ severity: "HIGH" })).toBe(true);
    expect(isHighPriorityAlert({ severity: "medium" })).toBe(false);
    expect(
      isHighPriorityAlert({ role: "user", severity: "critical" }),
    ).toBe(false);

    const existing: ChatMessage[] = [
      {
        id: "m1",
        role: "system",
        content: "Initial",
        createdAt: "2026-01-01T00:00:00Z",
      },
    ];
    const updated = mergeChatMessage(existing, {
      id: "m1",
      role: "system",
      content: "Updated",
      createdAt: "2026-01-01T00:00:00Z",
    });
    expect(updated).toHaveLength(1);
    expect(updated[0].content).toBe("Updated");
    expect(existing[0].content).toBe("Initial");

    const appended = mergeChatMessage(updated, {
      id: "m2",
      role: "assistant",
      content: "Second",
      createdAt: "2026-01-01T00:01:00Z",
    });
    expect(appended).toHaveLength(2);
  });
});

describe("Detail prioritized defense recommendations", () => {
  it("renders prioritized recommendations-only cards with secret redaction", () => {
    const qc = new QueryClient();
    const secret = "nvapi-testKeyValue1234567890abcd";
    qc.setQueryData(["case", "case-rec"], {
      case: {
        id: "case-rec",
        title: "Suspicious lateral movement",
        entity: "srv-app-01",
        source: "edr",
        severity: "critical",
        status: "investigating",
        verdict: "true_positive",
        summary: "Confirmed credential abuse.",
        createdAt: "2026-01-01T00:00:00Z",
        updatedAt: "2026-01-01T00:00:00Z",
        closedAt: null,
      },
      techniques: [],
      evidence: [],
      timeline: [],
      reports: [],
      defenseRecommendations: [
        {
          id: "rec-low",
          category: "hardening",
          priority: "low",
          actionType: "enable_mfa",
          target: "legacy-portal",
          rationale: "Reduce future brute-force exposure.",
          highImpactContainment: false,
        },
        {
          id: "rec-crit",
          category: "containment",
          priority: "critical",
          actionType: "isolate_host",
          target: `srv-app-01 (${secret})`,
          rationale: `Active C2 beacon using ${secret}`,
          highImpactContainment: true,
        },
        {
          id: "rec-high",
          category: "network",
          priority: "high",
          actionType: "block_source",
          target: "203.0.113.55",
          rationale: "Repeated auth spray origin.",
          highImpactContainment: false,
        },
      ],
    });

    const html = renderToStaticMarkup(
      createElement(
        QueryClientProvider,
        { client: qc },
        createElement(Detail, { id: "case-rec" }),
      ),
    );

    expect(html).toContain("Defense recommendations");
    expect(html).toContain("Recommendations-only");
    expect(html).not.toContain(secret);
    expect(html).toContain("[redacted]");
    expect(html).toContain("High-impact containment");

    const critIdx = html.indexOf("Isolate host");
    const highIdx = html.indexOf("Block source");
    const lowIdx = html.indexOf("Enable mfa");
    expect(critIdx).toBeGreaterThan(-1);
    expect(highIdx).toBeGreaterThan(critIdx);
    expect(lowIdx).toBeGreaterThan(highIdx);
  });

  it("renders MITRE technique links only for http/https URLs", () => {
    const qc = new QueryClient();
    qc.setQueryData(["case", "case-mitre"], {
      case: {
        id: "case-mitre",
        title: "MITRE link check",
        entity: "host-01",
        source: "edr",
        severity: "high",
        status: "open",
        verdict: null,
        summary: null,
        createdAt: "2026-01-01T00:00:00Z",
        updatedAt: "2026-01-01T00:00:00Z",
        closedAt: null,
      },
      techniques: [
        {
          id: "T1078",
          name: "Valid Accounts",
          url: "https://attack.mitre.org/techniques/T1078/",
          evidenceId: "ev-1",
        },
        {
          id: "T1190",
          name: "Exploit Public-Facing Application",
          url: "http://attack.mitre.org/techniques/T1190/",
          evidenceId: "ev-4",
        },
        {
          id: "T1059",
          name: "Command Interpreter",
          url: "javascript:alert(1)",
          evidenceId: "ev-2",
        },
        {
          id: "T1048",
          name: "Exfiltration",
          url: "data:text/html,bad",
          evidenceId: "ev-3",
        },
        {
          id: "T1021",
          name: "Remote Services",
          url: "",
          evidenceId: "ev-5",
        },
      ],
      evidence: [],
      timeline: [],
      reports: [],
    });

    const html = renderToStaticMarkup(
      createElement(
        QueryClientProvider,
        { client: qc },
        createElement(Detail, { id: "case-mitre" }),
      ),
    );

    expect(html).toContain('href="https://attack.mitre.org/techniques/T1078/"');
    expect(html).toContain('href="http://attack.mitre.org/techniques/T1190/"');
    expect(html).toContain("<span>T1059 · Command Interpreter</span>");
    expect(html).toContain("<span>T1048 · Exfiltration</span>");
    expect(html).toContain("<span>T1021 · Remote Services</span>");
    expect(html).not.toContain("javascript:alert(1)");
    expect(html).not.toContain("data:text/html");
  });
});

describe("ChatDrawer component", () => {
  const session = {
    user: { email: "analyst@soc.local", tenant: "acme", role: "analyst" },
    csrfToken: "csrf-123",
  };

  it("renders floating toggle button when closed and unread badge when alerts exist", () => {
    const qc = new QueryClient();
    const html = renderToStaticMarkup(
      createElement(
        QueryClientProvider,
        { client: qc },
        createElement(ChatDrawer, {
          session,
          activeCaseId: null,
          initialUnread: 2,
        }),
      ),
    );
    expect(html).toContain("Security Assistant");
    expect(html).toContain("2");
    expect(html).not.toContain('role="dialog"');
  });

  it("renders open drawer with case context, redacted messages, and Q&A input", () => {
    const qc = new QueryClient();
    const secret = "sk-proj-testKeyValue1234567890abcd";
    qc.setQueryData(["chat-cases"], {
      total: 1,
      items: [
        {
          id: "case-99",
          title: `Alert ${secret}`,
          entity: "web-01",
          source: "waf",
          severity: "critical",
          status: "open",
          verdict: null,
          summary: null,
          createdAt: "2026-01-01T00:00:00Z",
          updatedAt: "2026-01-01T00:00:00Z",
          closedAt: null,
        },
      ],
    });
    qc.setQueryData(["chat-messages", "case-99"], {
      messages: [
        {
          id: "m-1",
          role: "assistant",
          content: `SQLi attempt detected with token ${secret}`,
          caseId: "case-99",
          evidenceIds: ["ev-42"],
          createdAt: "2026-01-01T00:00:00Z",
        },
      ],
      alerts: [
        {
          caseId: "case-99",
          title: `Alert ${secret}`,
          severity: "critical",
          status: "investigating",
          entity: "web-01",
          updatedAt: "2026-01-01T00:00:00Z",
        },
      ],
      recommendations: [
        {
          id: "rec-99",
          caseId: "case-99",
          priority: "high",
          actionType: "block_source",
          target: `203.0.113.5 (${secret})`,
          highImpactContainment: false,
          createdAt: "2026-01-01T00:00:00Z",
        },
      ],
    });

    const html = renderToStaticMarkup(
      createElement(
        QueryClientProvider,
        { client: qc },
        createElement(ChatDrawer, {
          session,
          activeCaseId: "case-99",
          initialOpen: true,
        }),
      ),
    );

    expect(html).toContain('role="dialog"');
    expect(html).toContain("Case context");
    expect(html).toContain("case-99");
    expect(html).toContain("#/cases/case-99");
    expect(html).toContain("ev-42");
    expect(html).toContain("Alert [redacted]");
    expect(html).toContain("Block source");
    expect(html).toContain("[redacted]");
    expect(html).not.toContain(secret);
    expect(html).toContain("Ask Security Assistant");
  });
});

describe("mutation-aware edge cases", () => {
  it("normalizes partial /chat/messages responses and forwards /chat user/assistant pairs", async () => {
    const userMsg: ChatMessage = {
      id: "m-user",
      role: "user",
      content: "Ping",
      createdAt: "2026-01-01T00:00:00Z",
    };
    const replyMsg: ChatMessage = {
      id: "m-reply",
      role: "assistant",
      content: "Pong",
      createdAt: "2026-01-01T00:00:00Z",
    };
    globalThis.fetch = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ messages: [replyMsg] }), { status: 200 }),
      )
      .mockResolvedValueOnce(new Response(JSON.stringify({}), { status: 200 }))
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ user: userMsg, assistant: replyMsg }),
          { status: 200 },
        ),
      ) as unknown as typeof fetch;

    expect(await fetchChatMessages()).toEqual({
      messages: [replyMsg],
      alerts: [],
      recommendations: [],
    });
    expect(await fetchChatMessages()).toEqual({
      messages: [],
      alerts: [],
      recommendations: [],
    });
    expect(await sendChatMessage({ message: "Ping" }, "csrf")).toEqual({
      user: userMsg,
      assistant: replyMsg,
    });
  });

  it("handles null/empty/partial SSE update payloads and low/unknown priorities", () => {
    expect(parseChatSseEvent("null")).toBeNull();
    expect(parseChatSseEvent("{}")).toBeNull();
    expect(parseChatSseEvent("[]")).toBeNull();
    const minimal = parseChatSseEvent(JSON.stringify({ alerts: [] }));
    expect(minimal).toEqual({
      alerts: [],
      recommendations: [],
    });
    expect(
      isHighPriorityAlert({ role: "assistant", severity: "critical" }),
    ).toBe(true);
    expect(isHighPriorityAlert({ role: "system", severity: null })).toBe(false);
    expect(isHighPriorityAlert({ role: "system", severity: "low" })).toBe(
      false,
    );
  });

  it("sorts unknown recommendation priority after low and omits high-impact badge when false", () => {
    const qc = new QueryClient();
    qc.setQueryData(["case", "case-edge"], {
      case: {
        id: "case-edge",
        title: "Port scan",
        entity: "fw-01",
        source: "firewall",
        severity: "low",
        status: "open",
        verdict: null,
        summary: null,
        createdAt: "2026-01-01T00:00:00Z",
        updatedAt: "2026-01-01T00:00:00Z",
        closedAt: null,
      },
      techniques: [],
      evidence: [],
      timeline: [],
      reports: [],
      defenseRecommendations: [
        {
          id: "rec-unknown",
          category: "audit",
          priority: "info",
          actionType: "log_review",
          target: "fw-01",
          rationale: "Review baseline traffic.",
          highImpactContainment: false,
        },
        {
          id: "rec-crit",
          category: "network",
          priority: "critical",
          actionType: "block_ip",
          target: "198.51.100.7",
          rationale: "Active scanner.",
          highImpactContainment: false,
        },
      ],
    });

    const html = renderToStaticMarkup(
      createElement(
        QueryClientProvider,
        { client: qc },
        createElement(Detail, { id: "case-edge" }),
      ),
    );

    expect(html).not.toContain("High-impact containment");
    const critIdx = html.indexOf("Block ip");
    const infoIdx = html.indexOf("Log review");
    expect(critIdx).toBeGreaterThan(-1);
    expect(infoIdx).toBeGreaterThan(critIdx);
  });

  it("renders backend recommendations field and handles missing priority safely", () => {
    const qc = new QueryClient();
    qc.setQueryData(["case", "case-backend"], {
      case: {
        id: "case-backend",
        title: "Credential stuffing",
        entity: "auth-01",
        source: "ingest",
        severity: "high",
        status: "open",
        verdict: null,
        summary: null,
        createdAt: "2026-01-01T00:00:00Z",
        updatedAt: "2026-01-01T00:00:00Z",
        closedAt: null,
      },
      techniques: [],
      evidence: [],
      timeline: [],
      reports: [],
      recommendations: [
        {
          id: "rec-no-prio",
          category: "hardening",
          priority: undefined as unknown as string,
          actionType: "audit_logs",
          target: "auth-01",
          rationale: "Fallback priority handling.",
        },
        {
          id: "rec-hi",
          category: "network",
          priority: "high",
          actionType: "rate_limit",
          target: "203.0.113.9",
          rationale: "Throttle auth bursts.",
          highImpactContainment: false,
        },
      ],
    });

    const html = renderToStaticMarkup(
      createElement(
        QueryClientProvider,
        { client: qc },
        createElement(Detail, { id: "case-backend" }),
      ),
    );

    expect(html).toContain("Defense recommendations");
    expect(html).toContain("Rate limit");
    expect(html).toContain("Audit logs");
    expect(html.indexOf("Rate limit")).toBeLessThan(html.indexOf("Audit logs"));
  });

  it("parses recommendations-only SSE update frames and accepts backend ingest status shape", async () => {
    const recsOnly = parseChatSseEvent(
      JSON.stringify({
        recommendations: [
          {
            id: "rec-sse-1",
            caseId: "case-1",
            priority: "critical",
            actionType: "isolate_host",
            target: "web-01",
            highImpactContainment: true,
            createdAt: "2026-01-01T00:00:00Z",
          },
        ],
      }),
    );
    expect(recsOnly).toEqual({
      alerts: [],
      recommendations: [
        {
          id: "rec-sse-1",
          caseId: "case-1",
          priority: "critical",
          actionType: "isolate_host",
          target: "web-01",
          highImpactContainment: true,
          createdAt: "2026-01-01T00:00:00Z",
        },
      ],
    });

    const backendStatus = {
      status: "ready",
      threshold: 40,
      totalEvents: 10,
      promotedCases: 2,
      bySourceType: { firewall: 6, auth: 4 },
      bySeverityLevel: { "4": 2, "1": 8 },
      lastIngestedAt: 1735689600,
    };
    globalThis.fetch = vi.fn().mockResolvedValueOnce(
      new Response(JSON.stringify(backendStatus), { status: 200 }),
    ) as unknown as typeof fetch;
    expect(await fetchIngestStatus()).toEqual(backendStatus);
  });
});
