import { describe, expect, it } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { Chip, testSummary } from "../src/CrowdStrike";
import type { CrowdStrikeTest } from "../src/api";

const done = (result: CrowdStrikeTest["result"]): CrowdStrikeTest => ({
  id: "t",
  state: "done",
  ok: false,
  result,
});

describe("CrowdStrike Test Connection summary", () => {
  it("reports pending and expired runs", () => {
    expect(testSummary({ id: "t", state: "pending" }).tone).toBe("warn");
    expect(testSummary({ id: "t", state: "expired" }).text).toMatch(
      /did not answer/,
    );
  });
  it("names the failing Falcon API step", () => {
    const s = testSummary(
      done({
        api: {
          reachable: true,
          probe: {
            ok: false,
            step: "authentication",
            reason: "Falcon authentication failed (401)",
          },
        },
      }),
    );
    expect(s).toEqual({
      tone: "bad",
      text: "Falcon API failed at Authentication: Falcon authentication failed (401).",
    });
  });
  it("separates an MCP problem from a working API", () => {
    const s = testSummary(
      done({
        api: { reachable: true, probe: { ok: true, step: "alert_query" } },
        mcp: {
          enabled: true,
          reachable: false,
          error: "Falcon MCP unavailable: endpoint_unavailable",
        },
      }),
    );
    expect(s.tone).toBe("warn");
    expect(s.text).toMatch(
      /^Falcon API OK\. Falcon MCP Falcon MCP unavailable/,
    );
  });
  it("confirms a fully working connection", () => {
    const s = testSummary(
      done({
        api: { reachable: true, probe: { ok: true, step: "alert_query" } },
        mcp: { enabled: true, reachable: true, falconConnected: true },
      }),
    );
    expect(s).toEqual({
      tone: "ok",
      text: "Falcon API authenticated and the alert query succeeded; Falcon MCP connected.",
    });
  });
  it("renders chips with tone attributes", () => {
    expect(
      renderToStaticMarkup(
        createElement(Chip, { tone: "bad", children: "Down" }),
      ),
    ).toBe('<span class="status-chip" data-tone="bad">Down</span>');
    expect(
      renderToStaticMarkup(createElement(Chip, { tone: "ok", children: "Up" })),
    ).toContain('data-ok="true"');
  });
});
