import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createElement, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import * as consoleData from "../src/console/data";
import {
  SUPPORTED_ENDPOINTS,
  SUPPORTED_ENDPOINT_IDS,
} from "../src/console/data";
import {
  ENDPOINT_COLORS,
  OrbitalDynamicRadar,
  PipelineHeroFlow,
  SemiArcGauge,
  type PipelineEndpointDatum,
} from "../src/console/AnimatedCharts";
import { CommandCenterHero } from "../src/console/CommandCenterHero";
import { EndpointsView } from "../src/console/EndpointsView";
import { Dashboard } from "../src/Dashboard";
import { Agents } from "../src/Agents";
import { Detection } from "../src/Detection";
import { Research } from "../src/Research";
import { AppHeader, Sidebar, type ShellNav } from "../src/ui/AppHeader";
import { paletteEntries } from "../src/ui/CommandPalette";

function renderWithQuery(node: ReactNode): string {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return renderToStaticMarkup(
    createElement(QueryClientProvider, { client }, node),
  );
}

const mockNav: ShellNav = {
  collapsed: false,
  setCollapsed: () => {},
  open: false,
  setOpen: () => {},
};

const mockEndpoints: PipelineEndpointDatum[] = SUPPORTED_ENDPOINTS.map(
  (ep, i) => ({
    id: ep.id,
    name: ep.name,
    shortName: ep.shortName,
    color: ENDPOINT_COLORS[ep.id],
    ingestedEvents: (i + 1) * 12,
    openCases: i,
    totalCases: i + 1,
    connectorState: ep.id === "beh" ? "healthy" : "configured",
  }),
);

afterEach(() => {
  vi.restoreAllMocks();
});

describe("Supported endpoints & removal of demo/Attack Surface exports", () => {
  it("exports ONLY the 4 supported endpoints with exact IDs and labels", () => {
    expect(SUPPORTED_ENDPOINTS).toHaveLength(4);
    expect(SUPPORTED_ENDPOINT_IDS).toEqual([
      "beh",
      "chaos-game",
      "upg",
      "chaos-game-gitlab",
    ]);
    expect(SUPPORTED_ENDPOINTS.map((e) => e.name)).toEqual([
      "BEH from CrowdStrike",
      "Chaos Game",
      "UPG",
      "GitLab Server for Chaos Game",
    ]);

    expect("ATTACK_SURFACE_SUMMARY" in consoleData).toBe(false);
    expect("ENDPOINTS_SUMMARY" in consoleData).toBe(false);
  });

  it("excludes Threat Hunting and Attack Surface from command palette entries", () => {
    const entries = paletteEntries("", "soc_manager");
    expect(entries.some((e) => /attack surface/i.test(e.label))).toBe(false);
    expect(entries.some((e) => /threat hunt/i.test(e.label))).toBe(false);
    expect(entries.some((e) => e.href === "/endpoints")).toBe(true);
    expect(entries.some((e) => e.href === "/intel")).toBe(true);
  });
});

describe("AnimatedCharts components render SSR-safely with 4-endpoint restriction", () => {
  it("renders PipelineHeroFlow with 3-stage pipeline, 4 endpoints, and severity threads", () => {
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});

    const html = renderToStaticMarkup(
      createElement(PipelineHeroFlow, {
        endpoints: mockEndpoints,
        selectedEndpoint: "all",
        telemetryTotal: 120,
        totalCases: 14,
        autoClosed: 8,
        manualCases: 6,
        resolvedCases: 10,
        openCases: 4,
        severityCounts: { C: 1, H: 1, M: 1, L: 1 },
        severityFilter: "all",
        onOpenDynamicView: () => {},
      }),
    );

    expect(html).toContain("4 ENDPOINTS");
    expect(html).toContain("CORRELATION ENGINE");
    expect(html).toContain("100% AUTONOMOUS RESOLUTION");
    expect(html).toContain("TELEMETRY");
    expect(html).toContain("AUTONOMOUS AI");
    expect(html).toContain("100% AUTO");
    expect(html).not.toContain("ANALYST /");
    expect(html).toContain("RESOLVED");
    expect(html).toContain("OPEN CASES");
    expect(html).toContain("<animateMotion");
    expect(html).toContain("<animateTransform");
    expect(html).not.toContain("<feGaussianBlur");
    expect(html).toContain("#/cases?severity=critical");
    expect(html).toContain("#/cases?severity=high");
    expect(html).toContain("#/cases?severity=medium");
    expect(html).toContain("#/cases?severity=low");
    for (const ep of SUPPORTED_ENDPOINTS) {
      expect(html).toContain(ep.name);
    }
    expect(/xsiam|cortex/i.test(html)).toBe(false);
    expect(errSpy).not.toHaveBeenCalled();
    expect(warnSpy).not.toHaveBeenCalled();
  });

  it("renders OrbitalDynamicRadar with 4 endpoint quadrants and orbital case badges", () => {
    const html = renderToStaticMarkup(
      createElement(OrbitalDynamicRadar, {
        endpoints: mockEndpoints,
        recentCases: [
          {
            id: "case-1",
            title: "Suspicious process execution",
            severity: "critical",
            status: "open",
            entity: "beh-host-01",
            updatedAt: "2026-12-14T12:00:00Z",
          },
        ],
        autonomyRatePct: 78,
        openCases: 3,
        severityFilter: "all",
        endpointFilter: "all",
      }),
    );

    expect(html).toContain("78%");
    expect(html).toContain("AUTONOMOUS");
    expect(html).toContain("3 OPEN CASES");
    expect(html).toContain("#/cases/case-1");
    expect(html).toContain("<animateMotion");
    expect(html).toContain("<animateTransform");
    expect(html).not.toContain("<feGaussianBlur");
    for (const ep of SUPPORTED_ENDPOINTS) {
      expect(html).toContain(ep.shortName);
    }
    expect(/xsiam|cortex/i.test(html)).toBe(false);
  });

  it("renders SemiArcGauge with score, max, band, and breakdown rows", () => {
    const html = renderToStaticMarkup(
      createElement(SemiArcGauge, {
        value: 742,
        max: 900,
        band: "good",
        rows: [
          { label: "Enterprise risk score", value: "24/100" },
          { label: "Risk factors measured", value: "100%" },
        ],
      }),
    );

    expect(html).toContain("742");
    expect(html).toContain("/ 900");
    expect(html).toContain("GOOD");
    expect(html).toContain("Enterprise risk score");
    expect(html).toContain("24/100");
    expect(html).toContain("100%");
  });
});

describe("Live SOC views render cleanly without demo data or legacy brand traces", () => {
  it("renders Sidebar and AppHeader with Defentra branding and Next-Gen SIEM badge", () => {
    const shellHtml = renderWithQuery(
      createElement(
        "div",
        { className: "shell" },
        createElement(Sidebar, {
          current: "/dashboard",
          role: "tenant_admin",
          tenant: "local",
          nav: mockNav,
        }),
        createElement(AppHeader, {
          current: "/dashboard",
          caseId: "",
          email: "admin@example.test",
          role: "tenant_admin",
          nav: mockNav,
          onLogout: () => {},
        }),
      ),
    );
    expect(shellHtml).toContain("Defentra");
    expect(shellHtml).not.toContain("Autonomous SOC Workbench");
    expect(shellHtml).not.toContain("CrowdStrike Falcon");
    expect(shellHtml).toContain("Next-Gen SIEM");
    expect(/xsiam|cortex/i.test(shellHtml)).toBe(false);
  });

  it("renders CommandCenterHero with 5-KPI sparkline strip, pill filters, and the 4 supported endpoints", () => {
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});

    const heroHtml = renderWithQuery(createElement(CommandCenterHero));
    expect(heroHtml).toContain("SOC Command Center");
    expect(heroHtml).toContain("Telemetry Ingestion");
    expect(heroHtml).toContain("Case Intake");
    expect(heroHtml).toContain("Total Open Cases");
    expect(heroHtml).toContain("Autonomous Closures");
    expect(heroHtml).toContain("Connectors in Error");
    expect(heroHtml).toContain("Dynamic View");
    expect(heroHtml).toContain("BEH from CrowdStrike");
    expect(heroHtml).toContain("Chaos Game");
    expect(heroHtml).toContain("UPG");
    expect(heroHtml).toContain("GitLab Server for Chaos Game");

    for (const banned of [
      "186,423",
      "2,918",
      "22,890",
      "347 GB",
      "48127",
      "Palo Alto NGFW",
      "Proofpoint",
      "Okta",
      "WS-FIN-0142",
      "e.walker",
      "Attack Surface",
    ]) {
      expect(heroHtml).not.toContain(banned);
    }
    expect(/xsiam|cortex/i.test(heroHtml)).toBe(false);

    expect(errSpy).not.toHaveBeenCalled();
    expect(warnSpy).not.toHaveBeenCalled();
  });

  it("renders Dashboard with Executive Dashboard heading and CommandCenterHero", () => {
    const dashHtml = renderWithQuery(
      createElement(Dashboard, { email: "analyst@example.test" }),
    );
    expect(dashHtml).toContain("<h1>Executive Dashboard</h1>");
    expect(dashHtml).toContain("SOC Command Center");
    expect(dashHtml).toContain("Security Rating");
    expect(/xsiam|cortex/i.test(dashHtml)).toBe(false);
  });

  it("renders EndpointsView with telemetry coverage row, only the 4 endpoints, and CrowdStrikeCard", () => {
    const endpointsHtml = renderWithQuery(createElement(EndpointsView));
    expect(endpointsHtml).toContain("<h1>Endpoints</h1>");
    expect(endpointsHtml).toContain("Connector Health");
    expect(endpointsHtml).toContain("Per-Endpoint Event");
    expect(endpointsHtml).toContain("7d Telemetry Velocity");
    expect(endpointsHtml).toContain("BEH from CrowdStrike");
    expect(endpointsHtml).toContain("Chaos Game");
    expect(endpointsHtml).toContain("UPG");
    expect(endpointsHtml).toContain("GitLab Server for Chaos Game");
    expect(endpointsHtml).toContain("CrowdStrike Falcon");
    expect(endpointsHtml).not.toContain("22,890");
    expect(endpointsHtml).not.toContain("Attack Surface");
    expect(endpointsHtml).not.toContain("ClashGame");
    expect(/xsiam|cortex/i.test(endpointsHtml)).toBe(false);
  });

  it("renders Threat Intel labels on Research, Detection, and Agents", () => {
    const researchHtml = renderWithQuery(
      createElement(Research, {
        session: {
          csrfToken: "tok",
          user: {
            email: "analyst@example.test",
            tenant: "t1",
            role: "soc_analyst",
          },
        },
      }),
    );
    expect(researchHtml).toContain("<h1>Threat Intel</h1>");
    expect(researchHtml).toContain("Indicator or research objective");
    expect(researchHtml).not.toMatch(/threat hunting|attack surface/i);
    expect(/xsiam|cortex/i.test(researchHtml)).toBe(false);

    const detectionHtml = renderWithQuery(createElement(Detection));
    expect(detectionHtml).toContain("Threat Intel");
    expect(detectionHtml).not.toMatch(/threat hunt|clashgame|attack surface/i);
    expect(/xsiam|cortex/i.test(detectionHtml)).toBe(false);

    const agentsHtml = renderWithQuery(createElement(Agents));
    expect(agentsHtml).toContain("Agents &amp; Policies");
    expect(agentsHtml).toContain("Threat Intel Correlation");
    expect(agentsHtml).toContain("Policy &amp; Bindings");
    expect(agentsHtml).not.toMatch(/threat hunting|attack surface/i);
    expect(/xsiam|cortex/i.test(agentsHtml)).toBe(false);
  });
});
