import { describe, expect, it } from "vitest";
import {
  contextualCreate,
  crumbsFor,
  NAV_GROUPS,
  visibleGroups,
} from "../src/ui/nav";
import { paletteEntries } from "../src/ui/CommandPalette";

describe("navigation model", () => {
  it("covers every routed page exactly once in 3 groups, with no Threat Hunting or Attack Surface", () => {
    const items = NAV_GROUPS.flatMap((g) => g.items);
    const hrefs = items.map((i) => i.href);
    const labels = items.map((i) => i.label);
    expect(items).toHaveLength(16);
    expect(new Set(hrefs).size).toBe(hrefs.length);
    for (const route of [
      "/dashboard",
      "/ciso",
      "/risks",
      "/kpis",
      "/soc-overview",
      "/workflow",
      "/cases",
      "/attack-path",
      "/intel",
      "/detection",
      "/patch-management",
      "/endpoints",
      "/reports",
      "/operations",
      "/agents",
      "/settings",
    ]) {
      expect(hrefs).toContain(route);
    }
    expect(NAV_GROUPS[0].items[0].href).toBe("/dashboard");
    expect(NAV_GROUPS.map((g) => g.label)).toEqual([
      "Command & Posture",
      "Security Operations",
      "Endpoints & Operations",
    ]);
    expect(labels).toContain("Threat Intel");
    expect(labels.some((l) => /threat hunting/i.test(l))).toBe(false);
    expect(labels.some((l) => /attack surface/i.test(l))).toBe(false);
    expect(hrefs).not.toContain("/hunt");
    expect(hrefs).not.toContain("/inventory");
  });

  it("hides configuration from viewers only", () => {
    const has = (role: string) =>
      visibleGroups(role).some((g) =>
        g.items.some((i) => i.href === "/settings"),
      );
    expect(has("viewer")).toBe(false);
    for (const role of [
      "tenant_admin",
      "soc_manager",
      "soc_analyst",
      "security_engineer",
    ])
      expect(has(role)).toBe(true);
    expect(visibleGroups("viewer").flatMap((g) => g.items)).toHaveLength(15);
  });

  it("builds breadcrumbs from group, page and record", () => {
    expect(crumbsFor("/kpis")).toEqual([
      { label: "Command & Posture" },
      { label: "KPIs", href: "#/kpis" },
    ]);
    expect(crumbsFor("/cases", "case-1").map((c) => c.label)).toEqual([
      "Security Operations",
      "Investigations",
      "case-1",
    ]);
    expect(crumbsFor("/intel")).toEqual([
      { label: "Security Operations" },
      { label: "Threat Intel", href: "#/intel" },
    ]);
    expect(crumbsFor("/endpoints")).toEqual([
      { label: "Endpoints & Operations" },
      { label: "Endpoints", href: "#/endpoints" },
    ]);
    expect(crumbsFor("/account")[0].label).toBe("Account");
    expect(crumbsFor("/nowhere")).toEqual([]);
  });

  it("picks the contextual Create action the role may use", () => {
    expect(contextualCreate("/kpis", "tenant_admin")?.short).toBe("New KPI");
    expect(contextualCreate("/kpis", "soc_analyst")).toBeNull();
    expect(contextualCreate("/intel", "intelligence_analyst")?.href).toBe(
      "/intel",
    );
    expect(contextualCreate("/dashboard", "tenant_admin")).toBeNull();
  });

  it("palette matches deduplicated pages and excludes Threat Hunting and Attack Surface", () => {
    const all = paletteEntries("", "soc_manager");
    expect(all.filter((e) => e.id.startsWith("page:"))).toHaveLength(16);
    expect(all.some((e) => /threat hunting/i.test(e.label))).toBe(false);
    expect(all.some((e) => /attack surface/i.test(e.label))).toBe(false);

    const labels = paletteEntries("attack", "soc_manager").map((e) => e.label);
    expect(labels[0]).toBe("Attack Paths");
    expect(labels).toContain("Search investigations for “attack”");
    expect(
      paletteEntries("hunt", "soc_manager").some((e) => e.href === "/hunt"),
    ).toBe(false);
    expect(
      paletteEntries("intel", "soc_manager").some(
        (e) => e.href === "/intel" && e.label === "Threat Intel",
      ),
    ).toBe(true);
    expect(paletteEntries("", "viewer").some((e) => e.hint === "Create")).toBe(
      false,
    );
    expect(
      paletteEntries("settings", "viewer").some((e) => e.href === "/settings"),
    ).toBe(false);
  });
});
