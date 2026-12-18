import { describe, expect, it } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import {
  band,
  changeText,
  defaultPanels,
  duration,
  lastDays,
  move,
  normalizePanels,
  presetOf,
  rangeError,
  thresholdError,
} from "../src/ui/logic";
import { RiskPill, RiskTile } from "../src/ui/RiskTile";
import { FilterChipGroup } from "../src/ui/FilterChipGroup";
import { DataTable } from "../src/ui/DataTable";
import { sortRisks } from "../src/Risks";
import { rulesError } from "../src/Settings";
import type { RiskItem } from "../src/api";

const now = new Date("2026-12-10T15:00:00Z");

describe("date ranges", () => {
  it("builds inclusive windows ending today (UTC)", () => {
    expect(lastDays(7, now)).toEqual({ from: "2026-12-04", to: "2026-12-10" });
    expect(lastDays(1, now)).toEqual({ from: "2026-12-10", to: "2026-12-10" });
  });
  it("validates From/To", () => {
    expect(rangeError("2026-12-01", "2026-12-10")).toBe("");
    expect(rangeError("2026-12-11", "2026-12-10")).toMatch(/on or before/);
    expect(rangeError("", "2026-12-10")).toMatch(/both dates/);
    expect(rangeError("2024-01-01", "2026-12-10")).toMatch(/at most/);
  });
  it("recognises presets and custom ranges", () => {
    expect(presetOf("2026-12-04", "2026-12-10", now)).toBe("7");
    expect(presetOf("2026-12-02", "2026-12-10", now)).toBe("custom");
  });
});

describe("reorder and thresholds", () => {
  it("moves items without mutating the input", () => {
    const list = ["a", "b", "c", "d"];
    expect(move(list, 0, 2)).toEqual(["b", "c", "a", "d"]);
    expect(move(list, 3, 0)).toEqual(["d", "a", "b", "c"]);
    expect(move(list, 1, 99)).toEqual(["a", "c", "d", "b"]);
    expect(list).toEqual(["a", "b", "c", "d"]);
  });
  it("requires increasing numeric thresholds", () => {
    expect(thresholdError(1, 5, 10)).toBe("");
    expect(thresholdError(5, 5, 10)).toMatch(/increase/);
    expect(thresholdError(NaN, 5, 10)).toMatch(/number/);
  });
  it("bands values and leaves missing data unbanded", () => {
    expect(band(null, 1, 5, 10)).toBeNull();
    expect(band(0, 1, 5, 10)).toBe("below");
    expect(band(6, 1, 5, 10)).toBe("mid");
    expect(band(10, 1, 5, 10)).toBe("high");
  });
});

describe("text helpers", () => {
  it("describes change versus yesterday", () => {
    expect(changeText(null)).toBe("No comparison yet");
    expect(changeText(-25)).toBe("25% improvement from yesterday");
    expect(changeText(300)).toBe("300% more than yesterday");
    expect(changeText(0)).toMatch(/No change/);
  });
  it("formats second-based metrics", () => {
    expect(duration(42)).toBe("42 s");
    expect(duration(202)).toBe("3 min 22 s");
    expect(duration(7260)).toBe("2 h 1 min");
  });
});

describe("overview panel preferences", () => {
  it("defaults with unconnected panels off", () => {
    const d = defaultPanels();
    expect(d.find((p) => p.key === "compliance")?.on).toBe(false);
    expect(d.find((p) => p.key === "rating")?.on).toBe(true);
  });
  it("keeps stored order, drops unknown keys and appends new panels", () => {
    const out = normalizePanels([{ key: "peers", on: false }, { key: "bogus", on: true }, { key: "rating", on: true }]);
    expect(out.slice(0, 2)).toEqual([
      { key: "peers", on: false },
      { key: "rating", on: true },
    ]);
    expect(out).toHaveLength(defaultPanels().length);
    expect(normalizePanels("garbage")).toEqual(defaultPanels());
  });
});

describe("risks and settings", () => {
  const row = (id: string, indicator: RiskItem["indicator"], createdAt: string, title = id): RiskItem => ({
    id, title, indicator, severity: "high", riskType: "x", department: "d", source: "s", entity: null, status: "open", createdAt,
  });
  it("sorts by indicator rank and by time", () => {
    const rows = [row("a", "low", "2026-12-01T00:00:00Z"), row("b", "high", "2026-12-03T00:00:00Z"), row("c", "mid", "2026-12-02T00:00:00Z")];
    expect(sortRisks(rows, { key: "indicator", dir: "desc" }).map((r) => r.id)).toEqual(["b", "c", "a"]);
    expect(sortRisks(rows, { key: "createdAt", dir: "asc" }).map((r) => r.id)).toEqual(["a", "c", "b"]);
  });
  it("validates department rules", () => {
    expect(rulesError([{ prefix: "FIN", department: "Finance" }])).toBe("");
    expect(rulesError([{ prefix: "FIN", department: "" }])).toMatch(/department/);
    expect(rulesError([{ prefix: "fin", department: "A" }, { prefix: "FIN", department: "B" }])).toMatch(/twice/);
    expect(rulesError([{ prefix: "bad prefix", department: "A" }])).toMatch(/prefix/);
  });
});

describe("components", () => {
  it("never conveys risk level by colour alone", () => {
    const html = renderToStaticMarkup(createElement(RiskPill, { level: "high" }));
    expect(html).toContain("High");
    expect(html).toContain("<svg");
  });
  it("renders a tile with count and change text", () => {
    const html = renderToStaticMarkup(createElement(RiskTile, { level: "mid", count: 7, changePct: -50, href: "#/risks?indicator=mid" }));
    expect(html).toContain("Mid Risks");
    expect(html).toContain(">7<");
    expect(html).toContain("50% improvement from yesterday");
    expect(html).toContain('href="#/risks?indicator=mid"');
  });
  it("marks the selected chip with aria-pressed", () => {
    const html = renderToStaticMarkup(
      createElement(FilterChipGroup, { label: "Sources", value: "edr", onChange: () => {}, options: [{ key: "edr", label: "EDR", count: 3 }] }),
    );
    expect(html).toMatch(/aria-pressed="true"[^>]*>EDR/);
    expect(html).toMatch(/aria-pressed="false"[^>]*>All/);
  });
  it("shows sort state and an empty message", () => {
    const html = renderToStaticMarkup(
      createElement(DataTable<{ id: string }>, {
        caption: "t",
        rows: [],
        rowKey: (r) => r.id,
        columns: [{ key: "id", header: "ID", sortable: true, render: (r) => r.id }],
        sort: { key: "id", dir: "asc" },
        onSort: () => {},
        empty: "Nothing here",
      }),
    );
    expect(html).toContain('aria-sort="ascending"');
    expect(html).toContain("Nothing here");
  });
});
