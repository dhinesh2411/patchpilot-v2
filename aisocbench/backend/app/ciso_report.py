"""Render the CISO intelligence overview as a board-ready PDF (reportlab, built-in fonts only).

Every figure comes from ciso.overview(); measurements without data are printed as "Not measured" or
"Insufficient data" rather than being estimated.
"""
from html import escape
from io import BytesIO

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas as pdfcanvas
from reportlab.platypus import (BaseDocTemplate, CondPageBreak, Frame, KeepTogether, NextPageTemplate, PageTemplate, Paragraph,
                                Spacer, Table, TableStyle)

from .research_agent import redact

INK = colors.HexColor("#0f172a")
MUTED = colors.HexColor("#475569")
FAINT = colors.HexColor("#94a3b8")
LINE = colors.HexColor("#e2e8f0")
PANEL = colors.HexColor("#f8fafc")
BAND = colors.HexColor("#0b1424")
ACCENT = colors.HexColor("#2563eb")
TRACK = colors.HexColor("#e2e8f0")
CLASS_COLOR = {"low": colors.HexColor("#15803d"), "moderate": colors.HexColor("#2563eb"),
               "elevated": colors.HexColor("#ca8a04"), "high": colors.HexColor("#ea580c"),
               "critical": colors.HexColor("#dc2626")}
SEVERITY = {"critical": colors.HexColor("#dc2626"), "high": colors.HexColor("#ea580c"),
            "medium": colors.HexColor("#ca8a04"), "low": colors.HexColor("#2563eb")}
STATUS_TEXT = {"measured": "Measured", "insufficient_data": "Insufficient data", "not_measured": "Not measured"}
W, H = A4
MARGIN = 18 * mm
BAND_H = 70 * mm
CONTENT_W = W - 2 * MARGIN


def clean(value) -> str:
    text = "".join(c for c in redact(str(value if value is not None else "")) if c.isprintable() or c == "\n")
    text = text.replace("→", "->").replace("…", "...").replace("—", "-").replace("–", "-")
    return text.encode("cp1252", "replace").decode("cp1252")


def stamp(value) -> str:
    value = str(value or "")
    return (value[:10] + " " + value[11:16] + " UTC") if len(value) >= 16 and value[10] == "T" else (value or "-")


def hexval(color) -> str:
    return color.hexval().replace("0x", "#")


S = {
    "kicker": ParagraphStyle("kicker", fontName="Helvetica-Bold", fontSize=8, leading=10,
                             textColor=colors.HexColor("#93c5fd")),
    "h1": ParagraphStyle("h1", fontName="Helvetica-Bold", fontSize=22, leading=26, textColor=colors.white),
    "bandmeta": ParagraphStyle("bandmeta", fontName="Helvetica", fontSize=9, leading=13,
                               textColor=colors.HexColor("#cbd5e1")),
    "section": ParagraphStyle("section", fontName="Helvetica-Bold", fontSize=13, leading=17, textColor=INK,
                              spaceBefore=16, spaceAfter=6),
    "body": ParagraphStyle("body", fontName="Helvetica", fontSize=9.5, leading=13.5, textColor=INK, spaceAfter=4),
    "lead": ParagraphStyle("lead", fontName="Helvetica", fontSize=11, leading=16, textColor=INK, spaceAfter=5),
    "small": ParagraphStyle("small", fontName="Helvetica", fontSize=8, leading=11, textColor=MUTED),
    "cell": ParagraphStyle("cell", fontName="Helvetica", fontSize=8.5, leading=11.5, textColor=INK),
    "cellb": ParagraphStyle("cellb", fontName="Helvetica-Bold", fontSize=8.5, leading=11.5, textColor=INK),
    "head": ParagraphStyle("head", fontName="Helvetica-Bold", fontSize=7.5, leading=10, textColor=MUTED),
    "label": ParagraphStyle("label", fontName="Helvetica-Bold", fontSize=7, leading=9, textColor=MUTED),
    "value": ParagraphStyle("value", fontName="Helvetica-Bold", fontSize=11, leading=14, textColor=INK),
    "score": ParagraphStyle("score", fontName="Helvetica-Bold", fontSize=34, leading=38, textColor=INK),
}


def P(text, style="body", raw=False):
    return Paragraph(text if raw else escape(clean(text)).replace("\n", "<br/>"), S[style])


def section(title, room=45 * mm):
    """Section heading that starts a new page only when too little room is left for the heading and some rows."""
    return [CondPageBreak(room), P(title, "section")]


def glance(pairs):
    cells = [[P(k.upper(), "label"), P(v, "value")] for k, v in pairs]
    rows = [cells[i:i + 4] + [""] * (4 - len(cells[i:i + 4])) for i in range(0, len(cells), 4)]
    t = Table(rows, colWidths=[CONTENT_W / 4] * 4)
    t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0),
                           ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 8)]))
    return t


def grid(rows, widths, header=True):
    t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    style = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 6),
             ("RIGHTPADDING", (0, 0), (-1, -1), 6), ("TOPPADDING", (0, 0), (-1, -1), 5),
             ("BOTTOMPADDING", (0, 0), (-1, -1), 5), ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE)]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef2f7")),
                  ("LINEBELOW", (0, 0), (-1, 0), 0.8, colors.HexColor("#cbd5e1"))]
    for i in range(2 if header else 1, len(rows), 2):
        style.append(("BACKGROUND", (0, i), (-1, i), PANEL))
    t.setStyle(TableStyle(style))
    return t


class Bar(Table):
    """A thin horizontal bar scaled to a 0-max value; draws nothing filled when the value is missing."""

    def __init__(self, value, maximum, color, width=60 * mm):
        filled = 0 if not value or not maximum else max(0.02, min(1.0, value / maximum))
        cols = [width * filled, width * (1 - filled)] if filled else [width]
        super().__init__([[""] * len(cols)], colWidths=cols, rowHeights=[2.4 * mm])
        style = [("BACKGROUND", (0, 0), (0, 0), color if filled else TRACK)]
        if filled and len(cols) == 2:
            style.append(("BACKGROUND", (1, 0), (1, 0), TRACK))
        self.setStyle(TableStyle(style + [("LEFTPADDING", (0, 0), (-1, -1), 0),
                                          ("RIGHTPADDING", (0, 0), (-1, -1), 0)]))


class Numbered(pdfcanvas.Canvas):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._pages = []

    def showPage(self):
        self._pages.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._pages)
        for state in self._pages:
            self.__dict__.update(state)
            self.setFont("Helvetica", 7.5)
            self.setFillColor(FAINT)
            self.drawRightString(W - MARGIN, 10 * mm, f"Page {self._pageNumber} of {total}")
            super().showPage()
        super().save()


def kpi_value(k):
    if k["status"] != "measured" or k["value"] is None:
        return STATUS_TEXT.get(k["status"], "Not measured")
    v, unit = k["value"], k["unit"]
    if unit == "percent":
        return f"{v:g}%"
    if unit == "seconds":
        minutes = round(v / 60)
        return f"{minutes} min" if minutes < 120 else f"{minutes / 60:.1f} h"
    if unit == "score":
        return f"{v:g} / 100"
    return f"{v:g}" if isinstance(v, (int, float)) else clean(v)


def kpi_previous(k):
    prev = k.get("previous")
    if prev is None or k["status"] != "measured":
        return "No comparison"
    return kpi_value({**k, "value": prev}) + " previous"


def trend_line(history):
    scores = [h["score"] for h in history if h.get("score") is not None]
    if len(scores) < 2:
        return ("Not enough daily risk snapshots yet to show a trend "
                f"({len(scores)} recorded in the period).")
    first, last = scores[0], scores[-1]
    change = round(last - first, 1)
    direction = "unchanged" if not change else ("up" if change > 0 else "down")
    return (f"{len(scores)} daily snapshots: from {first:g} to {last:g} ({direction}"
            + (f" {abs(change):g} points" if change else "") + f"); low {min(scores):g}, high {max(scores):g}.")


def render_ciso_pdf(data: dict, history: list, tenant: str) -> bytes:
    risk, pulse = data["risk"], data["pulse"]
    days = data["periodDays"]
    band_color = CLASS_COLOR.get(risk.get("classification"), ACCENT)
    buf = BytesIO()
    doc = BaseDocTemplate(buf, pagesize=A4, title=f"CISO security briefing - last {days} days",
                          author="AISOCBench", leftMargin=MARGIN, rightMargin=MARGIN,
                          topMargin=20 * mm, bottomMargin=18 * mm)
    cover = Frame(MARGIN, 18 * mm, CONTENT_W, H - BAND_H - 26 * mm, id="cover", leftPadding=0, rightPadding=0)
    body = Frame(MARGIN, 18 * mm, CONTENT_W, H - 38 * mm, id="body", leftPadding=0, rightPadding=0)
    period = "last 24 hours" if days == 1 else f"last {days} days"

    def footer(c):
        c.setFont("Helvetica", 7.5)
        c.setFillColor(FAINT)
        c.drawString(MARGIN, 10 * mm, "Confidential  |  Tenant " + clean(tenant)[:40]
                     + "  |  Computed from recorded workbench data; no figures are estimated")

    def draw_cover(c, _d):
        c.saveState()
        c.setFillColor(BAND)
        c.rect(0, H - BAND_H, W, BAND_H, stroke=0, fill=1)
        c.setFillColor(band_color)
        c.rect(0, H - BAND_H, W, 2.4 * mm, stroke=0, fill=1)
        y = H - 18 * mm
        for flow, gap in ((P("CISO SECURITY BRIEFING", "kicker"), 4 * mm),
                          (P("Enterprise cyber risk and security posture", "h1"), 4 * mm),
                          (P(f"Tenant {tenant}  |  Period: {period}  |  Generated {stamp(data['generatedAt'])}"
                             + (f"  |  Latest data {stamp(data['freshness'].get('latestDataAt'))}"
                                if data["freshness"].get("latestDataAt") else ""), "bandmeta"), 0)):
            _, h = flow.wrap(CONTENT_W, 40 * mm)
            y -= h
            flow.drawOn(c, MARGIN, y)
            y -= gap
        c.setFont("Helvetica-Bold", 8)
        c.setFillColor(colors.HexColor("#93c5fd"))
        c.drawRightString(W - MARGIN, H - 12 * mm, "AISOCBench")
        footer(c)
        c.restoreState()

    def draw_body(c, _d):
        c.saveState()
        c.setFont("Helvetica-Bold", 7.5)
        c.setFillColor(MUTED)
        c.drawString(MARGIN, H - 12 * mm, "AISOCBench  /  CISO security briefing")
        c.setFont("Helvetica", 7.5)
        c.drawRightString(W - MARGIN, H - 12 * mm, f"Tenant {clean(tenant)[:40]}  |  {period}")
        c.setStrokeColor(LINE)
        c.line(MARGIN, H - 14.5 * mm, W - MARGIN, H - 14.5 * mm)
        footer(c)
        c.restoreState()

    doc.addPageTemplates([PageTemplate("cover", [cover], onPage=draw_cover),
                          PageTemplate("body", [body], onPage=draw_body)])
    story = [NextPageTemplate("body")]

    # Risk headline box
    score = risk.get("score")
    cls = (risk.get("classification") or "insufficient data").title()
    comparison = risk.get("comparison") or {}
    if comparison.get("status") == "comparable":
        d = comparison["delta"]
        change = "No change from the previous period" if not d else \
            f"{'Up' if d > 0 else 'Down'} {abs(d):g} points from {comparison['previousScore']:g} in the previous period"
    else:
        change = clean(comparison.get("reason") or "No comparable previous period.")
    left = [P("ENTERPRISE CYBER RISK", "label"),
            P(f"{score:g}<font size=12 color='#475569'> / 100</font>" if score is not None else "Insufficient data",
              "score", raw=score is not None),
            P(f"<font color='{hexval(band_color)}'><b>{escape(cls.upper())}</b></font>", "body", raw=True)]
    right = [P("CHANGE", "label"), P(change, "cell"), Spacer(1, 4),
             P("CONFIDENCE", "label"),
             P(f"{risk['confidence'].title()} - {round(risk['coverage'] * 100)}% of factor weight has data", "cell"),
             Spacer(1, 4), P("TREND", "label"), P(trend_line(history), "cell")]
    headline = Table([[left, right]], colWidths=[62 * mm, CONTENT_W - 62 * mm])
    headline.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), PANEL), ("BOX", (0, 0), (-1, -1), 0.6, LINE),
                                  ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 12),
                                  ("RIGHTPADDING", (0, 0), (-1, -1), 12), ("TOPPADDING", (0, 0), (-1, -1), 10),
                                  ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
                                  ("LINEAFTER", (0, 0), (0, 0), 0.6, LINE)]))
    story += [headline, Spacer(1, 6)]

    story += section("Executive summary")
    for line in data.get("summary") or []:
        story.append(P(line, "lead"))
    by_key = {k["key"]: k for k in data["kpis"]}
    story += section("At a glance")
    story.append(glance([(by_key[k]["label"], kpi_value(by_key[k])) for k in (
        "active_critical", "active_high", "investigated", "verified_benign",
        "mttd", "mtti", "detection_coverage", "ai_coverage") if k in by_key]))

    # Drivers
    story += section("What drives the score")
    rows = [[P("FACTOR", "head"), P("WEIGHT", "head"), P("POINTS", "head"), P("", "head"),
             P("BASIS", "head")]]
    for f in sorted(risk["factors"], key=lambda f: -(f["contribution"] or -1)):
        contrib = f"+{f['contribution']:g} pts" if f["available"] and f["contribution"] is not None else \
            ("0 pts" if f["available"] else "Not measured")
        rows.append([P(f["label"], "cellb"), P(f"{f['weight']}%", "cell"), P(contrib, "cell"),
                     Bar(f["contribution"] if f["available"] else None, 100, band_color, 28 * mm),
                     P(f["explanation"], "cell")])
    story.append(grid(rows, [44 * mm, 15 * mm, 24 * mm, 31 * mm, CONTENT_W - 114 * mm]))
    story.append(Spacer(1, 3))
    story.append(P("Contributions are the factor's weighted share of the score, renormalised over factors with data. "
                   "Factors without a data source are excluded, never counted as zero risk.", "small"))

    # Threats
    story += section("Top open threats")
    threats = data.get("threats") or []
    if threats:
        rows = [[P("SEVERITY", "head"), P("CASE", "head"), P("ENTITY", "head"), P("ATT&CK", "head"),
                 P("AGE", "head")]]
        for t in threats:
            sev = SEVERITY.get(t["severity"], ACCENT)
            rows.append([P(f"<font color='{hexval(sev)}'><b>{escape(t['severity'].upper())}</b></font>", "cell",
                           raw=True),
                         P(f"{t['title']}\n{t['id']}  |  {t['status']}", "cell"), P(t["entity"], "cell"),
                         P(", ".join(x["id"] for x in t["techniques"]) or "None mapped", "cell"),
                         P(t["age"] or "-", "cell")])
        story.append(grid(rows, [20 * mm, 72 * mm, 32 * mm, CONTENT_W - 140 * mm, 16 * mm]))
    else:
        story.append(P("No open high or critical cases.", "body"))

    exposure = pulse["exposure"]
    story += section("Exposure")
    story.append(P(f"{exposure['count']} distinct entities are involved in open high or critical cases"
                   + (": " + ", ".join(exposure["entities"]) + (" and others." if exposure["count"] > 5 else ".")
                      if exposure["entities"] else "."), "body"))
    story.append(P(exposure["basis"], "small"))

    # Tactics
    tactics = data.get("tactics") or {"items": [], "observed": 0, "basis": ""}
    story += section("MITRE ATT&CK tactics observed")
    trows = [[P("TACTIC", "head"), P("CASES", "head"), P("TECHNIQUES", "head")]]
    for t in tactics["items"]:
        trows.append([P(t["label"], "cellb" if t["cases"] else "cell"), P(str(t["cases"]) if t["cases"] else "-",
                                                                          "cell"),
                      P(", ".join(t["techniques"]) or "Not observed", "cell" if t["cases"] else "small")])
    story.append(grid(trows, [48 * mm, 18 * mm, CONTENT_W - 66 * mm]))
    story.append(Spacer(1, 3))
    story.append(P(tactics["basis"] + (f" Unmapped technique IDs: {', '.join(tactics['unmapped'])}."
                                       if tactics.get("unmapped") else ""), "small"))

    # KPIs
    story += section("Key performance indicators")
    rows = [[P("INDICATOR", "head"), P("VALUE", "head"), P("PREVIOUS", "head"), P("STATUS", "head"),
             P("HOW IT IS CALCULATED", "head")]]
    for k in data["kpis"]:
        rows.append([P(k["label"], "cellb"), P(kpi_value(k), "cellb" if k["status"] == "measured" else "cell"),
                     P(kpi_previous(k), "cell"), P(STATUS_TEXT.get(k["status"], k["status"]), "cell"),
                     P(k["methodology"] + (f" ({k['denominator']})" if k.get("denominator") else ""), "small")])
    story.append(grid(rows, [40 * mm, 24 * mm, 26 * mm, 22 * mm, CONTENT_W - 112 * mm]))

    # Priorities
    story += section("Leadership priorities")
    if pulse["priorities"]:
        rows = [[P("#", "head"), P("PRIORITY", "head"), P("ACTION", "head"), P("WHY", "head")]]
        for i, p in enumerate(pulse["priorities"], 1):
            rows.append([P(str(i), "cellb"), P(p["priority"].title(), "cell"), P(p["title"].replace("_", " "), "cellb"),
                         P(p["rationale"], "cell")])
        story.append(grid(rows, [8 * mm, 22 * mm, 55 * mm, CONTENT_W - 85 * mm]))
        story.append(Spacer(1, 3))
        story.append(P("Recommendations are advisory. The workbench never executes remediation automatically.",
                       "small"))
    else:
        story.append(P("No open recommendations or coverage actions.", "body"))

    cs = data.get("crowdstrike")
    if cs:
        story.append(KeepTogether([
            P("CrowdStrike Falcon", "section"),
            P(f"{cs['alerts']} Falcon alert(s) opened {cs['cases']} case(s) in the last {days} days, "
              f"{cs['highOrCritical']} of them high or critical. {cs['casesWithFalconContext']} case(s) were enriched with "
              f"read-only Falcon context (host, process, intelligence and prevalence). Integration health: "
              f"{cs['state'].replace('_', ' ')}.", "body"),
            P("Falcon API alerts and Falcon MCP context come from the same CrowdStrike telemetry, so neither counts as "
              "independent verification of the other.", "small"),
        ]))

    # Methodology
    missing = pulse["completeness"]["missing"]
    story.append(KeepTogether([
        CondPageBreak(60 * mm), P("Methodology and limitations", "section"),
        P(f"Risk model {risk['calcVersion']}, policy version {risk['policyVersion']}, scoring window "
          f"{risk['windowDays']} days. The score is a weighted sum of factor scores (0-100) renormalised over the "
          f"factors that have data. Classification bands: low up to 20, moderate up to 40, elevated up to 60, high "
          f"up to 80, critical above 80.", "body"),
        P("Not measured: " + (", ".join(missing) if missing else "none") + ". These factors are excluded from the "
          "score until a data source is connected.", "body"),
        P("Case severity and techniques come from source alerts and recorded evidence. AI assessments support "
          "analysts but never close a case on their own; closure requires independent verification.", "body"),
    ]))
    doc.build(story, canvasmaker=Numbered)
    return buf.getvalue()
