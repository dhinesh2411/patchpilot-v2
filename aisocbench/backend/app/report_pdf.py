"""Render authorized case data into polished, paginated investigation reports (reportlab, built-in fonts only)."""
from io import BytesIO
from html import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas as pdfcanvas
from reportlab.platypus import (BaseDocTemplate, CondPageBreak, Flowable, Frame, KeepTogether, NextPageTemplate,
                                PageBreak, PageTemplate, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle)

from .report_model import ASSESSMENT_LABEL, DISCLAIMER, pct, structured_report
from .research_agent import redact

INK = colors.HexColor("#0f172a")
MUTED = colors.HexColor("#475569")
FAINT = colors.HexColor("#94a3b8")
LINE = colors.HexColor("#e2e8f0")
PANEL = colors.HexColor("#f8fafc")
BAND = colors.HexColor("#0b1424")
ACCENT = colors.HexColor("#2563eb")
SEVERITY = {"critical": colors.HexColor("#dc2626"), "high": colors.HexColor("#ea580c"),
            "medium": colors.HexColor("#ca8a04"), "low": colors.HexColor("#2563eb")}
OUTCOME = {"closed_verified": colors.HexColor("#15803d"), "escalated": colors.HexColor("#b45309"),
           "recovery_exhausted": colors.HexColor("#b91c1c")}
FINDING = {"observation": colors.HexColor("#2563eb"), "hypothesis": colors.HexColor("#7c3aed"),
           "contradiction": colors.HexColor("#dc2626")}
W, H = A4
IOC_LABEL = {"ip": "IP address", "process": "Process", "file": "File path", "domain": "Domain", "user": "User account"}
MARGIN = 18 * mm
BAND_H = 62 * mm


def clean(value) -> str:
    """Redact, drop control characters, and keep to what the built-in (WinAnsi) fonts can draw."""
    text = "".join(c for c in redact(str(value if value is not None else "")) if c.isprintable() or c == "\n")
    text = text.replace("→", "->").replace("←", "<-").replace("…", "...")
    return text.encode("cp1252", "replace").decode("cp1252")


def human(value) -> str:
    value = str(value or "")
    return value.replace("_", " ").replace("-", " ").capitalize() if value else "Not recorded"


def stamp(value) -> str:
    """ISO-8601 to 'YYYY-MM-DD HH:MM UTC'."""
    value = str(value or "")
    return (value[:10] + " " + value[11:16] + " UTC") if len(value) >= 16 and value[10] == "T" else (value or "-")


def duration(seconds) -> str:
    if not isinstance(seconds, (int, float)) or seconds < 0:
        return "Not measured"
    minutes = round(seconds / 60)
    return f"{minutes} min" if minutes < 120 else f"{minutes / 60:.1f} h"


S = {
    "h1": ParagraphStyle("h1", fontName="Helvetica-Bold", fontSize=20, leading=24, textColor=colors.white),
    "kicker": ParagraphStyle("kicker", fontName="Helvetica-Bold", fontSize=8, leading=10, textColor=colors.HexColor("#93c5fd")),
    "bandmeta": ParagraphStyle("bandmeta", fontName="Helvetica", fontSize=8.5, leading=12, textColor=colors.HexColor("#cbd5e1")),
    "section": ParagraphStyle("section", fontName="Helvetica-Bold", fontSize=12.5, leading=16, textColor=INK,
                              spaceBefore=14, spaceAfter=6, keepWithNext=True),
    "sub": ParagraphStyle("sub", fontName="Helvetica-Bold", fontSize=10, leading=13, textColor=INK, spaceBefore=6,
                          spaceAfter=2, keepWithNext=True),
    "body": ParagraphStyle("body", fontName="Helvetica", fontSize=9.5, leading=13.5, textColor=INK, spaceAfter=4),
    "lead": ParagraphStyle("lead", fontName="Helvetica", fontSize=11, leading=15.5, textColor=INK),
    "small": ParagraphStyle("small", fontName="Helvetica", fontSize=8, leading=11, textColor=MUTED),
    "cell": ParagraphStyle("cell", fontName="Helvetica", fontSize=8.5, leading=11.5, textColor=INK, alignment=TA_LEFT),
    "cellb": ParagraphStyle("cellb", fontName="Helvetica-Bold", fontSize=8.5, leading=11.5, textColor=INK),
    "mono": ParagraphStyle("mono", fontName="Courier", fontSize=8, leading=10.5, textColor=INK),
    "label": ParagraphStyle("label", fontName="Helvetica-Bold", fontSize=7, leading=9, textColor=MUTED),
    "value": ParagraphStyle("value", fontName="Helvetica-Bold", fontSize=10, leading=13, textColor=INK),
    "verdict": ParagraphStyle("verdict", fontName="Helvetica-Bold", fontSize=13, leading=16, textColor=INK),
}


def P(text, style="body", raw=False):
    body = text if raw else escape(clean(text)).replace("\n", "<br/>")
    return Paragraph(body, S[style])


def pill(text, color):
    return f'<font color="{color.hexval().replace("0x", "#")}"><b>{escape(clean(text)).upper()}</b></font>'


def table(rows, widths, header=True, zebra=True):
    t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    style = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 6),
             ("RIGHTPADDING", (0, 0), (-1, -1), 6), ("TOPPADDING", (0, 0), (-1, -1), 5),
             ("BOTTOMPADDING", (0, 0), (-1, -1), 5), ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE)]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef2f7")),
                  ("LINEBELOW", (0, 0), (-1, 0), 0.8, colors.HexColor("#cbd5e1"))]
    if zebra:
        for i in range(2 if header else 1, len(rows), 2):
            style.append(("BACKGROUND", (0, i), (-1, i), PANEL))
    t.setStyle(TableStyle(style))
    return t


def boxed(flowables, color=LINE, bg=PANEL, bar=None):
    t = Table([[flowables]], colWidths=[W - 2 * MARGIN])
    style = [("BOX", (0, 0), (-1, -1), 0.6, color), ("BACKGROUND", (0, 0), (-1, -1), bg),
             ("LEFTPADDING", (0, 0), (-1, -1), 12), ("RIGHTPADDING", (0, 0), (-1, -1), 12),
             ("TOPPADDING", (0, 0), (-1, -1), 10), ("BOTTOMPADDING", (0, 0), (-1, -1), 10)]
    if bar is not None:
        style.append(("LINEBEFORE", (0, 0), (0, -1), 4, bar))
    t.setStyle(TableStyle(style))
    return t


class Numbered(pdfcanvas.Canvas):
    """Two-pass canvas so the footer can say 'Page n of N'."""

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


def facts_grid(pairs):
    cells = [[P(k.upper(), "label"), P(v, "value")] for k, v in pairs]
    rows, row = [], []
    for c in cells:
        row.append(c)
        if len(row) == 4:
            rows.append(row)
            row = []
    if row:
        rows.append(row + [""] * (4 - len(row)))
    t = Table(rows, colWidths=[(W - 2 * MARGIN) / 4] * 4)
    t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0),
                           ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
    return t


def _build(view, story_fn):
    buf = BytesIO()
    title = clean(view.get("title") or "Investigation report")
    doc = BaseDocTemplate(buf, pagesize=A4, title="Investigation report - " + title, author="AISOCBench",
                          leftMargin=MARGIN, rightMargin=MARGIN, topMargin=20 * mm, bottomMargin=18 * mm)
    cover = Frame(MARGIN, 18 * mm, W - 2 * MARGIN, H - BAND_H - 26 * mm, id="cover", leftPadding=0, rightPadding=0)
    body = Frame(MARGIN, 18 * mm, W - 2 * MARGIN, H - 38 * mm, id="body", leftPadding=0, rightPadding=0)
    sev = SEVERITY.get(view.get("severity"), ACCENT)

    def draw_cover(c, d):
        c.saveState()
        c.setFillColor(BAND)
        c.rect(0, H - BAND_H, W, BAND_H, stroke=0, fill=1)
        c.setFillColor(sev)
        c.rect(0, H - BAND_H, W, 2.2 * mm, stroke=0, fill=1)
        y = H - 16 * mm
        for flow, gap in ((P(view.get("kicker", "AUTOMATED INVESTIGATION REPORT"), "kicker"), 4 * mm),
                          (P(title, "h1"), 3 * mm), (P(view.get("bandMeta", ""), "bandmeta"), 0)):
            _, h = flow.wrap(W - 2 * MARGIN, 40 * mm)
            y -= h
            flow.drawOn(c, MARGIN, y)
            y -= gap
        c.setFont("Helvetica-Bold", 8)
        c.setFillColor(colors.HexColor("#93c5fd"))
        c.drawRightString(W - MARGIN, H - 12 * mm, "AISOCBench")
        footer(c)
        c.restoreState()

    def draw_body(c, d):
        c.saveState()
        c.setFont("Helvetica-Bold", 7.5)
        c.setFillColor(MUTED)
        c.drawString(MARGIN, H - 12 * mm, "AISOCBench  /  Investigation report")
        c.setFont("Helvetica", 7.5)
        c.drawRightString(W - MARGIN, H - 12 * mm, clean(title)[:80])
        c.setStrokeColor(LINE)
        c.line(MARGIN, H - 14.5 * mm, W - MARGIN, H - 14.5 * mm)
        footer(c)
        c.restoreState()

    def footer(c):
        c.setFont("Helvetica", 7.5)
        c.setFillColor(FAINT)
        c.drawString(MARGIN, 10 * mm, "Confidential  |  " + clean(view.get("caseId", ""))[:60] +
                     "  |  Advisory only: no remediation was executed")

    doc.addPageTemplates([PageTemplate("cover", [cover], onPage=draw_cover),
                          PageTemplate("body", [body], onPage=draw_body)])
    story = [NextPageTemplate("body")] + story_fn()
    doc.build(story, canvasmaker=Numbered)
    return buf.getvalue()


class ConfidenceBar(Flowable):
    """Horizontal confidence meter; a dashed empty track with 'Not measured' when confidence is unknown."""

    def __init__(self, value, color, width=60 * mm, height=3.2 * mm):
        super().__init__()
        self.value, self.color, self.width, self.height = value, color, width, height

    def wrap(self, *_):
        return self.width, self.height + 1

    def draw(self):
        c = self.canv
        c.setStrokeColor(LINE)
        c.setFillColor(colors.HexColor("#eef2f7"))
        if self.value is None:
            c.setDash(2, 2)
            c.roundRect(0, 0, self.width, self.height, self.height / 2, stroke=1, fill=0)
            c.setDash()
            return
        c.roundRect(0, 0, self.width, self.height, self.height / 2, stroke=0, fill=1)
        c.setFillColor(self.color)
        c.roundRect(0, 0, max(self.height, self.width * self.value / 100), self.height, self.height / 2, stroke=0, fill=1)


ASSESS_COLOR = {"true_positive": colors.HexColor("#b91c1c"), "false_positive": colors.HexColor("#15803d"),
                "benign_positive": colors.HexColor("#15803d"), "inconclusive": colors.HexColor("#b45309")}
PRIO_COLOR = {"high": colors.HexColor("#b91c1c"), "medium": colors.HexColor("#b45309"), "low": ACCENT}


def _conf(value):
    p = pct(value)
    return "Not measured" if p is None else f"{p}%"


def _assessment_cell(title, agent, a, width):
    color = ASSESS_COLOR.get((a or {}).get("assessment"), MUTED)
    label = ASSESSMENT_LABEL.get((a or {}).get("assessment"), "Not run") if a else "Not run"
    p = pct((a or {}).get("confidence"))
    cell = [P(f"{escape(title.upper())}  <font color='#94a3b8'>{escape(clean(agent))}</font>", "label", raw=True),
            Spacer(1, 3),
            P(f"<font color='{color.hexval().replace('0x', '#')}'>{escape(label)}</font>", "verdict", raw=True),
            P(f"Confidence score: <b>{_conf((a or {}).get('confidence'))}</b>", "small", raw=True),
            Spacer(1, 2), ConfidenceBar(p, color, width=width - 26)]
    if a and a.get("justification"):
        cell += [Spacer(1, 5), P(clean(a["justification"])[:700], "cell")]
    return cell


def _numbered(n, title):
    return P(f"<font color='#2563eb'>{n}.</font>  {escape(title)}", "section", raw=True)


def render_investigation_pdf(view: dict) -> bytes:
    """The automated investigation report (investigation.report_view), laid out as the structured v2 report."""
    st = structured_report(view)
    alert = st["alert"]
    category = next((m["tactic"] for m in st["mitre"] if m.get("tactic")), None) or human(view.get("source"))
    out_color = OUTCOME.get(view.get("outcome"), ACCENT)
    view = dict(view, kicker=f"{clean(category).upper()}  |  AUTOMATED INVESTIGATION REPORT",
                bandMeta=" | ".join(x for x in (
                    clean(view.get("caseId")), f"{clean(view.get('severity', '')).upper()} severity",
                    "Entity " + clean(view.get("entity") or "unspecified"),
                    "Generated " + stamp(view.get("generatedAt"))) if x))
    full = W - 2 * MARGIN
    headline = (st.get("investigation") or {}).get("confidence")
    if headline is None:
        headline = (st.get("triage") or {}).get("confidence")

    def analysis_block(prefix, analyses):
        out = []
        for i, a in enumerate(analyses, 1):
            pill_txt = "SKIPPED" if a.get("status") == "skipped" else (
                "CONFIDENCE NOT MEASURED" if pct(a.get("confidence")) is None else f"CONFIDENCE {pct(a['confidence']) / 100:.2f}")
            head = P(f"{prefix}.{i}  {escape(clean(a.get('title')))}   <font size='7' color='#64748b'><b>{pill_txt}</b></font>",
                     "sub", raw=True)
            if a.get("status") == "skipped":
                out.append(KeepTogether([head, P(a.get("justification") or "No data available; section skipped.", "small")]))
                continue
            block = [head, P(f"<b>Justification:</b> {escape(clean(a.get('justification')))}", "body", raw=True)]
            if a.get("details"):
                block.append(P("<b>Detailed analysis:</b>", "body", raw=True))
                block += [P(f"&bull;&nbsp; {escape(clean(d))}", "cell", raw=True) for d in a["details"][:14]]
            if a.get("citations"):
                block.append(P("Evidence: " + ", ".join(map(str, a["citations"][:10])), "small"))
            out.append(KeepTogether(block[:4]))
            out.extend(block[4:])
            out.append(Spacer(1, 3))
        return out

    def story():
        s = []
        s.append(facts_grid([
            ("Status", human(alert.get("status"))), ("Severity", human(alert.get("severity"))),
            ("Confidence", _conf(headline)),
            ("Age", "Not measured" if alert.get("ageDays") is None else
             ("< 1 day" if alert["ageDays"] < 1 else f"{alert['ageDays']} days")),
            ("Source", human(alert.get("source")) or "-"), ("First seen", stamp(alert.get("firstSeen"))),
            ("Last seen", stamp(alert.get("lastSeen"))), ("Entity", alert.get("entity") or "Unspecified"),
        ]))
        s.append(Spacer(1, 4))
        s.append(boxed([P(pill(view.get("outcomeHeadline") or human(view.get("outcome")), out_color), "body", raw=True),
                        P(view.get("outcomeMeaning") or "", "small")], color=out_color, bg=colors.white, bar=out_color))

        s.append(P("Alert - event summary", "section"))
        s.append(boxed([P(alert.get("eventSummary") or "No summary was recorded.", "lead")], bar=ACCENT))

        s.append(P("MITRE tactics & techniques", "section"))
        if st["mitre"]:
            rows = [[P("Technique", "cellb"), P("Name", "cellb"), P("Tactic", "cellb")]]
            rows += [[P(m["technique"], "mono"), P(m.get("name"), "cellb"),
                      P(f"{m['tacticId']} - {m['tactic']}" if m.get("tactic") else "Not catalogued", "cell")]
                     for m in st["mitre"]]
            s.append(table(rows, [26 * mm, 80 * mm, full - 106 * mm]))
        else:
            s.append(P("No ATT&CK technique was mapped."))

        s.append(Spacer(1, 10))
        half = (full - 6 * mm) / 2
        grid = Table([[_assessment_cell("Triage agent assessment", "L1 triage", st.get("triage"), half),
                       _assessment_cell("Investigation assessment",
                                        (view.get("stages") or [{}])[-1].get("label") or "Investigation",
                                        st.get("investigation"), half)]],
                     colWidths=[half, half], hAlign="LEFT")
        grid.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("BOX", (0, 0), (0, 0), 0.6, LINE),
                                  ("BOX", (1, 0), (1, 0), 0.6, LINE), ("BACKGROUND", (0, 0), (-1, -1), PANEL),
                                  ("LEFTPADDING", (0, 0), (-1, -1), 12), ("RIGHTPADDING", (0, 0), (-1, -1), 12),
                                  ("TOPPADDING", (0, 0), (-1, -1), 10), ("BOTTOMPADDING", (0, 0), (-1, -1), 10)]))
        s.append(KeepTogether([P("Assessments", "section"), grid]))

        # ---------- Investigation report (numbered) ----------
        s.append(PageBreak())
        s.append(P("<font color='#2563eb' size='8'><b>INVESTIGATION REPORT</b></font>", "body", raw=True))
        s.append(P(clean(alert.get("title")), "verdict"))
        inv = st.get("investigation") or {}
        s.append(_numbered(1, "Alert information"))
        s.append(table([
            [P("ALERT ID", "label"), P(alert.get("id"), "mono"), P("CASE ID", "label"), P(alert.get("caseId"), "mono")],
            [P("SEVERITY", "label"), P(human(alert.get("severity")), "cellb"), P("ASSESSMENT", "label"),
             P(ASSESSMENT_LABEL.get(inv.get("assessment"), "Not run"), "cellb")],
            [P("CONFIDENCE", "label"), P(_conf(inv.get("confidence")), "cellb"), P("DETECTION RULE", "label"),
             P(alert.get("rule") or "Not recorded", "mono")],
            [P("ENTITY", "label"), P(alert.get("entity") or "-", "mono"), P("SOURCE", "label"),
             P(human(alert.get("source")) or "-", "cell")],
        ], [26 * mm, full / 2 - 26 * mm, 30 * mm, full / 2 - 30 * mm], header=False, zebra=False))
        if inv.get("justification"):
            s.append(Spacer(1, 4))
            s.append(boxed([P("<b>Justification</b>", "small", raw=True), P(inv["justification"])]))
        s.append(_numbered(2, "Finding summary"))
        s.append(P(st.get("findingSummary") or "No summary was recorded."))
        s.append(_numbered(3, "Description"))
        s.append(P(st.get("description") or "No description was recorded."))
        s.append(_numbered(4, "Analysis"))
        s.extend(analysis_block("4", st["analyses"]))

        s.append(CondPageBreak(40 * mm))
        s.append(_numbered(5, "Recommended actions"))
        s.append(P("Advisory only. Nothing below has been executed; each action needs analyst approval.", "small"))
        recs = st.get("recommendations") or []
        for i, r in enumerate(recs[:12], 1):
            color = PRIO_COLOR.get(r.get("priority"), MUTED)
            flags = pill(f"{r.get('priority', 'medium')} priority", color)
            if r.get("highImpact"):
                flags += "  <font color='#b91c1c' size='7'><b>HIGH-IMPACT CONTAINMENT</b></font>"
            block = [P(f"<b>{i}. {escape(clean(r.get('action')))}</b>", "body", raw=True), P(flags, "small", raw=True)]
            if r.get("justification"):
                block.append(P(f"<b>Justification:</b> {escape(clean(r['justification']))}", "cell", raw=True))
            if r.get("howTo"):
                tag = " <font color='#94a3b8'>(standard playbook)</font>" if r.get("genericHowTo") else ""
                block.append(Spacer(1, 2))
                block.append(P(f"<b>How to perform{tag}:</b> {escape(clean(r['howTo']))}", "cell", raw=True))
            s.append(KeepTogether([boxed(block, color=LINE, bg=colors.white, bar=color), Spacer(1, 5)]))
        if not recs:
            s.append(P("The AI did not recommend any action for this case."))

        ver = st.get("verification")
        if ver:
            vcolor = OUTCOME["closed_verified"] if ver.get("status") == "verified" else OUTCOME["escalated"]
            s.append(_numbered(6, "Independent verification"))
            s.append(boxed([P(pill(human(ver.get("status")), vcolor), "body", raw=True),
                            P(ver.get("summary") or "No independent record matched; an AI verdict alone never closes a case.")],
                           color=vcolor, bg=colors.white, bar=vcolor))

        rems = view.get("remediations") or []
        closure = view.get("closure") or {}
        if rems or closure.get("resolvedBy"):
            s.append(CondPageBreak(40 * mm))
            s.append(_numbered(7, "Governed remediation & closure audit"))
            if rems:
                rows = [[P("Action / Target", "cellb"), P("Status", "cellb"), P("Approved by", "cellb"), P("Audit note", "cellb")]]
                for rem in rems[:12]:
                    rows.append([
                        P(f"<b>{escape(clean(human(rem.get('actionType'))))}</b><br/><font face='Courier' size='7.5'>{escape(clean(rem.get('target')))}</font>", "cell", raw=True),
                        P(human(rem.get("status")), "cellb"),
                        P(clean(rem.get("approvedBy") or "-"), "cell"),
                        P(clean(rem.get("operatorNote") or "-")[:280], "cell"),
                    ])
                s.append(table(rows, [46 * mm, 26 * mm, 36 * mm, full - 108 * mm]))
            if closure.get("resolvedBy"):
                s.append(Spacer(1, 4))
                s.append(boxed([
                    P(f"<b>Resolved by:</b> {escape(clean(closure.get('resolvedBy')))}  |  <b>Closed:</b> {escape(stamp(closure.get('closedAt')))}", "small", raw=True),
                    P(clean(closure.get("resolutionNote") or "Case resolved by analyst.")[:600], "cell"),
                ], color=OUTCOME["closed_verified"], bg=colors.white, bar=OUTCOME["closed_verified"]))

        # ---------- Triage report (agent justification) ----------
        tri = st.get("triage")
        triage_stage = next((x for x in view.get("stages") or [] if x.get("stage") == "triage"), None)
        if tri or triage_stage:
            s.append(CondPageBreak(60 * mm))
            s.append(P("Triage report - agent justification", "section"))
            if tri:
                s.append(P(f"<b>Assessment:</b> {escape(ASSESSMENT_LABEL.get(tri.get('assessment'), 'Not run'))}  |  "
                           f"<b>Confidence:</b> {_conf(tri.get('confidence'))}", "body", raw=True))
            if triage_stage:
                s.append(P(triage_stage.get("summary") or ""))
                for f in triage_stage.get("findings") or []:
                    color = FINDING.get(f.get("type"), MUTED)
                    cite = f"  <font color='#64748b' size='7.5'>[{escape(clean(', '.join(f.get('evidenceIds') or [])))}]</font>" \
                        if f.get("evidenceIds") else ""
                    s.append(P(f"{pill(f.get('type') or 'finding', color)}  {escape(clean(f.get('text')))}{cite}", "cell", raw=True))
                for u in triage_stage.get("uncertainty") or []:
                    s.append(P(f"<font color='#b45309'><b>OPEN QUESTION</b></font>  {escape(clean(u))}", "cell", raw=True))

        # ---------- Timeline, indicators, evidence ----------
        steps = [(e.get("observedAt"), human(e.get("kind")), e.get("detail")) for e in view.get("evidence") or []]
        steps += [(t.get("at"), human(t.get("kind")), t.get("message")) for t in view.get("timeline") or []]
        steps.sort(key=lambda x: str(x[0] or ""))
        s.append(CondPageBreak(40 * mm))
        s.append(P("Attack and response timeline", "section"))
        if steps:
            rows = [[P("Time (UTC)", "cellb"), P("Event", "cellb"), P("Detail", "cellb")]]
            rows += [[P(stamp(a)[5:16], "mono"), P(b, "cellb"), P(clean(c)[:380], "cell")] for a, b, c in steps[:40]]
            s.append(table(rows, [26 * mm, 34 * mm, full - 60 * mm]))
        else:
            s.append(P("No timeline events were recorded."))
        assets, iocs = view.get("affectedAssets") or [], view.get("iocs") or []
        s.append(P("Indicators and affected assets", "section"))
        if assets:
            s.append(P("<b>Affected assets:</b> " + ", ".join(escape(clean(a)) for a in assets), "body", raw=True))
        if iocs:
            rows = [[P("Type", "cellb"), P("Indicator", "cellb"), P("Seen in evidence", "cellb")]]
            rows += [[P(IOC_LABEL.get(i.get("type"), human(i.get("type"))), "cell"), P(i.get("value"), "mono"),
                      P(", ".join(i.get("evidenceIds", [])[:3]), "small")] for i in iocs[:30]]
            s.append(table(rows, [24 * mm, 90 * mm, full - 114 * mm]))
        elif not assets:
            s.append(P("No assets or indicators were identified."))
        evidence = view.get("evidence") or []
        if evidence:
            s.append(CondPageBreak(40 * mm))
            s.append(P("Appendix: evidence records", "section"))
            rows = [[P("Evidence ID", "cellb"), P("Source / kind", "cellb"), P("Observed", "cellb"), P("Record", "cellb")]]
            rows += [[P(e.get("id"), "mono"), P(f"{clean(e.get('source'))}<br/>{escape(human(e.get('kind')))}", "cell", raw=True),
                      P(stamp(e.get("observedAt"))[5:16], "mono"), P(clean(e.get("detail"))[:500], "cell")]
                     for e in evidence[:60]]
            s.append(table(rows, [42 * mm, 26 * mm, 20 * mm, full - 88 * mm]))
        models = ", ".join(view.get("models") or []) or "not recorded"
        tokens = view.get("tokens") or {}
        tok = (tokens.get("input") or 0) + (tokens.get("output") or 0)
        s.append(Spacer(1, 10))
        s.append(boxed([P(st.get("disclaimer") or DISCLAIMER, "small")]))
        s.append(Spacer(1, 4))
        s.append(P(f"Models: {models}" + (f"  |  {tok:,} tokens" if tok else "") + f"  |  Report {view.get('id', '')}", "small"))
        return s

    return _build(view, story)


def render_case_pdf(detail: dict) -> bytes:
    """Case PDF: the full investigation report when one exists, otherwise a styled case dossier."""
    if detail.get("investigation") and len(detail.get("reports") or []) != 1:
        return render_investigation_pdf(detail["investigation"])
    case = detail["case"]
    view = dict(title=case["title"], caseId=case["id"], severity=case.get("severity"),
                kicker="INVESTIGATION RECORD" if len(detail.get("reports") or []) != 1 else "STAGE REPORT",
                bandMeta=" | ".join([clean(case["id"]), f"{clean(case.get('severity', '')).upper()} severity",
                                     f"{clean(case.get('status', '')).upper()}",
                                     "Updated " + stamp(case.get("updatedAt"))]))

    def story():
        s = [boxed([P(pill(human(case.get("verdict")), SEVERITY.get(case.get("severity"), ACCENT)), "verdict", raw=True),
                    Spacer(1, 3), P(case.get("summary") or "An evidence-backed assessment has not yet been recorded.")],
                   bar=SEVERITY.get(case.get("severity"), ACCENT), bg=colors.white)]
        s.append(Spacer(1, 8))
        s.append(facts_grid([("Severity", human(case.get("severity"))), ("Status", human(case.get("status"))),
                             ("Entity", case.get("entity") or "Unspecified"), ("Source", case.get("source") or "-")]))
        for report in detail["reports"]:
            s.append(P(report["title"], "section"))
            s.append(P(stamp(report.get("createdAt", "")), "small"))
            s.append(P(report["summary"]))
            if report.get("evidenceIds"):
                s.append(P("Cited records  " + ", ".join(map(str, report["evidenceIds"])), "small"))
        recs = detail.get("recommendations") or []
        s.append(P("Defense recommendations", "section"))
        if recs:
            rows = [[P("Priority", "cellb"), P("Action", "cellb"), P("Why", "cellb")]]
            for rec in recs:
                action = f"<b>{escape(clean(human(rec['actionType'])))}</b><br/><font face='Courier' size='7.5'>" \
                         f"{escape(clean(rec['target']))}</font>"
                if rec.get("highImpactContainment"):
                    action += "<br/><font color='#b91c1c' size='7'><b>HIGH-IMPACT CONTAINMENT</b></font>"
                rows.append([P(pill(rec["priority"], SEVERITY.get(rec["priority"], MUTED)), "cell", raw=True),
                             P(action, "cell", raw=True), P(rec["rationale"], "cell")])
            s.append(table(rows, [20 * mm, 56 * mm, W - 2 * MARGIN - 76 * mm]))
        else:
            s.append(P("No defense recommendations have been recorded."))
        rems = detail.get("remediations") or []
        if rems:
            s.append(P("Governed remediation actions", "section"))
            rows = [[P("Action", "cellb"), P("Status", "cellb"), P("Approved by", "cellb"), P("Operator note", "cellb")]]
            for rem in rems:
                rows.append([
                    P(f"<b>{escape(clean(human(rem.get('actionType'))))}</b><br/><font face='Courier' size='7.5'>{escape(clean(rem.get('target')))}</font>", "cell", raw=True),
                    P(human(rem.get("status")), "cellb"),
                    P(clean(rem.get("approvedBy") or "-"), "cell"),
                    P(clean(rem.get("operatorNote") or "-"), "cell"),
                ])
            s.append(table(rows, [46 * mm, 24 * mm, 36 * mm, W - 2 * MARGIN - 106 * mm]))
        s.append(P("Source evidence", "section"))
        if detail["evidence"]:
            rows = [[P("Evidence ID", "cellb"), P("Source", "cellb"), P("Record", "cellb")]]
            rows += [[P(i["id"], "mono"), P(f"{clean(i['source'])}<br/><font size='7'>{escape(stamp(i['observedAt']))}</font>",
                                            "cell", raw=True), P(i["summary"], "cell")] for i in detail["evidence"]]
            s.append(table(rows, [34 * mm, 34 * mm, W - 2 * MARGIN - 68 * mm]))
        else:
            s.append(P("No evidence has been recorded."))
        s.append(P("Investigation timeline", "section"))
        if detail["timeline"]:
            rows = [[P("Time (UTC)", "cellb"), P("Event", "cellb")]]
            rows += [[P(stamp(e.get("createdAt", ""))[5:16], "mono"), P(e["summary"], "cell")] for e in detail["timeline"]]
            s.append(table(rows, [26 * mm, W - 2 * MARGIN - 26 * mm]))
        else:
            s.append(P("No investigation events have been recorded."))
        return s

    return _build(view, story)


def render_research_pdf(report: dict) -> bytes:
    from reportlab.lib.styles import getSampleStyleSheet
    styles = getSampleStyleSheet()
    buf = BytesIO()
    story = []
    def para(text, kind):
        story.append(Paragraph(escape(redact(str(text))),styles[kind]))
        story.append(Spacer(1,4))
    para("Autonomous SOC Workbench   /   Threat research","Heading2")
    para(report["prompt"],"Title")
    para(report["id"]+"   |   "+report["createdAt"],"BodyText")
    para("Collection scope","Heading2")
    para(report["windowStart"]+" to "+report["createdAt"],"BodyText")
    para(report["summary"],"BodyText")
    for item in report["items"]:
        para(item["source"]+"   |   "+item["observedAt"],"Heading3")
        para(item["detail"],"BodyText")
        para("Evidence "+item["id"]+"   |   Case "+item["caseId"],"BodyText")
    assessment=report.get("assessment")
    if assessment:
        para("Analyst assessment","Heading2")
        para(assessment["model"]+" · "+assessment["status"],"BodyText")
        if assessment.get("summary"):
            para(assessment["summary"],"BodyText")
        for finding in assessment.get("findings",[]):
            para(finding["type"]+" · "+finding["text"],"BodyText")
            para("Evidence "+", ".join(finding["evidenceIds"]),"BodyText")
        for gap in assessment.get("gaps",[]):
            para("Uncertainty · "+gap,"BodyText")
        if assessment.get("usage"):
            para(f"Input tokens {assessment['usage']['inputTokens']} · Output tokens {assessment['usage']['outputTokens']}","BodyText")
    if report.get("externalSources"):
        para("External intelligence sources","Heading2")
        for source in report["externalSources"]:
            para(f"{source['provider']} · {source['indicator']} · {source['status']}","Heading3")
            para(f"Queried {source['queriedAt']} · {source['url']}","BodyText")
            if source.get("counts"):
                para(", ".join(f"{name}: {count}" for name,count in source["counts"].items()),"BodyText")
    para("Coverage and limitations","Heading2")
    for note in report["limitations"]:
        para(note,"BodyText")
    def footer(canvas,doc):
        canvas.drawRightString(A4[0]-20*mm,10*mm,f"Confidential    |    {doc.page}")
    SimpleDocTemplate(buf,pagesize=A4).build(story,onFirstPage=footer,onLaterPages=footer)
    return buf.getvalue()
