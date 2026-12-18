import { useLayoutEffect, useMemo, useRef, useState } from "react";
import { gsap } from "gsap";
import {
  AlertOctagon,
  Bot,
  CheckCircle2,
  ChevronDown,
  Clock3,
  Copy,
  Download,
  ExternalLink,
  FileText,
  Fingerprint,
  Globe,
  HardDrive,
  Info,
  ListChecks,
  Network,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
  Sparkles,
  Terminal,
  User,
} from "lucide-react";
import { casePath, date, human, type InvestigationReportView } from "./api";
import { prefersReducedMotion } from "./motion";
import { redactSecrets } from "./Research";
import {
  ASSESSMENT_LABEL,
  headlineConfidence,
  pct,
  structuredReport,
  type AgentAssessment,
  type InvestigationReportViewV2,
  type StructuredAnalysis,
  type StructuredReport,
} from "./reportModel";
import { downloadFile } from "./download";
import "./report.css";

type View = InvestigationReportView | InvestigationReportViewV2;
type Tab = "triage" | "investigation";

const OUTCOME_ICON = {
  closed_verified: ShieldCheck,
  escalated: ShieldAlert,
  recovery_exhausted: AlertOctagon,
} as const;
const ASSESS_ICON = {
  true_positive: ShieldAlert,
  false_positive: ShieldCheck,
  benign_positive: ShieldCheck,
  inconclusive: ShieldQuestion,
} as const;
const IOC_META: Record<string, { label: string; icon: typeof Globe }> = {
  ip: { label: "IP address", icon: Network },
  domain: { label: "Domain", icon: Globe },
  process: { label: "Process", icon: Terminal },
  file: { label: "File path", icon: HardDrive },
  user: { label: "User account", icon: User },
};
const KEY_EVENTS = new Set([
  "detection_promoted",
  "case_escalated",
  "case_closed",
  "investigation_report",
  "conflicting_evidence",
  "related_case",
  "recovery_exhausted",
]);

function safeHttpUrl(raw: string): string | null {
  try {
    const u = new URL(raw);
    return u.protocol === "https:" || u.protocol === "http:"
      ? u.toString()
      : null;
  } catch {
    return null;
  }
}

function confidenceText(value: number | null) {
  const p = pct(value);
  return p == null ? "Not measured" : p + "%";
}

function ageText(daysOld: number | null) {
  if (daysOld == null) return "Not measured";
  return daysOld < 1 ? "< 1 day" : daysOld + (daysOld === 1 ? " day" : " days");
}

/** Hero, assessment cards and sections enter in sequence; confidence rings and bars fill. */
function useReportMotion(
  root: React.RefObject<HTMLElement | null>,
  key: string,
) {
  useLayoutEffect(() => {
    const el = root.current;
    if (!el || prefersReducedMotion()) return;
    const ctx = gsap.context(() => {
      const tl = gsap.timeline({ defaults: { ease: "power3.out" } });
      tl.from(".ir-hero", { y: 14, autoAlpha: 0, duration: 0.4 })
        .from(
          ".ir-fact",
          { y: 8, autoAlpha: 0, duration: 0.28, stagger: 0.03 },
          "-=0.25",
        )
        .from(
          ".ir-summary, .ir-assess-card",
          { y: 14, autoAlpha: 0, duration: 0.4, stagger: 0.08 },
          "-=0.2",
        )
        .from(
          ".ir-ring-value",
          {
            strokeDashoffset: (_i: number, t: SVGCircleElement) =>
              Number(t.getAttribute("data-full") ?? 0),
            duration: 1.1,
            ease: "power2.inOut",
          },
          "-=0.35",
        )
        .from(
          ".ir-tabs, .ir-section",
          { y: 16, autoAlpha: 0, duration: 0.4, stagger: 0.06 },
          "-=0.8",
        )
        .from(
          ".ir-rail-fill",
          {
            scaleY: 0,
            transformOrigin: "50% 0",
            duration: 1.1,
            ease: "power2.inOut",
          },
          "<",
        );
    }, el);
    return () => ctx.revert();
  }, [root, key]);
}

/** Re-animate the numbered sections whenever the report tab changes. */
function usePanelMotion(panel: React.RefObject<HTMLElement | null>, tab: Tab) {
  useLayoutEffect(() => {
    const el = panel.current;
    if (!el || prefersReducedMotion()) return;
    const ctx = gsap.context(() => {
      gsap.from(".ir-num, .ir-sub, .ir-rec", {
        y: 10,
        autoAlpha: 0,
        duration: 0.32,
        stagger: { amount: 0.45 },
        ease: "power2.out",
      });
      gsap.from(".ir-pillbar-fill", {
        scaleX: 0,
        transformOrigin: "0 50%",
        duration: 0.8,
        ease: "power2.out",
        stagger: 0.05,
      });
    }, el);
    return () => ctx.revert();
  }, [panel, tab]);
}

function flash(el: Element | null) {
  if (!el) return;
  el.scrollIntoView({
    block: "center",
    behavior: prefersReducedMotion() ? "auto" : "smooth",
  });
  if (prefersReducedMotion()) return;
  gsap.fromTo(
    el,
    { boxShadow: "0 0 0 2px var(--color-accent)" },
    {
      boxShadow: "0 0 0 0px transparent",
      duration: 1.6,
      ease: "power2.out",
      clearProps: "boxShadow",
    },
  );
}

function ConfidenceRing({
  value,
  size = 76,
}: {
  value: number | null;
  size?: number;
}) {
  const p = pct(value);
  const r = size / 2 - 6;
  const full = 2 * Math.PI * r;
  return (
    <span
      className={"ir-ring" + (p == null ? " unmeasured" : "")}
      style={{ width: size, height: size }}
    >
      <svg
        width={size}
        height={size}
        viewBox={`0 0 ${size} ${size}`}
        aria-hidden
      >
        <circle className="ir-ring-track" cx={size / 2} cy={size / 2} r={r} />
        {p != null && (
          <circle
            className="ir-ring-value"
            cx={size / 2}
            cy={size / 2}
            r={r}
            strokeDasharray={full}
            strokeDashoffset={full * (1 - p / 100)}
            data-full={full}
          />
        )}
      </svg>
      <span className="ir-ring-label">
        {p == null ? (
          <small>Not measured</small>
        ) : (
          <>
            <b>{p}</b>
            <small>%</small>
          </>
        )}
      </span>
    </span>
  );
}

function AssessmentCard({
  title,
  a,
  agent,
}: {
  title: string;
  a: AgentAssessment | null;
  agent: string;
}) {
  const Icon = a
    ? (ASSESS_ICON[a.assessment] ?? ShieldQuestion)
    : ShieldQuestion;
  return (
    <section
      className="ir-assess-card"
      data-assessment={a?.assessment ?? "none"}
      aria-label={title}
    >
      <div className="ir-assess-top">
        <span className="ir-assess-kicker">
          <Bot size={14} aria-hidden /> {title}
        </span>
        <small>{agent}</small>
      </div>
      <div className="ir-assess-body">
        <div>
          <p className="ir-assess-label">
            <Icon size={22} aria-hidden />
            {a
              ? (ASSESSMENT_LABEL[a.assessment] ?? human(a.assessment))
              : "Not run"}
          </p>
          <p className="ir-assess-conf">
            Confidence score{" "}
            <b className="measured">
              {a ? confidenceText(a.confidence) : "Not measured"}
            </b>
          </p>
        </div>
        <ConfidenceRing value={a?.confidence ?? null} />
      </div>
      {a?.justification && (
        <p className="ir-assess-why">{redactSecrets(a.justification)}</p>
      )}
      {!a && (
        <p className="ir-assess-why">
          No deeper investigation ran. L2/L3 analysis runs automatically for
          high and critical alerts, or when triage finds contradictory evidence;
          for this alert the triage assessment stands.
        </p>
      )}
    </section>
  );
}

function ConfidencePill({ a }: { a: StructuredAnalysis }) {
  if (a.status === "skipped")
    return <span className="ir-pill skipped">Skipped</span>;
  const p = pct(a.confidence);
  if (p == null)
    return <span className="ir-pill unmeasured">Confidence not measured</span>;
  return (
    <span
      className="ir-pill"
      data-level={p >= 65 ? "high" : p >= 35 ? "medium" : "low"}
    >
      <span className="ir-pillbar" aria-hidden>
        <span className="ir-pillbar-fill" style={{ width: p + "%" }} />
      </span>
      Confidence {(p / 100).toFixed(2)}
    </span>
  );
}

type Doc = {
  assessment: AgentAssessment | null;
  findingSummary: string;
  description: string;
  analyses: StructuredAnalysis[];
};

export function InvestigationReport({
  report: r,
  showTitle = false,
  onEvidence,
}: {
  report: View;
  showTitle?: boolean;
  onEvidence?: (id: string) => void;
}) {
  const root = useRef<HTMLElement>(null);
  const panel = useRef<HTMLDivElement>(null);
  const [tab, setTab] = useState<Tab>("investigation");
  const [evidenceOpen, setEvidenceOpen] = useState(false);
  const [fullTimeline, setFullTimeline] = useState(false);
  const [copied, setCopied] = useState<string | null>(null);
  useReportMotion(root, r.id);
  usePanelMotion(panel, tab);

  const s: StructuredReport = useMemo(() => structuredReport(r), [r]);
  const Icon = OUTCOME_ICON[r.outcome] ?? ShieldAlert;
  const pdf = "/api" + casePath(r.caseId) + "/investigation-report.pdf";
  const [pdfError, setPdfError] = useState("");
  const getPdf = (e: React.MouseEvent) => {
    e.preventDefault();
    setPdfError("");
    downloadFile(pdf, `investigation-${r.caseId}.pdf`).catch((x: unknown) =>
      setPdfError(x instanceof Error ? x.message : "Download failed."),
    );
  };
  const known = useMemo(
    () => new Set(r.evidence.map((e) => e.id)),
    [r.evidence],
  );
  const category = s.mitre.find((m) => m.tactic)?.tactic ?? human(r.source);

  const docs: Record<Tab, Doc> = useMemo(() => {
    const triageStage = r.stages.find((x) => x.stage === "triage");
    const triageAnalyses = s.analyses.map((a) =>
      a.key === "primary_activity" && triageStage
        ? {
            ...a,
            confidence: s.triage?.confidence ?? null,
            justification: triageStage.summary,
            details: [
              ...triageStage.findings.map(
                (f) =>
                  (f.type === "observation" ? "" : human(f.type) + ": ") +
                  f.text,
              ),
              ...triageStage.uncertainty.map((u) => "Open question: " + u),
            ].filter((d) => d.trim()),
            citations: [
              ...new Set([
                ...triageStage.findings.flatMap((f) => f.evidenceIds),
                ...triageStage.evidenceIds,
              ]),
            ],
          }
        : a,
    );
    return {
      triage: {
        assessment: s.triage,
        findingSummary:
          triageStage?.summary || s.triage?.justification || s.findingSummary,
        description: s.alert.eventSummary || s.description,
        analyses: triageAnalyses,
      },
      investigation: {
        assessment: s.investigation,
        findingSummary: s.findingSummary,
        description: s.description,
        analyses: s.analyses,
      },
    };
  }, [r.stages, s]);
  const doc = docs[tab];

  const cite = (id: string) => {
    if (onEvidence) return onEvidence(id);
    setEvidenceOpen(true);
    requestAnimationFrame(() =>
      flash(
        root.current?.querySelector(`[data-ev="${CSS.escape(id)}"]`) ?? null,
      ),
    );
  };
  const copy = (value: string) => {
    void navigator.clipboard?.writeText(value).then(() => {
      setCopied(value);
      window.setTimeout(() => setCopied(null), 1400);
    });
  };
  const Cites = ({ ids }: { ids: string[] }) =>
    ids.length ? (
      <span className="ir-cites">
        {ids.slice(0, 8).map((id) => (
          <button
            key={id}
            className="ir-cite"
            onClick={() => cite(id)}
            disabled={!known.has(id) && !onEvidence}
          >
            {id}
          </button>
        ))}
        {ids.length > 8 && <small>+{ids.length - 8} more</small>}
      </span>
    ) : null;

  const steps = useMemo(() => {
    const attack = r.evidence
      .filter((e) => e.kind !== "independent_verification")
      .map((e) => ({
        at: e.observedAt,
        lane: "attack" as const,
        title: human(e.kind) + " · " + redactSecrets(e.source),
        text: redactSecrets(e.detail),
        evidenceId: e.id as string | null,
      }));
    const response = r.timeline
      .filter((t) => fullTimeline || KEY_EVENTS.has(t.kind))
      .map((t) => ({
        at: t.at,
        lane: "response" as const,
        title: human(t.kind),
        text: redactSecrets(t.message),
        evidenceId: null as string | null,
      }));
    return [...attack, ...response].sort((a, b) =>
      (a.at ?? "").localeCompare(b.at ?? ""),
    );
  }, [r.evidence, r.timeline, fullTimeline]);

  const alertInfo: [string, React.ReactNode][] = [
    ["Alert ID", <span className="mono">{redactSecrets(s.alert.id)}</span>],
    ["Case ID", <span className="mono">{r.caseId}</span>],
    ["Title", redactSecrets(s.alert.title)],
    [
      "Severity",
      <span className={"sev " + s.alert.severity}>
        {human(s.alert.severity)}
      </span>,
    ],
    [
      "Assessment",
      doc.assessment
        ? (ASSESSMENT_LABEL[doc.assessment.assessment] ??
          human(doc.assessment.assessment))
        : "Not run",
    ],
    [
      "Confidence",
      <span className="measured">
        {doc.assessment
          ? confidenceText(doc.assessment.confidence)
          : "Not measured"}
      </span>,
    ],
    [
      "Detection rule",
      s.alert.rule ? (
        <span className="mono">{redactSecrets(s.alert.rule)}</span>
      ) : (
        "Not recorded"
      ),
    ],
    [
      "Entity",
      s.alert.entity ? (
        <span className="mono">{redactSecrets(s.alert.entity)}</span>
      ) : (
        "Not recorded"
      ),
    ],
  ];

  return (
    <article
      ref={root}
      className="ir"
      data-outcome={r.outcome}
      data-severity={r.severity}
      aria-label="Automated investigation report"
    >
      {/* ---------- Header ---------- */}
      <header className="ir-hero">
        <div className="ir-hero-top">
          <span className="ir-kicker">
            <Sparkles size={14} aria-hidden /> Automated investigation report
          </span>
          <span className="ir-generated measured">
            <Clock3 size={13} aria-hidden /> Generated {date(r.generatedAt)} UTC
          </span>
          <a className="ir-pdf" href={pdf} download onClick={getPdf}>
            <Download size={15} aria-hidden /> Download PDF
          </a>
          {pdfError && (
            <p className="ir-pdf-error" role="alert">
              {pdfError}
            </p>
          )}
        </div>
        <div className="ir-titlebox">
          <span className="ir-category">{category}</span>
          {showTitle ? (
            <h1 className="ir-title">{redactSecrets(r.title)}</h1>
          ) : (
            <h2 className="ir-title sr-only">{redactSecrets(r.title)}</h2>
          )}
        </div>
        <dl className="ir-facts">
          <div className="ir-fact">
            <dt>Status</dt>
            <dd className="ir-status">{human(r.status)}</dd>
          </div>
          <div className="ir-fact">
            <dt>Severity</dt>
            <dd>
              <span className={"sev " + r.severity}>{human(r.severity)}</span>
            </dd>
          </div>
          <div className="ir-fact">
            <dt>Confidence</dt>
            <dd className="measured">
              {confidenceText(headlineConfidence(s))}
            </dd>
          </div>
          <div className="ir-fact">
            <dt>Age</dt>
            <dd className="measured">{ageText(s.alert.ageDays)}</dd>
          </div>
          <div className="ir-fact">
            <dt>Source</dt>
            <dd>{redactSecrets(human(s.alert.source))}</dd>
          </div>
          <div className="ir-fact">
            <dt>First seen</dt>
            <dd className="measured">{date(s.alert.firstSeen)}</dd>
          </div>
          <div className="ir-fact">
            <dt>Last seen</dt>
            <dd className="measured">{date(s.alert.lastSeen)}</dd>
          </div>
        </dl>
        <div className="ir-outcome" role="status">
          <span className="ir-outcome-icon" aria-hidden>
            <Icon size={18} />
          </span>
          <p>
            <b>{r.outcomeHeadline}.</b> {r.outcomeMeaning}
          </p>
        </div>
      </header>

      {/* ---------- Event summary + MITRE ---------- */}
      <section className="ir-summary" aria-labelledby="ir-sum">
        <div className="ir-summary-text">
          <h3 id="ir-sum" className="ir-eyebrow">
            Alert – event summary
          </h3>
          <p className="ir-lead">{redactSecrets(s.alert.eventSummary)}</p>
        </div>
        <div className="ir-mitre">
          <h3 className="ir-eyebrow">MITRE tactics &amp; techniques</h3>
          {s.mitre.length ? (
            <ul>
              {s.mitre.map((m) => {
                const t = r.techniques.find((x) => x.id === m.technique);
                const href = t ? safeHttpUrl(t.url) : null;
                const name = (
                  <>
                    <b className="mono">{m.technique}</b> {m.name}
                    {href && <ExternalLink size={12} aria-hidden />}
                  </>
                );
                return (
                  <li
                    key={m.technique}
                    className={t?.source === "ai_inferred" ? "inferred" : ""}
                  >
                    {href ? (
                      <a href={href} target="_blank" rel="noopener noreferrer">
                        {name}
                      </a>
                    ) : (
                      <span>{name}</span>
                    )}
                    <span className="ir-tactic">
                      {m.tactic ? (
                        <>
                          <span className="mono">{m.tacticId}</span> {m.tactic}
                        </>
                      ) : (
                        "Tactic not catalogued"
                      )}
                    </span>
                  </li>
                );
              })}
            </ul>
          ) : (
            <p className="empty">No ATT&amp;CK technique was mapped.</p>
          )}
        </div>
      </section>

      {/* ---------- Assessments ---------- */}
      <div className="ir-assess">
        <AssessmentCard
          title="Triage agent assessment"
          agent="L1 triage"
          a={s.triage}
        />
        <AssessmentCard
          title="Investigation assessment"
          agent={
            s.investigation
              ? (r.stages.at(-1)?.label ?? "Investigation")
              : "L2/L3"
          }
          a={s.investigation}
        />
      </div>

      {/* ---------- Tabbed reports ---------- */}
      <div className="ir-tabs" role="tablist" aria-label="Report">
        {(
          [
            ["triage", "Triage report", "Agent justification"],
            ["investigation", "Investigation report", "Full analysis"],
          ] as const
        ).map(([key, label, sub]) => (
          <button
            key={key}
            role="tab"
            id={"ir-tab-" + key}
            aria-selected={tab === key}
            aria-controls="ir-panel"
            className={tab === key ? "active" : ""}
            onClick={() => setTab(key)}
          >
            <FileText size={15} aria-hidden />
            <span>
              <b>{label}</b>
              <small>{sub}</small>
            </span>
          </button>
        ))}
      </div>
      <div
        ref={panel}
        id="ir-panel"
        role="tabpanel"
        aria-labelledby={"ir-tab-" + tab}
        className="ir-doc"
      >
        <section className="ir-num" aria-labelledby="ir-n1">
          <h3 id="ir-n1">
            <span className="ir-n">1</span> Alert information
          </h3>
          <dl className="ir-kv">
            {alertInfo.map(([k, v]) => (
              <div key={k}>
                <dt>{k}</dt>
                <dd>{v}</dd>
              </div>
            ))}
          </dl>
          {doc.assessment?.justification && (
            <div className="ir-just">
              <strong>Justification</strong>
              <p>{redactSecrets(doc.assessment.justification)}</p>
            </div>
          )}
        </section>

        <section className="ir-num" aria-labelledby="ir-n2">
          <h3 id="ir-n2">
            <span className="ir-n">2</span> Finding summary
          </h3>
          <p className="ir-prose">{redactSecrets(doc.findingSummary)}</p>
        </section>

        <section className="ir-num" aria-labelledby="ir-n3">
          <h3 id="ir-n3">
            <span className="ir-n">3</span> Description
          </h3>
          <p className="ir-prose">{redactSecrets(doc.description)}</p>
        </section>

        <section className="ir-num" aria-labelledby="ir-n4">
          <h3 id="ir-n4">
            <span className="ir-n">4</span> Analysis
          </h3>
          <ol className="ir-subs">
            {doc.analyses.map((a, i) => (
              <li key={a.key} className={"ir-sub " + a.status}>
                <div className="ir-sub-head">
                  <h4>
                    <span className="mono">4.{i + 1}</span> {a.title}
                  </h4>
                  <ConfidencePill a={a} />
                </div>
                {a.status === "skipped" ? (
                  <p className="ir-skip">
                    <Info size={14} aria-hidden />{" "}
                    {redactSecrets(a.justification)}
                  </p>
                ) : (
                  <>
                    <p className="ir-sub-why">
                      <span>Justification</span>{" "}
                      {redactSecrets(a.justification)}
                    </p>
                    {a.details.length > 0 && (
                      <div className="ir-detail">
                        <span>Detailed analysis</span>
                        <ul>
                          {a.details.map((d, j) => (
                            <li key={j}>{redactSecrets(d)}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                    <Cites ids={a.citations} />
                  </>
                )}
              </li>
            ))}
          </ol>
        </section>

        <section className="ir-num" aria-labelledby="ir-n5">
          <h3 id="ir-n5">
            <span className="ir-n">5</span> Recommended actions
            <small className="ir-advisory">
              <ListChecks size={13} aria-hidden /> Advisory only
            </small>
          </h3>
          {s.recommendations.length ? (
            <ol className="ir-recs">
              {s.recommendations.map((rec, i) => (
                <li key={i} className="ir-rec" data-priority={rec.priority}>
                  <div className="ir-rec-head">
                    <span className="ir-rec-n">{i + 1}</span>
                    <strong>{redactSecrets(rec.action)}</strong>
                    <span className="ir-rec-chips">
                      <span className={"ir-prio " + rec.priority}>
                        {human(rec.priority)} priority
                      </span>
                      {rec.highImpact && (
                        <span className="ir-flag">High-impact containment</span>
                      )}
                    </span>
                  </div>
                  {rec.justification && (
                    <p className="ir-rec-why">
                      <span>Justification</span>{" "}
                      {redactSecrets(rec.justification)}
                    </p>
                  )}
                  {rec.howTo && (
                    <details className="ir-howto">
                      <summary>
                        How to perform
                        {rec.genericHowTo && (
                          <small> · standard playbook</small>
                        )}
                        <ChevronDown size={14} aria-hidden />
                      </summary>
                      <p>{redactSecrets(rec.howTo)}</p>
                    </details>
                  )}
                </li>
              ))}
            </ol>
          ) : (
            <p className="empty">
              The AI did not recommend any action for this case.
            </p>
          )}
        </section>

        {s.verification && (
          <section className="ir-num" aria-labelledby="ir-n6">
            <h3 id="ir-n6">
              <span className="ir-n">6</span> Independent verification
            </h3>
            <p className="ir-prose">
              <span className={"ir-verify " + s.verification.status}>
                {s.verification.status === "verified" ? (
                  <CheckCircle2 size={14} aria-hidden />
                ) : (
                  <ShieldAlert size={14} aria-hidden />
                )}
                {human(s.verification.status)}
              </span>{" "}
              {redactSecrets(
                s.verification.summary ||
                  "No independent record matched this alert.",
              )}
            </p>
          </section>
        )}

        {((r.remediations && r.remediations.length > 0) ||
          r.closure?.resolvedBy) && (
          <section className="ir-num" aria-labelledby="ir-n7">
            <h3 id="ir-n7">
              <span className="ir-n">7</span> Governed remediation &amp; closure
              audit
            </h3>
            {r.remediations && r.remediations.length > 0 && (
              <ol className="ir-recs">
                {r.remediations.map((rem, idx) => (
                  <li
                    key={rem.id}
                    className="ir-rec"
                    data-priority={rem.priority}
                  >
                    <div className="ir-rec-head">
                      <span className="ir-rec-n">{idx + 1}</span>
                      <strong>
                        {human(rem.actionType)} ·{" "}
                        <span className="mono">
                          {redactSecrets(rem.target)}
                        </span>
                      </strong>
                      <span className="ir-rec-chips">
                        <span className={"ir-prio " + rem.priority}>
                          {human(rem.status)}
                        </span>
                      </span>
                    </div>
                    <p className="ir-rec-why">
                      <span>Approved by {redactSecrets(rem.approvedBy)}</span>{" "}
                      {redactSecrets(rem.operatorNote)}
                    </p>
                  </li>
                ))}
              </ol>
            )}
            {r.closure?.resolvedBy && (
              <p className="ir-prose">
                <strong>
                  Analyst closure ({redactSecrets(r.closure.resolvedBy)}):
                </strong>{" "}
                {redactSecrets(
                  r.closure.resolutionNote || "Case resolved and closed.",
                )}
              </p>
            )}
          </section>
        )}

        <p className="ir-disclaimer">
          <Info size={14} aria-hidden /> {s.disclaimer}
        </p>
      </div>

      {/* ---------- Timeline ---------- */}
      <section className="ir-section" aria-labelledby="ir-tl">
        <div className="ir-sechead">
          <h3 id="ir-tl">Attack and response timeline</h3>
          <label className="ir-toggle">
            <input
              type="checkbox"
              checked={fullTimeline}
              onChange={(e) => setFullTimeline(e.target.checked)}
            />
            Show every pipeline step
          </label>
        </div>
        <ul className="ir-legend inline">
          <li className="attack">Attacker activity (evidence)</li>
          <li className="response">Workbench response</li>
        </ul>
        {steps.length ? (
          <div className="ir-stepswrap">
            <span className="ir-rail" aria-hidden>
              <span className="ir-rail-fill" />
            </span>
            <ol className="ir-steps">
              {steps.map((st, i) => (
                <li key={i} className={"ir-step " + st.lane}>
                  <span className="ir-dot" aria-hidden />
                  <div className="ir-step-body">
                    <div className="ir-step-head">
                      <time className="measured">{date(st.at)}</time>
                      <strong>{st.title}</strong>
                    </div>
                    <p>{st.text}</p>
                    {st.evidenceId && (
                      <button
                        className="ir-cite"
                        onClick={() => cite(st.evidenceId!)}
                      >
                        {st.evidenceId}
                      </button>
                    )}
                  </div>
                </li>
              ))}
            </ol>
          </div>
        ) : (
          <p className="empty">No timeline events were recorded.</p>
        )}
      </section>

      {/* ---------- Scope + IOCs ---------- */}
      <section className="ir-section" aria-labelledby="ir-scope">
        <div className="ir-sechead">
          <h3 id="ir-scope">Indicators and affected assets</h3>
        </div>
        <div className="ir-chips">
          {r.affectedAssets.length ? (
            r.affectedAssets.map((a) => (
              <span key={a} className="ir-chip asset mono">
                <HardDrive size={12} aria-hidden /> {redactSecrets(a)}
              </span>
            ))
          ) : (
            <p className="empty">No assets were identified.</p>
          )}
        </div>
        {r.iocs.length ? (
          <div className="ir-tablewrap">
            <table className="ir-iocs">
              <thead>
                <tr>
                  <th scope="col">Type</th>
                  <th scope="col">Indicator</th>
                  <th scope="col">Seen in</th>
                  <th scope="col">
                    <span className="sr-only">Copy</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {r.iocs.map((i) => {
                  const meta = IOC_META[i.type] ?? {
                    label: human(i.type),
                    icon: Fingerprint,
                  };
                  const TypeIcon = meta.icon;
                  return (
                    <tr key={i.type + i.value}>
                      <td>
                        <span className="ir-ioc-type">
                          <TypeIcon size={13} aria-hidden /> {meta.label}
                        </span>
                      </td>
                      <td className="mono ir-ioc-value">
                        {redactSecrets(i.value)}
                      </td>
                      <td>
                        {i.evidenceIds.slice(0, 3).map((id) => (
                          <button
                            key={id}
                            className="ir-cite"
                            onClick={() => cite(id)}
                          >
                            {id}
                          </button>
                        ))}
                      </td>
                      <td>
                        <button
                          className="ir-copy"
                          aria-label={"Copy " + i.value}
                          onClick={() => copy(i.value)}
                        >
                          {copied === i.value ? (
                            <CheckCircle2 size={14} aria-hidden />
                          ) : (
                            <Copy size={14} aria-hidden />
                          )}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="empty">
            No indicators were found in the evidence text.
          </p>
        )}
      </section>

      {/* ---------- Evidence ---------- */}
      <section className="ir-section ir-evidence" aria-labelledby="ir-ev">
        <button
          className="ir-disclose"
          aria-expanded={evidenceOpen}
          onClick={() => setEvidenceOpen((v) => !v)}
        >
          <h3 id="ir-ev">Evidence records</h3>
          <span className="measured">{r.evidence.length}</span>
          <ChevronDown size={16} aria-hidden />
        </button>
        {evidenceOpen && (
          <ol className="ir-evlist">
            {r.evidence.map((e) => (
              <li key={e.id} data-ev={e.id}>
                <div className="ir-evhead">
                  <span className="mono">{e.id}</span>
                  <span className="ir-chip small">{human(e.kind)}</span>
                  <small className="measured">
                    {redactSecrets(e.source)} · {date(e.observedAt)} UTC
                  </small>
                </div>
                <p className="mono">{redactSecrets(e.detail)}</p>
              </li>
            ))}
          </ol>
        )}
      </section>

      <footer className="ir-foot">
        <span>
          Report <span className="mono">{r.id}</span>
          {r.models.length > 0 && <> · {r.models.join(", ")}</>}
          {(r.tokens.input ?? 0) + (r.tokens.output ?? 0) > 0 && (
            <>
              {" "}
              ·{" "}
              {(
                (r.tokens.input ?? 0) + (r.tokens.output ?? 0)
              ).toLocaleString()}{" "}
              tokens
            </>
          )}
        </span>
        <a className="ir-pdf ghost" href={pdf} download onClick={getPdf}>
          <Download size={15} aria-hidden /> Download PDF
        </a>
      </footer>
    </article>
  );
}
