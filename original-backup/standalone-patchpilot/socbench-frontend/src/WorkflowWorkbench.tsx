import { useLayoutEffect, useRef, useState } from "react";
import { gsap } from "gsap";
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  CircleDot,
  Clock3,
  Download,
  ExternalLink,
  FastForward,
  FileCheck2,
  MinusCircle,
  PhoneCall,
  Play,
  RotateCcw,
  Send,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
  Wrench,
} from "lucide-react";
import {
  advanceCaseWorkflow,
  assignCase,
  casePath,
  date,
  executeCaseRemediation,
  human,
  resolveCase,
  rollbackCaseRemediation,
  updateRecommendationStatus,
  verifyCaseRemediation,
  type CaseWorkflow,
  type CaseWorkflowStep,
  type WorkflowRecommendation,
  type WorkflowStageBadge,
} from "./api";
import { prefersReducedMotion } from "./motion";
import { Badge } from "./Queue";
import { redactSecrets } from "./redact";
import "./workflow.css";

export function formatDurationSec(seconds: number | null | undefined): string {
  if (seconds == null || !Number.isFinite(seconds) || seconds < 0)
    return "Not measured";
  if (seconds < 60) return `${Math.max(1, Math.round(seconds))} s`;
  const mins = Math.round(seconds / 60);
  if (mins < 120) return `${mins} min`;
  return `${(mins / 60).toFixed(1)} h`;
}

export function stageSectionId(step: number): string {
  if (step <= 3) return "wf-sec-origin";
  if (step === 4) return "wf-sec-ai";
  if (step === 5) return "wf-sec-verify";
  if (step === 6) return "wf-sec-escalate";
  if (step === 7) return "wf-sec-remediate";
  return "wf-sec-resolve";
}

export function highImpactValidationError(
  highImpact: boolean,
  confirmed: boolean,
  note: string,
): string {
  const trimmed = note.trim();
  if (highImpact && !confirmed) {
    return "Confirm the blast-radius acknowledgment before running high-impact containment.";
  }
  if (highImpact && trimmed.length < 8) {
    return "Provide an operator justification of at least 8 characters for high-impact containment.";
  }
  if (!highImpact && trimmed.length < 4) {
    return "Provide a brief operator note (at least 4 characters).";
  }
  return "";
}

export function StagePill({ badge }: { badge: WorkflowStageBadge }) {
  return (
    <span className="wf-stage-pill" data-state={badge.state}>
      <span className="mono">S{badge.step}</span>
      <span>{redactSecrets(badge.label)}</span>
    </span>
  );
}

function StepStatusIcon({ status }: { status: CaseWorkflowStep["status"] }) {
  if (status === "completed")
    return (
      <CheckCircle2 size={14} className="wf-step-icon" aria-hidden="true" />
    );
  if (status === "blocked")
    return (
      <ShieldAlert size={14} className="wf-step-icon" aria-hidden="true" />
    );
  if (status === "skipped")
    return (
      <MinusCircle size={14} className="wf-step-icon" aria-hidden="true" />
    );
  return <CircleDot size={14} className="wf-step-icon" aria-hidden="true" />;
}

export function LifecycleStepper({
  workflow,
  selectedStep,
  onSelectStep,
}: {
  workflow: CaseWorkflow;
  selectedStep?: number | null;
  onSelectStep?: (step: number) => void;
}) {
  const stepperRef = useRef<HTMLElement>(null);
  const activeStep = selectedStep ?? workflow.currentStage.step;
  useLayoutEffect(() => {
    const el = stepperRef.current;
    if (!el || prefersReducedMotion()) return;
    const ctx = gsap.context(() => {
      gsap.from(".wf-step-btn", {
        y: 6,
        autoAlpha: 0,
        duration: 0.24,
        stagger: 0.03,
        ease: "power2.out",
      });
    }, el);
    return () => ctx.revert();
  }, [workflow.case.id, workflow.currentStage.step]);

  return (
    <section
      ref={stepperRef}
      className="wf-stepper"
      aria-label="End-to-end alert workflow progress"
    >
      <div className="wf-stepper-head">
        <span className="wf-stepper-title">
          End-to-end alert lifecycle (8 stages)
        </span>
        <StagePill badge={workflow.currentStage} />
      </div>
      <ol className="wf-stepper-list">
        {workflow.stages.map((st) => (
          <li key={st.key}>
            <button
              type="button"
              className="wf-step-btn"
              data-status={st.status}
              aria-current={activeStep === st.step ? "step" : undefined}
              title={redactSecrets(st.summary)}
              onClick={() => {
                onSelectStep?.(st.step);
                const target = document.getElementById(stageSectionId(st.step));
                target?.scrollIntoView({
                  behavior: "smooth",
                  block: "nearest",
                });
              }}
            >
              <span className="wf-step-top">
                <span className="wf-step-num">0{st.step}</span>
                <StepStatusIcon status={st.status} />
              </span>
              <span className="wf-step-name">{st.short}</span>
              <span className="wf-step-meta">
                {st.actor ? redactSecrets(st.actor) : human(st.status)}
              </span>
            </button>
          </li>
        ))}
      </ol>
    </section>
  );
}

export function CaseWorkflowInspector({
  workflow,
  csrf,
  userEmail,
  onUpdated,
  onOpenEvidence,
  showDossierLink = false,
}: {
  workflow: CaseWorkflow;
  csrf: string;
  userEmail: string;
  onUpdated: (next: CaseWorkflow) => void;
  onOpenEvidence?: (evidenceId: string) => void;
  showDossierLink?: boolean;
}) {
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState("");
  const [activeRec, setActiveRec] = useState<WorkflowRecommendation | null>(
    null,
  );
  const [customPlaybookOpen, setCustomPlaybookOpen] = useState(false);
  const [customActionType, setCustomActionType] = useState("isolate_host");
  const [customTarget, setCustomTarget] = useState(workflow.case.entity ?? "");
  const [execMode, setExecMode] = useState<
    "governed_playbook" | "session_revocation" | "manual_runbook"
  >("governed_playbook");
  const [remNote, setRemNote] = useState("");
  const [confirmBlast, setConfirmBlast] = useState(false);
  const [dismissRecId, setDismissRecId] = useState<string | null>(null);
  const [dismissNote, setDismissNote] = useState("");
  const [verdict, setVerdict] = useState<
    "true_positive" | "benign_positive" | "false_positive"
  >("true_positive");
  const [resolveNote, setResolveNote] = useState("");

  const c = workflow.case;
  const canOp = workflow.canOperate;
  const threshPct = Math.min(100, Math.max(1, workflow.detection.threshold));
  const scorePct = Math.min(100, Math.max(0, workflow.detection.maxRiskScore));

  async function runTask(fn: () => Promise<CaseWorkflow>) {
    setBusy(true);
    setActionError("");
    try {
      const next = await fn();
      onUpdated(next);
    } catch (e) {
      setActionError(
        e instanceof Error
          ? e.message
          : "Workflow update could not be completed.",
      );
    } finally {
      setBusy(false);
    }
  }

  function openPlaybookModal(rec: WorkflowRecommendation) {
    setActiveRec(rec);
    setCustomPlaybookOpen(false);
    setExecMode(
      rec.actionType.includes("credential") ||
        rec.actionType.includes("account") ||
        rec.actionType.includes("iam")
        ? "session_revocation"
        : "governed_playbook",
    );
    setRemNote("");
    setConfirmBlast(false);
    setActionError("");
  }

  const modalHighImpact = activeRec
    ? Boolean(activeRec.highImpactContainment)
    : [
        "isolate_host",
        "isolate_workload",
        "reset_credentials",
        "revoke_iam_policy_or_key",
        "terminate_process",
      ].includes(customActionType);

  async function submitPlaybook() {
    const err = highImpactValidationError(
      modalHighImpact,
      confirmBlast,
      remNote,
    );
    if (err) {
      setActionError(err);
      return;
    }
    await runTask(async () => {
      const res = await executeCaseRemediation(csrf, c.id, {
        recommendationId: activeRec?.id ?? null,
        actionType: activeRec ? activeRec.actionType : customActionType,
        target: activeRec
          ? activeRec.target
          : customTarget || c.entity || "unspecified",
        executionMode: execMode,
        note: remNote.trim(),
        confirmHighImpact: confirmBlast,
      });
      setActiveRec(null);
      setCustomPlaybookOpen(false);
      setRemNote("");
      setConfirmBlast(false);
      return res;
    });
  }

  return (
    <div className="wf-inspector">
      {actionError && (
        <div role="alert" className="notice error">
          <AlertTriangle size={16} aria-hidden="true" />
          <span>{actionError}</span>
        </div>
      )}

      {/* Active Queued Stage Progression Bar */}
      {workflow.aiPipeline.activeWork && (
        <div
          className="wf-advance-bar"
          role="region"
          aria-label="Queued pipeline execution"
        >
          <p>
            <strong>Pipeline stage queued:</strong>{" "}
            <span className="mono">
              {human(workflow.aiPipeline.activeWork.stage)}
            </span>
            {workflow.aiPipeline.activeWork.leased
              ? " — Worker holds an active lease (live SSE updates enabled)."
              : " — Ready to execute next automated investigation stage."}
          </p>
          {canOp && !workflow.aiPipeline.activeWork.leased && (
            <div className="wf-advance-actions">
              <button
                type="button"
                disabled={busy}
                onClick={() =>
                  void runTask(() => advanceCaseWorkflow(csrf, c.id, false))
                }
              >
                <Play size={14} aria-hidden="true" />
                Step next stage
              </button>
              <button
                type="button"
                className="primary"
                disabled={busy}
                onClick={() =>
                  void runTask(() => advanceCaseWorkflow(csrf, c.id, true))
                }
              >
                <FastForward size={14} aria-hidden="true" />
                Run automated pipeline
              </button>
            </div>
          )}
        </div>
      )}

      {/* Stages 1-3: Signal Origin, Hybrid Scoring & Case Correlation */}
      <section
        id="wf-sec-origin"
        className="wf-card"
        aria-labelledby="wf-h-origin"
      >
        <div className="wf-card-head">
          <h3 id="wf-h-origin">
            Stages 1–3 · Signal generation, hybrid scoring &amp; correlation
          </h3>
          {showDossierLink && (
            <a href={"#" + casePath(c.id)} className="download">
              Open full dossier <ExternalLink size={13} aria-hidden="true" />
            </a>
          )}
        </div>
        <div className="wf-two-col">
          <div>
            <div className="wf-score-row">
              <span>Composite risk score</span>
              <div className="wf-score-track" aria-hidden="true">
                <span
                  className="wf-score-fill"
                  data-promoted={scorePct >= threshPct ? "true" : "false"}
                  style={{ width: `${scorePct}%` }}
                />
                <span
                  className="wf-score-thresh"
                  style={{ left: `${threshPct}%` }}
                  title={`Promotion threshold ${workflow.detection.threshold}/100`}
                />
              </div>
              <strong className="mono">
                {workflow.detection.maxRiskScore}/100 (gate{" "}
                {workflow.detection.threshold})
              </strong>
            </div>
            {workflow.detection.burstTriggered && (
              <p className="subtle" style={{ marginTop: 6 }}>
                Behavioral burst detector triggered (+25 pts from rapid repeated
                entity events in 10-min window).
              </p>
            )}
            <ul className="wf-rule-list" style={{ marginTop: 8 }}>
              {workflow.detection.matchedRules.length ? (
                workflow.detection.matchedRules.map((r) => (
                  <li key={r.id} className="wf-rule-item">
                    <div className="wf-intake-top">
                      <span className="mono">{redactSecrets(r.id)}</span>
                      <span className="measured">+{r.weight} pts</span>
                    </div>
                    {r.techniques.length > 0 && (
                      <div className="wf-tech-tags" style={{ marginTop: 4 }}>
                        {r.techniques.map((t) => (
                          <span key={t} className="wf-tech-tag">
                            {t}
                          </span>
                        ))}
                      </div>
                    )}
                  </li>
                ))
              ) : (
                <li className="wf-rule-item">
                  <small>
                    Promoted from external connector receipt (
                    {redactSecrets(c.source)}).
                  </small>
                </li>
              )}
            </ul>
          </div>

          <div>
            <dl className="mini-dl">
              <div>
                <dt>Originating source</dt>
                <dd className="mono">{redactSecrets(c.source)}</dd>
              </div>
              <div>
                <dt>Affected entity</dt>
                <dd className="mono">
                  {redactSecrets(c.entity ?? "Unspecified")}
                </dd>
              </div>
              <div>
                <dt>Correlated signals</dt>
                <dd className="measured">{workflow.correlation.signalCount}</dd>
              </div>
              {workflow.origin.receipt && (
                <div>
                  <dt>Receipt rule</dt>
                  <dd className="mono">
                    {redactSecrets(workflow.origin.receipt.rule)}
                  </dd>
                </div>
              )}
            </dl>
            {workflow.correlation.relatedCases.map((rel, idx) => (
              <p key={idx} className="subtle" style={{ marginTop: 6 }}>
                {redactSecrets(rel)}
              </p>
            ))}
            {workflow.origin.ingestedEvents[0] && (
              <details style={{ marginTop: 8 }}>
                <summary className="subtle" style={{ cursor: "pointer" }}>
                  Inspect normalized &amp; redacted raw telemetry (
                  {workflow.origin.ingestedEvents.length})
                </summary>
                <pre className="wf-raw-pre">
                  {redactSecrets(
                    JSON.stringify(
                      workflow.origin.ingestedEvents[0].rawPayload,
                      null,
                      2,
                    ),
                  )}
                </pre>
              </details>
            )}
          </div>
        </div>
      </section>

      {/* Stage 4: L1 -> L2 -> L3 AI Investigation */}
      <section id="wf-sec-ai" className="wf-card" aria-labelledby="wf-h-ai">
        <div className="wf-card-head">
          <h3 id="wf-h-ai">
            <Bot size={16} aria-hidden="true" /> Stage 4 · Leased multi-tier AI
            investigation (L1 → L2 → L3)
          </h3>
          <small className="subtle">
            {redactSecrets(workflow.aiPipeline.escalationReasons[0] ?? "")}
          </small>
        </div>
        <ul className="wf-ai-list">
          {workflow.aiPipeline.stages.map((st) => (
            <li key={st.stage} className="wf-ai-item">
              <div className="wf-ai-head">
                <div>
                  <strong>{st.label}</strong> <Badge value={st.status} />
                  {st.assessment && (
                    <>
                      {" "}
                      <Badge value={st.assessment} />
                    </>
                  )}
                </div>
                <div className="measured">
                  {typeof st.confidence === "number" && (
                    <span>
                      {Math.round(st.confidence * 100)}% confidence ·{" "}
                    </span>
                  )}
                  {st.model && <span>{redactSecrets(st.model)} · </span>}
                  {st.inputTokens != null && (
                    <span>
                      {(
                        st.inputTokens + (st.outputTokens ?? 0)
                      ).toLocaleString()}{" "}
                      tok ·{" "}
                    </span>
                  )}
                  <span>{st.at ? date(st.at) + " UTC" : "—"}</span>
                </div>
              </div>
              <p className="wf-ai-summary">{redactSecrets(st.summary)}</p>
              {st.contradictionsCount > 0 && (
                <p className="subtle" style={{ color: "var(--color-warn)" }}>
                  Contradiction detected ({st.contradictionsCount}) — blocks
                  autonomous closure.
                </p>
              )}
              {st.citations.length > 0 && (
                <div className="wf-cites" aria-label="Cited evidence records">
                  {st.citations.map((evId) => (
                    <button
                      key={evId}
                      type="button"
                      className="wf-cite-btn"
                      onClick={() => onOpenEvidence?.(evId)}
                    >
                      {evId}
                    </button>
                  ))}
                </div>
              )}
            </li>
          ))}
        </ul>
      </section>

      {/* Stages 5 & 6: Verification Policy Gate + Outbound Escalation */}
      <div className="wf-two-col">
        <section
          id="wf-sec-verify"
          className="wf-card"
          aria-labelledby="wf-h-verify"
        >
          <div className="wf-card-head">
            <h3 id="wf-h-verify">
              <ShieldCheck size={16} aria-hidden="true" /> Stage 5 · Safe-AI
              verification gate
            </h3>
            <Badge value={workflow.verificationGate.outcome} />
          </div>
          <p className="subtle">
            {redactSecrets(workflow.verificationGate.proofDetail)}
          </p>
          <ul className="wf-gate-list">
            {[
              [
                "Low or medium alert severity",
                workflow.verificationGate.eligibleSeverity,
              ],
              [
                "Detection rule allowlisted for auto-close",
                workflow.verificationGate.ruleAllowlisted,
              ],
              [
                "Zero contradictory AI findings",
                workflow.verificationGate.noContradictions,
              ],
              [
                "Independent 2nd-source MCP match",
                workflow.verificationGate.independentSourceMatched,
              ],
              [
                "Change / review observed within 24h",
                workflow.verificationGate.freshWithin24h,
              ],
            ].map(([label, ok]) => (
              <li key={String(label)} className="wf-gate-item">
                <span>{label}</span>
                {ok ? (
                  <span className="wf-gate-pass">
                    <CheckCircle2 size={14} aria-hidden="true" /> Met
                  </span>
                ) : (
                  <span className="wf-gate-fail">
                    <ShieldAlert size={14} aria-hidden="true" /> Gate blocked
                  </span>
                )}
              </li>
            ))}
          </ul>
          <small className="subtle">
            Policy invariant: an AI model verdict alone can never satisfy this
            gate or close an incident.
          </small>
        </section>

        <section
          id="wf-sec-escalate"
          className="wf-card"
          aria-labelledby="wf-h-escalate"
        >
          <div className="wf-card-head">
            <h3 id="wf-h-escalate">
              <Send size={16} aria-hidden="true" /> Stage 6 · Escalation, voice
              &amp; ITSM sync
            </h3>
          </div>
          <div className="wf-dispatch-grid">
            <div className="wf-dispatch-cell">
              <small>Messaging channels</small>
              <strong className="measured">
                {workflow.escalation.deliveries.length}
              </strong>
              <small className="mono">
                {workflow.escalation.deliveries.length
                  ? workflow.escalation.deliveries
                      .map((d) => `${d.channel}:${d.state}`)
                      .join(", ")
                  : "None dispatched"}
              </small>
            </div>
            <div className="wf-dispatch-cell">
              <small>On-call voice bridge</small>
              <strong className="measured">
                {workflow.escalation.voiceCalls.length}
              </strong>
              <small className="mono">
                {workflow.escalation.voiceCalls[0]
                  ? workflow.escalation.voiceCalls[0].state
                  : "Critical-only trigger"}
              </small>
            </div>
            <div className="wf-dispatch-cell">
              <small>Jira ITSM ticket</small>
              <strong className="mono">
                {workflow.escalation.jira
                  ? redactSecrets(workflow.escalation.jira.issueKey)
                  : "Not linked"}
              </strong>
              <small>
                {workflow.escalation.jira
                  ? `${redactSecrets(workflow.escalation.jira.desired)} (${workflow.escalation.jira.state})`
                  : "Syncs on escalation"}
              </small>
            </div>
          </div>
          {workflow.escalation.voiceCalls[0]?.transcript && (
            <div className="wf-rule-item">
              <div className="wf-intake-top">
                <strong>
                  <PhoneCall size={13} aria-hidden="true" /> On-call voice
                  callback transcript
                </strong>
                <span className="measured">
                  {date(workflow.escalation.voiceCalls[0].completedAt)} UTC
                </span>
              </div>
              <p className="wf-ai-summary">
                {redactSecrets(workflow.escalation.voiceCalls[0].transcript)}
              </p>
            </div>
          )}
        </section>
      </div>

      {/* Stage 7: Human-Governed Remediation Workbench */}
      <section
        id="wf-sec-remediate"
        className="wf-card"
        aria-labelledby="wf-h-remediate"
      >
        <div className="wf-card-head">
          <h3 id="wf-h-remediate">
            <Wrench size={16} aria-hidden="true" /> Stage 7 · Human-governed
            remediation &amp; containment verification
          </h3>
          {canOp && (
            <button
              type="button"
              onClick={() => {
                setActiveRec(null);
                setCustomPlaybookOpen((v) => !v);
                setCustomTarget(c.entity ?? "");
                setRemNote("");
                setConfirmBlast(false);
                setActionError("");
              }}
            >
              {customPlaybookOpen
                ? "Close custom playbook"
                : "Custom containment playbook"}
            </button>
          )}
        </div>

        {!canOp && (
          <p className="subtle">
            Signed in with read-only viewer access. Analysts and security
            engineers can approve and execute governed playbooks here.
          </p>
        )}

        {/* Modal / Drawer Form for Governed Playbook Execution */}
        {(activeRec || customPlaybookOpen) && canOp && (
          <div
            className="wf-modal-box"
            role="region"
            aria-label="Governed playbook approval"
          >
            <div className="wf-rem-head">
              <strong>
                Approve governed playbook:{" "}
                {activeRec
                  ? human(activeRec.actionType) +
                    " · " +
                    redactSecrets(activeRec.target)
                  : human(customActionType)}
              </strong>
              <button
                type="button"
                onClick={() => {
                  setActiveRec(null);
                  setCustomPlaybookOpen(false);
                }}
              >
                Cancel
              </button>
            </div>

            {!activeRec && (
              <div className="wf-two-col">
                <div className="wf-field">
                  <label htmlFor="wf-custom-action">Containment action</label>
                  <select
                    id="wf-custom-action"
                    value={customActionType}
                    onChange={(e) => setCustomActionType(e.target.value)}
                  >
                    <option value="isolate_host">
                      Isolate host (EDR network contain)
                    </option>
                    <option value="reset_credentials">
                      Reset credentials &amp; revoke sessions
                    </option>
                    <option value="revoke_iam_policy_or_key">
                      Revoke IAM policy / access key
                    </option>
                    <option value="block_indicator">
                      Block IP / domain indicator
                    </option>
                    <option value="terminate_process">
                      Terminate process &amp; quarantine binary
                    </option>
                    <option value="patch_or_harden">
                      Apply configuration hardening
                    </option>
                  </select>
                </div>
                <div className="wf-field">
                  <label htmlFor="wf-custom-target">
                    Target asset / identity / indicator
                  </label>
                  <input
                    id="wf-custom-target"
                    value={customTarget}
                    onChange={(e) => setCustomTarget(e.target.value)}
                    placeholder="FIN-WS-042 or user@corp"
                  />
                </div>
              </div>
            )}

            <div className="wf-field">
              <label htmlFor="wf-exec-mode">Execution control mode</label>
              <select
                id="wf-exec-mode"
                value={execMode}
                onChange={(e) => setExecMode(e.target.value as typeof execMode)}
              >
                <option value="governed_playbook">
                  Governed SOAR playbook
                </option>
                <option value="session_revocation">
                  Identity session &amp; token revocation
                </option>
                <option value="manual_runbook">
                  Verified manual operator runbook
                </option>
              </select>
            </div>

            <div className="wf-blast-box">
              <strong>
                {modalHighImpact
                  ? "High-impact containment guardrail"
                  : "Operational impact & rollback preview"}
              </strong>
              <p>
                <b>Blast radius:</b>{" "}
                {redactSecrets(
                  activeRec?.blastRadius ??
                    "Applies governed containment policy to target asset and records immutable case evidence.",
                )}
              </p>
              <p>
                <b>Rollback plan:</b>{" "}
                {redactSecrets(
                  activeRec?.rollbackPlan ??
                    "One-click rollback restores prior policy state if business impact occurs.",
                )}
              </p>
            </div>

            {modalHighImpact && (
              <label className="wf-check-label">
                <input
                  type="checkbox"
                  checked={confirmBlast}
                  onChange={(e) => setConfirmBlast(e.target.checked)}
                />
                <span>
                  I understand the blast radius on{" "}
                  <b className="mono">
                    {redactSecrets(activeRec?.target ?? customTarget)}
                  </b>{" "}
                  and authorize high-impact containment.
                </span>
              </label>
            )}

            <div className="wf-field">
              <label htmlFor="wf-rem-note">
                Operator justification &amp; change ticket note{" "}
                {modalHighImpact ? "(min 8 chars)" : ""}
              </label>
              <textarea
                id="wf-rem-note"
                rows={2}
                value={remNote}
                onChange={(e) => setRemNote(e.target.value)}
                placeholder="Confirmed malicious indicators in evidence; isolating asset prior to forensic triage."
              />
            </div>

            <div className="wf-rem-actions">
              <button
                type="button"
                className="primary"
                disabled={busy}
                onClick={() => void submitPlaybook()}
              >
                <ShieldCheck size={14} aria-hidden="true" />
                Authorize &amp; execute playbook
              </button>
            </div>
          </div>
        )}

        {/* Executed / Verified Remediation Actions */}
        {workflow.remediation.actions.length > 0 && (
          <div>
            <h4 className="subtle" style={{ margin: "0 0 8px" }}>
              Executed remediation ledger ({workflow.remediation.verifiedCount}/
              {workflow.remediation.actions.length} verified)
            </h4>
            <ul className="wf-rem-list">
              {workflow.remediation.actions.map((act) => (
                <li
                  key={act.id}
                  className="wf-rem-item"
                  data-status={act.status}
                >
                  <div className="wf-rem-head">
                    <div>
                      <strong>{human(act.actionType)}</strong>{" "}
                      <span className="mono">{redactSecrets(act.target)}</span>{" "}
                      <Badge value={act.status} />{" "}
                      <small className="subtle">
                        ({human(act.executionMode)})
                      </small>
                    </div>
                    <span className="measured">
                      Approved by {redactSecrets(act.approvedBy)} ·{" "}
                      {date(act.updatedAt)} UTC
                    </span>
                  </div>
                  <p className="wf-rem-note">
                    {redactSecrets(act.operatorNote)}
                  </p>
                  <div className="wf-cites">
                    {act.evidenceId && (
                      <button
                        type="button"
                        className="wf-cite-btn"
                        onClick={() => onOpenEvidence?.(act.evidenceId!)}
                      >
                        Containment evidence: {act.evidenceId}
                      </button>
                    )}
                    {act.verificationEvidenceId && (
                      <button
                        type="button"
                        className="wf-cite-btn"
                        onClick={() =>
                          onOpenEvidence?.(act.verificationEvidenceId!)
                        }
                      >
                        Verification proof: {act.verificationEvidenceId}
                      </button>
                    )}
                  </div>
                  {canOp && act.status !== "rolled_back" && (
                    <div className="wf-rem-actions">
                      {act.status !== "verified" && (
                        <button
                          type="button"
                          className="primary"
                          disabled={busy}
                          onClick={() =>
                            void runTask(() =>
                              verifyCaseRemediation(
                                csrf,
                                c.id,
                                act.id,
                                `Telemetry check confirmed ${act.target} containment is holding with zero new alerts.`,
                              ),
                            )
                          }
                        >
                          <CheckCircle2 size={14} aria-hidden="true" />
                          Verify containment
                        </button>
                      )}
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() =>
                          void runTask(() =>
                            rollbackCaseRemediation(
                              csrf,
                              c.id,
                              act.id,
                              `Operator ${userEmail} initiated controlled rollback.`,
                            ),
                          )
                        }
                      >
                        <RotateCcw size={14} aria-hidden="true" />
                        Rollback control
                      </button>
                    </div>
                  )}
                </li>
              ))}
            </ul>
          </div>
        )}

        {/* Defense Recommendations */}
        {workflow.remediation.recommendations.length > 0 ? (
          <div>
            <h4 className="subtle" style={{ margin: "4px 0 8px" }}>
              AI &amp; detection defense recommendations (
              {workflow.remediation.pendingCount} pending review)
            </h4>
            <ul className="wf-rem-list">
              {workflow.remediation.recommendations.map((rec) => (
                <li key={rec.id} className="wf-rem-item">
                  <div className="wf-rem-head">
                    <div>
                      <Badge value={rec.priority || "medium"} />{" "}
                      <strong>{human(rec.actionType)}</strong>{" "}
                      <span className="mono">{redactSecrets(rec.target)}</span>{" "}
                      {rec.highImpactContainment && (
                        <span className="badge critical">
                          High-impact containment
                        </span>
                      )}
                    </div>
                    <Badge value={rec.status || "recommended"} />
                  </div>
                  <p className="wf-rem-note">{redactSecrets(rec.rationale)}</p>
                  {canOp && (
                    <div className="wf-rem-actions">
                      {rec.status !== "dismissed" && (
                        <button
                          type="button"
                          className="primary"
                          disabled={busy}
                          onClick={() => openPlaybookModal(rec)}
                        >
                          <Wrench size={13} aria-hidden="true" />
                          Approve &amp; run playbook
                        </button>
                      )}
                      {rec.status === "recommended" && (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() =>
                            void runTask(() =>
                              updateRecommendationStatus(
                                csrf,
                                c.id,
                                rec.id,
                                "acknowledged",
                              ),
                            )
                          }
                        >
                          Acknowledge
                        </button>
                      )}
                      {rec.status !== "dismissed" && (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => {
                            setDismissRecId(
                              dismissRecId === rec.id ? null : rec.id,
                            );
                            setDismissNote("");
                          }}
                        >
                          Dismiss
                        </button>
                      )}
                    </div>
                  )}
                  {dismissRecId === rec.id && canOp && (
                    <div className="wf-rem-actions" style={{ marginTop: 8 }}>
                      <input
                        aria-label="Dismissal rationale"
                        placeholder="Reason for dismissing recommendation…"
                        value={dismissNote}
                        onChange={(e) => setDismissNote(e.target.value)}
                      />
                      <button
                        type="button"
                        disabled={busy || dismissNote.trim().length < 4}
                        onClick={() =>
                          void runTask(async () => {
                            const next = await updateRecommendationStatus(
                              csrf,
                              c.id,
                              rec.id,
                              "dismissed",
                              dismissNote.trim(),
                            );
                            setDismissRecId(null);
                            return next;
                          })
                        }
                      >
                        Confirm dismiss
                      </button>
                    </div>
                  )}
                </li>
              ))}
            </ul>
          </div>
        ) : (
          <p className="empty">
            No advisory recommendations recorded for this case.
          </p>
        )}
      </section>

      {/* Stage 8: Analyst Decision, Closure & Posture Impact */}
      <section
        id="wf-sec-resolve"
        className="wf-card"
        aria-labelledby="wf-h-resolve"
      >
        <div className="wf-card-head">
          <h3 id="wf-h-resolve">
            <FileCheck2 size={16} aria-hidden="true" /> Stage 8 · Analyst
            sign-off, verified closure &amp; MTTR impact
          </h3>
          <div className="wf-rem-actions" style={{ marginTop: 0 }}>
            <a
              className="download"
              href={"/api" + casePath(c.id) + "/report.pdf"}
              download
            >
              <Download size={14} aria-hidden="true" /> Case PDF
            </a>
            {workflow.closure.reportReady && (
              <a
                className="download"
                href={"/api" + casePath(c.id) + "/investigation-report.pdf"}
                download
              >
                <Download size={14} aria-hidden="true" /> Full report PDF
              </a>
            )}
          </div>
        </div>

        <div className="wf-two-col">
          <div>
            <dl className="mini-dl">
              <div>
                <dt>Current status</dt>
                <dd>{human(workflow.closure.status)}</dd>
              </div>
              <div>
                <dt>Case verdict</dt>
                <dd>{human(workflow.closure.verdict)}</dd>
              </div>
              <div>
                <dt>Assigned owner</dt>
                <dd className="mono">
                  {workflow.closure.assignedTo ?? "Unassigned"}
                </dd>
              </div>
              <div>
                <dt>Time to resolve</dt>
                <dd className="measured">
                  <Clock3 size={13} aria-hidden="true" />{" "}
                  {formatDurationSec(workflow.closure.resolutionSeconds)}
                </dd>
              </div>
            </dl>
            {workflow.closure.resolutionNote && (
              <p className="wf-rem-note" style={{ marginTop: 8 }}>
                <b>
                  Resolution note ({workflow.closure.resolvedBy ?? "system"}):
                </b>{" "}
                {redactSecrets(workflow.closure.resolutionNote)}
              </p>
            )}
            {canOp && workflow.closure.assignedTo !== userEmail && (
              <button
                type="button"
                style={{ marginTop: 8 }}
                disabled={busy}
                onClick={() =>
                  void runTask(() => assignCase(csrf, c.id, userEmail))
                }
              >
                <UserCheck size={14} aria-hidden="true" />
                Assign case to me ({userEmail})
              </button>
            )}
          </div>

          {canOp && (
            <div>
              {workflow.closure.status !== "closed" ? (
                <div className="wf-modal-box" style={{ marginTop: 0 }}>
                  <strong>
                    Record final analyst verdict &amp; close incident
                  </strong>
                  {workflow.remediation.pendingCount > 0 && (
                    <small style={{ color: "var(--color-warn)" }}>
                      Note: {workflow.remediation.pendingCount} defense
                      recommendation(s) have not yet been executed or dismissed.
                    </small>
                  )}
                  <div className="wf-field">
                    <label htmlFor="wf-final-verdict">
                      Verified incident disposition
                    </label>
                    <select
                      id="wf-final-verdict"
                      value={verdict}
                      onChange={(e) =>
                        setVerdict(e.target.value as typeof verdict)
                      }
                    >
                      <option value="true_positive">
                        True positive — Threat remediated &amp; verified
                      </option>
                      <option value="benign_positive">
                        Benign positive — Authorized operational activity
                      </option>
                      <option value="false_positive">
                        False positive — Detection tuning required
                      </option>
                    </select>
                  </div>
                  <div className="wf-field">
                    <label htmlFor="wf-resolve-note">
                      Closure &amp; root-cause summary
                    </label>
                    <textarea
                      id="wf-resolve-note"
                      rows={2}
                      value={resolveNote}
                      onChange={(e) => setResolveNote(e.target.value)}
                      placeholder="Containment verified, credentials rotated, MTTR recorded for CISO posture."
                    />
                  </div>
                  <button
                    type="button"
                    className="primary"
                    disabled={busy || resolveNote.trim().length < 6}
                    onClick={() =>
                      void runTask(async () => {
                        const res = await resolveCase(csrf, c.id, {
                          action: "resolve",
                          verdict,
                          note: resolveNote.trim(),
                        });
                        setResolveNote("");
                        return res;
                      })
                    }
                  >
                    <CheckCircle2 size={14} aria-hidden="true" />
                    Resolve &amp; close case
                  </button>
                </div>
              ) : (
                <div className="wf-modal-box" style={{ marginTop: 0 }}>
                  <strong>
                    Incident closed ({human(workflow.closure.verdict)})
                  </strong>
                  <p className="subtle" style={{ margin: 0 }}>
                    Closed {date(workflow.closure.closedAt)} UTC. MTTR and CISO
                    enterprise risk metrics have been updated.
                  </p>
                  <div className="wf-field">
                    <label htmlFor="wf-reopen-note">
                      Reopen reason (if new indicators emerge)
                    </label>
                    <input
                      id="wf-reopen-note"
                      value={resolveNote}
                      onChange={(e) => setResolveNote(e.target.value)}
                      placeholder="New post-closure telemetry requires follow-up…"
                    />
                  </div>
                  <button
                    type="button"
                    disabled={busy || resolveNote.trim().length < 6}
                    onClick={() =>
                      void runTask(async () => {
                        const res = await resolveCase(csrf, c.id, {
                          action: "reopen",
                          verdict: "true_positive",
                          note: resolveNote.trim(),
                        });
                        setResolveNote("");
                        return res;
                      })
                    }
                  >
                    <RotateCcw size={14} aria-hidden="true" />
                    Reopen case for review
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
