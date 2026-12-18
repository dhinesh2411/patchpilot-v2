/* Presentation model for the automated investigation report.
 *
 * The backend may return `structured` (contract v2), produced by the AI pipeline. Older reports do not have it, so
 * `structuredReport` derives the same shape from the fields every report already has. The derivation never invents
 * numbers: confidence stays null ("Not measured") unless the pipeline recorded one, and analysis sections without
 * data are marked as skipped. */
import { human, type InvestigationReportView } from "./api";

export type Assessment =
  | "true_positive"
  | "false_positive"
  | "benign_positive"
  | "inconclusive";

export type AgentAssessment = {
  assessment: Assessment;
  confidence: number | null;
  justification: string;
};

export type AnalysisKey =
  | "historical"
  | "threat_intel"
  | "primary_activity"
  | "vulnerability"
  | "identity"
  | "mitre";

export type StructuredAnalysis = {
  key: AnalysisKey | string;
  title: string;
  status: "completed" | "skipped";
  confidence: number | null;
  justification: string;
  details: string[];
  citations: string[];
};

export type StructuredRecommendation = {
  action: string;
  howTo: string;
  justification: string;
  priority: "high" | "medium" | "low";
  highImpact: boolean;
  /** True when "how to perform" comes from the generic playbook rather than the AI. */
  genericHowTo?: boolean;
};

export type StructuredReport = {
  version: 2;
  alert: {
    id: string;
    caseId: string;
    title: string;
    severity: string;
    status: string;
    source: string;
    entity: string | null;
    rule: string | null;
    firstSeen: string | null;
    lastSeen: string | null;
    ageDays: number | null;
    eventSummary: string;
  };
  mitre: { technique: string; name: string; tactic: string | null; tacticId: string | null }[];
  triage: AgentAssessment | null;
  investigation: AgentAssessment | null;
  findingSummary: string;
  description: string;
  analyses: StructuredAnalysis[];
  recommendations: StructuredRecommendation[];
  outcome: string;
  verification: { status: string; summary: string } | null;
  disclaimer: string;
};

export type InvestigationReportViewV2 = InvestigationReportView & {
  structured?: Partial<StructuredReport> | null;
};

export const ASSESSMENT_LABEL: Record<Assessment, string> = {
  true_positive: "True positive",
  false_positive: "False positive",
  benign_positive: "Benign positive",
  inconclusive: "Inconclusive",
};

export const ANALYSIS_ORDER: { key: AnalysisKey; title: string; noun: string }[] = [
  { key: "historical", title: "Historical alert analysis", noun: "historical alert" },
  { key: "threat_intel", title: "Threat intelligence analysis", noun: "threat intelligence" },
  { key: "primary_activity", title: "Primary activity analysis", noun: "primary activity" },
  { key: "vulnerability", title: "Vulnerability analysis", noun: "vulnerability" },
  { key: "identity", title: "User and identity analysis", noun: "user or identity" },
  { key: "mitre", title: "MITRE ATT&CK analysis", noun: "MITRE ATT&CK" },
];

export const DISCLAIMER =
  "This report was generated with AI-assisted analysis to support analyst decision making. Findings must be " +
  "reviewed and validated by a security analyst before any action. Recommendations are advisory; no remediation " +
  "or containment action was executed.";

/* ---------- ATT&CK tactics (primary tactic per parent technique; mirrors backend/app/attack_graph.py) ---------- */
export const TACTIC_IDS: Record<string, [string, string]> = {
  reconnaissance: ["TA0043", "Reconnaissance"],
  "resource-development": ["TA0042", "Resource Development"],
  "initial-access": ["TA0001", "Initial Access"],
  execution: ["TA0002", "Execution"],
  persistence: ["TA0003", "Persistence"],
  "privilege-escalation": ["TA0004", "Privilege Escalation"],
  "defense-evasion": ["TA0005", "Defense Evasion"],
  "credential-access": ["TA0006", "Credential Access"],
  discovery: ["TA0007", "Discovery"],
  "lateral-movement": ["TA0008", "Lateral Movement"],
  collection: ["TA0009", "Collection"],
  "command-and-control": ["TA0011", "Command and Control"],
  exfiltration: ["TA0010", "Exfiltration"],
  impact: ["TA0040", "Impact"],
};
const TACTIC_TECHNIQUES: Record<string, string> = {
  reconnaissance: "T1589 T1590 T1591 T1592 T1593 T1594 T1595 T1596 T1597 T1598",
  "resource-development": "T1583 T1584 T1585 T1586 T1587 T1588 T1608",
  "initial-access": "T1078 T1133 T1189 T1190 T1195 T1199 T1200 T1566 T1091",
  execution: "T1047 T1053 T1059 T1106 T1129 T1203 T1204 T1559 T1569 T1609 T1610",
  persistence: "T1098 T1136 T1137 T1176 T1197 T1505 T1543 T1546 T1547 T1554 T1574",
  "privilege-escalation": "T1068 T1134 T1484 T1548 T1611",
  "defense-evasion":
    "T1006 T1014 T1027 T1036 T1055 T1070 T1112 T1127 T1140 T1202 T1207 T1211 T1216 T1218 T1220 T1221 T1222 " +
    "T1480 T1497 T1550 T1553 T1556 T1562 T1564 T1578 T1601 T1620",
  "credential-access": "T1003 T1040 T1110 T1111 T1187 T1212 T1528 T1539 T1552 T1555 T1557 T1558 T1606 T1621",
  discovery:
    "T1007 T1010 T1012 T1016 T1018 T1033 T1046 T1049 T1057 T1069 T1082 T1083 T1087 T1120 T1124 T1135 T1201 " +
    "T1217 T1482 T1518 T1526 T1580 T1613 T1614 T1615",
  "lateral-movement": "T1021 T1072 T1080 T1210 T1534 T1563 T1570",
  collection: "T1005 T1025 T1039 T1056 T1074 T1113 T1114 T1115 T1119 T1123 T1125 T1185 T1213 T1530 T1560 T1602",
  "command-and-control":
    "T1001 T1008 T1071 T1090 T1092 T1095 T1102 T1104 T1105 T1132 T1205 T1219 T1568 T1571 T1572 T1573",
  exfiltration: "T1011 T1020 T1029 T1030 T1041 T1048 T1052 T1537 T1567",
  impact: "T1485 T1486 T1489 T1490 T1491 T1495 T1496 T1498 T1499 T1529 T1531 T1561 T1565",
};
const TACTIC_OF: Record<string, string> = {};
for (const [tactic, ids] of Object.entries(TACTIC_TECHNIQUES))
  for (const id of ids.split(" ")) TACTIC_OF[id] = tactic;

export function tacticFor(technique: string): { tactic: string; tacticId: string } | null {
  const key = TACTIC_OF[technique.toUpperCase().split(".")[0]];
  if (!key) return null;
  const [tacticId, tactic] = TACTIC_IDS[key];
  return { tactic, tacticId };
}

/* ---------- Generic how-to playbook for advisory action families ---------- */
const PLAYBOOK: [RegExp, string][] = [
  [
    /isolat|quarantin|contain/i,
    "In the CrowdStrike Falcon console open Host setup and management → Host management, select the host and choose Network contain. Confirm the change with the asset owner, record the containment in the case and keep the host contained until forensic collection is complete.",
  ],
  [
    /credential|password|mfa|reset|revok|disable.*account|account/i,
    "In the identity provider, reset the affected account's password, revoke active sessions and refresh tokens, and require MFA re-registration. Review recent sign-ins for the account and check for new MFA devices, mailbox rules or API keys created during the incident window.",
  ],
  [
    /block|domain|firewall|indicator|deny|sinkhole/i,
    "Add the indicator to the blocklist on the perimeter firewall, DNS filtering and EDR custom IOC list (Falcon: Endpoint security → IOC management) in detect-and-block mode. Search historical DNS, proxy and EDR telemetry for other hosts that contacted it.",
  ],
  [
    /kill|terminat|process|malware|remove/i,
    "Use the EDR real-time response session to stop the process and quarantine the binary. Capture its hash, parent process and command line first so the evidence is preserved, then hunt for the same hash across the fleet.",
  ],
  [
    /forensic|memory|collect|image/i,
    "Collect a triage package (memory image, running processes, network connections, autoruns and relevant logs) before any cleanup. Store it with chain-of-custody notes and attach the collection ID to the case.",
  ],
  [
    /patch|harden|configur|update|upgrade|backup/i,
    "Identify the affected configuration or software version, apply the vendor fix or hardened baseline through change management, and verify the control afterwards with a scan or configuration check.",
  ],
  [
    /detection|rule|logging|log|script.?block|monitor/i,
    "Create or tune a detection for this behaviour in the SIEM, test it against the evidence in this case, and route its alerts to the SOC queue. Make sure the required log source (for example PowerShell script-block logging) is enabled on the affected hosts.",
  ],
  [
    /review|investigat|analy|hunt|verify|audit|rate.?limit/i,
    "Review the related telemetry for the entity across the incident window, confirm whether the activity was authorised, and document the conclusion and supporting record IDs in the case.",
  ],
];

export function playbookFor(action: string): string {
  return PLAYBOOK.find(([re]) => re.test(action))?.[1] ?? "";
}

/* ---------- Derivation ---------- */
const PRIORITY: Record<string, "high" | "medium" | "low"> = {
  critical: "high",
  high: "high",
  medium: "medium",
  low: "low",
};

function verdictAssessment(r: InvestigationReportView): Assessment {
  if (r.outcome === "closed_verified") {
    if (r.verdict === "false_positive") return "false_positive";
    if (r.verdict === "benign_positive") return "benign_positive";
  }
  return "inconclusive";
}

function uniq(list: string[]) {
  const seen = new Set<string>();
  return list.filter((s) => {
    const k = s.trim().toLowerCase();
    if (!k || seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

function stageOf(r: InvestigationReportView, stage: string) {
  return r.stages.find((s) => s.stage === stage) ?? null;
}

function assessmentText(r: InvestigationReportView, stage: InvestigationReportView["stages"][number] | null) {
  if (!stage) return "";
  const parts = [stage.summary];
  if (stage.uncertainty.length) parts.push("Open question: " + stage.uncertainty[0]);
  if (r.outcome === "escalated" && stage === r.stages.at(-1))
    parts.push("The pipeline could not rule out malicious activity, so the case was escalated for analyst review.");
  return parts.filter(Boolean).join(" ");
}

function days(from: string | null | undefined, to: Date = new Date()) {
  if (!from) return null;
  const t = Date.parse(from);
  return Number.isFinite(t) ? Math.max(0, Math.floor((to.getTime() - t) / 86_400_000)) : null;
}

/** Build the v2 report shape from a v1 view, without inventing confidence values. */
export function deriveStructured(r: InvestigationReportView, now: Date = new Date()): StructuredReport {
  const evidence = r.evidence.filter((e) => e.kind !== "independent_verification");
  const times = evidence.map((e) => e.observedAt).filter(Boolean).sort();
  const triageStage = stageOf(r, "triage");
  const lastStage = r.stages.at(-1) ?? null;
  /* The investigation assessment is the deepest L2/L3 stage; a triage-only case has none. */
  const deepStage = lastStage && lastStage.stage !== "triage" ? lastStage : null;
  const findings = r.stages.flatMap((s) => s.findings);

  const mitre = r.techniques.map((t) => {
    const tac = tacticFor(t.id);
    return { technique: t.id, name: t.name, tactic: tac?.tactic ?? null, tacticId: tac?.tacticId ?? null };
  });

  const related = r.timeline.filter((t) => t.kind === "related_case");
  const users = r.iocs.filter((i) => i.type === "user");
  const cited = uniq([...findings.flatMap((f) => f.evidenceIds), ...r.stages.flatMap((s) => s.evidenceIds)]);

  const skipped = (key: AnalysisKey): StructuredAnalysis => {
    const meta = ANALYSIS_ORDER.find((a) => a.key === key)!;
    return {
      key,
      title: meta.title,
      status: "skipped",
      confidence: null,
      justification: `No ${meta.noun} data is available for this alert, so this section was skipped.`,
      details: [],
      citations: [],
    };
  };

  const analyses: StructuredAnalysis[] = [
    related.length
      ? {
          key: "historical",
          title: "Historical alert analysis",
          status: "completed",
          confidence: null,
          justification: `${related.length} related case${related.length > 1 ? "s were" : " was"} linked to this alert by the workbench.`,
          details: related.map((t) => t.message),
          citations: [],
        }
      : skipped("historical"),
    skipped("threat_intel"),
    lastStage
      ? {
          key: "primary_activity",
          title: "Primary activity analysis",
          status: "completed",
          confidence: null,
          justification: lastStage.summary,
          details: uniq([
            r.whatHappened && "What happened: " + r.whatHappened,
            r.impact && "Potential impact: " + r.impact,
            r.targetedAsset && "Targeted asset: " + r.targetedAsset,
            ...findings.map((f) => (f.type === "observation" ? "" : human(f.type) + ": ") + f.text),
            ...r.stages.flatMap((s) => s.uncertainty.map((u) => "Open question: " + u)),
          ].filter(Boolean) as string[]),
          citations: cited,
        }
      : skipped("primary_activity"),
    skipped("vulnerability"),
    users.length
      ? {
          key: "identity",
          title: "User and identity analysis",
          status: "completed",
          confidence: null,
          justification: `${users.length} user account${users.length > 1 ? "s appear" : " appears"} in the evidence for this alert.`,
          details: users.map(
            (u) => `Account ${u.value} observed in ${u.evidenceIds.length} evidence record${u.evidenceIds.length > 1 ? "s" : ""}.`,
          ),
          citations: uniq(users.flatMap((u) => u.evidenceIds)),
        }
      : skipped("identity"),
    mitre.length
      ? {
          key: "mitre",
          title: "MITRE ATT&CK analysis",
          status: "completed",
          confidence: null,
          justification: r.techniques.some((t) => t.source === "alert")
            ? "Techniques mapped from the source alert telemetry" +
              (r.techniques.some((t) => t.source === "ai_inferred") ? ", plus techniques suggested by the AI investigation." : ".")
            : "Techniques suggested by the AI investigation; not confirmed by source telemetry.",
          details: mitre.map(
            (m) =>
              `${m.technique} – ${m.name}` +
              (m.tactic ? ` (${m.tacticId} – ${m.tactic})` : "") +
              (r.techniques.find((t) => t.id === m.technique)?.source === "ai_inferred" ? " · AI-inferred" : ""),
          ),
          citations: uniq(r.techniques.flatMap((t) => t.evidenceIds)),
        }
      : skipped("mitre"),
  ];

  const recommendations: StructuredRecommendation[] = r.recommendations.map((rec) => {
    const action = human(rec.actionType) + (rec.target ? ` – ${rec.target}` : "");
    const howTo = playbookFor(rec.actionType + " " + rec.category);
    return {
      action,
      howTo,
      genericHowTo: Boolean(howTo),
      justification: rec.rationale,
      priority: PRIORITY[rec.priority] ?? "medium",
      highImpact: Boolean(rec.highImpactContainment),
    };
  });

  const base = verdictAssessment(r);
  return {
    version: 2,
    alert: {
      id: r.alert?.externalId ?? r.caseId,
      caseId: r.caseId,
      title: r.title,
      severity: r.severity,
      status: r.status,
      source: r.source,
      entity: r.entity,
      rule: r.alert?.rule ?? null,
      firstSeen: times[0] ?? r.alert?.observedAt ?? r.openedAt,
      lastSeen: times.at(-1) ?? r.generatedAt ?? r.openedAt,
      ageDays: days(r.openedAt, now),
      eventSummary: r.whatHappened || evidence[0]?.detail || r.summary,
    },
    mitre,
    triage: triageStage
      ? { assessment: base, confidence: null, justification: assessmentText(r, triageStage) }
      : null,
    investigation: deepStage
      ? { assessment: base, confidence: null, justification: assessmentText(r, deepStage) }
      : null,
    findingSummary: r.summary,
    description: uniq([r.whatHappened, r.impact && "Potential impact: " + r.impact].filter(Boolean)).join(" ") || r.summary,
    analyses,
    recommendations,
    outcome: r.outcome,
    verification: r.verification.detail || r.verification.verified
      ? { status: r.verification.verified ? "verified" : "not_verified", summary: r.verification.detail }
      : null,
    disclaimer: DISCLAIMER,
  };
}

/** Merge pipeline `structured` (if any) over the derived shape, so partial v2 data still renders completely. */
export function structuredReport(r: InvestigationReportViewV2, now: Date = new Date()): StructuredReport {
  const derived = deriveStructured(r, now);
  const s = r.structured;
  if (!s || typeof s !== "object") return derived;
  const analyses = Array.isArray(s.analyses) && s.analyses.length ? s.analyses : derived.analyses;
  const byKey = new Map(analyses.map((a) => [a.key, a]));
  const ordered = [
    ...ANALYSIS_ORDER.map((m) => byKey.get(m.key) ?? derived.analyses.find((a) => a.key === m.key)!),
    ...analyses.filter((a) => !ANALYSIS_ORDER.some((m) => m.key === a.key)),
  ].map((a) => ({
    ...a,
    details: Array.isArray(a.details) ? a.details : [],
    citations: Array.isArray(a.citations) ? a.citations : [],
    confidence: typeof a.confidence === "number" ? a.confidence : null,
  }));
  return {
    ...derived,
    ...s,
    version: 2,
    alert: { ...derived.alert, ...(s.alert ?? {}) },
    mitre: Array.isArray(s.mitre) && s.mitre.length ? s.mitre : derived.mitre,
    triage: s.triage ?? derived.triage,
    investigation: "investigation" in s ? (s.investigation ?? null) : derived.investigation,
    findingSummary: s.findingSummary || derived.findingSummary,
    description: s.description || derived.description,
    analyses: ordered,
    recommendations:
      Array.isArray(s.recommendations) && s.recommendations.length
        ? s.recommendations.map((rec) => ({
            action: String(rec.action ?? ""),
            justification: String(rec.justification ?? ""),
            priority: rec.priority === "high" || rec.priority === "low" ? rec.priority : "medium",
            highImpact: Boolean(rec.highImpact),
            howTo: rec.howTo || playbookFor(String(rec.action ?? "")),
            genericHowTo: !rec.howTo,
          }))
        : derived.recommendations,
    verification: s.verification ?? derived.verification,
    disclaimer: s.disclaimer || derived.disclaimer,
  };
}

/** Overall confidence shown in the header: the investigation's, else triage's, else null. */
export function headlineConfidence(s: StructuredReport): number | null {
  return s.investigation?.confidence ?? s.triage?.confidence ?? null;
}

export function pct(value: number | null | undefined) {
  return typeof value === "number" && Number.isFinite(value) ? Math.round(Math.max(0, Math.min(1, value)) * 100) : null;
}
