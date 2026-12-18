export type Session = {
  user: { email: string; tenant: string; role: string };
  csrfToken: string;
};
export type Case = {
  id: string;
  title: string;
  entity: string | null;
  source: string;
  severity: string;
  status: string;
  verdict: string | null;
  summary: string | null;
  createdAt: string;
  updatedAt: string;
  closedAt: string | null;
};
export type CaseList = { items: Case[]; total: number };
export type Overview = {
  total: number;
  open: number;
  closed: number;
  critical: number;
  escalated: number;
  severity: Record<string, number>;
};
export type Investigation = {
  case: Case;
  techniques: { id: string; name: string; url: string; evidenceId: string }[];
  evidence: {
    id: string;
    source: string;
    kind: string;
    summary: string;
    observedAt: string;
  }[];
  timeline: {
    id: number;
    actor: string | null;
    event: string;
    summary: string;
    createdAt: string;
  }[];
  reports: {
    id: string;
    kind: string;
    title: string;
    summary: string;
    evidenceIds: string[];
    createdAt: string;
  }[];
  defenseRecommendations?: DefenseRecommendation[];
  recommendations?: DefenseRecommendation[];
  remediations?: RemediationActionItem[];
  assignedTo?: string | null;
  resolutionNote?: string | null;
  resolvedBy?: string | null;
};
export type DefenseRecommendation = {
  id: string;
  category: string;
  priority: string;
  actionType: string;
  target: string;
  rationale: string;
  highImpactContainment?: boolean;
  createdAt?: string;
};
export type ChatMessage = {
  id: string;
  role: string;
  content: string;
  caseId?: string | null;
  evidenceIds?: string[];
  severity?: string | null;
  kind?: string | null;
  createdAt: string;
};
export type ChatAlert = {
  caseId: string;
  title: string;
  severity: string;
  status: string;
  entity: string;
  updatedAt: string;
};
export type ChatRecommendation = {
  id: string;
  caseId: string;
  priority: string;
  actionType: string;
  target: string;
  highImpactContainment: boolean;
  createdAt: string;
};
export type ChatSnapshot = {
  messages: ChatMessage[];
  alerts: ChatAlert[];
  recommendations: ChatRecommendation[];
};
export type ChatReply = {
  user: ChatMessage;
  assistant: ChatMessage;
};
export type ChatStreamUpdate = {
  alerts: ChatAlert[];
  recommendations: ChatRecommendation[];
};
export type IngestStatus = {
  status?: string;
  healthy?: boolean;
  threshold?: number;
  totalEvents: number;
  suspiciousEvents?: number;
  promotedCases?: number;
  casesCreated?: number;
  bySourceType?: Record<string, number>;
  bySeverityLevel?: Record<string, number>;
  lastIngestedAt: string | number | null;
};
export class HttpError extends Error {
  constructor(public status: number) {
    super(
      status === 401
        ? "Sign in to continue."
        : status === 403
          ? "Your role does not have access."
          : status === 404
            ? "This investigation is unavailable."
            : status === 429
              ? "Too many requests. Please try again later."
              : "The service could not complete this request.",
    );
  }
}
export async function api<T>(
  path: string,
  options: RequestInit = {},
): Promise<T> {
  const res = await fetch("/api" + path, {
    ...options,
    credentials: "same-origin",
    cache: "no-store",
  });
  if (!res.ok) {
    if (res.status === 401 && path !== "/login")
      window.dispatchEvent(new Event("session-expired"));
    throw new HttpError(res.status);
  }
  return res.status === 204 ? (undefined as T) : ((await res.json()) as T);
}
export const levels = ["critical", "high", "medium", "low"];
export const human = (value: string | null | undefined) =>
  value
    ? value.replace(/[_-]/g, " ").replace(/^./, (s) => s.toUpperCase())
    : "Pending";
export function date(value: string | null) {
  if (!value) return "—";
  const time = new Date(value);
  return Number.isNaN(+time)
    ? "—"
    : new Intl.DateTimeFormat(undefined, {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
        timeZone: "UTC",
      }).format(time);
}
export function casePath(id: string) {
  return "/cases/" + encodeURIComponent(id);
}
export function chatStreamUrl() {
  return "/api/chat/stream";
}
export async function fetchChatMessages(
  caseId?: string | null,
): Promise<ChatSnapshot> {
  const query = caseId ? "?caseId=" + encodeURIComponent(caseId) : "";
  const data = await api<Partial<ChatSnapshot>>("/chat/messages" + query);
  return {
    messages: Array.isArray(data.messages) ? data.messages : [],
    alerts: Array.isArray(data.alerts) ? data.alerts : [],
    recommendations: Array.isArray(data.recommendations)
      ? data.recommendations
      : [],
  };
}
export async function sendChatMessage(
  input: { message: string; caseId?: string | null },
  csrfToken: string,
): Promise<ChatReply> {
  return api<ChatReply>("/chat", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-CSRF-Token": csrfToken,
    },
    body: JSON.stringify(input),
  });
}
export async function fetchIngestStatus(): Promise<IngestStatus> {
  return api<IngestStatus>("/ingest/status");
}
export function parseChatSseEvent(raw: string): ChatStreamUpdate | null {
  try {
    const parsed = JSON.parse(raw) as Partial<ChatStreamUpdate> | null;
    if (!parsed || typeof parsed !== "object") return null;
    if (
      !Array.isArray(parsed.alerts) &&
      !Array.isArray(parsed.recommendations)
    ) {
      return null;
    }
    return {
      alerts: Array.isArray(parsed.alerts) ? parsed.alerts : [],
      recommendations: Array.isArray(parsed.recommendations)
        ? parsed.recommendations
        : [],
    };
  } catch {
    return null;
  }
}
export function isHighPriorityAlert(item: {
  severity?: string | null;
  role?: string;
}): boolean {
  if (item.role === "user") return false;
  const sev = (item.severity ?? "").toLowerCase();
  return sev === "critical" || sev === "high";
}
export function mergeChatMessage(
  list: ChatMessage[],
  incoming: ChatMessage,
): ChatMessage[] {
  const idx = list.findIndex((m) => m.id === incoming.id);
  if (idx === -1) return [...list, incoming];
  const next = [...list];
  next[idx] = incoming;
  return next;
}
export type KpiStatus = "measured" | "insufficient_data" | "not_measured";
export type CisoKpi = {
  key: string;
  label: string;
  value: number | null;
  unit: "score" | "count" | "percent" | "seconds" | null;
  status: KpiStatus;
  methodology: string;
  previous: number | null;
  denominator: string | null;
  route: string | null;
  evidence: unknown[];
};
export type RiskEvidence = {
  type: "case" | "technique" | "recommendation";
  id: string;
  label: string;
  severity?: string;
  priority?: string;
  caseId?: string;
};
export type RiskFactor = {
  key: string;
  label: string;
  available: boolean;
  score: number | null;
  weight: number;
  contribution: number | null;
  explanation: string;
  evidence: RiskEvidence[];
  metrics: Record<string, number>;
};
export type RiskComparison = {
  status: "comparable" | "not_comparable" | "no_history";
  reason?: string;
  previousAt?: string;
  previousScore?: number;
  delta?: number;
  drivers?: {
    key: string;
    label: string;
    delta: number;
    direction: "increased" | "decreased";
  }[];
};
export type CisoOverview = {
  periodDays: number;
  generatedAt: string;
  freshness: { latestDataAt: string | null; ageSeconds: number | null };
  risk: {
    score: number | null;
    classification: string | null;
    coverage: number;
    confidence: "high" | "medium" | "low";
    partial: boolean;
    calcVersion: string;
    policyVersion: number;
    windowDays: number;
    computedAt: string;
    factors: RiskFactor[];
    comparison: RiskComparison;
  };
  kpis: CisoKpi[];
  pulse: {
    classification: string | null;
    score: number | null;
    comparison: RiskComparison;
    contributors: {
      key: string;
      label: string;
      contribution: number;
      explanation: string;
    }[];
    threat: {
      id: string;
      title: string;
      severity: string;
      entity: string;
      status: string;
      verdict: string;
      confirmed: boolean;
      techniques: { id: string; name: string }[];
    } | null;
    exposure: { count: number; entities: string[]; basis: string };
    priorities: {
      source: "recommendation" | "coverage";
      id: string;
      caseId?: string;
      priority: string;
      title: string;
      rationale: string;
    }[];
    completeness: { coverage: number; confidence: string; missing: string[] };
    updatedAt: string;
  };
};
export type RiskHistory = {
  days: number;
  calcVersion: string;
  items: {
    at: string;
    score: number | null;
    classification: string | null;
    coverage: number;
    calcVersion: string;
    policyVersion: number;
  }[];
};
export type ReportFinding = {
  type: "observation" | "hypothesis" | "contradiction";
  text: string;
  evidenceIds: string[];
};
export type InvestigationReportView = {
  id: string;
  caseId: string;
  title: string;
  severity: string;
  status: string;
  verdict: string | null;
  outcome: "closed_verified" | "escalated" | "recovery_exhausted";
  outcomeHeadline: string;
  outcomeMeaning: string;
  entity: string | null;
  source: string;
  openedAt: string;
  generatedAt: string | null;
  durationSeconds: number | null;
  summary: string;
  whatHappened: string;
  impact: string;
  targetedAsset: string;
  alert: {
    rule: string | null;
    externalId: string | null;
    observedAt: string | null;
  } | null;
  stages: {
    stage: string;
    label: string;
    reportId: string | null;
    summary: string;
    findings: ReportFinding[];
    uncertainty: string[];
    evidenceIds: string[];
    at: string | null;
    model: string | null;
    tokens: number | null;
  }[];
  findingCounts: Record<ReportFinding["type"], number>;
  techniques: {
    id: string;
    name: string;
    url: string;
    evidenceIds: string[];
    source: "alert" | "ai_inferred";
  }[];
  affectedAssets: string[];
  iocs: {
    type: string;
    value: string;
    evidenceIds: string[];
    firstSeen: string;
  }[];
  recommendations: (DefenseRecommendation & { status?: string })[];
  remediations?: {
    id: string;
    recommendationId?: string | null;
    actionType: string;
    category: string;
    target: string;
    priority: string;
    highImpact: boolean;
    status: string;
    executionMode: string;
    operatorNote: string;
    approvedBy: string;
    evidenceId?: string | null;
    verificationEvidenceId?: string | null;
    createdAt: string | null;
    completedAt?: string | null;
  }[];
  closure?: {
    assignedTo: string | null;
    resolvedBy: string | null;
    resolutionNote: string | null;
    closedAt: string | null;
  };
  verification: { verified: boolean; detail: string };
  evidence: {
    id: string;
    source: string;
    kind: string;
    detail: string;
    observedAt: string;
  }[];
  timeline: { kind: string; message: string; at: string }[];
  models: string[];
  tokens: { input: number | null; output: number | null };
  advisory: string;
};
export function investigationReportPath(caseId: string) {
  return casePath(caseId) + "/investigation-report";
}
export function fetchInvestigationReport(caseId: string) {
  return api<InvestigationReportView>(investigationReportPath(caseId));
}

/* ---- Executive dashboard, risks, KPIs and settings (contract: backend/app/dashboard.py) ---- */
export type RiskLevel = "high" | "mid" | "low";
export type IndicatorCount = {
  count: number;
  previous: number;
  changePct: number | null;
  new24h?: number;
};
export type DashboardData = {
  range: { from: string; to: string };
  generatedAt: string;
  refreshSeconds: number;
  rating: {
    score: number | null;
    max: number;
    band: string | null;
    method: string;
    riskScore?: number | null;
    coverage?: number | null;
    history: { day: string; score: number }[];
  };
  indicators: {
    high: IndicatorCount;
    mid: IndicatorCount;
    low: IndicatorCount;
    total: number;
    comparison: string;
  };
  sources: { key: string; count: number }[];
  departments: {
    key: string;
    count: number;
    high: number;
    mid: number;
    low: number;
  }[];
};
export type RiskItem = {
  id: string;
  title: string;
  indicator: RiskLevel;
  severity: string;
  riskType: string;
  department: string;
  source: string;
  entity: string | null;
  status: string;
  createdAt: string;
};
export type Facet = { key: string; count: number };
export type RiskPage = {
  items: RiskItem[];
  total: number;
  facets: { sources: Facet[]; departments: Facet[]; indicators: Facet[] };
};
export type KpiMetric = {
  key: string;
  label: string;
  unit: string;
  value: number | null;
  status: KpiStatus;
  method: string;
};
export type KpiDefinition = {
  id: string;
  metric: string;
  label: string;
  position: number;
  enabled: boolean;
  low: number;
  mid: number;
  high: number;
};
export type KpiDefinitions = { items: KpiDefinition[]; version: number };
export type DepartmentRule = { prefix: string; department: string };
export type SettingsSummary = {
  riskLogic: {
    policyVersion: number | null;
    updatedAt: string | null;
    default?: boolean;
  };
  sources: { configured: boolean; items: { name: string; state: string }[] };
  notifications: { channels: string[] };
  kpis: { count: number };
  account: { role: string; email: string };
};

export function query(
  params: Record<string, string | number | null | undefined>,
) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params))
    if (v !== "" && v != null) q.set(k, String(v));
  const s = q.toString();
  return s ? "?" + s : "";
}
function send<T>(path: string, method: string, csrf: string, body?: unknown) {
  return api<T>(path, {
    method,
    headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}
export const fetchDashboard = (from: string, to: string) =>
  api<DashboardData>("/dashboard" + query({ from, to }));
export const fetchRisks = (
  p: Record<string, string | number | null | undefined>,
) => api<RiskPage>("/risks" + query(p));
export const fetchKpiMetrics = () => api<KpiMetric[]>("/kpis/metrics");
export const fetchKpiDefinitions = () =>
  api<KpiDefinitions>("/kpis/definitions");
export const createKpiDefinition = (
  csrf: string,
  d: Omit<KpiDefinition, "id" | "position">,
) =>
  send<{ item: KpiDefinition; version: number }>(
    "/kpis/definitions",
    "POST",
    csrf,
    d,
  );
export const saveKpiDefinitions = (csrf: string, items: KpiDefinition[]) =>
  send<KpiDefinitions>("/kpis/definitions", "PUT", csrf, { items });
export const deleteKpiDefinition = (csrf: string, id: string) =>
  send<void>("/kpis/definitions/" + encodeURIComponent(id), "DELETE", csrf);
export type DepartmentRules = {
  rules: DepartmentRule[];
  version?: number;
  default?: boolean;
  updatedAt?: string | null;
};
export const fetchDepartmentRules = () =>
  api<DepartmentRules>("/settings/departments");
export const saveDepartmentRules = (csrf: string, rules: DepartmentRule[]) =>
  send<DepartmentRules>("/settings/departments", "PUT", csrf, { rules });
export const fetchSettingsSummary = () =>
  api<SettingsSummary>("/settings/summary");

export type CrowdStrikeTool = {
  name: string;
  state: "available" | "missing" | "blocked_not_read_only";
};
export type CrowdStrikeStatus = {
  state: "healthy" | "degraded" | "down" | "not_configured" | "unreported";
  reportedAt: string | null;
  api: null | {
    reachable: boolean;
    error?: string;
    cloud?: string;
    memberCid?: boolean;
    readOnly?: boolean;
    pollIntervalSeconds?: number;
    api?: {
      lastSuccessAt: string | null;
      lastErrorAt: string | null;
      lastError: string | null;
      tokenValidUntil: string | null;
      rateLimit: { limit: number | null; remaining: number | null };
      retries: number;
      alertsRead: number;
    };
    eventStream?: {
      enabled: boolean;
      state: string;
      lastEventAt: string | null;
      detections: number;
      lastError: string | null;
    };
  };
  mcp: null | {
    enabled: boolean;
    reachable?: boolean;
    error?: string;
    tools?: CrowdStrikeTool[];
    writableToolsExposed?: string[];
  };
  collector: {
    lastSuccess: string | null;
    failures: number;
    lastError: string | null;
  } | null;
  alerts: {
    total: number;
    last24h: number;
    lastObservedAt: string | null;
    openCases: number;
    casesWithFalconContext: number;
  };
};
export type CrowdStrikeTest = {
  id: string;
  state: "pending" | "done" | "expired";
  ok?: boolean;
  completedAt?: string;
  result?: {
    error?: string;
    api?: CrowdStrikeStatus["api"] & {
      probe?: { ok: boolean; step: string; reason?: string };
    };
    mcp?: CrowdStrikeStatus["mcp"] & { falconConnected?: boolean | null };
  };
};
export const fetchCrowdStrike = () =>
  api<CrowdStrikeStatus>("/integrations/crowdstrike");
export const startCrowdStrikeTest = (csrf: string) =>
  send<{ id: string }>("/integrations/crowdstrike/test", "POST", csrf);
export const fetchCrowdStrikeTest = (id: string) =>
  api<CrowdStrikeTest>(
    "/integrations/crowdstrike/test/" + encodeURIComponent(id),
  );

/* ---- Supported Application & Endpoint Assets (contract: backend/app/application_registry.py) ---- */
export type ApplicationAsset = {
  applicationId: string;
  name: string;
  falconCid: string | null;
  cloudProvider: "aws" | "azure" | "gcp" | "on-prem" | "multi" | string;
  criticality: "critical" | "high" | "medium" | "low" | string;
  environment: "production" | "staging" | "development" | "test" | string;
  businessOwner: string | null;
  authorizedAgentIds: string[];
  authorizedHostGroups: string[];
  hostIdentifiers: string[];
  awsAccountIds: string[];
  azureSubscriptionIds: string[];
  cloudResourceIds: string[];
  authorizedLogConnectors: string[];
  autoDeployRules: boolean;
  maxAlertsPerHour: number;
  openCases?: number;
  totalCases?: number;
  ingestedEvents?: number;
  connectorState?: string;
  createdAt: string;
  updatedAt: string;
};
export type ApplicationUpdatePayload = {
  name: string;
  cloud_provider: string;
  criticality: string;
  environment: string;
  business_owner: string | null;
  authorized_agent_ids: string[];
  authorized_host_groups: string[];
  host_identifiers: string[];
  aws_account_ids: string[];
  azure_subscription_ids: string[];
  cloud_resource_ids: string[];
  authorized_log_connectors: string[];
  auto_deploy_rules: boolean;
  max_alerts_per_hour: number;
};
export const fetchApplications = () =>
  api<{ items: ApplicationAsset[] }>("/applications");
export const updateApplication = (
  appId: string,
  body: ApplicationUpdatePayload,
  csrf = "",
) =>
  send<ApplicationAsset>(
    "/applications/" + encodeURIComponent(appId),
    "PUT",
    csrf,
    body,
  );
export const fetchOverview = () => api<Overview>("/overview");

/* ---- Detection Engineering & Threat Intel types ---- */
export type DetectionOpportunity = {
  id: string;
  applicationId: string;
  hypothesis: string;
  existingCoverage: string | null;
  threatRelevance: string | null;
  estimatedPriority: number;
  discoverySource: string;
  mitreTechniques: string[];
  status: string;
  ruleCandidateId: string | null;
  createdAt: string;
  updatedAt: string;
};
export type RuleCandidate = {
  id: string;
  applicationId: string;
  opportunityId: string | null;
  name: string;
  description: string | null;
  detectionObjective: string | null;
  cqlQuery: string;
  severity: string;
  mitreTechniques: string[];
  searchWindowSeconds: number;
  thresholdCount: number;
  status: string;
  falconRuleId: string | null;
  fingerprint: string;
  ruleVersion: number;
  createdAt: string;
  updatedAt: string;
};
export type ThreatHunt = {
  id: string;
  applicationId: string;
  hypothesis: string;
  huntType: string;
  mitreTechniques: string[];
  status: string;
  confidence: string | null;
  triggeredBy: string;
  createdAt: string;
  completedAt: string | null;
};
export type ApplicationRisk = {
  applicationId: string;
  score: number;
  classification: string;
  confirmedIncidents: number;
  openCases: number;
  activeHunts: number;
  contributingFactors: string[];
  missingTelemetrySources: string[];
  computedAt: string;
};

/* ---- End-to-end Alert Workflow & Governed Remediation (contract: backend/app/workflow.py) ---- */
export type WorkflowStageBadge = {
  step: number;
  key: string;
  label: string;
  state: "active" | "completed" | "attention" | "blocked";
};
export type WorkflowStageSummary = {
  step: number;
  key: string;
  label: string;
  count: number;
  sub: string;
};
export type ScenarioTemplate = {
  id: string;
  title: string;
  severity: string;
  category: string;
  entity: string;
  sourceType: string;
  techniques: string[];
  expectedOutcome: string;
  summary: string;
};
export type WorkflowCaseItem = Case & {
  workflowStage: WorkflowStageBadge;
  riskScore: number | null;
  pendingRecommendations: number;
  remediationCount: number;
  verifiedRemediationCount: number;
  assignedTo: string | null;
};
export type WorkflowOverview = {
  threshold: number;
  canOperate: boolean;
  meanResolutionSeconds: number | null;
  stages: WorkflowStageSummary[];
  scenarios: ScenarioTemplate[];
  cases: WorkflowCaseItem[];
};
export type IngestedEventItem = {
  id: string;
  sourceType: string;
  source: string;
  entity: string;
  message: string;
  rawPayload: Record<string, unknown>;
  riskScore: number;
  severityLevel: number;
  caseSeverity: string;
  matchedRules: string[];
  mitreTechniques: string[];
  promoted: boolean;
  caseId: string | null;
  observedAt: string | null;
  createdAt: string | null;
};
export type IngestedEventsPage = {
  threshold: number;
  total: number;
  promotedTotal: number;
  suppressedTotal: number;
  items: IngestedEventItem[];
};
export type CaseWorkflowStep = {
  step: number;
  key: string;
  label: string;
  short: string;
  status: "completed" | "active" | "blocked" | "pending" | "skipped";
  actor: string | null;
  at: string | null;
  summary: string;
};
export type RemediationActionItem = {
  id: string;
  recommendationId: string | null;
  actionType: string;
  category: string;
  target: string;
  priority: string;
  highImpact: boolean;
  status: "executing" | "remediated" | "verified" | "rolled_back" | "failed";
  executionMode: "governed_playbook" | "session_revocation" | "manual_runbook";
  blastRadius: string;
  rollbackPlan: string;
  operatorNote: string;
  requestedBy: string;
  approvedBy: string;
  evidenceId: string | null;
  verificationEvidenceId: string | null;
  createdAt: string;
  updatedAt: string;
  completedAt: string | null;
};
export type WorkflowRecommendation = DefenseRecommendation & {
  caseId?: string;
  status: string;
  blastRadius?: string;
  rollbackPlan?: string;
};
export type CaseWorkflow = {
  canOperate: boolean;
  case: Case & {
    assignedTo: string | null;
    resolutionNote: string | null;
    resolvedBy: string | null;
    resolutionSeconds: number | null;
  };
  currentStage: WorkflowStageBadge;
  stages: CaseWorkflowStep[];
  origin: {
    ingestedEvents: {
      id: string;
      sourceType: string;
      source: string;
      entity: string;
      message: string;
      riskScore: number;
      severityLevel: number;
      matchedRules: string[];
      rawPayload: Record<string, unknown>;
      observedAt: string | null;
    }[];
    receipt: {
      source: string;
      externalId: string;
      rule: string;
      observedAt: string | null;
    } | null;
    collector: {
      source: string;
      failures: number;
      lastSuccess: string | null;
      lastError: string | null;
    } | null;
  };
  detection: {
    threshold: number;
    maxRiskScore: number;
    burstTriggered: boolean;
    matchedRules: { id: string; weight: number; techniques: string[] }[];
    techniques: { id: string; name: string; url: string; evidenceId: string }[];
  };
  correlation: {
    signalCount: number;
    relatedCases: string[];
    reopenedHistory: string[];
  };
  aiPipeline: {
    activeWork: {
      stage: string;
      attempt: number;
      leased: boolean;
      due: string | null;
    } | null;
    escalationReasons: string[];
    stages: {
      stage: string;
      label: string;
      status: "completed" | "leased" | "queued" | "pending" | "skipped";
      summary: string;
      assessment: string | null;
      confidence: number | null;
      findingsCount: number;
      contradictionsCount: number;
      citations: string[];
      model: string | null;
      inputTokens: number | null;
      outputTokens: number | null;
      at: string | null;
    }[];
  };
  verificationGate: {
    eligibleSeverity: boolean;
    ruleAllowlisted: boolean;
    noContradictions: boolean;
    independentSourceMatched: boolean;
    freshWithin24h: boolean;
    outcome:
      "auto_closed_benign" | "auto_closed_fp" | "blocked_escalated" | "pending";
    verifierSource: string | null;
    proofDetail: string;
  };
  escalation: {
    deliveries: {
      channel: string;
      state: string;
      attempts: number;
      lastCode: number | null;
      eventKind: string;
      at: string | null;
    }[];
    voiceCalls: {
      state: string;
      providerId: string;
      attempts: number;
      endedReason: string;
      transcript: string;
      completedAt: string | null;
    }[];
    jira: {
      origin: string;
      issueKey: string;
      desired: string;
      state: string;
      attempts: number;
      lastError: string | null;
    } | null;
  };
  remediation: {
    recommendations: WorkflowRecommendation[];
    actions: RemediationActionItem[];
    sessionRemediations: {
      outcome: string;
      reason: string;
      policyVersion: string;
      sessionsRevoked: number;
      verified: boolean;
      evidenceId: string | null;
      createdAt: string | null;
    }[];
    pendingCount: number;
    completedCount: number;
    verifiedCount: number;
  };
  closure: {
    status: string;
    verdict: string | null;
    assignedTo: string | null;
    resolvedBy: string | null;
    resolutionNote: string | null;
    closedAt: string | null;
    resolutionSeconds: number | null;
    reportReady: boolean;
  };
};
export type SimulateResponse = {
  status: string;
  scenario: string;
  ingested: number;
  suppressed: number;
  promoted: number;
  caseId: string | null;
  events: {
    id: string;
    entity: string;
    sourceType: string;
    riskScore: number;
    matchedRules: string[];
    promoted: boolean;
    caseId: string | null;
  }[];
  workflow: CaseWorkflow | null;
};
export const fetchWorkflowOverview = () =>
  api<WorkflowOverview>("/workflow/overview");
export const fetchCaseWorkflow = (caseId: string) =>
  api<CaseWorkflow>(casePath(caseId) + "/workflow");
export const fetchIngestEvents = (
  p: {
    limit?: number;
    promoted?: "all" | "true" | "false";
    sourceType?: string;
  } = {},
) => api<IngestedEventsPage>("/ingest/events" + query(p));
export const simulateWorkflow = (
  csrf: string,
  payload: {
    scenario: string;
    advanceMode?: "queued" | "triage" | "full";
    customSourceType?: string;
    customSource?: string;
    customEntity?: string;
    customMessage?: string;
  },
) => send<SimulateResponse>("/workflow/simulate", "POST", csrf, payload);
export const advanceCaseWorkflow = (
  csrf: string,
  caseId: string,
  runAll = false,
) =>
  send<CaseWorkflow>(casePath(caseId) + "/workflow/advance", "POST", csrf, {
    runAll,
  });
export const updateRecommendationStatus = (
  csrf: string,
  caseId: string,
  recId: string,
  status: "recommended" | "acknowledged" | "dismissed",
  note = "",
) =>
  send<CaseWorkflow>(
    casePath(caseId) +
      "/recommendations/" +
      encodeURIComponent(recId) +
      "/status",
    "POST",
    csrf,
    { status, note },
  );
export const executeCaseRemediation = (
  csrf: string,
  caseId: string,
  payload: {
    recommendationId?: string | null;
    actionType?: string;
    category?: string;
    priority?: "critical" | "high" | "medium" | "low";
    target?: string;
    executionMode?:
      "governed_playbook" | "session_revocation" | "manual_runbook";
    note: string;
    confirmHighImpact?: boolean;
  },
) => send<CaseWorkflow>(casePath(caseId) + "/remediate", "POST", csrf, payload);
export const verifyCaseRemediation = (
  csrf: string,
  caseId: string,
  actionId: string,
  note = "",
) =>
  send<CaseWorkflow>(
    casePath(caseId) + "/remediate/" + encodeURIComponent(actionId) + "/verify",
    "POST",
    csrf,
    { note },
  );
export const rollbackCaseRemediation = (
  csrf: string,
  caseId: string,
  actionId: string,
  note = "",
) =>
  send<CaseWorkflow>(
    casePath(caseId) +
      "/remediate/" +
      encodeURIComponent(actionId) +
      "/rollback",
    "POST",
    csrf,
    { note },
  );
export const assignCase = (
  csrf: string,
  caseId: string,
  assignee: string | null,
) =>
  send<CaseWorkflow>(casePath(caseId) + "/assign", "POST", csrf, { assignee });
export const resolveCase = (
  csrf: string,
  caseId: string,
  payload: {
    action: "resolve" | "reopen";
    verdict: "true_positive" | "benign_positive" | "false_positive";
    note: string;
  },
) => send<CaseWorkflow>(casePath(caseId) + "/resolve", "POST", csrf, payload);
