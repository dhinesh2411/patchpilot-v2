from pydantic import BaseModel


class Principal(BaseModel):
    email: str
    tenant: str
    role: str


class Session(BaseModel):
    user: Principal
    csrfToken: str


class Investigation(BaseModel):
    id: str
    title: str
    entity: str
    source: str
    severity: str
    status: str
    verdict: str
    summary: str
    createdAt: str
    updatedAt: str
    closedAt: str | None


class Page(BaseModel):
    items: list[Investigation]
    total: int


class Evidence(BaseModel):
    id: str
    kind: str
    source: str
    summary: str
    observedAt: str


class Event(BaseModel):
    id: int
    actor: str | None
    event: str
    summary: str
    createdAt: str


class Report(BaseModel):
    id: str
    title: str
    kind: str
    summary: str
    evidenceIds: list[str]
    createdAt: str


class TechniqueMapping(BaseModel):
    id: str
    name: str
    url: str
    evidenceId: str


class DefenseRecommendation(BaseModel):
    id: str
    caseId: str
    category: str
    priority: str
    actionType: str
    target: str
    rationale: str
    highImpactContainment: bool
    status: str
    createdAt: str


class RemediationSummary(BaseModel):
    id: str
    caseId: str
    recommendationId: str | None = None
    actionType: str
    category: str
    target: str
    priority: str
    highImpact: bool
    status: str
    executionMode: str
    operatorNote: str
    approvedBy: str
    evidenceId: str | None = None
    verificationEvidenceId: str | None = None
    createdAt: str
    updatedAt: str
    completedAt: str | None = None


class Detail(BaseModel):
    techniques: list[TechniqueMapping]
    case: Investigation
    evidence: list[Evidence]
    timeline: list[Event]
    reports: list[Report]
    recommendations: list[DefenseRecommendation] = []
    remediations: list[RemediationSummary] = []
    assignedTo: str | None = None
    resolutionNote: str | None = None
    resolvedBy: str | None = None


class Overview(BaseModel):
    total: int
    open: int
    closed: int
    critical: int
    escalated: int
    severity: dict[str, int]
