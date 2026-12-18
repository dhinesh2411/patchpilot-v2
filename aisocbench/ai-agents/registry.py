"""Versioned logical roles and permissions. Model prompts can only request evidence analysis."""
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Role:
    key: str
    name: str
    instruction: str
    runtime: str
    permitted_tools: tuple
    evidence: str
    execution_limit: int
    version: int = 1


ROLES = tuple([
    Role("supervisor","Supervisor","Route and checkpoint work according to tenant policy.","worker",("lease","checkpoint"),"Tenant and case key",4),
    Role("triage","L1 triage","Assess urgency using the incoming alert and cite each observation.","model",(),"Alert records in the snapshot",1),
    Role("deep","L2 investigation","Review the observed timeline and credible alternative explanations.","model",(),"Snapshot and previous assessment",1),
    Role("advanced","L3 investigation","Assess observed scope, contradictory evidence and root-cause uncertainty.","model",(),"Snapshot and prior assessments",1),
    Role("verification","Verification","Match independent records to the alert before evaluating closure.","worker",("approved_verifier_read",),"Independent change ID, entity, rule and time",1),
    Role("reporting","Reporting","Persist findings and citations with the stage transition.","worker",("persist_report",),"Existing record IDs within the same case",1),
    Role("intel","Threat intelligence","Correlate internal indicator sightings and avoid unsupported attribution.","model",(),"Tenant-scoped indicator sources",1),
    Role("assistant","Security assistant","Answer tenant-scoped security questions using only supplied evidence, case reports, and recommendations.","model",(),"Tenant-scoped cases, evidence, and recommendations",1),
    Role("voice","Voice","Deliver the minimal critical-case briefing to the scheduled on-call contact.","provider",("configured_critical_call",),"Persisted critical alert event",1),
    Role("threat_hunt","Threat Intel","Run hypothesis-driven threat intel sweeps against scoped telemetry; cite supporting events and map to ATT&CK; never query outside authorized application scope.","worker",("scoped_telemetry_read","hunt_persist"),"Application-scoped threat intel hypothesis and telemetry window",2),
    Role("detection_engineering","Detection Engineering","Generate evidence-driven CQL correlation rules from verified security events; apply structured review; never deploy without policy authorization.","worker",("scoped_telemetry_read","rule_candidate_persist","rule_read"),"Verified security events, existing rule inventory, field catalogue",4),
    Role("correlation","Correlation","Build entity relationship models across events, assets, users and sessions; identify attack chains; distinguish observed from inferred relationships.","worker",("scoped_telemetry_read","correlation_persist"),"Application-scoped normalized events within configured time window",2),
    Role("risk_assessment","Risk Assessment","Compute deterministic risk scores from investigation outcomes, asset criticality and telemetry coverage; generate AI-explained risk summaries with evidence references.","worker",("risk_read","risk_persist"),"Investigation outcomes, asset registry, telemetry coverage metrics",2),
])
MODEL_INSTRUCTIONS = {r.key:r.instruction for r in ROLES if r.runtime=="model"}


def view(configured):
    states = {"worker":"worker_owned","provider":"tenant_route_required",
              "model":"model_configured" if configured else "model_unconfigured"}
    return [{**asdict(r), "capability":states[r.runtime]} for r in ROLES]
