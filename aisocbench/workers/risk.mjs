/**
 * Risk Assessment Worker — computes deterministic application risk scores from investigation outcomes,
 * hunt results, asset criticality, and telemetry coverage.
 *
 * Risk scores are computed deterministically; AI explanations are generated separately via the reporting pipeline.
 * Missing telemetry is NEVER interpreted as zero risk.
 */
import {randomUUID} from 'node:crypto';

const isEnabled = () => (process.env.RISK_ASSESSMENT_ENABLED ?? 'false') === 'true';

// Criticality multipliers for base severity contribution.
const CRITICALITY_WEIGHT = {critical: 1.0, high: 0.8, medium: 0.6, low: 0.4};

// Severity contribution to incident risk component.
const SEVERITY_SCORE = {critical: 100, high: 70, medium: 40, low: 15};

/**
 * Compute a risk score for one application.
 * Returns a score 0-100 and contributing factors.
 *
 * Score components (each 0-100, weighted):
 *   - Threat severity (40%): based on open and recent cases
 *   - Detection coverage (25%): how much of the MITRE matrix is covered
 *   - Evidence confidence (20%): verified vs unverified incidents
 *   - Asset criticality (10%): configured criticality of the application
 *   - Telemetry completeness (5%): known vs expected telemetry sources
 */
export function computeApplicationRisk(db, tenant, app, now) {
  const windowDays = 30;
  const windowStart = now - windowDays * 86400;

  // --- Threat severity component ---
  const cases = db.prepare(
    `SELECT severity, status, verdict FROM cases WHERE tenant_id=? AND source IN
     (SELECT source FROM alert_receipts WHERE tenant_id=?)
     AND created_at > ?`
  ).all(tenant, tenant, windowStart);

  // For now we can't filter by application_id on cases (not stored yet — that's future work).
  // Use all cases as a proxy; refine when application_id is added to the cases table.
  let threatScore = 0;
  let confirmedIncidents = 0;
  let openCases = cases.filter(c => c.status !== 'closed').length;

  for (const c of cases) {
    const base = SEVERITY_SCORE[c.severity] ?? 20;
    const weight = c.status === 'escalated' ? 1.0 : c.verdict === 'malicious_positive' ? 0.9 : 0.5;
    threatScore += base * weight;
    if (c.verdict === 'malicious_positive') confirmedIncidents++;
  }
  threatScore = Math.min(100, cases.length > 0 ? threatScore / cases.length : 0);

  // --- Detection coverage component ---
  // Measures ratio of techniques seen in evidence vs total MITRE techniques in DB.
  const coveredTechniques = db.prepare(
    `SELECT count(DISTINCT technique_id) n FROM evidence_techniques et
     JOIN evidence e ON e.tenant_id=et.tenant_id AND e.id=et.evidence_id
     WHERE e.tenant_id=? AND e.observed_at > ?`
  ).get(tenant, windowStart)?.n ?? 0;

  const totalTechniques = db.prepare(
    `SELECT count(*) n FROM attack_techniques`
  ).get()?.n ?? 1;

  // Detection coverage risk is inversely proportional to covered techniques (gaps = higher risk).
  const coverageScore = Math.max(0, 100 - Math.round((coveredTechniques / Math.max(totalTechniques, 1)) * 100));

  // --- Evidence confidence component ---
  const verifiedCount = db.prepare(
    `SELECT count(*) n FROM evidence WHERE tenant_id=? AND kind='independent_verification' AND observed_at > ?`
  ).get(tenant, windowStart)?.n ?? 0;
  const totalEvidence = db.prepare(
    `SELECT count(*) n FROM evidence WHERE tenant_id=? AND observed_at > ?`
  ).get(tenant, windowStart)?.n ?? 0;
  // Higher evidence without verification = higher confidence risk
  const confidenceScore = totalEvidence > 0
    ? Math.round((1 - verifiedCount / totalEvidence) * 60) // max 60 (some unverified is normal)
    : 50; // unknown = medium risk

  // --- Asset criticality component ---
  const criticalityScore = Math.round((CRITICALITY_WEIGHT[app.criticality] ?? 0.5) * 100);

  // --- Telemetry completeness component ---
  // Expected sources for a multi-cloud application; score higher risk for missing sources.
  const expectedSources = app.cloud_provider === 'aws'
    ? ['cloudtrail', 'guardduty', 'vpc-flow']
    : app.cloud_provider === 'azure'
    ? ['azure-activity', 'defender', 'nsg-flow']
    : ['crowdstrike', 'waf', 'auth'];

  const availableSources = db.prepare(
    `SELECT DISTINCT source_type FROM ingested_events WHERE tenant_id=? AND observed_at > ?`
  ).all(tenant, windowStart).map(r => r.source_type);

  const missingSources = expectedSources.filter(s => !availableSources.includes(s));
  // Missing telemetry = higher risk (we cannot see what we cannot see).
  const telemetryScore = Math.round((missingSources.length / Math.max(expectedSources.length, 1)) * 100);

  // --- Weighted composite score ---
  const score = Math.round(
    threatScore * 0.40 +
    coverageScore * 0.25 +
    confidenceScore * 0.20 +
    criticalityScore * 0.10 +
    telemetryScore * 0.05
  );

  const classification =
    score >= 75 ? 'critical' :
    score >= 55 ? 'high' :
    score >= 35 ? 'medium' :
    score >= 15 ? 'low' : 'informational';

  const activeHunts = db.prepare(
    `SELECT count(*) n FROM threat_hunts WHERE tenant_id=? AND application_id=? AND status IN ('queued','running')`
  ).get(tenant, app.application_id)?.n ?? 0;

  const contributingFactors = [];
  if (threatScore > 50) contributingFactors.push(`High threat activity: ${openCases} open cases in ${windowDays} days`);
  if (coverageScore > 50) contributingFactors.push(`Detection coverage gap: ${coveredTechniques} of ${totalTechniques} ATT&CK techniques observed`);
  if (missingSources.length) contributingFactors.push(`Missing telemetry: ${missingSources.join(', ')}`);
  if (confirmedIncidents > 0) contributingFactors.push(`${confirmedIncidents} confirmed incident(s) in ${windowDays} days`);

  return {
    score,
    classification,
    threatSeverityComponent: threatScore,
    evidenceConfidenceComponent: confidenceScore,
    assetCriticalityComponent: criticalityScore,
    detectionCoverageComponent: coverageScore,
    telemetryCompletenessComponent: telemetryScore,
    contributingFactors,
    confirmedIncidents,
    openCases,
    activeHunts,
    missingTelemetrySources: missingSources,
  };
}

export function publishRiskScores(db, tenant, now) {
  if (!isEnabled()) return 0;

  const apps = db.prepare(
    `SELECT * FROM application_assets WHERE tenant_id=?`
  ).all(tenant);

  if (apps.length === 0) return 0;

  let published = 0;
  for (const app of apps) {
    try {
      const result = computeApplicationRisk(db, tenant, app, now);
      db.prepare(`INSERT INTO application_risk_scores
        (tenant_id,application_id,score,classification,threat_severity_component,
         evidence_confidence_component,asset_criticality_component,detection_coverage_component,
         telemetry_completeness_component,contributing_factors,confirmed_incidents,open_cases,
         active_hunts,missing_telemetry_sources,computed_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
        .run(
          tenant, app.application_id, result.score, result.classification,
          result.threatSeverityComponent, result.evidenceConfidenceComponent,
          result.assetCriticalityComponent, result.detectionCoverageComponent,
          result.telemetryCompletenessComponent,
          JSON.stringify(result.contributingFactors),
          result.confirmedIncidents, result.openCases, result.activeHunts,
          JSON.stringify(result.missingTelemetrySources), now
        );
      published++;
      console.log(JSON.stringify({
        service: 'risk-worker', event: 'risk_published',
        app: app.application_id, score: result.score, classification: result.classification
      }));
    } catch (error) {
      console.error(JSON.stringify({service: 'risk-worker', event: 'risk_failed', app: app.application_id, error: String(error.message)}));
    }
  }
  return published;
}
