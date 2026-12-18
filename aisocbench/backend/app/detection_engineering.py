"""Detection Engineering API — detection opportunities, rule candidates, validation results, deployments."""
import json
import time

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from .application_registry import CONSOLE_READ_ROLES, SUPPORTED_ENDPOINTS
from .cases import iso
from .db import connect, transaction

_SUPPORTED_SQL = ",".join("?" for _ in SUPPORTED_ENDPOINTS)
_SUPPORTED_IDS = tuple(SUPPORTED_ENDPOINTS.keys())


def _opp_to_dict(r):
    return {
        "id": r["id"],
        "applicationId": r["application_id"],
        "hypothesis": r["hypothesis"],
        "existingCoverage": r["existing_coverage"],
        "threatRelevance": r["threat_relevance"],
        "estimatedPriority": r["estimated_priority"],
        "discoverySource": r["discovery_source"],
        "mitreTechniques": json.loads(r["mitre_techniques"]),
        "status": r["status"],
        "ruleCandidateId": r["rule_candidate_id"],
        "createdAt": iso(r["created_at"]),
        "updatedAt": iso(r["updated_at"]),
    }


def _candidate_to_dict(r):
    return {
        "id": r["id"],
        "applicationId": r["application_id"],
        "opportunityId": r["opportunity_id"],
        "name": r["name"],
        "description": r["description"],
        "detectionObjective": r["detection_objective"],
        "cqlQuery": r["cql_query"],
        "severity": r["severity"],
        "mitreTechniques": json.loads(r["mitre_techniques"]),
        "searchWindowSeconds": r["search_window_seconds"],
        "thresholdCount": r["threshold_count"],
        "status": r["status"],
        "falconRuleId": r["falcon_rule_id"],
        "fingerprint": r["fingerprint"],
        "ruleVersion": r["rule_version"],
        "createdAt": iso(r["created_at"]),
        "updatedAt": iso(r["updated_at"]),
    }


def create_router(path, user):
    router = APIRouter()

    # --- Detection Opportunities ---

    @router.get("/api/detection/opportunities")
    def list_opportunities(
        request: Request,
        app_id: str = Query("", max_length=64),
        status: str = Query("open", max_length=32),
        limit: int = Query(50, ge=1, le=100),
        offset: int = Query(0, ge=0),
    ):
        with connect(path) as db:
            row = user(db, request)
            tenant = row["tenant_id"]
            if row["role"] not in CONSOLE_READ_ROLES:
                raise HTTPException(403, "Insufficient role.")
            if app_id and app_id not in SUPPORTED_ENDPOINTS:
                return {"items": [], "total": 0}
            query = f"SELECT * FROM detection_opportunities WHERE tenant_id=? AND application_id IN ({_SUPPORTED_SQL})"
            params: list = [tenant, *_SUPPORTED_IDS]
            if app_id:
                query += " AND application_id=?"
                params.append(app_id)
            if status:
                query += " AND status=?"
                params.append(status)
            query += " ORDER BY estimated_priority DESC, created_at DESC LIMIT ? OFFSET ?"
            params += [limit, offset]
            rows = db.execute(query, params).fetchall()
            total = db.execute(
                f"SELECT count(*) FROM detection_opportunities WHERE tenant_id=? AND application_id IN ({_SUPPORTED_SQL})"
                + (" AND application_id=?" if app_id else "")
                + (" AND status=?" if status else ""),
                [tenant, *_SUPPORTED_IDS] + ([app_id] if app_id else []) + ([status] if status else []),
            ).fetchone()[0]
        return {"items": [_opp_to_dict(r) for r in rows], "total": total}

    @router.get("/api/detection/opportunities/{opp_id}")
    def get_opportunity(opp_id: str, request: Request):
        with connect(path) as db:
            row = user(db, request)
            if row["role"] not in CONSOLE_READ_ROLES:
                raise HTTPException(403, "Insufficient role.")
            tenant = row["tenant_id"]
            opp = db.execute(
                f"SELECT * FROM detection_opportunities WHERE tenant_id=? AND id=? AND application_id IN ({_SUPPORTED_SQL})",
                (tenant, opp_id, *_SUPPORTED_IDS),
            ).fetchone()
        if not opp:
            raise HTTPException(404, "Detection opportunity not found.")
        return _opp_to_dict(opp)

    # --- Rule Candidates ---

    @router.get("/api/detection/candidates")
    def list_candidates(
        request: Request,
        app_id: str = Query("", max_length=64),
        status: str = Query("", max_length=32),
        limit: int = Query(50, ge=1, le=100),
        offset: int = Query(0, ge=0),
    ):
        with connect(path) as db:
            row = user(db, request)
            tenant = row["tenant_id"]
            if row["role"] not in CONSOLE_READ_ROLES:
                raise HTTPException(403, "Insufficient role.")
            if app_id and app_id not in SUPPORTED_ENDPOINTS:
                return {"items": []}
            query = f"SELECT * FROM rule_candidates WHERE tenant_id=? AND application_id IN ({_SUPPORTED_SQL})"
            params: list = [tenant, *_SUPPORTED_IDS]
            if app_id:
                query += " AND application_id=?"
                params.append(app_id)
            if status:
                query += " AND status=?"
                params.append(status)
            query += " ORDER BY updated_at DESC LIMIT ? OFFSET ?"
            params += [limit, offset]
            rows = db.execute(query, params).fetchall()
        return {"items": [_candidate_to_dict(r) for r in rows]}

    @router.get("/api/detection/candidates/{candidate_id}")
    def get_candidate(candidate_id: str, request: Request):
        with connect(path) as db:
            row = user(db, request)
            if row["role"] not in CONSOLE_READ_ROLES:
                raise HTTPException(403, "Insufficient role.")
            tenant = row["tenant_id"]
            candidate = db.execute(
                f"SELECT * FROM rule_candidates WHERE tenant_id=? AND id=? AND application_id IN ({_SUPPORTED_SQL})",
                (tenant, candidate_id, *_SUPPORTED_IDS),
            ).fetchone()
        if not candidate:
            raise HTTPException(404, "Rule candidate not found.")
        return _candidate_to_dict(candidate)

    @router.get("/api/detection/candidates/{candidate_id}/validation")
    def get_validation_results(candidate_id: str, request: Request):
        with connect(path) as db:
            row = user(db, request)
            if row["role"] not in CONSOLE_READ_ROLES:
                raise HTTPException(403, "Insufficient role.")
            tenant = row["tenant_id"]
            candidate = db.execute(
                f"SELECT id FROM rule_candidates WHERE tenant_id=? AND id=? AND application_id IN ({_SUPPORTED_SQL})",
                (tenant, candidate_id, *_SUPPORTED_IDS),
            ).fetchone()
            if not candidate:
                raise HTTPException(404, "Rule candidate not found.")
            results = db.execute(
                """SELECT gate,passed,detail,precision_score,recall_score,f1_score,
                   alerts_per_hour,query_duration_ms,validated_at
                   FROM rule_validation_results WHERE tenant_id=? AND rule_candidate_id=?
                   ORDER BY validated_at DESC""",
                (tenant, candidate_id),
            ).fetchall()
        return {
            "items": [
                {
                    "gate": r["gate"],
                    "passed": bool(r["passed"]),
                    "detail": json.loads(r["detail"]),
                    "precisionScore": r["precision_score"],
                    "recallScore": r["recall_score"],
                    "f1Score": r["f1_score"],
                    "alertsPerHour": r["alerts_per_hour"],
                    "queryDurationMs": r["query_duration_ms"],
                    "validatedAt": iso(r["validated_at"]),
                }
                for r in results
            ]
        }

    # --- Rule Deployments ---

    @router.get("/api/detection/deployments")
    def list_deployments(
        request: Request,
        app_id: str = Query("", max_length=64),
        limit: int = Query(50, ge=1, le=100),
        offset: int = Query(0, ge=0),
    ):
        with connect(path) as db:
            row = user(db, request)
            if row["role"] not in CONSOLE_READ_ROLES:
                raise HTTPException(403, "Insufficient role.")
            if app_id and app_id not in SUPPORTED_ENDPOINTS:
                return {"items": []}
            tenant = row["tenant_id"]
            query = f"SELECT * FROM rule_deployments WHERE tenant_id=? AND application_id IN ({_SUPPORTED_SQL})"
            params: list = [tenant, *_SUPPORTED_IDS]
            if app_id:
                query += " AND application_id=?"
                params.append(app_id)
            query += " ORDER BY deployed_at DESC LIMIT ? OFFSET ?"
            params += [limit, offset]
            rows = db.execute(query, params).fetchall()
        return {
            "items": [
                {
                    "id": r["id"],
                    "ruleCandidateId": r["rule_candidate_id"],
                    "applicationId": r["application_id"],
                    "operation": r["operation"],
                    "falconRuleId": r["falcon_rule_id"],
                    "falconRuleName": r["falcon_rule_name"],
                    "falconRuleVersion": r["falcon_rule_version"],
                    "authorizedBy": r["authorized_by"],
                    "status": r["status"],
                    "deployedAt": iso(r["deployed_at"]),
                    "confirmedAt": iso(r["confirmed_at"]) if r["confirmed_at"] else None,
                    "rollbackAt": iso(r["rollback_at"]) if r["rollback_at"] else None,
                    "rollbackReason": r["rollback_reason"],
                }
                for r in rows
            ]
        }

    # --- Threat Intel ---

    @router.get("/api/detection/hunts")
    def list_hunts(
        request: Request,
        app_id: str = Query("", max_length=64),
        status: str = Query("", max_length=32),
        limit: int = Query(50, ge=1, le=100),
        offset: int = Query(0, ge=0),
    ):
        with connect(path) as db:
            row = user(db, request)
            tenant = row["tenant_id"]
            if row["role"] not in CONSOLE_READ_ROLES:
                raise HTTPException(403, "Insufficient role.")
            if app_id and app_id not in SUPPORTED_ENDPOINTS:
                return {"items": []}
            query = f"SELECT * FROM threat_hunts WHERE tenant_id=? AND application_id IN ({_SUPPORTED_SQL})"
            params: list = [tenant, *_SUPPORTED_IDS]
            if app_id:
                query += " AND application_id=?"
                params.append(app_id)
            if status:
                query += " AND status=?"
                params.append(status)
            query += " ORDER BY created_at DESC LIMIT ? OFFSET ?"
            params += [limit, offset]
            rows = db.execute(query, params).fetchall()
        return {
            "items": [
                {
                    "id": r["id"],
                    "applicationId": r["application_id"],
                    "hypothesis": r["hypothesis"],
                    "huntType": r["hunt_type"],
                    "mitreTechniques": json.loads(r["mitre_techniques"]),
                    "status": r["status"],
                    "confidence": r["confidence"],
                    "triggeredBy": r["triggered_by"],
                    "createdAt": iso(r["created_at"]),
                    "completedAt": iso(r["completed_at"]) if r["completed_at"] else None,
                }
                for r in rows
            ]
        }

    @router.get("/api/detection/hunts/{hunt_id}")
    def get_hunt(hunt_id: str, request: Request):
        with connect(path) as db:
            row = user(db, request)
            if row["role"] not in CONSOLE_READ_ROLES:
                raise HTTPException(403, "Insufficient role.")
            tenant = row["tenant_id"]
            hunt = db.execute(
                f"SELECT * FROM threat_hunts WHERE tenant_id=? AND id=? AND application_id IN ({_SUPPORTED_SQL})",
                (tenant, hunt_id, *_SUPPORTED_IDS),
            ).fetchone()
        if not hunt:
            raise HTTPException(404, "Threat intel job not found.")
        return {
            "id": hunt["id"],
            "applicationId": hunt["application_id"],
            "hypothesis": hunt["hypothesis"],
            "huntType": hunt["hunt_type"],
            "mitreTechniques": json.loads(hunt["mitre_techniques"]),
            "dataSources": json.loads(hunt["data_sources"]),
            "queryExecuted": hunt["query_executed"],
            "timeWindowStart": hunt["time_window_start"],
            "timeWindowEnd": hunt["time_window_end"],
            "status": hunt["status"],
            "findings": json.loads(hunt["findings"]) if hunt["findings"] else None,
            "evidenceRefs": json.loads(hunt["evidence_refs"]),
            "confidence": hunt["confidence"],
            "confidenceNotes": hunt["confidence_notes"],
            "recommendedNext": hunt["recommended_next"],
            "triggeredBy": hunt["triggered_by"],
            "triggeredCaseId": hunt["triggered_case_id"],
            "createdAt": iso(hunt["created_at"]),
            "startedAt": iso(hunt["started_at"]) if hunt["started_at"] else None,
            "completedAt": iso(hunt["completed_at"]) if hunt["completed_at"] else None,
        }

    # --- Application Risk Scores ---

    @router.get("/api/detection/risk")
    def application_risk(request: Request):
        with connect(path) as db:
            row = user(db, request)
            if row["role"] not in CONSOLE_READ_ROLES:
                raise HTTPException(403, "Insufficient role.")
            tenant = row["tenant_id"]
            # Latest score per application (restricted to supported endpoints)
            rows = db.execute(
                f"""SELECT a.*
                   FROM application_risk_scores a
                   INNER JOIN (
                     SELECT application_id, MAX(computed_at) max_at
                     FROM application_risk_scores WHERE tenant_id=? AND application_id IN ({_SUPPORTED_SQL})
                     GROUP BY application_id
                   ) b ON a.application_id=b.application_id AND a.computed_at=b.max_at
                   WHERE a.tenant_id=? AND a.application_id IN ({_SUPPORTED_SQL})""",
                (tenant, *_SUPPORTED_IDS, tenant, *_SUPPORTED_IDS),
            ).fetchall()
        return {
            "items": [
                {
                    "applicationId": r["application_id"],
                    "score": r["score"],
                    "classification": r["classification"],
                    "confirmedIncidents": r["confirmed_incidents"],
                    "openCases": r["open_cases"],
                    "activeHunts": r["active_hunts"],
                    "contributingFactors": json.loads(r["contributing_factors"]),
                    "missingTelemetrySources": json.loads(r["missing_telemetry_sources"]),
                    "computedAt": iso(r["computed_at"]),
                }
                for r in rows
            ]
        }

    return router
