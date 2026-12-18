"""Tenant-scoped attack graph and attack-path traversal built from recorded evidence.

Observed edges come only from records stored in the workbench (case entity, evidence text, source ATT&CK
mappings). Inferred edges come from AI investigation output and are always labelled as inferred.
"""
import json
import re
import time

from fastapi import APIRouter, HTTPException, Request

from .cases import iso
from .db import connect
from .research_agent import redact

MAX_CASES = 150
MAX_NODES = 300
MAX_EDGES = 700
PERIODS = {1, 7, 30, 90}
SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}

IPV4 = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")
PROCESS = re.compile(r"\b[\w.-]{1,64}\.(?:exe|dll|ps1|bat|cmd|vbs|scr|msi)\b", re.I)
FILEPATH = re.compile(r"(?:[A-Za-z]:\\[^\s'\"<>|]{2,120}|/(?:tmp|etc|var|home|root|usr|opt|dev/shm)/[^\s'\";|&]{1,120})")
DOMAIN = re.compile(r"\b(?=[a-z0-9-]{1,63}\.)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|ru|cn|info|biz|xyz|top|"
                    r"onion|co|uk|de|cloud|app|dev|site|online|me|tk)\b", re.I)
USER = re.compile(r"(?:\buser(?:name)?\s*[:=]\s*|\bfor (?:user |invalid user )?|\baccount\s*[:=]?\s*)([A-Za-z0-9._@\\-]{2,64})", re.I)
TECH = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
NOT_USER = {"root@", "the", "a", "an", "invalid", "user", "from", "unknown", "this", "that", "these", "those", "any", "all", "each", "every", "some", "which", "whom", "who"}

# Primary MITRE ATT&CK (Enterprise) tactic for common techniques, keyed by parent technique ID. Techniques that
# belong to several tactics use the one most often seen in alert telemetry. Unknown IDs get no tactic.
TACTIC_ORDER = ("reconnaissance", "resource-development", "initial-access", "execution", "persistence",
                "privilege-escalation", "defense-evasion", "credential-access", "discovery", "lateral-movement",
                "collection", "command-and-control", "exfiltration", "impact")
_TACTIC_IDS = {
    "reconnaissance": "T1589 T1590 T1591 T1592 T1593 T1594 T1595 T1596 T1597 T1598",
    "resource-development": "T1583 T1584 T1585 T1586 T1587 T1588 T1608",
    "initial-access": "T1078 T1133 T1189 T1190 T1195 T1199 T1200 T1566 T1091",
    "execution": "T1047 T1053 T1059 T1106 T1129 T1203 T1204 T1559 T1569 T1609 T1610",
    "persistence": "T1098 T1136 T1137 T1176 T1197 T1505 T1543 T1546 T1547 T1554 T1574",
    "privilege-escalation": "T1068 T1134 T1484 T1548 T1611",
    "defense-evasion": "T1006 T1014 T1027 T1036 T1055 T1070 T1112 T1127 T1140 T1202 T1207 T1211 T1216 T1218 "
                       "T1220 T1221 T1222 T1480 T1497 T1550 T1553 T1556 T1562 T1564 T1578 T1601 T1620",
    "credential-access": "T1003 T1040 T1110 T1111 T1187 T1212 T1528 T1539 T1552 T1555 T1557 T1558 T1606 T1621",
    "discovery": "T1007 T1010 T1012 T1016 T1018 T1033 T1046 T1049 T1057 T1069 T1082 T1083 T1087 T1120 T1124 "
                 "T1135 T1201 T1217 T1482 T1518 T1526 T1580 T1613 T1614 T1615",
    "lateral-movement": "T1021 T1072 T1080 T1210 T1534 T1563 T1570",
    "collection": "T1005 T1025 T1039 T1056 T1074 T1113 T1114 T1115 T1119 T1123 T1125 T1185 T1213 T1530 T1560 T1602",
    "command-and-control": "T1001 T1008 T1071 T1090 T1092 T1095 T1102 T1104 T1105 T1132 T1205 T1219 T1568 T1571 "
                           "T1572 T1573",
    "exfiltration": "T1011 T1020 T1029 T1030 T1041 T1048 T1052 T1537 T1567",
    "impact": "T1485 T1486 T1489 T1490 T1491 T1495 T1496 T1498 T1499 T1529 T1531 T1561 T1565",
}
TACTIC_OF = {tid: tactic for tactic, ids in _TACTIC_IDS.items() for tid in ids.split()}


def tactic(technique_id):
    """Primary ATT&CK tactic for a technique or sub-technique ID, or None when not catalogued here."""
    return TACTIC_OF.get(str(technique_id).upper().split(".")[0])


def step_tactic(technique_ids):
    """Latest kill-chain tactic among a step's techniques (the furthest stage the step evidences)."""
    found = [t for t in (tactic(x) for x in technique_ids) if t]
    return max(found, key=TACTIC_ORDER.index) if found else None


def classify_entity(value: str) -> str:
    if IPV4.fullmatch(value):
        return "ip"
    if "@" in value or value.lower().startswith(("user:", "svc_", "admin")):
        return "user"
    return "host"


def indicators(text: str):
    """Yield (type, value) pairs observed in evidence text."""
    found = []
    for ip in IPV4.findall(text):
        found.append(("ip", ip))
    for proc in PROCESS.findall(text):
        found.append(("process", proc.lower()))
    for path in FILEPATH.findall(text):
        found.append(("file", path.rstrip(".,)")))
    for domain in DOMAIN.findall(text):
        if not PROCESS.fullmatch(domain):
            found.append(("domain", domain.lower()))
    for user in USER.findall(text):
        if user.lower() not in NOT_USER and not IPV4.fullmatch(user):
            found.append(("user", user))
    seen, out = set(), []
    for item in found:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out[:20]


class Graph:
    def __init__(self):
        self.nodes, self.edges = {}, {}

    def node(self, kind, value, at=None, case_id=None, severity=None, label=None, tactic_name=None):
        key = f"{kind}:{value.lower() if kind != 'case' else value}"
        n = self.nodes.get(key)
        if not n:
            if len(self.nodes) >= MAX_NODES:
                return None
            n = self.nodes[key] = dict(id=key, type=kind, label=redact(label or value)[:120], severity=severity,
                                       caseIds=[], count=0, firstSeen=at, lastSeen=at)
            if kind == "technique":
                n["tactic"] = tactic_name
        n["count"] += 1
        if case_id and case_id not in n["caseIds"]:
            n["caseIds"].append(case_id)
        if severity and SEV_RANK.get(severity, 0) > SEV_RANK.get(n["severity"] or "", 0):
            n["severity"] = severity
        if at is not None:
            n["firstSeen"] = min(x for x in (n["firstSeen"], at) if x is not None)
            n["lastSeen"] = max(x for x in (n["lastSeen"], at) if x is not None)
        return key

    def edge(self, source, target, kind, relation, case_id=None, evidence_id=None):
        if not source or not target or source == target:
            return
        key = f"{source}|{target}|{kind}|{relation}"
        e = self.edges.get(key)
        if not e:
            if len(self.edges) >= MAX_EDGES:
                return
            e = self.edges[key] = dict(id=f"e{len(self.edges) + 1}", source=source, target=target, kind=kind,
                                       relation=relation, caseIds=[], evidenceIds=[], count=0)
        e["count"] += 1
        if case_id and case_id not in e["caseIds"]:
            e["caseIds"].append(case_id)
        if evidence_id and evidence_id not in e["evidenceIds"] and len(e["evidenceIds"]) < 20:
            e["evidenceIds"].append(evidence_id)


def build(db, tenant, days=None, case_id=None, now=None):
    now = int(now or time.time())
    if case_id:
        cases = db.execute("SELECT * FROM cases WHERE tenant_id=? AND id=?", (tenant, case_id)).fetchall()
        if not cases:
            raise HTTPException(404, "Case not found.")
    else:
        cases = db.execute("SELECT * FROM cases WHERE tenant_id=? AND created_at>=? ORDER BY created_at DESC LIMIT ?",
                           (tenant, now - days * 86400, MAX_CASES + 1)).fetchall()
    truncated = len(cases) > MAX_CASES
    cases = cases[:MAX_CASES]
    g, paths, inferred = Graph(), [], []
    names = dict(db.execute("SELECT id,name FROM attack_techniques"))
    for c in cases:
        cid = c["id"]
        case_node = g.node("case", cid, c["created_at"], cid, c["severity"], c["title"])
        anchor = g.node(classify_entity(c["entity"]), c["entity"], c["created_at"], cid, c["severity"])
        g.edge(case_node, anchor, "observed", "case_entity", cid)
        steps = [dict(at=c["created_at"], nodeId=anchor, label=f"Alert on {redact(c['entity'])}", kind="alert",
                      techniques=[], evidenceId=None, tactic=None, nodeIds=[anchor])]
        evidence = db.execute("SELECT id,source,kind,detail,observed_at FROM evidence WHERE tenant_id=? AND case_id=? "
                              "ORDER BY observed_at,id LIMIT 60", (tenant, cid)).fetchall()
        techs_by_ev = {}
        for eid, tid in db.execute("SELECT evidence_id,technique_id FROM evidence_techniques WHERE tenant_id=? AND "
                                   "evidence_id IN (SELECT id FROM evidence WHERE tenant_id=? AND case_id=?)",
                                   (tenant, tenant, cid)):
            techs_by_ev.setdefault(eid, []).append(tid)
        for ev in evidence:
            at, eid = ev["observed_at"], ev["id"]
            touched = []
            for kind, value in indicators(ev["detail"]):
                n = g.node(kind, value, at, cid)
                g.edge(anchor, n, "observed", "observed_with", cid, eid)
                touched.append(n)
            tech_ids = sorted(set(techs_by_ev.get(eid, [])))
            for tid in tech_ids:
                t = g.node("technique", tid, at, cid, label=f"{tid} {names.get(tid, '')}".strip(), tactic_name=tactic(tid))
                g.edge(anchor, t, "observed", "technique_observed", cid, eid)
            if ev["kind"] != "independent_verification":
                touched = [n for n in touched if n]
                steps.append(dict(at=at, nodeId=(touched[0] if touched else anchor), kind=ev["kind"],
                                  label=redact(ev["detail"])[:140], techniques=tech_ids, evidenceId=eid,
                                  tactic=step_tactic(tech_ids), nodeIds=touched[:8]))
        inferred.append((cid, case_node, anchor))
        paths.append(dict(caseId=cid, title=redact(c["title"]), severity=c["severity"], status=c["status"],
                          steps=sorted(steps, key=lambda s: s["at"])))
    # AI-inferred links are added after every case's evidence so an asset name can resolve to an entity observed
    # in any case (for example a user), instead of guessing its type.
    for cid, case_node, anchor in inferred:
        for row in db.execute("SELECT stage,detail FROM stage_investigations WHERE tenant_id=? AND case_id=?",
                              (tenant, cid)):
            try:
                detail = json.loads(row["detail"])
            except ValueError:
                continue
            assets = [a for a in [detail.get("targetedAsset"), *(detail.get("affectedAssets") or [])]
                      if isinstance(a, str) and a.strip()]
            for asset in assets[:10]:
                value = asset.strip()[:120]
                kind = "user" if f"user:{value.lower()}" in g.nodes else classify_entity(value)
                n = g.node(kind, value, None, cid)
                g.edge(case_node, n, "inferred", "ai_affected_asset", cid)
            for tid in TECH.findall(str(detail.get("technique") or "")):
                if tid in names:
                    t = g.node("technique", tid, None, cid, label=f"{tid} {names[tid]}", tactic_name=tactic(tid))
                    g.edge(anchor, t, "inferred", "ai_technique", cid)
    nodes = list(g.nodes.values())
    for n in nodes:
        n["firstSeen"], n["lastSeen"] = iso(n["firstSeen"]), iso(n["lastSeen"])
    for p in paths:
        for s in p["steps"]:
            s["at"] = iso(s["at"])
    shared = [n["id"] for n in nodes if n["type"] != "case" and len(n["caseIds"]) > 1]
    return dict(generatedAt=iso(now), periodDays=days, caseId=case_id, nodes=nodes, edges=list(g.edges.values()),
                paths=paths, sharedNodeIds=shared,
                stats=dict(cases=len(cases), nodes=len(nodes), edges=len(g.edges),
                           observedEdges=sum(1 for e in g.edges.values() if e["kind"] == "observed"),
                           inferredEdges=sum(1 for e in g.edges.values() if e["kind"] == "inferred")),
                truncated=truncated or len(g.nodes) >= MAX_NODES or len(g.edges) >= MAX_EDGES,
                tactics=list(TACTIC_ORDER),
                legend=dict(observed="Relationship recorded in evidence or source alert mapping.",
                            inferred="Relationship proposed by AI investigation output; not independently confirmed."))


def create_router(path, user):
    api = APIRouter()

    @api.get("/api/attack-graph")
    def attack_graph(request: Request, days: int = 7, caseId: str | None = None):
        if days not in PERIODS:
            raise HTTPException(422, "Period must be 1, 7, 30 or 90 days.")
        with connect(path) as db:
            principal = user(db, request)
            return build(db, principal["tenant_id"], days, caseId or None)

    return api
