from __future__ import annotations

from fastapi.testclient import TestClient

from app.agents import build_context_brief
from app.api import create_app
from app.db import Database
from app.kg import KnowledgeGraph
from app.models import Component, FindingTarget, NormalizedFinding, stable_id
from app.tools import build_registry
from app.tools.base import ToolContext
from app.tools.discovery import _record_inventory_graph

from conftest import FakeSSHTransport, FakeWinRMTransport


def make_ctx(cfg, db_path, run_goal="service graph test"):
    db = Database(db_path)
    kg = KnowledgeGraph(db)
    reg = build_registry(cfg, ssh_transport=FakeSSHTransport(lambda c, k: {}),
                         winrm_transport=FakeWinRMTransport(lambda s, k: {}))
    run_id = db.create_run(run_goal, mode=cfg.mode, dry_run=False)
    ctx = ToolContext(run_id=run_id, agent_id=None, config=cfg, db=db, kg=kg, dry_run=False)
    return reg, ctx, db, kg


def call(reg, ctx, tool, **args):
    return reg.call(tool, ctx, args)


def _finding(target, cve, pkg, inst="1.0", fixed="1.1", eco="npm", image=None, host=None):
    fid = stable_id(target, "trivy", (cve,), pkg, inst)
    return NormalizedFinding(
        id=fid, source="trivy", sourceId=cve, cveIds=[cve], title=f"{pkg} issue", severity="high", cvssScore=7.5,
        component=Component(ecosystem=eco, packageManager=eco, name=pkg, installedVersion=inst, fixedVersions=[fixed]),
        target=FindingTarget(targetId=target, host=host or target, image=image), location="/app/package-lock.json")


def test_service_graphs_are_per_service_and_scoped(tmp_path, cfg):
    reg, ctx, db, kg = make_ctx(cfg, tmp_path / "data" / "t.db")
    # container-backed service
    r = call(reg, ctx, "record_service_analysis",
             target_id="lab-docker", service_name="juice-shop", port=3000, protocol="http",
             url="http://20.197.58.161:3000", state="running", image="bkimminich/juice-shop:v19.2.1",
             container="juice-shop", runtime="Node.js 18", language="JavaScript",
             description="OWASP Juice Shop web app",
             technologies=["Node.js 18", {"name": "Express", "version": "4.x", "category": "web framework"},
                           {"name": "Sequelize", "category": "orm"}],
             endpoints=[{"method": "GET", "path": "/rest/products/search", "purpose": "product search",
                         "auth_required": False, "code_file": "routes/search.js"},
                        "POST /rest/user/login"],
             code_files=[{"path": "routes/search.js", "language": "JavaScript", "purpose": "search handler"},
                         "lib/insecurity.ts"],
             config_files=[{"path": "/juice-shop/config/default.yml", "purpose": "app config"}],
             dependencies=[{"name": "lodash", "version": "4.17.15", "ecosystem": "npm"}])
    assert r.ok, r.error
    assert r.data["recorded"] == {"technologies": 3, "endpoints": 2, "codeFiles": 2, "configFiles": 1, "dependencies": 1}
    # second service on the same target (system service)
    r2 = call(reg, ctx, "record_service_analysis", target_id="lab-docker", service_name="sshd", port=443,
              technologies=[{"name": "OpenSSH", "version": "8.9p1"}], config_files=["/etc/ssh/sshd_config"])
    assert r2.ok, r2.error
    # an agent recording extra notes against a short service key must not create a duplicate graph card
    call(reg, ctx, "kg_record", kind="remediation", key="lab-docker:juice-shop:image-update-1",
         target_id="lab-docker", edges=[{"dst_kind": "service", "dst_key": "juice-shop", "relation": "affects"}])
    # unrelated service on another target
    r3 = call(reg, ctx, "record_service_analysis", target_id="lab-linux", service_name="nginx", port=80,
              technologies=["nginx 1.18"], endpoints=["GET /healthz"])
    assert r3.ok, r3.error

    # imported image findings must flow into the container-backed service graph — even when the scanner
    # reports the untagged repository name (bkimminich/juice-shop) while the container uses a tag (:v19.2.1)
    f1 = _finding("lab-docker", "CVE-2023-46233", "crypto-js", "3.3.0", "4.2.0", image="bkimminich/juice-shop")
    f2 = _finding("lab-linux", "CVE-2024-6387", "openssh-server", "8.9p1", "8.9p1-3", eco="apt", image="ubuntu:22.04")
    db.upsert_findings(ctx.run_id, [f1, f2])
    kg.record_findings([f1, f2])

    # service directory lists every service graph
    sd = call(reg, ctx, "list_service_graphs", target_id="lab-docker")
    names = {s["name"] for s in sd.data["services"]}
    assert {"juice-shop", "sshd"} <= names and "nginx" not in names
    assert sum(1 for s in sd.data["services"] if s["name"] == "juice-shop") == 1
    js = next(s for s in sd.data["services"] if s["name"] == "juice-shop")
    assert js["analyzed"] is True and js["source"] == "docker-container"
    assert js["byKind"].get("technology", 0) >= 3 and js["byKind"].get("endpoint", 0) >= 2

    # target graph is the union; the canvas only lists agent-defined boards (none yet)
    tgt = kg.target_graph("lab-docker")
    assert tgt["graphType"] == "target" and tgt["views"] == []
    tgt_kinds = {n["kind"] for n in tgt["nodes"]}
    assert {"target", "service", "technology", "finding"} <= tgt_kinds

    svc = kg.target_graph("lab-docker", service="juice-shop", allow_service_fallback=True)
    assert svc["graphType"] == "service" and svc["service"]["name"] == "juice-shop"
    svc_keys = {n["key"] for n in svc["nodes"]}
    svc_kinds = {n["kind"] for n in svc["nodes"]}
    assert {"service", "technology", "endpoint", "code_file", "config_file", "container", "image",
            "component", "finding", "cve"} <= svc_kinds
    assert "target" not in svc_kinds and "host" not in svc_kinds
    assert any(n["kind"] == "technology" and n["name"] == "Express" for n in svc["nodes"])
    assert any(n["kind"] == "endpoint" and n["key"].endswith("endpoint:GET /rest/products/search") for n in svc["nodes"])
    assert any(n["kind"] == "code_file" and n["name"] == "routes/search.js" for n in svc["nodes"])
    assert any(n["kind"] == "config_file" and n["name"] == "/juice-shop/config/default.yml" for n in svc["nodes"])
    assert f1.id in svc_keys and f2.id not in svc_keys
    assert "CVE-2023-46233" in svc_keys and "CVE-2024-6387" not in svc_keys
    # other services and their technologies must not leak into the juice-shop graph
    assert not any(n["kind"] == "service" and n["name"] == "sshd" for n in svc["nodes"])
    assert not any(n["name"] == "OpenSSH" for n in svc["nodes"])
    assert not any(n["name"] == "nginx 1.18" for n in svc["nodes"])
    # every edge references nodes inside the service graph
    svc_ids = {n["id"] for n in svc["nodes"]}
    for e in svc["edges"]:
        assert e["source"] in svc_ids and e["target"] in svc_ids

    # full key or short name both resolve for the agent tool fallback; unknown service -> None;
    # the canvas API does NOT expose derived per-service cards (agent boards only)
    assert kg.target_graph("lab-docker", service="lab-docker:juice-shop", allow_service_fallback=True)["service"]["name"] == "juice-shop"
    assert kg.target_graph("lab-docker", service="does-not-exist", allow_service_fallback=True) is None
    assert kg.target_graph("lab-docker", service="juice-shop") is None
    sshd = kg.target_graph("lab-docker", service="sshd", allow_service_fallback=True)
    assert {n["kind"] for n in sshd["nodes"]} == {"service", "technology", "config_file"}

    # get_service_graph tool + targets overview (views only) + context brief
    gsg = call(reg, ctx, "get_service_graph", target_id="lab-docker", service="juice-shop")
    assert gsg.ok and gsg.data["service"]["name"] == "juice-shop"
    over = kg.targets_overview([{"id": "lab-docker", "kind": "docker-host", "host": "10.0.0.12"}])
    entry = next(x for x in over if x["id"] == "lab-docker")
    assert entry["viewCount"] == 0 and entry["views"] == [] and "services" not in entry
    brief = build_context_brief(cfg, kg, db)
    assert any(s["name"] == "juice-shop" and s["targetId"] == "lab-docker" for s in brief["serviceGraphs"])


def test_discovery_records_container_as_service_graph_root(tmp_path, cfg):
    _, ctx, db, kg = make_ctx(cfg, tmp_path / "data" / "t.db")
    target = cfg.target("lab-docker")
    inv = {"hostname": "lab-web-01", "os": "Ubuntu 22.04", "packageManager": "apt", "packages": [],
           "services": [{"name": "ssh", "state": "running"}],
           "containers": [{"name": "juice-shop", "image": "bkimminich/juice-shop:v19.2.1", "state": "running",
                           "id": "abc123", "status": "Up 5 minutes", "ports": "0.0.0.0:3000->3000/tcp"},
                          {"name": "juice-shop-prev-backup", "image": "bkimminich/juice-shop:v19.2.1", "state": "exited",
                           "id": "def456", "status": "Exited (0) 2 hours ago", "ports": ""}],
           "workloads": [], "pendingUpdates": []}
    _record_inventory_graph(ctx, target, inv)
    svc = kg.get_node("service", "lab-docker:juice-shop")
    assert svc is not None and svc["properties"]["source"] == "docker-container"
    assert kg.get_node("service", "lab-docker:ssh") is not None
    g = kg.target_graph("lab-docker", service="juice-shop", allow_service_fallback=True)
    kinds = {n["kind"] for n in g["nodes"]}
    assert {"service", "container", "image"} <= kinds
    assert not any(n["kind"] == "service" and n["name"] == "ssh" for n in g["nodes"])
    # stopped backup containers stay reachable as nodes for agents but there are no synthetic/derived service
    # cards any more: the canvas only shows agent-defined boards
    assert kg.get_node("service", "lab-docker:juice-shop-prev-backup") is not None
    tgt = kg.target_graph("lab-docker")
    assert tgt["views"] == [] and "services" not in tgt


def test_record_vulnerability_any_class_and_service_links(tmp_path, cfg):
    reg, ctx, db, kg = make_ctx(cfg, tmp_path / "data" / "t.db")
    call(reg, ctx, "record_service_analysis", target_id="lab-docker", service_name="juice-shop",
         container="juice-shop", image="bkimminich/juice-shop:v19.2.1", technologies=["Node.js 18"])
    ev = "GET / response headers contain no Content-Security-Policy, X-Frame-Options or Strict-Transport-Security"
    r = call(reg, ctx, "record_vulnerability", target_id="lab-docker",
             title="Missing HTTP security headers (CSP, frame options, HSTS)", severity="medium",
             description="The web UI is served without browser hardening headers.",
             category="security-headers", service_name="juice-shop", endpoint="GET /", evidence=ev,
             remediation="Add security headers at the reverse proxy or in the Express app.", references=["https://owasp.org/www-project-secure-headers/"])
    assert r.ok, r.error
    fid = r.data["findingId"]
    assert r.data["type"] == "non-cve" and r.data["cveIds"] == [] and r.data["severity"] == "medium"
    row = db.get_finding(fid)
    assert row is not None and row["source"] == "agent-analysis" and row["title"].startswith("Missing HTTP security headers")
    assert row["status"] == "open" and row["package_manager"] == "security-headers" and row["package_name"] == "juice-shop"
    # finding node is linked into the service graph with endpoint (agent-tool fallback view)
    svc = kg.target_graph("lab-docker", service="juice-shop", allow_service_fallback=True)
    node = next((n for n in svc["nodes"] if n["kind"] == "finding" and n["key"] == fid), None)
    assert node is not None and node["properties"]["category"] == "security-headers"
    assert any(n["kind"] == "endpoint" and n["name"] == "GET /" for n in svc["nodes"])
    rels = {e["relation"] for e in svc["edges"] if e["source"] == node["id"] or e["target"] == node["id"]}
    assert "found_in_service" in rels and "affects_endpoint" in rels
    # duplicate report is idempotent (same stable id, still one finding)
    r2 = call(reg, ctx, "record_vulnerability", target_id="lab-docker",
              title="Missing HTTP security headers (CSP, frame options, HSTS)", severity="medium",
              category="security-headers", service_name="juice-shop", endpoint="GET /", evidence=ev)
    assert r2.ok and r2.data["findingId"] == fid
    assert len([x for x in db.list_findings(limit=5000) if x["source"] == "agent-analysis"]) == 1
    # CVE-based agent finding keeps CVE links
    r3 = call(reg, ctx, "record_vulnerability", target_id="lab-docker", title="SQL injection in login endpoint (CVE-2024-1234)",
              severity="critical", category="injection", service_name="juice-shop", endpoint="POST /rest/user/login",
              evidence="' OR 1=1 -- authenticates as admin", cve="CVE-2024-1234", cvss=9.8)
    assert r3.ok and r3.data["type"] == "cve" and r3.data["cveIds"] == ["CVE-2024-1234"]
    assert kg.get_node("cve", "CVE-2024-1234") is not None
    lf = call(reg, ctx, "list_findings")
    assert lf.ok and lf.data["count"] == 2


def test_update_finding_status_bulk(tmp_path, cfg):
    reg, ctx, db, kg = make_ctx(cfg, tmp_path / "data" / "t.db")
    f1 = _finding("lab-docker", "CVE-2024-0001", "lodash")
    f2 = _finding("lab-docker", "CVE-2024-0002", "minimist")
    f3 = _finding("lab-linux", "CVE-2024-0003", "openssl", eco="apt")
    db.upsert_findings(ctx.run_id, [f1, f2, f3])
    kg.record_findings([f1, f2, f3])
    r = call(reg, ctx, "update_finding_status", target_id="lab-docker", status="verified", note="image updated to latest, HTTP 200")
    assert r.ok, r.error and r.data["updated"] == 2 and r.data["status"] == "verified"
    assert db.get_finding(f1.id)["status"] == "verified" and db.get_finding(f2.id)["status"] == "verified"
    assert db.get_finding(f3.id)["status"] == "open"
    assert kg.get_node("finding", f1.id)["properties"]["status"] == "verified"
    # single update keeps findingId for backward compatibility
    rs = call(reg, ctx, "update_finding_status", finding_id=f3.id, status="remediating", note="working")
    assert rs.ok and rs.data["findingId"] == f3.id and db.get_finding(f3.id)["status"] == "remediating"
    # filter by from_status and missing status
    assert call(reg, ctx, "update_finding_status", target_id="lab-docker", from_status="open", status="fixed").ok is False
    assert call(reg, ctx, "update_finding_status", finding_id=f3.id).ok is False


def test_service_graph_api(tmp_path, cfg):
    db_path = tmp_path / "data" / "patchpilot-v2.db"
    reg, ctx, db, kg = make_ctx(cfg, db_path)
    call(reg, ctx, "record_service_analysis", target_id="lab-docker", service_name="juice-shop", port=3000,
         container="juice-shop", image="bkimminich/juice-shop:v19.2.1",
         technologies=["Node.js 18", "Express"], endpoints=["GET /"], config_files=["/juice-shop/config/default.yml"])
    call(reg, ctx, "record_vulnerability", target_id="lab-docker", title="Server banner exposes Node.js version",
         severity="low", category="information-disclosure", service_name="juice-shop", endpoint="GET /",
         evidence="X-Powered-By: Express header present")
    vr = call(reg, ctx, "define_graph_view", target_id="lab-docker", title="Juice Shop app",
              name="juice-shop", service="juice-shop",
              description="Agent-curated app board",
              include=[{"kind": "service", "key": "lab-docker:juice-shop"},
                       {"key_prefix": "lab-docker:juice-shop:"},
                       {"kind": "finding", "target_id": "lab-docker"}])
    assert vr.ok, vr.error
    vkey = vr.data["view"]["key"]
    app = create_app(cfg)
    with TestClient(app) as c:
        tl = c.get("/api/graph/targets").json()
        docker_entry = next(x for x in tl["targets"] if x["id"] == "lab-docker")
        assert docker_entry["viewCount"] == 1 and "services" not in docker_entry
        assert docker_entry["views"][0]["title"] == "Juice Shop app" and docker_entry["views"][0]["agentDefined"] is True
        g = c.get("/api/graph/target/lab-docker").json()
        assert g["graphType"] == "target" and any(v["title"] == "Juice Shop app" for v in g["views"])
        sg = c.get("/api/graph/target/lab-docker", params={"view": "Juice Shop app"}).json()
        assert sg["graphType"] == "view" and sg["view"]["title"] == "Juice Shop app"
        assert {"service", "technology", "endpoint", "config_file", "finding"} <= {n["kind"] for n in sg["nodes"]}
        sg2 = c.get("/api/graph/target/lab-docker", params={"service": vkey}).json()
        assert sg2["graphType"] == "view" and sg2["view"]["key"] == vkey
        # derived per-service graphs are NOT canvas boards anymore
        assert c.get("/api/graph/target/lab-docker", params={"service": "does-not-exist"}).status_code == 404
        assert c.get("/api/graph/views", params={"target_id": "lab-docker"}).json()["views"][0]["title"] == "Juice Shop app"
        # non-CVE agent finding is visible through the compat API too
        items = c.get("/api/findings").json()["items"]
        noncve = next(x for x in items if x["source"] == "agent-analysis")
        assert noncve["severity"] == "low" and "Server banner" in (noncve["title"] or "")
        detail = c.get(f"/api/findings/{noncve['id']}").json()
        assert detail["id"] == noncve["id"] and detail["status"] == "open"


def test_agent_defined_graph_views_split_the_canvas(tmp_path, cfg):
    """The canvas split is chosen by the agent via define_graph_view — not by a programmed traversal rule."""
    reg, ctx, db, kg = make_ctx(cfg, tmp_path / "data" / "t.db")
    r = call(reg, ctx, "record_service_analysis",
             target_id="lab-docker", service_name="juice-shop", port=3000, protocol="http",
             url="http://10.0.0.12:3000", state="running", image="bkimminich/juice-shop:v19.2.1",
             container="juice-shop", runtime="Node.js 18", language="JavaScript",
             description="OWASP Juice Shop web app",
             technologies=["Node.js 18", {"name": "Express", "version": "4.x"}],
             endpoints=[{"method": "GET", "path": "/rest/products/search", "purpose": "product search"},
                        "POST /rest/user/login"],
             code_files=[{"path": "routes/search.js", "purpose": "search handler"}],
             config_files=[{"path": "/juice-shop/config/default.yml"}],
             dependencies=[{"name": "lodash", "version": "4.17.15", "ecosystem": "npm"}])
    assert r.ok, r.error
    call(reg, ctx, "record_service_analysis", target_id="lab-docker", service_name="sshd", port=443,
         technologies=[{"name": "OpenSSH", "version": "8.9p1"}], config_files=["/etc/ssh/sshd_config"])
    call(reg, ctx, "record_service_analysis", target_id="lab-linux", service_name="nginx", port=80,
         technologies=["nginx 1.18"], endpoints=["GET /healthz"])
    f1 = _finding("lab-docker", "CVE-2023-46233", "crypto-js", "3.3.0", "4.2.0", image="bkimminich/juice-shop")
    f2 = _finding("lab-linux", "CVE-2024-6387", "openssh-server", "8.9p1", "8.9p1-3", eco="apt", image="ubuntu:22.04")
    db.upsert_findings(ctx.run_id, [f1, f2])
    kg.record_findings([f1, f2])

    # Agent judges the split for "juice-shop": web service node + its analysis artifacts (key prefix) +
    # its target's findings + the npm dependency, minus a config file it considers irrelevant; tries to pull
    # another target's finding/artifacts (must be ignored).
    res = call(reg, ctx, "define_graph_view", target_id="lab-docker", name="juice-shop",
               description="Agent-chosen split: web service, API surface, code/config, deps and its findings",
               service="juice-shop",
               include=[
                   {"kind": "service", "key": "lab-docker:juice-shop"},
                   {"key_prefix": "lab-docker:juice-shop:"},
                   {"kind": "container", "key": "lab-docker:juice-shop"},
                   {"kind": "image", "key": "bkimminich/juice-shop:v19.2.1"},
                   {"kind": "finding", "target_id": "lab-docker"},
                   {"kind": "component", "key": "npm:lodash@4.17.15"},
                   {"id": f2.id},
                   {"key_prefix": "lab-linux:"},
               ],
               exclude=[{"kind": "config_file", "key": "lab-docker:juice-shop:config:/juice-shop/config/default.yml"}])
    assert res.ok, res.error
    assert res.data["view"]["key"] == "lab-docker:juice-shop" and res.data["view"]["service"] == "juice-shop"
    assert res.data["unresolved"]  # out-of-scope selectors are reported back, never silently included
    assert "config_file" not in res.data["byKind"]
    view_events = [e for e in db.list_events(ctx.run_id) if e["type"] == "graph.view.defined"]
    assert len(view_events) == 1 and view_events[0]["payload"]["nodeCount"] == res.data["nodeCount"]

    lv = call(reg, ctx, "list_graph_views", target_id="lab-docker")
    assert lv.ok and lv.data["count"] == 1 and lv.data["views"][0]["name"] == "juice-shop"
    assert lv.data["views"][0]["nodeCount"] == res.data["nodeCount"]

    gv = call(reg, ctx, "get_graph_view", target_id="lab-docker", view="juice-shop")
    assert gv.ok and gv.data["graphType"] == "view" and gv.data["view"]["name"] == "juice-shop"
    keys = {n["key"] for n in gv.data["nodes"]}
    kinds = set(gv.data["byKind"])
    assert {"service", "technology", "endpoint", "code_file", "finding", "component", "image", "container"} <= kinds
    assert "config_file" not in kinds
    assert f1.id in keys and f2.id not in keys and "CVE-2024-6387" not in keys
    assert "npm:lodash@4.17.15" in keys
    assert not any(n["name"] == "nginx 1.18" or n["name"] == "OpenSSH" for n in gv.data["nodes"])
    ids = {n["id"] for n in gv.data["nodes"]}
    assert all(e["source"] in ids and e["target"] in ids for e in gv.data["edges"])

    # canvas boards are ONLY agent-defined views (no derived service cards)
    tgt = kg.target_graph("lab-docker")
    assert tgt["graphType"] == "target"
    assert len(tgt["views"]) == 1
    js_card = tgt["views"][0]
    assert js_card["agentDefined"] is True and js_card["viewType"] == "agent" and js_card["title"] == "juice-shop"
    assert "services" not in tgt
    assert all(n["kind"] != "graph_view" for n in tgt["nodes"])
    assert kg.target_graph("lab-docker", service="juice-shop")["graphType"] == "view"
    assert kg.target_graph("lab-docker", service="lab-docker:juice-shop")["graphType"] == "view"
    # derived per-service graph is not a canvas board; agents can still fetch it via the tool fallback
    assert kg.target_graph("lab-docker", service="sshd") is None
    sshd = kg.target_graph("lab-docker", service="sshd", allow_service_fallback=True)
    assert sshd["graphType"] == "service" and {n["kind"] for n in sshd["nodes"]} == {"service", "technology", "config_file"}

    # an extra agent-grouped view is listed and selectable as its own board
    r2 = call(reg, ctx, "define_graph_view", target_id="lab-docker", title="Web surface", name="web surface",
              description="Just the HTTP endpoints and the finding that hits them",
              include=[{"kind": "endpoint", "target_id": "lab-docker"},
                       {"kind": "finding", "key": f1.id}])
    assert r2.ok and r2.data["nodeCount"] == 3  # 2 endpoints + 1 finding
    tgt2 = kg.target_graph("lab-docker")
    assert {v["title"] for v in tgt2["views"]} == {"juice-shop", "Web surface"}
    ws = kg.target_graph("lab-docker", service="web surface")
    assert ws["graphType"] == "view" and {n["kind"] for n in ws["nodes"]} == {"endpoint", "finding"}

    # incremental edits: add the config file back, then remove it
    add = call(reg, ctx, "define_graph_view", target_id="lab-docker", name="juice-shop", mode="add",
               include=[{"kind": "config_file", "key": "lab-docker:juice-shop:config:/juice-shop/config/default.yml"}])
    assert add.ok and "config_file" in add.data["byKind"]
    rem = call(reg, ctx, "define_graph_view", target_id="lab-docker", name="juice-shop", mode="remove",
               include=[{"kind": "config_file", "key": "lab-docker:juice-shop:config:/juice-shop/config/default.yml"}])
    assert rem.ok and "config_file" not in rem.data["byKind"]

    # max 4 agent boards per target: a 5th is rejected, updating an existing one still works
    r3 = call(reg, ctx, "define_graph_view", target_id="lab-docker", title="Board 3", name="board-3",
              include=[{"kind": "technology", "target_id": "lab-docker"}])
    r4 = call(reg, ctx, "define_graph_view", target_id="lab-docker", title="Board 4", name="board-4",
              include=[{"kind": "component", "target_id": "lab-docker"}])
    assert r3.ok and r4.ok and len(kg.target_graph("lab-docker")["views"]) == 4
    r5 = call(reg, ctx, "define_graph_view", target_id="lab-docker", title="Board 5", name="board-5",
              include=[{"kind": "service", "key": "lab-docker:juice-shop"}])
    assert r5.ok is False and "maximum of 4" in (r5.error or "")
    upd = call(reg, ctx, "define_graph_view", target_id="lab-docker", title="Board 4", name="board-4",
               include=[{"kind": "technology", "key": "lab-docker:juice-shop:tech:Node.js 18"}])
    assert upd.ok and len(kg.target_graph("lab-docker")["views"]) == 4
    # target isolation: another target has its own 4-board budget
    assert call(reg, ctx, "define_graph_view", target_id="lab-linux", title="Nginx", name="nginx",
                include=[{"key_prefix": "lab-linux:"}]).ok

    brief = build_context_brief(cfg, kg, db)
    assert any(v["name"] == "juice-shop" and v["targetId"] == "lab-docker" for v in brief["graphViews"])
    assert brief["graphLimits"]["maxViewsPerTarget"] == 4
    assert brief["agentLimits"]["maxParallelAgents"] == cfg.agent.maxParallelAgents
    assert brief["agentLimits"]["maxSubagents"] == cfg.agent.maxSubagents


def test_graph_view_api(tmp_path, cfg):
    db_path = tmp_path / "data" / "patchpilot-v2.db"
    reg, ctx, db, kg = make_ctx(cfg, db_path)
    call(reg, ctx, "record_service_analysis", target_id="lab-docker", service_name="juice-shop", port=3000,
         container="juice-shop", image="bkimminich/juice-shop:v19.2.1",
         technologies=["Node.js 18", "Express"], endpoints=["GET /"], config_files=["/juice-shop/config/default.yml"])
    call(reg, ctx, "record_vulnerability", target_id="lab-docker", title="Server banner exposes Node.js version",
         severity="low", category="information-disclosure", service_name="juice-shop", endpoint="GET /",
         evidence="X-Powered-By: Express header present")
    dv = call(reg, ctx, "define_graph_view", target_id="lab-docker", title="Juice Shop app", name="juice-shop",
              description="Agent-defined board of the Juice Shop service",
              service="juice-shop",
              include=[{"kind": "service", "key": "lab-docker:juice-shop"},
                       {"key_prefix": "lab-docker:juice-shop:"},
                       {"kind": "finding", "target_id": "lab-docker"}])
    assert dv.ok, dv.error
    vkey = dv.data["view"]["key"]
    app = create_app(cfg)
    with TestClient(app) as c:
        tl = c.get("/api/graph/targets").json()
        docker_entry = next(x for x in tl["targets"] if x["id"] == "lab-docker")
        assert docker_entry["viewCount"] == 1
        js = docker_entry["views"][0]
        assert js["agentDefined"] is True and js["title"] == "Juice Shop app"
        assert js["description"].startswith("Agent-defined board")
        gv = c.get("/api/graph/views", params={"target_id": "lab-docker"}).json()
        assert gv["count"] == 1 and gv["views"][0]["title"] == "Juice Shop app" and gv["maxViewsPerTarget"] == 4
        g = c.get("/api/graph/target/lab-docker", params={"view": "Juice Shop app"}).json()
        assert g["graphType"] == "view" and g["view"]["title"] == "Juice Shop app"
        assert {"service", "technology", "endpoint", "config_file", "finding"} <= {n["kind"] for n in g["nodes"]}
        g2 = c.get("/api/graph/target/lab-docker", params={"service": js["key"]}).json()
        assert g2["graphType"] == "view" and g2["view"]["key"] == js["key"]
        tg = c.get("/api/graph/target/lab-docker").json()
        assert all(n["kind"] != "graph_view" for n in tg["nodes"])
        assert all(e["relation"] != "includes" for e in tg["edges"])
        assert any(v["title"] == "Juice Shop app" for v in tg["views"])
        assert c.get("/api/graph/target/lab-docker", params={"view": "nope"}).status_code == 404
        # derived service graphs are not canvas boards via the API anymore
        assert c.get("/api/graph/target/lab-docker", params={"service": "juice-shop"}).status_code == 404
        assert vkey in js["key"]


def test_kg_record_tolerant_edge_references(tmp_path, cfg):
    """Agents write edges as {rel, to/from} with node ids/keys/{kind,key}; kg_record must link them, not drop them."""
    reg, ctx, db, kg = make_ctx(cfg, tmp_path / "data" / "t.db")
    call(reg, ctx, "record_service_analysis", target_id="lab-docker", service_name="juice-shop",
         container="juice-shop", image="bkimminich/juice-shop:v19.2.1", technologies=["Node.js 18"])
    f = _finding("lab-docker", "CVE-2024-9999", "lodash")
    db.upsert_findings(ctx.run_id, [f])
    kg.record_findings([f])
    svc = kg.get_node("service", "lab-docker:juice-shop")
    assert svc is not None
    rem = call(reg, ctx, "kg_record", kind="remediation", key="lab-docker:rem-1", target_id="lab-docker",
               edges=[
                   {"to": f.id, "rel": "remediates"},
                   {"from": svc["id"], "to": {"kind": "finding", "id": f.id}, "relation": "fixed_finding"},
                   {"to": "lab-docker:juice-shop", "rel": "remediated"},
                   {"to": {"kind": "service", "key": "lab-docker:nope"}, "rel": "mentions"},
               ])
    assert rem.ok, rem.error
    assert len(rem.data["edgesAdded"]) == 4 and "edgesSkipped" not in rem.data
    added = rem.data["edgesAdded"]
    # the bare key 'lab-docker:juice-shop' resolves to the service node, not a new placeholder
    assert any(a["relation"] == "remediated" and a["dst_kind"] == "service" and a["dst_id"] == svc["id"] for a in added)
    assert any(a["relation"] == "fixed_finding" and a["src_id"] == svc["id"] for a in added)
    nb = kg.neighbors(node_id=rem.data["nodeId"], depth=1)
    assert {"remediates", "remediated", "mentions"} <= {e["relation"] for e in nb["edges"]}
    snb = kg.neighbors(node_id=svc["id"], depth=1)
    assert any(e["relation"] == "fixed_finding" and e["src_id"] == svc["id"] for e in snb["edges"])
    # flat {kind, id} means an edge to that existing node; relation defaults to related_to
    n = call(reg, ctx, "kg_record", kind="note", key="lab-docker:note-1", edges=[{"kind": "finding", "id": f.id}])
    assert n.ok, n.error
    first = n.data["edgesAdded"][0]
    assert first["relation"] == "related_to" and first["dst_id"] == kg.get_node("finding", f.id)["id"]
    # bad references are reported; an edge list that adds nothing fails loudly instead of silently dropping edges
    bad = call(reg, ctx, "kg_record", kind="note", key="lab-docker:note-2", edges=[{"to": "missing-node-xyz", "rel": "x"}])
    assert bad.ok is False and "no edges were added" in (bad.error or "") and bad.data["edgesSkipped"]


def test_reports_pdf_handles_markup_in_summary(tmp_path, cfg):
    """Agent-drafted report content can contain '<', '>' and '&'; the HTML/PDF export must escape it and never
    dump raw events/tool logs."""
    import json
    from app.report import draft_run_report, generate_run_reports

    reg, ctx, db, kg = make_ctx(cfg, tmp_path / "data" / "t.db")
    rid = db.create_run("pdf escaping test", mode="live", dry_run=False)
    db.update_run(rid, status="running", started_at="2026-01-01T00:00:00Z")
    aid = db.create_agent(rid, None, "supervisor", "test", ["x"], depth=0)
    db.update_agent(aid, status="completed", finished_at="2026-01-01T00:00:05Z", steps=1, result_json={"final": "ok"})
    db.add_event(rid, aid, "test.event", {"html": "<para>unclosed & <script>raw-event-marker</script>"})
    summary = "Done: container <juice-shop> upgraded; HTTP 200 & headers <meta>. See <para> and 5 < 6 > 2."
    db.add_event(rid, aid, "run.completed", {"status": "completed"})
    db.update_run(rid, status="completed", finished_at="2026-01-01T00:00:06Z", summary=summary,
                  result_json={"metrics": {"agents": 1, "toolCalls": 0, "dryRunBlocked": 0}})

    class _Resp:
        model = "fake-writer"
        text = json.dumps({"title": "Container <juice-shop> report", "sections": [
            {"heading": "Executive summary", "body": summary},
            {"heading": "Open findings & residual risk", "body": "- SQL injection remains exploitable; not mitigated."},
        ]})

    drafted = draft_run_report(cfg, db, kg, rid, lambda _messages: _Resp())
    assert drafted["ok"] is True and drafted["source"] == "agent_report_writer"
    reports = generate_run_reports(cfg, db, kg, rid)
    assert reports.get("error") is None, reports
    html_path = __import__("pathlib").Path(reports["html"])
    pdf = __import__("pathlib").Path(reports["pdf"])
    assert html_path.is_file() and pdf.is_file() and pdf.stat().st_size > 1000
    assert pdf.read_bytes()[:5] == b"%PDF-"
    html_text = html_path.read_text(encoding="utf-8")
    assert "upgraded" in html_text and "not mitigated" in html_text
    # markup is escaped and raw event dumps / tool logs never appear in the report
    assert "&lt;juice-shop&gt;" in html_text
    assert "raw-event-marker" not in html_text and "test.event" not in html_text and "<script>" not in html_text
    # failed runs do not get a full report
    rid2 = db.create_run("failed run", mode="live", dry_run=False)
    db.update_run(rid2, status="failed", finished_at="2026-01-01T00:00:06Z", error="boom")
    bad = draft_run_report(cfg, db, kg, rid2, lambda _messages: _Resp())
    assert bad["ok"] is False and "completed" in bad["error"]
    assert generate_run_reports(cfg, db, kg, rid2)["html"] is None

