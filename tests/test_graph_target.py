from __future__ import annotations

import json

from fastapi.testclient import TestClient

from app.api import create_app
from app.db import Database
from app.kg import KnowledgeGraph
from app.models import Component, FindingTarget, NormalizedFinding, stable_id


def _finding(target, cve, pkg, inst="1.0", fixed="1.1", eco="npm", host=None):
    fid = stable_id(target, "trivy", (cve,), pkg, inst)
    return NormalizedFinding(
        id=fid, source="trivy", sourceId=cve, cveIds=[cve], title=f"{pkg} issue", severity="high", cvssScore=7.5,
        component=Component(ecosystem=eco, packageManager=eco, name=pkg, installedVersion=inst, fixedVersions=[fixed]),
        target=FindingTarget(targetId=target, host=host or target), location="/app/package-lock.json")


def _seed(db_path):
    db = Database(db_path)
    kg = KnowledgeGraph(db)
    # real discovery-style nodes for lab-linux
    tid = kg.upsert_node("target", "lab-linux", name="lab-linux", target_id="lab-linux",
                         properties={"kind": "linux", "host": "10.0.0.11"})
    kg.upsert_node("host", "lab-infra-01", name="lab-infra-01", target_id="lab-linux",
                   properties={"hostname": "lab-infra-01", "os": "Ubuntu 22.04"})
    kg.add_edges_from_node(tid, "host", "lab-infra-01", "resolves_to")
    kg.add_edges_from_node(tid, "service", "lab-linux:nginx", "runs_service", {"name": "nginx"})
    kg.add_edges_from_node(tid, "package", "apt:openssl@3.0.2", "installed_package", {"manager": "apt", "name": "openssl"})
    # repository graph
    repo = kg.upsert_node("repository", "github:lab", name="acme/juice-shop", properties={"provider": "github"})
    kg.add_edges_from_node(repo, "ci_workflow", "github:lab:.github/workflows/ci.yml", "has_ci_workflow", {"path": ".github/workflows/ci.yml"})
    kg.add_edges_from_node(repo, "manifest", "github:lab:package.json", "has_manifest", {"path": "package.json"})
    # findings for two targets, sharing a component artifact (lodash 4.17.15)
    f1 = _finding("lab-linux", "CVE-2024-0001", "lodash", "4.17.15", "4.17.21", "npm")
    f2 = _finding("lab-docker", "CVE-2024-0001", "lodash", "4.17.15", "4.17.21", "npm")
    f3 = _finding("lab-docker", "CVE-2024-0002", "minimist", "1.2.0", "1.2.8", "npm")
    f4 = _finding("unconfigured-host", "CVE-2024-0003", "express", "4.0.0", "4.1.0", "npm")
    kg.record_findings([f1, f2, f3, f4])
    return db, kg, f1, f2, f3, f4


def test_kg_target_graph_is_real_and_scoped(tmp_path, cfg):
    db_path = tmp_path / "data" / "patchpilot-v2.db"
    db, kg, f1, f2, f3, f4 = _seed(db_path)
    g1 = kg.target_graph("lab-linux")
    ids1 = {n["id"] for n in g1["nodes"]}
    keys1 = {n["key"] for n in g1["nodes"]}
    kinds1 = {n["kind"] for n in g1["nodes"]}
    assert {"target", "host", "service", "package", "finding", "component", "cve"} <= kinds1
    assert f1.id in keys1 and f2.id not in keys1 and f3.id not in keys1 and f4.id not in keys1
    assert any(n["key"] == "apt:openssl@3.0.2" for n in g1["nodes"])
    assert any(n["key"] == "lab-linux:nginx" for n in g1["nodes"])
    assert g1["target"]["kind"] == "linux" and g1["target"]["host"] == "10.0.0.11" and g1["target"]["configured"] is False
    assert g1["nodeCount"] == len(g1["nodes"]) and g1["edgeCount"] == len(g1["edges"])
    assert g1["byKind"]["finding"] == 1 and g1["truncated"] is False
    # every edge references nodes in the selected set
    for e in g1["edges"]:
        assert e["source"] in ids1 and e["target"] in ids1

    g2 = kg.target_graph("lab-docker")
    keys2 = {n["key"] for n in g2["nodes"]}
    assert f2.id in keys2 and f3.id in keys2 and f1.id not in keys2
    # shared component artifact is visible on both targets (same real component node)
    assert any(n["kind"] == "component" and "lodash@4.17.15" in n["key"] for n in g2["nodes"])
    assert any(n["kind"] == "cve" and n["key"] == "CVE-2024-0002" for n in g2["nodes"])

    # repository-scoped graph
    gr = kg.target_graph("github:lab")
    assert gr["nodeCount"] == 3 and gr["edgeCount"] == 2
    assert {n["kind"] for n in gr["nodes"]} == {"repository", "ci_workflow", "manifest"}
    assert kg.target_graph("does-not-exist") is None

    # truncation is explicit and real
    gt = kg.target_graph("lab-linux", max_nodes=3)
    assert gt["truncated"] is True and gt["nodeCount"] == 3 and gt["totalNodeCount"] == g1["totalNodeCount"] > 3
    tids = {n["id"] for n in gt["nodes"]}
    for e in gt["edges"]:
        assert e["source"] in tids and e["target"] in tids

    # overview includes configured, graph-only and repository entries
    over = kg.targets_overview([{"id": "lab-linux", "kind": "linux", "host": "10.0.0.11", "description": "linux target"},
                                {"id": "lab-docker", "kind": "docker-host", "host": "10.0.0.12", "description": "docker"},
                                {"id": "empty-target", "kind": "linux", "host": "10.0.0.99", "description": "not discovered yet"}])
    by = {x["id"]: x for x in over}
    assert by["lab-linux"]["configured"] is True and by["lab-linux"]["nodeCount"] == g1["nodeCount"]
    assert by["lab-docker"]["nodeCount"] == g2["nodeCount"]
    assert by["empty-target"]["configured"] is True and by["empty-target"]["nodeCount"] == 0
    assert by["github:lab"]["kind"] == "repository" and by["github:lab"]["nodeCount"] == 3
    assert by["unconfigured-host"]["configured"] is False and by["unconfigured-host"]["findings"] == 1


def test_graph_target_api(tmp_path, cfg):
    db_path = tmp_path / "data" / "patchpilot-v2.db"
    db, kg, f1, f2, f3, f4 = _seed(db_path)
    app = create_app(cfg)  # no runtime needed for graph endpoints
    with TestClient(app) as c:
        # the API service has no separate HTML frontend; the UI lives in the aisocbench console
        assert c.get("/").json()["service"] == "PatchPilot"
        for removed in ("/graph", "/settings", "/dashboard"):
            assert c.get(removed).status_code == 404

        tl = c.get("/api/graph/targets").json()
        ids = {t["id"] for t in tl["targets"]}
        assert {"lab-linux", "lab-docker", "lab-k8s", "lab-win", "github:lab", "unconfigured-host"} <= ids
        by = {t["id"]: t for t in tl["targets"]}
        assert by["lab-linux"]["nodeCount"] > 0 and by["lab-linux"]["configured"] is True
        assert by["lab-k8s"]["nodeCount"] == 0 and by["lab-k8s"]["configured"] is True
        assert by["unconfigured-host"]["nodeCount"] >= 1 and by["unconfigured-host"]["findings"] == 1 and by["unconfigured-host"]["configured"] is False
        assert tl["stats"]["nodes"] == len(kg.snapshot_all()["nodes"])

        g = c.get("/api/graph/target/lab-linux").json()
        assert g["target"]["id"] == "lab-linux" and g["target"]["configured"] is True and g["target"]["host"] == "10.0.0.11"
        node_ids = {n["id"] for n in g["nodes"]}
        node_keys = {n["key"] for n in g["nodes"]}
        assert f1.id in node_keys and f2.id not in node_keys
        assert g["byKind"]["finding"] == 1
        assert all(e["source"] in node_ids and e["target"] in node_ids for e in g["edges"])

        # configured target with no graph data -> empty real payload, not 404 / not fake nodes
        empty = c.get("/api/graph/target/lab-k8s")
        assert empty.status_code == 200
        ej = empty.json()
        assert ej["nodes"] == [] and ej["edges"] == [] and ej["nodeCount"] == 0 and ej["target"]["configured"] is True
        # repository graph
        gr = c.get("/api/graph/target/github%3Alab").json()
        assert gr["target"]["kind"] == "repository" and gr["nodeCount"] == 3
        # unknown target
        assert c.get("/api/graph/target/no-such-target").status_code == 404
        # max_nodes truncation query
        gt = c.get("/api/graph/target/lab-linux", params={"max_nodes": 50}).json()
        assert gt["nodeCount"] <= len(g["nodes"]) and gt["totalNodeCount"] == g["totalNodeCount"]
