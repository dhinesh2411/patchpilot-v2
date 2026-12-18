from __future__ import annotations

from app.db import Database
from app.kg import KnowledgeGraph
from app.models import Component, FindingTarget, NormalizedFinding, stable_id


def _finding(target="lab-linux", cve="CVE-2024-6387", pkg="openssh-server", inst="1:8.9p1-1", fixed="1:8.9p1-2",
             eco="apt", severity="high"):
    fid = stable_id(target, "trivy", (cve,), pkg, inst)
    return NormalizedFinding(
        id=fid, source="trivy", sourceId=cve, cveIds=[cve], title=f"{pkg} issue", severity=severity,
        cvssScore=8.1, component=Component(ecosystem=eco, packageManager=eco, name=pkg, installedVersion=inst,
                                           fixedVersions=[fixed]),
        target=FindingTarget(targetId=target, host="10.0.0.11" if target == "lab-linux" else "10.0.0.12",
                             image="juice-shop:old" if target == "lab-docker" else None),
        location="/usr/sbin/sshd",
    )


def test_db_findings_and_events(tmp_path):
    db = Database(tmp_path / "pp.db")
    run_id = db.create_run("goal", mode="live", dry_run=True)
    assert db.get_run(run_id)["dryRun"] is True
    f = _finding()
    assert db.upsert_findings(run_id, [f], raw_ref="snap-1") == 1
    assert db.upsert_findings(run_id, [f], raw_ref="snap-2") == 1  # idempotent upsert
    rows = db.list_findings()
    assert len(rows) == 1 and rows[0]["id"] == f.id and rows[0]["status"] == "open"
    assert rows[0]["fixedVersions"] == ["1:8.9p1-2"] and rows[0]["cveIds"] == ["CVE-2024-6387"]
    assert db.get_finding(f.id)["package_name"] == "openssh-server"
    assert db.update_finding_status(f.id, "verified", "rescan clean") is True
    assert db.get_finding(f.id)["status"] == "verified"
    assert db.update_finding_status("missing", "x") is False

    aid = db.create_agent(run_id, None, "supervisor", "do things", ["echo"], depth=0)
    db.update_agent(aid, steps=2)
    child = db.create_agent(run_id, aid, "worker", "sub task", ["echo"], depth=1)
    assert db.count_subagents(run_id) == 1
    db.add_message(run_id, aid, "assistant", "hello", tool_calls=[{"id": "c1"}])
    db.add_message(run_id, aid, "tool", '{"ok":true}', tool_call_id="c1", name="echo")
    assert len(db.list_messages(aid)) == 2
    db.add_tool_call(run_id, aid, "echo", {"x": 1}, {"ok": True}, True, False, 5)
    db.add_tool_call(run_id, aid, "mutate", {"x": 2}, {"ok": True, "meta": {"blocked": True}}, True, True, 3)
    calls = db.list_tool_calls(run_id)
    assert len(calls) == 2 and calls[1]["blocked"] is True
    db.add_event(run_id, aid, "test.event", {"a": 1})
    evs = db.list_events(run_id)
    assert evs[-1]["type"] == "test.event" and evs[-1]["payload"]["a"] == 1
    snap = db.save_snapshot(run_id, aid, None, "lab-linux", "inventory", {"x": 1}, {"x": 1})
    assert db.latest_snapshot("lab-linux", "inventory")["id"] == snap
    assert db.get_snapshot(snap)["parsed"] == {"x": 1}
    stats = db.stats()
    assert stats["findings"] == 1 and stats["agents"] == 2 and stats["toolCalls"] == 2


def test_kg_findings_blast_radius_and_neighbors(tmp_path):
    db = Database(tmp_path / "pp.db")
    kg = KnowledgeGraph(db)
    f1 = _finding(target="lab-linux")
    f2 = _finding(target="lab-docker", inst="1:8.9p1-1")
    f3 = _finding(target="lab-docker", cve="CVE-2024-0001", pkg="nginx", inst="1.18", fixed="1.19")
    kg.record_findings([f1, f2, f3])
    stats = kg.stats()
    assert stats["byKind"]["finding"] == 3
    assert stats["byKind"]["component"] == 2
    assert stats["byKind"]["cve"] == 2
    stats2 = kg.stats()
    assert stats2["edges"] >= 8

    key = "apt:openssh-server@1:8.9p1-1"
    radius = kg.blast_radius(key)
    assert {f["key"] for f in radius["findings"]} == {f1.id, f2.id}
    assert {t["key"] for t in radius["targets"]} == {"lab-linux", "lab-docker"}

    nb = kg.neighbors(kind="component", key=key, depth=2)
    kinds = {n["kind"] for n in nb["nodes"]}
    assert {"component", "finding", "target", "cve"} <= kinds
    # relation filter
    only_cve = kg.neighbors(kind="finding", key=f1.id, depth=1, relation="identifies")
    assert any(e["relation"] == "identifies" for e in only_cve["edges"])
    assert kg.neighbors(kind="nope", key="x").get("error")
    found = kg.query_nodes(kind="finding", search="openssh")
    assert len(found) == 2
    summary = kg.llm_summary()
    assert summary["stats"]["nodes"] >= 6
