"""Knowledge graph over SQLite nodes/edges with provenance-friendly properties."""
from __future__ import annotations

from collections import deque
from typing import Any

from .db import Database, _j, _unjson
from .models import NormalizedFinding, now_iso, stable_id


class KnowledgeGraph:
    def __init__(self, db: Database):
        self.db = db

    @staticmethod
    def image_aliases(image: str | None) -> list[str]:
        """Image reference plus its untagged repository name so tagged service/container references
        and untagged scanner artifact names resolve to the same image artifacts in the graph."""
        img = str(image or "").strip()
        if not img:
            return []
        out = [img]
        last = img.rsplit("/", 1)[-1]
        if ":" in last and "@" not in last:
            base = img.rsplit(":", 1)[0]
            if base and base not in out:
                out.append(base)
        return out

    # ------------------------------------------------------------------ nodes
    def upsert_node(self, kind: str, key: str, *, name: str | None = None, target_id: str | None = None,
                    properties: dict[str, Any] | None = None) -> str:
        kind = (kind or "node").strip().lower()[:60]
        key = str(key).strip()[:500]
        nid = stable_id("node", kind, key, length=24)
        ts = now_iso()
        with self.db.session() as c:
            row = c.execute("SELECT properties_json, name, target_id FROM kg_nodes WHERE id=?", (nid,)).fetchone()
            if row is None:
                c.execute("""INSERT INTO kg_nodes(id,kind,key,name,target_id,properties_json,created_at,updated_at)
                             VALUES (?,?,?,?,?,?,?,?)""",
                          (nid, kind, key, name or key, target_id, _j(properties or {}), ts, ts))
            else:
                merged = _unjson(row["properties_json"], {}) or {}
                if isinstance(properties, dict):
                    merged.update(properties)
                c.execute("UPDATE kg_nodes SET name=?, target_id=COALESCE(?, target_id), properties_json=?, updated_at=? WHERE id=?",
                          (name or row["name"], target_id, _j(merged), ts, nid))
        return nid

    def add_edge(self, src_kind: str, src_key: str, dst_kind: str, dst_key: str, relation: str,
                 properties: dict[str, Any] | None = None) -> int:
        src = self.upsert_node(src_kind, src_key)
        dst = self.upsert_node(dst_kind, dst_key)
        with self.db.session() as c:
            c.execute("INSERT OR IGNORE INTO kg_edges(src_id,dst_id,relation,properties_json,created_at) VALUES (?,?,?,?,?)",
                      (src, dst, relation[:80], _j(properties or {}), now_iso()))
            row = c.execute("SELECT id FROM kg_edges WHERE src_id=? AND dst_id=? AND relation=?",
                            (src, dst, relation[:80])).fetchone()
        return int(row["id"])

    def add_edges_from_node(self, src_id: str, dst_kind: str, dst_key: str, relation: str,
                            properties: dict[str, Any] | None = None) -> int:
        dst = self.upsert_node(dst_kind, dst_key)
        with self.db.session() as c:
            c.execute("INSERT OR IGNORE INTO kg_edges(src_id,dst_id,relation,properties_json,created_at) VALUES (?,?,?,?,?)",
                      (src_id, dst, relation[:80], _j(properties or {}), now_iso()))
            row = c.execute("SELECT id FROM kg_edges WHERE src_id=? AND dst_id=? AND relation=?",
                            (src_id, dst, relation[:80])).fetchone()
        return int(row["id"])

    def _node_row(self, row: Any) -> dict[str, Any]:
        d = dict(row)
        d["properties"] = _unjson(d.pop("properties_json"), {})
        return d

    def get_node(self, kind: str, key: str) -> dict[str, Any] | None:
        nid = stable_id("node", (kind or "node").strip().lower()[:60], str(key).strip()[:500], length=24)
        with self.db.session() as c:
            row = c.execute("SELECT * FROM kg_nodes WHERE id=?", (nid,)).fetchone()
        return self._node_row(row) if row is not None else None

    def add_edge_ids(self, src_id: str, dst_id: str, relation: str,
                     properties: dict[str, Any] | None = None) -> int:
        """Insert an edge between two existing node ids (idempotent on src/dst/relation)."""
        with self.db.session() as c:
            c.execute("INSERT OR IGNORE INTO kg_edges(src_id,dst_id,relation,properties_json,created_at) VALUES (?,?,?,?,?)",
                      (src_id, dst_id, relation[:80], _j(properties or {}), now_iso()))
            row = c.execute("SELECT id FROM kg_edges WHERE src_id=? AND dst_id=? AND relation=?",
                            (src_id, dst_id, relation[:80])).fetchone()
        return int(row["id"])

    def get_node_by_id(self, node_id: str) -> dict[str, Any] | None:
        with self.db.session() as c:
            row = c.execute("SELECT * FROM kg_nodes WHERE id=?", (node_id,)).fetchone()
        return self._node_row(row) if row is not None else None

    def find_nodes_by_key(self, key: str, limit: int = 20) -> list[dict[str, Any]]:
        """All nodes whose natural key equals ``key`` (keys are not globally unique across kinds)."""
        with self.db.session() as c:
            rows = c.execute("SELECT * FROM kg_nodes WHERE key=? LIMIT ?", (str(key), max(1, min(limit, 200)))).fetchall()
        return [self._node_row(r) for r in rows]

    def query_nodes(self, kind: str | None = None, target_id: str | None = None, search: str | None = None,
                    limit: int = 200) -> list[dict[str, Any]]:
        q = "SELECT * FROM kg_nodes"
        where, params = [], []
        if kind:
            where.append("kind=?")
            params.append(kind.lower())
        if target_id:
            where.append("target_id=?")
            params.append(target_id)
        if search:
            where.append("(name LIKE ? OR key LIKE ? OR properties_json LIKE ?)")
            like = f"%{search}%"
            params.extend([like, like, like])
        if where:
            q += " WHERE " + " AND ".join(where)
        q += " ORDER BY updated_at DESC LIMIT ?"
        params.append(max(1, min(limit, 2000)))
        with self.db.session() as c:
            rows = c.execute(q, params).fetchall()
        return [self._node_row(r) for r in rows]

    def list_edges(self, limit: int = 1000) -> list[dict[str, Any]]:
        with self.db.session() as c:
            rows = c.execute("""SELECT e.id, e.src_id, e.dst_id, e.relation, e.properties_json, e.created_at,
                                sn.kind AS src_kind, sn.key AS src_key, sn.name AS src_name,
                                dn.kind AS dst_kind, dn.key AS dst_key, dn.name AS dst_name
                                FROM kg_edges e
                                JOIN kg_nodes sn ON sn.id=e.src_id
                                JOIN kg_nodes dn ON dn.id=e.dst_id
                                ORDER BY e.id DESC LIMIT ?""", (max(1, min(limit, 5000)),)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["properties"] = _unjson(d.pop("properties_json"), {})
            out.append(d)
        return out

    def neighbors(self, node_id: str | None = None, *, kind: str | None = None, key: str | None = None,
                  depth: int = 1, relation: str | None = None, limit: int = 300) -> dict[str, Any]:
        if node_id is None:
            if kind is None or key is None:
                return {"error": "provide node_id or kind+key"}
            found = self.get_node(kind, key)
            if found is None:
                return {"error": f"node not found: {kind}:{key}", "nodes": [], "edges": []}
            node_id = found["id"]
        depth = max(1, min(int(depth or 1), 4))
        seen = {node_id}
        frontier = {node_id}
        collected_edges: list[dict[str, Any]] = []
        with self.db.session() as c:
            for _ in range(depth):
                if not frontier:
                    break
                placeholders = ",".join("?" for _ in frontier)
                params: list[Any] = list(frontier) + list(frontier)
                sql = f"""SELECT e.id, e.src_id, e.dst_id, e.relation, sn.kind AS src_kind, sn.key AS src_key, sn.name AS src_name,
                          dn.kind AS dst_kind, dn.key AS dst_key, dn.name AS dst_name
                          FROM kg_edges e JOIN kg_nodes sn ON sn.id=e.src_id JOIN kg_nodes dn ON dn.id=e.dst_id
                          WHERE (e.src_id IN ({placeholders}) OR e.dst_id IN ({placeholders}))"""
                if relation:
                    sql += " AND e.relation=?"
                    params.append(relation)
                rows = c.execute(sql, params).fetchall()
                next_frontier: set[str] = set()
                for r in rows:
                    rd = dict(r)
                    if rd not in collected_edges:
                        collected_edges.append(rd)
                    for nid in (rd["src_id"], rd["dst_id"]):
                        if nid not in seen:
                            seen.add(nid)
                            next_frontier.add(nid)
                frontier = next_frontier
            nodes = []
            if seen:
                placeholders = ",".join("?" for _ in seen)
                rows = c.execute(f"SELECT * FROM kg_nodes WHERE id IN ({placeholders}) LIMIT ?",
                                 list(seen) + [limit]).fetchall()
                nodes = [self._node_row(r) for r in rows]
        return {"root": node_id, "nodes": nodes, "edges": collected_edges[:limit]}

    # ------------------------------------------------------------------ findings -> graph
    def record_findings(self, findings: list[NormalizedFinding]) -> dict[str, int]:
        nodes_created = 0
        for f in findings:
            t = f.target
            target_key = t.targetId or t.host or t.container or t.workloadName or f.location or "unscoped"
            tprops = {k: v for k, v in t.model_dump(mode="json").items() if v is not None}
            tid = self.upsert_node("target", target_key, name=target_key, target_id=t.targetId or target_key,
                                   properties={"target": tprops})
            nodes_created += 1
            # if targetId and host are both present, link target -> host
            if t.targetId and t.host and t.host != t.targetId:
                hid = self.upsert_node("host", t.host, name=t.host, target_id=t.targetId,
                                       properties={"host": t.host})
                self.add_edges_from_node(tid, "host", t.host, "runs_on")
            if t.image:
                for img_ref in self.image_aliases(t.image):
                    self.add_edges_from_node(tid, "image", img_ref, "uses_image",
                                             {"digest": t.digest})
            if t.workloadName:
                wk = f"{t.namespace or 'default'}/{t.workloadKind or 'workload'}/{t.workloadName}"
                self.add_edges_from_node(tid, "k8s_workload", wk, "runs_workload",
                                         {"namespace": t.namespace, "kind": t.workloadKind, "name": t.workloadName})
            comp = f.component
            comp_key = f"{comp.ecosystem}:{comp.name}@{comp.installedVersion or '?'}"
            cid = self.upsert_node("component", comp_key, name=comp.name, target_id=t.targetId or target_key,
                                   properties={"ecosystem": comp.ecosystem, "packageManager": comp.packageManager,
                                               "name": comp.name, "installedVersion": comp.installedVersion,
                                               "fixedVersions": comp.fixedVersions, "purl": comp.purl})
            fid = self.upsert_node("finding", f.id, name=f.title or f.sourceId or f.id, target_id=t.targetId or target_key,
                                   properties={"severity": f.severity, "cveIds": f.cveIds, "source": f.source,
                                               "sourceId": f.sourceId, "component": comp_key,
                                               "fixedVersions": comp.fixedVersions,
                                               "location": f.location})
            self.add_edges_from_node(fid, "target", target_key, "found_on")
            self.add_edges_from_node(fid, "component", comp_key, "in_component")
            self.add_edge("target", target_key, "component", comp_key, "has_component")
            if t.image:
                # link artifacts/findings to the image (and untagged repo alias) so container-backed services
                # inherit scanner findings in their service graph
                for img_ref in self.image_aliases(t.image):
                    self.add_edges_from_node(cid, "image", img_ref, "part_of_image", {"ecosystem": comp.ecosystem})
                    self.add_edges_from_node(fid, "image", img_ref, "affects_image")
            for cve in f.cveIds or ([f.sourceId] if f.sourceId else []):
                self.add_edges_from_node(fid, "cve", cve, "identifies")
        return {"nodes": nodes_created}

    def blast_radius(self, component_key: str) -> dict[str, Any]:
        """All findings/targets affected by the same component artifact key."""
        comp = self.get_node("component", component_key)
        if not comp:
            return {"component": component_key, "findings": [], "targets": []}
        findings = self.query_nodes(kind="finding", search=component_key, limit=500)
        # search properties for component match precisely
        matched = [n for n in findings if (n.get("properties") or {}).get("component") == component_key]
        targets = []
        seen_targets = set()
        for n in matched:
            nb = self.neighbors(node_id=n["id"], depth=1, relation="found_on", limit=20)
            for tn in nb.get("nodes", []):
                if tn["kind"] == "target" and tn["key"] not in seen_targets:
                    seen_targets.add(tn["key"])
                    targets.append({"key": tn["key"], "name": tn.get("name"), "properties": tn.get("properties")})
        return {"component": component_key, "findings": [{k: n[k] for k in ("id", "key", "name", "properties")} for n in matched],
                "targets": targets}

    def stats(self) -> dict[str, Any]:
        with self.db.session() as c:
            rows = c.execute("SELECT kind, COUNT(*) AS n FROM kg_nodes GROUP BY kind").fetchall()
            kinds = {r["kind"]: int(r["n"]) for r in rows}
            edges = int(c.execute("SELECT COUNT(*) FROM kg_edges").fetchone()[0])
        return {"nodes": sum(kinds.values()), "edges": edges, "byKind": kinds}

    # ------------------------------------------------------------------ target-wise visualisation
    def snapshot_all(self) -> dict[str, Any]:
        """Load the complete graph once for target-scoped queries."""
        with self.db.session() as c:
            node_rows = c.execute("SELECT * FROM kg_nodes").fetchall()
            edge_rows = c.execute("SELECT id, src_id, dst_id, relation, properties_json, created_at FROM kg_edges").fetchall()
        nodes: dict[str, dict[str, Any]] = {}
        for r in node_rows:
            d = self._node_row(r)
            nodes[d["id"]] = d
        edges = []
        for r in edge_rows:
            d = dict(r)
            d["properties"] = _unjson(d.pop("properties_json"), {})
            edges.append(d)
        return {"nodes": nodes, "edges": edges}

    _SHARED_KINDS = {"component", "cve", "package", "image", "manifest", "ci_workflow", "dockerfile"}
    _TARGET_SCOPED_KINDS = {"target", "host", "service", "container", "k8s_workload", "finding",
                            "technology", "endpoint", "code_file", "config_file"}
    _VIEW_KIND = "graph_view"       # agent-defined canvas split (metadata node, never drawn on the canvas)
    _SERVICE_EXCLUDED = {"target", "host", "repository", _VIEW_KIND}
    _PRIORITY = {"target": 0, "repository": 0, "service": 1, "finding": 2, "cve": 2, "k8s_workload": 2,
                 "container": 2, "host": 2, "technology": 3, "endpoint": 3, "image": 3, "manifest": 3,
                 "ci_workflow": 3, "dockerfile": 3, "code_file": 4, "config_file": 4, "component": 4, "package": 5}

    def _allowed_target_nodes(self, snap: dict[str, Any], target_id: str) -> tuple[set[str], dict[str, list[tuple[str, str, int]]]]:
        """Return the node ids belonging to this target's graph and the edge adjacency map."""
        nodes: dict[str, dict[str, Any]] = snap["nodes"]
        edges: list[dict[str, Any]] = snap["edges"]
        tid = str(target_id or "").strip()
        owned: set[str] = set()
        for nid, n in nodes.items():
            if n.get("kind") == self._VIEW_KIND:
                continue  # graph views are membership metadata, not canvas nodes
            if str(n.get("target_id") or "") == tid:
                owned.add(nid)
            elif n.get("kind") in {"target", "repository"} and str(n.get("key")) == tid:
                owned.add(nid)
            elif str(n.get("key") or "").startswith(tid + ":"):
                owned.add(nid)

        def allowed_neighbor(n: dict[str, Any]) -> bool:
            nid = n["id"]
            if nid in owned:
                return True
            kind = n.get("kind")
            if kind == self._VIEW_KIND:
                return False
            n_tid = str(n.get("target_id") or "")
            if kind in self._SHARED_KINDS:
                return True
            if kind in self._TARGET_SCOPED_KINDS:
                if n_tid and n_tid != tid:
                    return False
                if kind == "target":
                    return str(n.get("key")) == tid
                return True
            return n_tid == tid or str(n.get("key") or "").startswith(tid + ":")

        adjacency: dict[str, list[tuple[str, str, int]]] = {}
        for e in edges:
            s, d = e["src_id"], e["dst_id"]
            adjacency.setdefault(s, []).append((d, e["relation"], e["id"]))
            adjacency.setdefault(d, []).append((s, e["relation"], e["id"]))
        visited: set[str] = {nid for nid in owned if nid in nodes}
        queue: deque[str] = deque(sorted(visited))
        while queue:
            cur = queue.popleft()
            for other, _rel, _eid in adjacency.get(cur, []):
                if other in visited or other not in nodes:
                    continue
                if allowed_neighbor(nodes[other]):
                    visited.add(other)
                    queue.append(other)
        return visited, adjacency

    def _format_subgraph(self, snap: dict[str, Any], nodes_selected: set[str], max_nodes: int) -> dict[str, Any]:
        nodes: dict[str, dict[str, Any]] = snap["nodes"]
        edges: list[dict[str, Any]] = snap["edges"]
        full_count = len(nodes_selected)
        truncated = full_count > max_nodes
        if truncated:
            ordered = sorted(nodes_selected, key=lambda nid: (self._PRIORITY.get(nodes[nid].get("kind"), 9),
                                                               nodes[nid].get("name") or ""))
            selected = set(ordered[:max_nodes])
        else:
            selected = nodes_selected
        sub_edges = [e for e in edges if e["src_id"] in selected and e["dst_id"] in selected]
        deg: dict[str, int] = {nid: 0 for nid in selected}
        for e in sub_edges:
            deg[e["src_id"]] = deg.get(e["src_id"], 0) + 1
            deg[e["dst_id"]] = deg.get(e["dst_id"], 0) + 1
        out_nodes = []
        for nid in selected:
            n = nodes[nid]
            props = n.get("properties") if isinstance(n.get("properties"), dict) else {}
            out_nodes.append({"id": nid, "kind": n.get("kind"), "key": n.get("key"), "name": n.get("name") or n.get("key"),
                              "targetId": None if n.get("kind") in self._SHARED_KINDS else n.get("target_id"),
                              "shared": n.get("kind") in self._SHARED_KINDS,
                              "properties": props, "degree": deg.get(nid, 0)})
        out_edges = [{"id": e["id"], "source": e["src_id"], "target": e["dst_id"], "relation": e["relation"]} for e in sub_edges]
        kinds: dict[str, int] = {}
        for n in out_nodes:
            k = str(n.get("kind"))
            kinds[k] = kinds.get(k, 0) + 1
        return {"nodes": out_nodes, "edges": out_edges, "nodeCount": len(out_nodes), "edgeCount": len(out_edges),
                "totalNodeCount": full_count, "truncated": truncated, "byKind": kinds}

    def _subgraph_from_snapshot(self, snap: dict[str, Any], target_id: str, max_nodes: int = 2500) -> dict[str, Any]:
        allowed, _adj = self._allowed_target_nodes(snap, target_id)
        return self._format_subgraph(snap, allowed, max_nodes)

    @staticmethod
    def _service_root(snap: dict[str, Any], tid: str, service: str, allowed: set[str]) -> str | None:
        nodes = snap["nodes"]
        s = str(service or "").strip()
        if not s:
            return None
        full = s if s.startswith(tid + ":") else f"{tid}:{s}"
        exact = None
        by_name = None
        fallback = None
        for nid in allowed:
            n = nodes[nid]
            if n.get("kind") != "service":
                continue
            key = str(n.get("key") or "")
            nm = str(n.get("name") or "")
            if key == full:
                exact = nid
                break
            if nm == s or key.split(":", 1)[-1] == s:
                if str(n.get("target_id") or "") == tid or key.startswith(tid + ":"):
                    by_name = by_name or nid
                elif fallback is None:
                    fallback = nid
        return exact or by_name or fallback

    def _service_visited(self, snap: dict[str, Any], root_nid: str, allowed: set[str],
                         adjacency: dict[str, list[tuple[str, str, int]]], max_depth: int = 4) -> set[str]:
        nodes = snap["nodes"]
        visited: set[str] = {root_nid}
        frontier: deque[tuple[str, int]] = deque([(root_nid, 0)])
        while frontier:
            cur, depth = frontier.popleft()
            if depth >= max_depth:
                continue
            for other, _rel, _eid in adjacency.get(cur, []):
                if other in visited or other not in allowed or other not in nodes:
                    continue
                if nodes[other].get("kind") in self._SERVICE_EXCLUDED:
                    continue
                visited.add(other)
                frontier.append((other, depth + 1))
        return visited

    def _target_services(self, snap: dict[str, Any], tid: str, allowed: set[str],
                         adjacency: dict[str, list[tuple[str, str, int]]], max_nodes: int = 2500) -> list[dict[str, Any]]:
        nodes = snap["nodes"]
        out: list[dict[str, Any]] = []
        svc_ids = [nid for nid in allowed if nodes[nid].get("kind") == "service"]
        canonical_names: set[str] = set()
        for nid in svc_ids:
            n = nodes[nid]
            if str(n.get("target_id") or "") == tid or str(n.get("key") or "").startswith(tid + ":"):
                canonical_names.add(str(n.get("name") or n.get("key") or ""))
        for nid in svc_ids:
            n = nodes[nid]
            nm = str(n.get("name") or n.get("key") or "")
            is_canonical = str(n.get("target_id") or "") == tid or str(n.get("key") or "").startswith(tid + ":")
            # agents may record extra facts against a short service key (e.g. 'juice-shop'); don't show
            # a duplicate graph card when the canonical '<target>:<service>' node exists
            if not is_canonical and nm in canonical_names:
                continue
            svc_props = n.get("properties") if isinstance(n.get("properties"), dict) else {}
            # stopped/created backup containers (e.g. rollback handles) are not running services; keep them in
            # the target graph as container nodes, but don't offer a derived service card unless an agent
            # explicitly defines a view for them (agents remain free to do so via define_graph_view).
            if svc_props.get("source") == "docker-container" and svc_props.get("state") \
                    and str(svc_props.get("state")).lower() != "running":
                continue
            vis = self._service_visited(snap, nid, allowed, adjacency, max_depth=4)
            sub = self._format_subgraph(snap, vis, max_nodes)
            props = n.get("properties") if isinstance(n.get("properties"), dict) else {}
            analyzed = bool(props.get("analyzedAt") or props.get("technologies") or props.get("runtime")
                            or sub["byKind"].get("technology") or sub["byKind"].get("endpoint"))
            out.append({"key": n.get("key"), "name": n.get("name") or n.get("key"), "nodeCount": sub["nodeCount"],
                        "edgeCount": sub["edgeCount"], "byKind": sub["byKind"], "analyzed": analyzed,
                        "source": props.get("source") or ("docker-container" if props.get("container") else "system"),
                        "container": props.get("container"), "image": props.get("image")})
        out.sort(key=lambda x: (not x["analyzed"], x["source"] != "docker-container", -x["nodeCount"], str(x["name"]).lower()))
        return out

    # ------------------------------------------------------------------ agent-defined graph views (canvas splits)
    def clear_view_members(self, view_nid: str) -> None:
        with self.db.session() as c:
            c.execute("DELETE FROM kg_edges WHERE src_id=? AND relation='includes'", (view_nid,))

    def add_view_members(self, view_nid: str, member_ids: set[str] | list[str]) -> None:
        ts = now_iso()
        with self.db.session() as c:
            for mid in sorted(set(member_ids)):
                c.execute("INSERT OR IGNORE INTO kg_edges(src_id,dst_id,relation,properties_json,created_at) "
                          "VALUES (?,?,?,?,?)", (view_nid, mid, "includes", "{}", ts))

    def remove_view_members(self, view_nid: str, member_ids: set[str] | list[str]) -> None:
        ids = sorted(set(member_ids))
        if not ids:
            return
        with self.db.session() as c:
            placeholders = ",".join("?" for _ in ids)
            c.execute(f"DELETE FROM kg_edges WHERE src_id=? AND relation='includes' AND dst_id IN ({placeholders})",
                      [view_nid] + ids)

    @staticmethod
    def _view_tid(n: dict[str, Any]) -> str:
        tid = str(n.get("target_id") or "")
        if tid:
            return tid
        key = str(n.get("key") or "")
        return key.split(":", 1)[0] if ":" in key else ""

    def _view_members_map(self, snap: dict[str, Any]) -> dict[str, set[str]]:
        """view node id -> member node ids, from relation 'includes' edges (view -> member)."""
        nodes = snap["nodes"]
        out: dict[str, set[str]] = {}
        for e in snap["edges"]:
            if e.get("relation") != "includes":
                continue
            sn = nodes.get(e.get("src_id"))
            if sn is None or sn.get("kind") != self._VIEW_KIND:
                continue
            if e.get("dst_id") in nodes:
                out.setdefault(e["src_id"], set()).add(e["dst_id"])
        return out

    def _target_view_nodes(self, snap: dict[str, Any], tid: str) -> list[dict[str, Any]]:
        tid = str(tid or "").strip()
        out = []
        for n in snap["nodes"].values():
            if n.get("kind") != self._VIEW_KIND:
                continue
            if self._view_tid(n) == tid or str(n.get("key") or "").startswith(tid + ":"):
                out.append(n)
        return out

    def _target_views(self, snap: dict[str, Any], tid: str, allowed: set[str],
                      max_nodes: int = 2500) -> list[dict[str, Any]]:
        """Agent-defined knowledge graphs (split boards) for this target. Membership is exactly what the agent
        put in the view (scoped to nodes allowed for this target); edges are the real induced edges."""
        nodes = snap["nodes"]
        members_map = self._view_members_map(snap)
        out: list[dict[str, Any]] = []
        for n in self._target_view_nodes(snap, tid):
            members = {m for m in members_map.get(n["id"], set()) if m in allowed and m in nodes}
            sub = self._format_subgraph(snap, members, max_nodes)
            props = n.get("properties") if isinstance(n.get("properties"), dict) else {}
            title = props.get("title") or props.get("name") or n.get("name") or n.get("key")
            out.append({
                "key": n.get("key"), "title": title,
                "name": props.get("name") or n.get("name") or title,
                "description": props.get("description") or "", "service": props.get("service") or None,
                "viewId": props.get("viewId"), "updatedAt": n.get("updated_at"),
                "createdAt": props.get("createdAt") or n.get("created_at"),
                "createdByAgent": props.get("createdByAgent") or props.get("updatedByAgent"),
                "agentDefined": True, "viewType": "agent", "analyzed": True, "source": "agent",
                "nodeCount": sub["nodeCount"], "edgeCount": sub["edgeCount"], "byKind": sub["byKind"],
                "container": props.get("container"), "image": props.get("image"),
            })
        out.sort(key=lambda x: (str(x.get("createdAt") or ""), str(x.get("title") or "").lower()))
        return out

    def _find_view(self, snap: dict[str, Any], tid: str, selector: str) -> dict[str, Any] | None:
        sel = str(selector or "").strip()
        if not sel:
            return None
        full = sel if sel.startswith(str(tid) + ":") else f"{tid}:{sel}"
        views = self._target_view_nodes(snap, tid)
        for n in views:
            props = n.get("properties") if isinstance(n.get("properties"), dict) else {}
            if str(n.get("key")) == full or str(n.get("key")) == sel or str(n.get("name")) == sel \
                    or str(props.get("title") or "") == sel \
                    or str(props.get("viewId") or "") == sel or str(props.get("viewId") or "") == full:
                return n
        low = sel.lower()
        for n in views:
            props = n.get("properties") if isinstance(n.get("properties"), dict) else {}
            if str(n.get("name") or "").lower() == low or str(props.get("title") or "").lower() == low \
                    or str(props.get("viewId") or "").lower() == low:
                return n
        return None

    def views_directory(self, limit: int = 80) -> list[dict[str, Any]]:
        """Compact list of every agent-defined graph view (used in agent context briefs and tools)."""
        snap = self.snapshot_all()
        tids: set[str] = set()
        for n in snap["nodes"].values():
            if n.get("kind") == "target":
                tids.add(str(n.get("key")))
            nt = n.get("target_id")
            if nt:
                tids.add(str(nt))
        out: list[dict[str, Any]] = []
        cap = max(1, min(int(limit or 80), 500))
        for tid in sorted(tids):
            allowed, _adj = self._allowed_target_nodes(snap, tid)
            for v in self._target_views(snap, tid, allowed):
                out.append({"targetId": tid, **{k: v.get(k) for k in
                            ("key", "title", "name", "description", "service", "nodeCount", "edgeCount",
                             "byKind", "updatedAt")}})
                if len(out) >= cap:
                    return out
        return out

    def service_directory(self, limit: int = 80) -> list[dict[str, Any]]:
        """Compact list of every per-service graph (used in agent context briefs and tools)."""
        snap = self.snapshot_all()
        nodes = snap["nodes"]
        tids: set[str] = set()
        for n in nodes.values():
            if n.get("kind") == "target":
                tids.add(str(n.get("key")))
            nt = n.get("target_id")
            if nt:
                tids.add(str(nt))
        out: list[dict[str, Any]] = []
        cap = max(1, min(int(limit or 80), 500))
        for tid in sorted(tids):
            allowed, adjacency = self._allowed_target_nodes(snap, tid)
            for s in self._target_services(snap, tid, allowed, adjacency):
                out.append({"targetId": tid, **{k: s[k] for k in ("key", "name", "nodeCount", "edgeCount", "analyzed", "source")},
                            "byKind": s.get("byKind")})
                if len(out) >= cap:
                    return out
        return out

    @staticmethod
    def _target_info_from_node(n: dict[str, Any] | None, target_id: str) -> dict[str, Any]:
        props = (n or {}).get("properties") if isinstance((n or {}).get("properties"), dict) else {}
        tprops = props.get("target") if isinstance(props.get("target"), dict) else {}
        return {"id": target_id, "label": target_id, "kind": props.get("kind") or tprops.get("kind") or (n or {}).get("kind") or "target",
                "host": props.get("host") or tprops.get("host"), "description": props.get("description") or "",
                "configured": False}

    def targets_overview(self, configured: list[dict[str, Any]] | None = None, max_nodes: int = 2500) -> list[dict[str, Any]]:
        snap = self.snapshot_all()
        nodes: dict[str, dict[str, Any]] = snap["nodes"]
        configured = configured or []
        entries: dict[str, dict[str, Any]] = {}
        for c in configured:
            tid = str(c.get("id"))
            entries[tid] = {"id": tid, "label": c.get("description") or tid, "kind": c.get("kind") or "target",
                            "host": c.get("host"), "description": c.get("description") or "", "configured": True}
        by_key: dict[str, dict[str, Any]] = {}
        for n in nodes.values():
            if n.get("kind") in {"target", "repository"}:
                k = str(n.get("key"))
                by_key[k] = n
                by_key.setdefault(str(n.get("name") or k), n)
                if k not in entries:
                    entries[k] = self._target_info_from_node(n, k)
        for n in nodes.values():
            nt = n.get("target_id")
            if nt and str(nt) not in entries:
                info = self._target_info_from_node(by_key.get(str(nt)), str(nt))
                info["label"] = str(nt)
                entries[str(nt)] = info
        out = []
        for tid, info in entries.items():
            allowed, adjacency = self._allowed_target_nodes(snap, tid)
            sub = self._format_subgraph(snap, allowed, max_nodes)
            findings = sum(1 for n in sub["nodes"] if n.get("kind") == "finding")
            views = self._target_views(snap, tid, allowed)
            out.append({**info, "nodeCount": sub["nodeCount"], "edgeCount": sub["edgeCount"],
                        "totalNodeCount": sub["totalNodeCount"], "truncated": sub["truncated"], "findings": findings,
                        "byKind": sub["byKind"], "views": views, "viewCount": len(views)})
        out.sort(key=lambda x: (-x["nodeCount"], not x["configured"], x["id"].lower()))
        return out

    def target_graph(self, target_id: str, max_nodes: int = 2500, *, service: str | None = None,
                     allow_service_fallback: bool = False) -> dict[str, Any] | None:
        """Whole target graph, or an agent-defined knowledge board (``service``/``view`` selector matches a view
        key/title/name/viewId). The derived per-service graph is only returned for agent tools when
        ``allow_service_fallback`` is True; the canvas only shows agent-defined boards."""
        snap = self.snapshot_all()
        nodes: dict[str, dict[str, Any]] = snap["nodes"]
        tid = str(target_id)
        allowed, adjacency = self._allowed_target_nodes(snap, tid)
        if not allowed:
            return None
        node_hit = next((n for n in nodes.values() if n.get("kind") in {"target", "repository"} and str(n.get("key")) == tid), None)
        info = self._target_info_from_node(node_hit, tid)
        info["label"] = info["label"] if info["label"] != tid else (node_hit or {}).get("name") or tid
        views = self._target_views(snap, tid, allowed)
        if service:
            view_node = self._find_view(snap, tid, service)
            if view_node is not None:
                vprops = view_node.get("properties") if isinstance(view_node.get("properties"), dict) else {}
                members = {m for m in self._view_members_map(snap).get(view_node["id"], set())
                           if m in allowed and m in nodes}
                fmt = self._format_subgraph(snap, members, max_nodes)
                title = vprops.get("title") or vprops.get("name") or view_node.get("name") or view_node.get("key")
                return {"target": info, "graphType": "view", "views": views,
                        "view": {"key": view_node.get("key"), "title": title,
                                 "name": vprops.get("name") or view_node.get("name") or title,
                                 "viewId": vprops.get("viewId"), "description": vprops.get("description") or "",
                                 "service": vprops.get("service"), "agentDefined": True, "properties": vprops},
                        **fmt}
            if not allow_service_fallback:
                return None
            root = self._service_root(snap, tid, service, allowed)
            if root is None:
                return None
            vis = self._service_visited(snap, root, allowed, adjacency, max_depth=4)
            fmt = self._format_subgraph(snap, vis, max_nodes)
            sn = nodes[root]
            sprops = sn.get("properties") if isinstance(sn.get("properties"), dict) else {}
            return {"target": info, "graphType": "service",
                    "service": {"key": sn.get("key"), "name": sn.get("name") or sn.get("key"),
                                "description": sprops.get("description") or "", "properties": sprops},
                    "views": views, **fmt}
        fmt = self._format_subgraph(snap, allowed, max_nodes)
        return {"target": info, "graphType": "target", "views": views, **fmt}

    def llm_summary(self, limit: int = 80) -> dict[str, Any]:
        return {"stats": self.stats(), "targets": [
            {"key": n["key"], "name": n["name"], "kind": n["kind"], "properties": n.get("properties")}
            for n in self.query_nodes(kind="target", limit=limit)
        ], "recentFindings": [
            {"id": n["key"], "name": n["name"], "severity": (n.get("properties") or {}).get("severity"),
             "cveIds": (n.get("properties") or {}).get("cveIds")}
            for n in self.query_nodes(kind="finding", limit=limit)
        ]}
