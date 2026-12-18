"""Knowledge-graph tools: agents read/write shared facts, build per-service graphs and record any vulnerability type."""
from __future__ import annotations

import json
import re
from typing import Any

from ..config import AppConfig
from ..models import Component, FindingTarget, NormalizedFinding, ToolResult, now_iso, stable_id
from ..normalize import normalize_severity
from .base import ToolContext, ToolFailure, ToolSpec

_CVE_PAT = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
_HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")


def _items(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, str):
        s = value.strip()
        if s[:1] in ("[", "{"):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, list):
                    return list(parsed)
                if isinstance(parsed, dict):
                    return [parsed]
            except Exception:
                pass
        return [value]
    if isinstance(value, dict):
        return [value]
    if isinstance(value, (list, tuple)):
        return list(value)
    return []


def _clean_props(d: dict[str, Any], skip: set[str]) -> dict[str, Any]:
    return {k: v for k, v in d.items() if k not in skip and v not in (None, "", [], {})}


_REF_KIND_PREFERENCE = ["service", "target", "host", "k8s_workload", "container", "image", "technology",
                        "endpoint", "code_file", "config_file", "component", "cve", "finding", "package",
                        "repository", "manifest", "ci_workflow", "dockerfile", "ci_file", "remediation",
                        "residual_risk", "note", "rebaseline", "graph_view"]
_KNOWN_KINDS = set(_REF_KIND_PREFERENCE) | {"repo", "workload", "file"}


def _resolve_node_ref(ctx: ToolContext, ref: Any) -> tuple[dict[str, Any] | None, str | None]:
    """Resolve one edge endpoint reference to an existing node (or a to-be-created {kind,key} stub).

    Accepts node ids, natural keys, ``kind:key`` strings, or dicts ({id}, {kind,key}, {node_id}).
    """
    kg = ctx.kg
    if ref is None:
        return None, "missing node reference"
    if isinstance(ref, str):
        s = ref.strip()
        if not s:
            return None, "empty node reference"
        n = kg.get_node_by_id(s)
        if n:
            return n, None
        if ":" in s:
            kind, key = s.split(":", 1)
            k = kind.strip().lower()
            n = kg.get_node(k, key.strip())
            if n:
                return n, None
        matches = kg.find_nodes_by_key(s)
        if matches:
            matches.sort(key=lambda m: _REF_KIND_PREFERENCE.index(m["kind"])
                         if m.get("kind") in _REF_KIND_PREFERENCE else 99)
            return matches[0], None
        if ":" in s:
            kind, key = s.split(":", 1)
            k = kind.strip().lower()
            if k in _KNOWN_KINDS and key.strip():
                return {"id": None, "kind": k, "key": key.strip()}, None
        return None, f"node reference not found: '{s[:90]}'"
    if isinstance(ref, dict):
        if ref.get("node_id"):
            return _resolve_node_ref(ctx, ref.get("node_id"))
        if ref.get("id"):
            idv = str(ref.get("id")).strip()
            n = kg.get_node_by_id(idv)
            if n:
                return n, None
            if ref.get("kind"):
                kind = str(ref["kind"]).strip().lower()
                n = kg.get_node(kind, idv)  # e.g. {"kind": "finding", "id": "<finding key>"}
                if n:
                    return n, None
                if kind in _KNOWN_KINDS:
                    return {"id": None, "kind": kind, "key": idv}, None
                return None, f"node not found: {kind}:{idv[:60]}"
            return _resolve_node_ref(ctx, idv)  # id may actually be a natural key
        if ref.get("kind") and ref.get("key"):
            kind = str(ref["kind"]).strip().lower()
            key = str(ref["key"]).strip()
            n = kg.get_node(kind, key)
            return (n if n else {"id": None, "kind": kind, "key": key}), None
        if ref.get("key"):
            return _resolve_node_ref(ctx, str(ref.get("key")))
        return None, "unrecognized node reference object"
    return None, "unsupported node reference"


def _view_selector_nodes(kg: Any, selector: Any, allowed: set[str]) -> list[dict[str, Any]]:
    """Resolve one agent-chosen member selector for a graph view, restricted to nodes allowed for the target.

    Accepted selectors:
      - node id string, or {"id": "<node id>"} / {"ids": ["<id>", ...]}
      - {"kind": "...", "key": "..."}           exact node
      - {"kind": "...", "target_id": "...", "search": "...", "key_prefix": "...", "name": "..."}
        query selector (all matching nodes; the agent chooses the criteria)
    """
    found: dict[str, dict[str, Any]] = {}

    def add(n: Any) -> None:
        if isinstance(n, dict) and n.get("id") in allowed:
            found[n["id"]] = n

    if isinstance(selector, str):
        s = selector.strip()
        if s[:1] == "{":
            try:
                parsed = json.loads(s)
                if isinstance(parsed, dict):
                    selector = parsed
                else:
                    return []
            except Exception:
                return []
        else:
            add(kg.get_node_by_id(s))
            return list(found.values())
    if not isinstance(selector, dict):
        return []
    if selector.get("id"):
        add(kg.get_node_by_id(str(selector["id"]).strip()))
    if isinstance(selector.get("ids"), list):
        for i in selector["ids"]:
            add(kg.get_node_by_id(str(i).strip()))
    kind = str(selector.get("kind") or "").strip().lower() or None
    key = selector.get("key")
    has_exact = bool(kind and key is not None)
    if has_exact:
        add(kg.get_node(kind or "", str(key)))
    has_query = any(k in selector for k in ("kind", "target_id", "search", "key_prefix", "name"))
    if has_query and not has_exact:
        cand = kg.query_nodes(
            kind=kind,
            target_id=str(selector["target_id"]) if selector.get("target_id") else None,
            search=str(selector["search"]) if selector.get("search") else None,
            limit=2000,
        )
        prefix = selector.get("key_prefix")
        name_like = selector.get("name")
        for n in cand:
            if prefix is not None and not str(n.get("key") or "").startswith(str(prefix)):
                continue
            if name_like is not None and str(name_like).lower() not in str(n.get("name") or "").lower():
                continue
            add(n)
    return list(found.values())


def build_graph_tools(config: AppConfig) -> list[ToolSpec]:
    def kg_record(ctx: ToolContext, kind: str = "", key: str = "", name: str | None = None,
                  target_id: str | None = None, properties: dict[str, Any] | None = None,
                  edges: Any = None, **extra: Any) -> ToolResult:
        if not kind or not key:
            raise ToolFailure("kind and key are required")
        node_id = ctx.kg.upsert_node(str(kind), str(key), name=name, target_id=target_id,
                                     properties=properties if isinstance(properties, dict) else {})
        if isinstance(edges, str):
            try:
                edges = json.loads(edges)
            except Exception:
                edges = []
        edge_items = list(edges) if isinstance(edges, (list, tuple)) else []
        added_edges: list[dict[str, Any]] = []
        skipped_edges: list[dict[str, Any]] = []
        for i, raw in enumerate(edge_items):
            e = raw
            if isinstance(e, str):
                try:
                    e = json.loads(e)
                except Exception:
                    e = None
            if not isinstance(e, dict):
                skipped_edges.append({"index": i, "reason": "edge must be an object"})
                continue
            rel = str(e.get("relation") or e.get("rel") or e.get("type") or e.get("label") or "related_to").strip()[:80]
            eprops = e.get("properties") if isinstance(e.get("properties"), dict) else {}
            dst_ref: Any = None
            dk = e.get("dst_kind") or e.get("kind")
            dkey = e.get("dst_key") or e.get("key")
            did = e.get("dst_id") or e.get("dst_node") or e.get("id")
            if dk and dkey:
                dst_ref = {"kind": dk, "key": dkey}
            if dst_ref is None:
                for fld in ("to", "dst", "target", "dst_node", "dst_id"):
                    if e.get(fld) not in (None, ""):
                        dst_ref = e.get(fld)
                        break
            if dst_ref is None and did not in (None, ""):
                dst_ref = {"id": did}
            if dst_ref is None:
                skipped_edges.append({"index": i, "reason": "missing destination (use to / dst / dst_kind+dst_key / kind+key / id)"})
                continue
            dst_node, dst_err = _resolve_node_ref(ctx, dst_ref)
            if dst_node is None:
                skipped_edges.append({"index": i, "reason": "destination: " + (dst_err or "not resolved"),
                                      "reference": str(dst_ref)[:160]})
                continue
            src_ref: Any = None
            for fld in ("from", "src", "source", "src_node", "src_id"):
                if e.get(fld) not in (None, ""):
                    src_ref = e.get(fld)
                    break
            if src_ref is None:
                src_node: dict[str, Any] | None = {"id": node_id, "kind": kind, "key": key}
            else:
                src_node, src_err = _resolve_node_ref(ctx, src_ref)
                if src_node is None:
                    skipped_edges.append({"index": i, "reason": "source: " + (src_err or "not resolved"),
                                          "reference": str(src_ref)[:160]})
                    continue
            for nd in (src_node, dst_node):
                if not nd.get("id"):
                    nd["id"] = ctx.kg.upsert_node(str(nd["kind"]), str(nd["key"]))
            try:
                ctx.kg.add_edge_ids(str(src_node["id"]), str(dst_node["id"]), rel, eprops)
            except Exception as exc:
                skipped_edges.append({"index": i, "reason": f"write failed: {type(exc).__name__}: {exc}"})
                continue
            added_edges.append({"src_kind": src_node.get("kind"), "src_key": src_node.get("key"),
                                "src_id": src_node.get("id"), "dst_kind": dst_node.get("kind"),
                                "dst_key": dst_node.get("key"), "dst_id": dst_node.get("id"), "relation": rel})
        data: dict[str, Any] = {"nodeId": node_id, "kind": kind, "key": key, "edgesAdded": added_edges}
        if skipped_edges:
            data["edgesSkipped"] = skipped_edges[:20]
        if edge_items and not added_edges:
            reasons = "; ".join(s.get("reason", "") for s in skipped_edges[:3])
            return ToolResult(ok=False, data=data,
                              error=("no edges were added — check edge references (to/from node id, kind+key or natural key): "
                                     + reasons)[:500])
        return ToolResult(ok=True, data=data)

    def kg_query(ctx: ToolContext, kind: str | None = None, target_id: str | None = None,
                 search: str | None = None, limit: int = 100) -> ToolResult:
        nodes = ctx.kg.query_nodes(kind=kind, target_id=target_id, search=search, limit=int(limit or 100))
        return ToolResult(ok=True, data={"count": len(nodes), "nodes": [
            {"id": n["id"], "kind": n["kind"], "key": n["key"], "name": n["name"], "targetId": n.get("target_id"),
             "properties": n.get("properties")} for n in nodes]})

    def kg_neighbors(ctx: ToolContext, node_id: str | None = None, kind: str | None = None, key: str | None = None,
                     depth: int = 1, relation: str | None = None, limit: int = 200) -> ToolResult:
        res = ctx.kg.neighbors(node_id=node_id, kind=kind, key=key, depth=int(depth or 1), relation=relation,
                               limit=int(limit or 200))
        if res.get("error"):
            return ToolResult(ok=False, error=res["error"])
        return ToolResult(ok=True, data=res)

    def kg_blast_radius(ctx: ToolContext, component_key: str = "") -> ToolResult:
        if not component_key:
            raise ToolFailure("component_key is required (e.g. 'npm:lodash@4.17.15' or 'apt:openssl@3.0.2-0ubuntu1')")
        return ToolResult(ok=True, data=ctx.kg.blast_radius(component_key))

    def kg_stats(ctx: ToolContext) -> ToolResult:
        return ToolResult(ok=True, data=ctx.kg.stats())

    # ------------------------------------------------------------------ per-service graphs
    def record_service_analysis(ctx: ToolContext, target_id: str = "", service_name: str = "",
                                port: int | None = None, protocol: str | None = None, url: str | None = None,
                                state: str | None = None, image: str | None = None, container: str | None = None,
                                runtime: str | None = None, language: str | None = None,
                                description: str | None = None, notes: str | None = None,
                                technologies: Any = None, endpoints: Any = None, code_files: Any = None,
                                config_files: Any = None, dependencies: Any = None,
                                properties: dict[str, Any] | None = None, **extra: Any) -> ToolResult:
        """Build/enrich the knowledge graph of one service: technologies, endpoints, code, configs, dependencies."""
        t = ctx.target(str(target_id or ""))
        name = str(service_name or "").strip()[:120]
        if not name:
            raise ToolFailure("service_name is required (e.g. 'juice-shop', 'nginx', 'sshd')")
        kg = ctx.kg
        svc_key = f"{t.id}:{name}"
        props: dict[str, Any] = {}
        for k, v in (("port", port), ("protocol", protocol), ("url", url), ("state", state), ("image", image),
                     ("container", container), ("runtime", runtime), ("language", language),
                     ("description", description), ("notes", notes)):
            if v not in (None, ""):
                props[k] = v
        if isinstance(properties, dict):
            props.update(properties)
        props["serviceName"] = name
        props["analyzedAt"] = now_iso()
        props["analyzedByAgent"] = ctx.agent_id
        if not props.get("source") and container:
            props["source"] = "docker-container"
        svc_id = kg.upsert_node("service", svc_key, name=name, target_id=t.id, properties=props)
        tid_node = kg.upsert_node("target", t.id, name=t.host, target_id=t.id,
                                  properties={"kind": t.kind, "host": t.host, "description": t.description, "tags": t.tags})
        kg.add_edges_from_node(tid_node, "service", svc_key, "runs_service",
                               {"name": name, **({"port": port} if port not in (None, "") else {})})
        img_refs = kg.image_aliases(image)
        if container:
            cname = str(container).strip()[:120]
            ckey = f"{t.id}:{cname}"
            cid = kg.upsert_node("container", ckey, name=cname, target_id=t.id,
                                 properties={"container": cname, "image": image})
            kg.add_edges_from_node(tid_node, "container", ckey, "runs_container")
            kg.add_edges_from_node(svc_id, "container", ckey, "runs_in")
            kg.add_edges_from_node(cid, "service", svc_key, "provides_service")
            for img_ref in img_refs:
                kg.add_edges_from_node(cid, "image", img_ref, "uses_image")
        for img_ref in img_refs:
            kg.add_edges_from_node(svc_id, "image", img_ref, "uses_image",
                                   {"container": container} if container else {})
        counts = {"technologies": 0, "endpoints": 0, "codeFiles": 0, "configFiles": 0, "dependencies": 0}
        for tech in _items(technologies):
            if isinstance(tech, str):
                tname, tprops = tech.strip(), {}
            elif isinstance(tech, dict):
                tname = str(tech.get("name") or tech.get("technology") or tech.get("value") or "").strip()
                tprops = _clean_props(tech, {"name", "technology", "value"})
            else:
                continue
            if not tname:
                continue
            tkey = f"{t.id}:{name}:tech:{tname}"[:500]
            kg.upsert_node("technology", tkey, name=tname, target_id=t.id, properties=tprops)
            kg.add_edges_from_node(svc_id, "technology", tkey, "uses_technology", tprops)
            counts["technologies"] += 1
        for cf in _items(code_files):
            if isinstance(cf, str):
                cpath, cprops = cf.strip(), {}
            elif isinstance(cf, dict):
                cpath = str(cf.get("path") or cf.get("file") or cf.get("name") or "").strip()
                cprops = _clean_props(cf, {"path", "file", "name"})
            else:
                continue
            if not cpath:
                continue
            ckey = f"{t.id}:{name}:code:{cpath}"[:500]
            kg.upsert_node("code_file", ckey, name=cpath, target_id=t.id, properties={"path": cpath, **cprops})
            kg.add_edges_from_node(svc_id, "code_file", ckey, "has_code", {"path": cpath})
            counts["codeFiles"] += 1
        for cfg in _items(config_files):
            if isinstance(cfg, str):
                gpath, gprops = cfg.strip(), {}
            elif isinstance(cfg, dict):
                gpath = str(cfg.get("path") or cfg.get("file") or cfg.get("name") or "").strip()
                gprops = _clean_props(cfg, {"path", "file", "name"})
            else:
                continue
            if not gpath:
                continue
            gkey = f"{t.id}:{name}:config:{gpath}"[:500]
            kg.upsert_node("config_file", gkey, name=gpath, target_id=t.id, properties={"path": gpath, **gprops})
            kg.add_edges_from_node(svc_id, "config_file", gkey, "has_config", {"path": gpath})
            counts["configFiles"] += 1
        for ep in _items(endpoints):
            if isinstance(ep, str):
                raw = ep.strip()
                method, path = "GET", raw
                m = re.match(r"^(" + "|".join(_HTTP_METHODS) + r")\s+(.+)$", raw, re.I)
                if m:
                    method, path = m.group(1).upper(), m.group(2).strip()
                eprops: dict[str, Any] = {}
            elif isinstance(ep, dict):
                method = str(ep.get("method") or "GET").upper()[:10]
                path = str(ep.get("path") or ep.get("endpoint") or ep.get("url") or ep.get("name") or "").strip()
                eprops = _clean_props(ep, {"method", "path", "endpoint", "url", "name"})
            else:
                continue
            if not path:
                continue
            ekey = f"{t.id}:{name}:endpoint:{method} {path}"[:500]
            ep_id = kg.upsert_node("endpoint", ekey, name=f"{method} {path}", target_id=t.id,
                                   properties={"method": method, "path": path, **eprops})
            kg.add_edges_from_node(svc_id, "endpoint", ekey, "exposes_endpoint", {"method": method, "path": path})
            handler = eprops.get("code_file") or eprops.get("codeFile") or eprops.get("handler")
            if handler:
                hpath = str(handler).strip()
                hkey = f"{t.id}:{name}:code:{hpath}"[:500]
                kg.upsert_node("code_file", hkey, name=hpath, target_id=t.id, properties={"path": hpath})
                kg.add_edges_from_node(ep_id, "code_file", hkey, "handled_by")
                kg.add_edges_from_node(svc_id, "code_file", hkey, "has_code")
            counts["endpoints"] += 1
        for dep in _items(dependencies):
            version: str | None = None
            eco = "unknown"
            if isinstance(dep, str):
                dname = dep.strip()
                if "@" in dname and not dname.startswith("@"):
                    dname, version = dname.rsplit("@", 1)
            elif isinstance(dep, dict):
                dname = str(dep.get("name") or dep.get("package") or "").strip()
                version = str(dep.get("version") or dep.get("installedVersion") or "").strip() or None
                eco = str(dep.get("ecosystem") or dep.get("package_manager") or "unknown").strip().lower()
            else:
                continue
            if not dname:
                continue
            dkey = f"{eco}:{dname}@{version or '?'}"
            kg.upsert_node("component", dkey, name=dname, target_id=t.id,
                           properties={"ecosystem": eco, "packageManager": eco, "name": dname, "installedVersion": version})
            kg.add_edges_from_node(svc_id, "component", dkey, "uses_dependency", {"ecosystem": eco, "version": version})
            counts["dependencies"] += 1
        try:
            ctx.db.add_event(ctx.run_id, ctx.agent_id, "service.analyzed", {"targetId": t.id, "service": name, **counts})
        except Exception:
            pass
        return ToolResult(ok=True, data={"targetId": t.id, "service": {"key": svc_key, "nodeId": svc_id, "name": name},
                                         "recorded": counts,
                                         "hint": ("service facts recorded. Now use your own judgment to define the service's split graph "
                                                  "for the canvas with define_graph_view(target_id, name, include=[...]) — e.g. select the "
                                                  "service node, its technologies/endpoints/code/config via {'key_prefix': '<target>:<service>:'} "
                                                  "and the findings/dependencies you judge relevant, then exclude anything that does not belong. "
                                                  "Attach weaknesses via record_vulnerability(...).")})

    def list_service_graphs(ctx: ToolContext, target_id: str | None = None) -> ToolResult:
        rows = ctx.kg.service_directory(limit=200)
        if target_id:
            rows = [r for r in rows if r.get("targetId") == str(target_id)]
        return ToolResult(ok=True, data={"count": len(rows), "services": rows})

    def get_service_graph(ctx: ToolContext, target_id: str = "", service: str = "", max_nodes: int = 300) -> ToolResult:
        if not target_id or not service:
            raise ToolFailure("target_id and service are required")
        g = ctx.kg.target_graph(str(target_id), max_nodes=max(50, min(int(max_nodes or 300), 2000)),
                                service=str(service), allow_service_fallback=True)
        if g is None:
            return ToolResult(ok=False, error=f"no graph found for target '{target_id}' service '{service}'")
        return ToolResult(ok=True, data=g)

    # ------------------------------------------------------------------ agent-defined canvas splits (graph views)
    def define_graph_view(ctx: ToolContext, target_id: str = "", name: str = "", title: str = "",
                          description: str = "", include: Any = None, exclude: Any = None, mode: str = "replace",
                          service: str = "", view_id: str = "", properties: dict[str, Any] | None = None,
                          **extra: Any) -> ToolResult:
        """Create/update an agent-defined knowledge board for the canvas (max 4 per target). Agent decides membership."""
        t = ctx.target(str(target_id or ""))
        mode_l = str(mode or "replace").strip().lower()
        if mode_l not in ("replace", "add", "remove"):
            raise ToolFailure("mode must be one of: replace, add, remove")
        nm = str(name or title or view_id or "").strip()[:160]
        if not nm:
            raise ToolFailure("name is required (what knowledge board is this?)")
        ttl = str(title or nm).strip()[:64]
        slug = re.sub(r"[^a-z0-9._-]+", "-", str(view_id or ttl or nm).strip().lower()).strip("-")[:80] or "view"
        kg = ctx.kg
        vkey = f"{t.id}:{slug}"
        snap = kg.snapshot_all()
        allowed, _adj = kg._allowed_target_nodes(snap, t.id)
        existing = kg.get_node("graph_view", vkey)
        if existing is None:
            existing_views = kg._target_views(snap, t.id, allowed)
            if len(existing_views) >= 4:
                names = "; ".join(f"'{v.get('title') or v.get('name')}' ({v.get('key')})" for v in existing_views)
                raise ToolFailure(
                    "this target already has the maximum of 4 agent knowledge boards on the canvas: " + names +
                    ". Update/consolidate an existing board with mode='replace' instead of adding another one "
                    "(pass name/title of the existing board or view_id to select it).")
        include_ids: dict[str, dict[str, Any]] = {}
        unresolved: list[Any] = []
        for sel in _items(include):
            got = _view_selector_nodes(kg, sel, allowed)
            if not got:
                unresolved.append(sel)
            for n in got:
                include_ids[n["id"]] = n
        exclude_ids: set[str] = set()
        for sel in _items(exclude):
            for n in _view_selector_nodes(kg, sel, allowed):
                exclude_ids.add(n["id"])
        member_ids = set(include_ids) - exclude_ids
        svc_name = str(service or "").strip()[:120] or None
        props: dict[str, Any] = {"viewId": slug, "name": nm, "title": ttl,
                                 "description": str(description or "")[:1000],
                                 "service": svc_name, "updatedByAgent": ctx.agent_id, "updatedAt": now_iso()}
        if existing is None:
            props["createdByAgent"] = ctx.agent_id
            props["createdAt"] = now_iso()
        if isinstance(properties, dict):
            props.update(properties)
        props = {k: v for k, v in props.items() if v is not None}
        vnode = kg.upsert_node("graph_view", vkey, name=ttl, target_id=t.id, properties=props)
        if mode_l == "replace":
            kg.clear_view_members(vnode)
            kg.add_view_members(vnode, member_ids)
        elif mode_l == "add":
            kg.add_view_members(vnode, member_ids)
        elif mode_l == "remove":
            kg.remove_view_members(vnode, set(include_ids) | exclude_ids)
        view = kg.target_graph(t.id, service=vkey)
        if view is None or view.get("graphType") != "view":
            return ToolResult(ok=False, error="graph view could not be resolved after writing")
        by_kind = view.get("byKind") or {}
        try:
            ctx.db.add_event(ctx.run_id, ctx.agent_id, "graph.view.defined", {
                "targetId": t.id, "viewKey": vkey, "title": ttl, "name": nm, "service": svc_name,
                "mode": mode_l, "created": existing is None, "nodeCount": view.get("nodeCount"),
                "edgeCount": view.get("edgeCount"), "byKind": by_kind})
        except Exception:
            pass
        return ToolResult(ok=True, data={
            "view": {"key": vkey, "viewId": slug, "title": ttl, "name": nm,
                     "description": props.get("description") or "", "service": svc_name},
            "mode": mode_l, "nodeCount": view.get("nodeCount"), "edgeCount": view.get("edgeCount"),
            "byKind": by_kind, "unresolved": unresolved[:20],
            "hint": ("knowledge board saved (max 4 boards per target). Call define_graph_view again with "
                     "mode='replace' to change membership, or mode='add'/'remove' to adjust it.")})

    def list_graph_views(ctx: ToolContext, target_id: str | None = None) -> ToolResult:
        rows = ctx.kg.views_directory(limit=200)
        if target_id:
            rows = [r for r in rows if r.get("targetId") == str(target_id)]
        return ToolResult(ok=True, data={"count": len(rows), "views": rows})

    def get_graph_view(ctx: ToolContext, target_id: str = "", view: str = "", max_nodes: int = 300) -> ToolResult:
        if not target_id or not view:
            raise ToolFailure("target_id and view are required")
        g = ctx.kg.target_graph(str(target_id), max_nodes=max(50, min(int(max_nodes or 300), 2000)), service=str(view))
        if g is None or g.get("graphType") != "view":
            return ToolResult(ok=False, error=f"no agent-defined graph view '{view}' for target '{target_id}'; use list_graph_views")
        return ToolResult(ok=True, data=g)

    # ------------------------------------------------------------------ any-class vulnerability recording
    def record_vulnerability(ctx: ToolContext, target_id: str = "", title: str = "", severity: str = "medium",
                             description: str = "", category: str = "misconfiguration", service_name: str = "",
                             endpoint: str = "", method: str = "", code_file: str = "", config_file: str = "",
                             location: str = "", evidence: str = "", component: str = "",
                             installed_version: str = "", cve: str = "", cvss: float | None = None,
                             remediation: str = "", references: list[str] | None = None, **extra: Any) -> ToolResult:
        """Record any confirmed vulnerability/weakness (CVE or not) as a real finding linked into the service graph."""
        t = ctx.target(str(target_id or ""))
        title_s = str(title or "").strip()
        if not title_s:
            raise ToolFailure("title is required")
        score = float(cvss) if isinstance(cvss, (int, float)) else None
        sev = normalize_severity(severity, score)
        cat = (str(category or "misconfiguration").strip().lower().replace(" ", "_") or "misconfiguration")[:60]
        svc = str(service_name or "").strip()[:120]
        cves: list[str] = []
        for raw in (cve, title_s):
            for m in _CVE_PAT.findall(str(raw or "")):
                c = m.upper()
                if c not in cves:
                    cves.append(c)
        ep_raw = str(endpoint or "").strip()
        m = re.match(r"^(" + "|".join(_HTTP_METHODS) + r")\s+(.+)$", ep_raw, re.I)
        ep_method = str(method or (m.group(1) if m else "GET" if ep_raw else "")).upper()[:10]
        ep_path = (m.group(2).strip() if m else ep_raw)[:300]
        comp_name = (str(component or "").strip() or svc or ep_path or str(location or "").strip() or "service")[:200]
        refs = [str(r) for r in (references or []) if isinstance(r, str) and r.strip()][:15]
        loc = str(location or ep_path or code_file or config_file or "")[:300] or None
        fid = stable_id(t.id, "agent-analysis", cat, title_s.lower()[:140], svc,
                        str(ep_path or location or code_file or config_file or "").lower()[:160])
        f = NormalizedFinding(
            id=fid, source="agent-analysis", sourceId=None, cveIds=cves,
            title=title_s[:400], description=str(description or evidence or "")[:6000],
            severity=sev, cvssScore=score,
            component=Component(ecosystem="analysis", packageManager=cat, name=comp_name,
                                installedVersion=str(installed_version or "")[:120] or None),
            target=FindingTarget(targetId=t.id, host=t.host, container=svc or None, location=loc),
            location=loc, references=refs,
            metadata={"category": cat, "evidence": str(evidence or "")[:4000], "service": svc, "endpoint": ep_path,
                      "method": ep_method, "codeFile": str(code_file or ""), "configFile": str(config_file or ""),
                      "remediationHint": str(remediation or "")[:2000], "reportedBy": ctx.agent_id,
                      "reportedAt": now_iso(), "agentNotes": extra or {}},
        )
        ctx.db.upsert_findings(ctx.run_id, [f])
        kg = ctx.kg
        kg.record_findings([f])
        kg.upsert_node("finding", fid, name=title_s[:200], target_id=t.id, properties={
            "status": "open", "severity": sev, "category": cat, "cveIds": cves, "source": "agent-analysis", "title": title_s[:400],
            "service": svc or None, "endpoint": ep_path or None, "method": ep_method or None,
            "codeFile": str(code_file or "") or None, "configFile": str(config_file or "") or None,
            "evidence": str(evidence or "")[:2000], "remediationHint": str(remediation or "")[:1000],
            "component": f"analysis:{comp_name}"})
        if svc:
            svc_key = f"{t.id}:{svc}"
            if kg.get_node("service", svc_key) is None:
                kg.upsert_node("service", svc_key, name=svc, target_id=t.id, properties={"serviceName": svc})
            tid_node = kg.upsert_node("target", t.id, name=t.host, target_id=t.id,
                                      properties={"kind": t.kind, "host": t.host, "description": t.description, "tags": t.tags})
            kg.add_edges_from_node(tid_node, "service", svc_key, "runs_service")
            kg.add_edge("finding", fid, "service", svc_key, "found_in_service")
            kg.add_edge("service", svc_key, "finding", fid, "has_finding")
            if ep_path:
                ekey = f"{t.id}:{svc}:endpoint:{ep_method or 'GET'} {ep_path}"[:500]
                if kg.get_node("endpoint", ekey) is None:
                    kg.upsert_node("endpoint", ekey, name=f"{ep_method or 'GET'} {ep_path}", target_id=t.id,
                                   properties={"method": ep_method or "GET", "path": ep_path})
                    kg.add_edge("service", svc_key, "endpoint", ekey, "exposes_endpoint")
                kg.add_edge("finding", fid, "endpoint", ekey, "affects_endpoint")
            if code_file:
                cpath = str(code_file).strip()
                ckey = f"{t.id}:{svc}:code:{cpath}"[:500]
                if kg.get_node("code_file", ckey) is None:
                    kg.upsert_node("code_file", ckey, name=cpath, target_id=t.id, properties={"path": cpath})
                    kg.add_edge("service", svc_key, "code_file", ckey, "has_code")
                kg.add_edge("finding", fid, "code_file", ckey, "in_code")
            if config_file:
                gpath = str(config_file).strip()
                gkey = f"{t.id}:{svc}:config:{gpath}"[:500]
                if kg.get_node("config_file", gkey) is None:
                    kg.upsert_node("config_file", gkey, name=gpath, target_id=t.id, properties={"path": gpath})
                    kg.add_edge("service", svc_key, "config_file", gkey, "has_config")
                kg.add_edge("finding", fid, "config_file", gkey, "in_config")
        try:
            ctx.db.add_event(ctx.run_id, ctx.agent_id, "vulnerability.recorded", {
                "findingId": fid, "title": title_s[:200], "severity": sev, "category": cat,
                "targetId": t.id, "service": svc or None})
        except Exception:
            pass
        return ToolResult(ok=True, data={"findingId": fid, "title": title_s[:200], "severity": sev, "category": cat,
                                         "targetId": t.id, "service": svc or None, "cveIds": cves, "status": "open",
                                         "type": "cve" if cves else "non-cve"})

    return [
        ToolSpec(name="kg_record",
                 description=("Write a fact/node into the shared knowledge graph (with optional edges) for other agents and later evidence. "
                              "Any node kind is allowed (e.g. technology, endpoint, code_file, config_file, service, component, remediation, ...). "
                              "Each edge may use {relation, to} / {rel, from, to} where 'from'/'to' are node ids, natural keys or {kind,key}, "
                              "or {relation, dst_kind, dst_key}; defaults to an outgoing edge from this node when 'from' is omitted."),
                 parameters={"type": "object", "properties": {
                     "kind": {"type": "string"}, "key": {"type": "string"}, "name": {"type": "string"},
                     "target_id": {"type": "string"}, "properties": {"type": "object"},
                     "edges": {"type": "array", "items": {"type": "object",
                                 "description": "{relation|rel, to|dst|dst_kind+dst_key, from?} — endpoints may be node ids, keys or {kind,key}"}}},
                     "required": ["kind", "key"]},
                 fn=kg_record, mutating=False, tags=["graph"]),
        ToolSpec(name="kg_query",
                 description="Query knowledge-graph nodes by kind (target/service/technology/endpoint/code_file/config_file/host/package/component/finding/cve/container/k8s_workload/repository/...), target_id or text search.",
                 parameters={"type": "object", "properties": {
                     "kind": {"type": "string"}, "target_id": {"type": "string"}, "search": {"type": "string"},
                     "limit": {"type": "integer"}}},
                 fn=kg_query, mutating=False, tags=["graph"]),
        ToolSpec(name="kg_neighbors",
                 description="Traverse the knowledge graph from a node (by node_id or kind+key) up to depth 4, optionally filtering by edge relation.",
                 parameters={"type": "object", "properties": {
                     "node_id": {"type": "string"}, "kind": {"type": "string"}, "key": {"type": "string"},
                     "depth": {"type": "integer"}, "relation": {"type": "string"}, "limit": {"type": "integer"}}},
                 fn=kg_neighbors, mutating=False, tags=["graph"]),
        ToolSpec(name="kg_blast_radius",
                 description="Given a component artifact key (ecosystem:name@installedVersion), return all findings and targets affected by it (same-fix-elsewhere intelligence).",
                 parameters={"type": "object", "properties": {"component_key": {"type": "string"}}, "required": ["component_key"]},
                 fn=kg_blast_radius, mutating=False, tags=["graph"]),
        ToolSpec(name="kg_stats",
                 description="Return knowledge graph statistics (node counts by kind, edges).",
                 parameters={"type": "object", "properties": {}}, fn=kg_stats, mutating=False, tags=["graph"]),
        ToolSpec(name="record_service_analysis",
                 description=("Build/enrich the per-service knowledge graph for a running service on a target: technologies/runtime, "
                              "HTTP endpoints, source code files, config files and dependencies. Call this after inspecting the live "
                              "service (ssh_exec, http_probe, read_inventory, docker/k8s tools). Creates service -> technology / endpoint / "
                              "code_file / config_file / component nodes and edges, and links the service's container + image. "
                              "Use it to understand tech/code/config so remediation agents can fix vulnerabilities precisely."),
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "service_name": {"type": "string"},
                     "port": {"type": "integer"}, "protocol": {"type": "string"}, "url": {"type": "string"},
                     "state": {"type": "string"}, "image": {"type": "string"}, "container": {"type": "string"},
                     "runtime": {"type": "string"}, "language": {"type": "string"},
                     "description": {"type": "string"}, "notes": {"type": "string"},
                     "technologies": {"type": "array", "items": {}}, "endpoints": {"type": "array", "items": {}},
                     "code_files": {"type": "array", "items": {}}, "config_files": {"type": "array", "items": {}},
                     "dependencies": {"type": "array", "items": {}}, "properties": {"type": "object"}},
                     "required": ["target_id", "service_name"]},
                 fn=record_service_analysis, mutating=False, tags=["graph", "analysis"]),
        ToolSpec(name="record_vulnerability",
                 description=("Record ANY confirmed vulnerability/weakness as a real finding and link it into the service graph — not only "
                              "CVEs/outdated packages. Use for misconfigurations, missing security headers/TLS, weak auth, exposed endpoints, "
                              "secrets, injection/XSS/SQLi/XXE, insecure app behavior, config or code weaknesses found by your own analysis "
                              "or imported DAST results. Provide concrete evidence; remediation agents will fix or verify it."),
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "title": {"type": "string"},
                     "severity": {"type": "string"}, "description": {"type": "string"},
                     "category": {"type": "string", "description": "e.g. misconfiguration, security_headers, weak_tls, injection, xss, auth, secret, exposure, code, config, cve, other"},
                     "service_name": {"type": "string"}, "endpoint": {"type": "string"}, "method": {"type": "string"},
                     "code_file": {"type": "string"}, "config_file": {"type": "string"}, "location": {"type": "string"},
                     "evidence": {"type": "string"}, "component": {"type": "string"},
                     "installed_version": {"type": "string"}, "cve": {"type": "string"}, "cvss": {"type": "number"},
                     "remediation": {"type": "string"}, "references": {"type": "array", "items": {"type": "string"}}},
                     "required": ["target_id", "title"]},
                 fn=record_vulnerability, mutating=False, tags=["graph", "findings"]),
        ToolSpec(name="define_graph_view",
                 description=("Create or update an AGENT-DEFINED knowledge board (graph view) on the canvas. Each target can have at "
                              "most 4 boards total — consolidate/update an existing board instead of adding a 5th. You decide membership "
                              "with your own judgment; there is no fixed rule. The canvas shows ONLY these real agent-curated boards "
                              "(no synthetic/derived nodes, no per-service cards). Use short human-readable 'title' (<=64 chars) and a "
                              "clear 'description' (what this board represents). Members are the exact real nodes you include (target-"
                              "scoped). 'include'/'exclude' accept selectors: a node id string, {'id': ...}, {'ids': [...]}, "
                              "{'kind': ..., 'key': ...} (exact node), or a query selector {'kind': ..., 'target_id': ..., 'search': ..., "
                              "'key_prefix': ..., 'name': ...} matching all matching nodes. mode='replace' (default) sets the exact "
                              "membership, 'add' adds, 'remove' removes. Edges are the real KG edges between members. Re-call any time "
                              "to refine the board."),
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "name": {"type": "string"},
                     "title": {"type": "string", "description": "Short display title for the board chip/header (<=64 chars, e.g. 'Application & attack surface')."},
                     "description": {"type": "string", "description": "Concise human summary (1-3 sentences, <=400 chars) of what this board represents and why it is grouped this way."},
                     "include": {"type": "array", "items": {}, "description": "Selectors choosing the member nodes of the view."},
                     "exclude": {"type": "array", "items": {}, "description": "Optional selectors for nodes to leave out of the view."},
                     "mode": {"type": "string", "enum": ["replace", "add", "remove"], "description": "replace (default) = exact membership; add/remove = incremental edit."},
                     "service": {"type": "string", "description": "Optional service name this split represents (pairs the view with that service on the canvas)."},
                     "view_id": {"type": "string", "description": "Optional explicit view id/slug; defaults to a slug of name."},
                     "properties": {"type": "object"}},
                     "required": ["target_id", "name"]},
                 fn=define_graph_view, mutating=False, tags=["graph", "analysis"]),
        ToolSpec(name="list_graph_views",
                 description="List every agent-defined knowledge board built so far (max 4 per target): targetId, key/title/name, description, node/edge counts, kinds.",
                 parameters={"type": "object", "properties": {"target_id": {"type": "string"}}},
                 fn=list_graph_views, mutating=False, tags=["graph"]),
        ToolSpec(name="get_graph_view",
                 description="Return one agent-defined knowledge board: exactly the real member nodes the agent chose plus the real edges between them.",
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "view": {"type": "string", "description": "View key, viewId, title or name."},
                     "max_nodes": {"type": "integer"}},
                     "required": ["target_id", "view"]},
                 fn=get_graph_view, mutating=False, tags=["graph"]),
        ToolSpec(name="list_service_graphs",
                 description="List the per-service knowledge graphs (derived service roots + recorded facts). Agent-defined split graphs are listed by list_graph_views.",
                 parameters={"type": "object", "properties": {"target_id": {"type": "string"}}},
                 fn=list_service_graphs, mutating=False, tags=["graph"]),
        ToolSpec(name="get_service_graph",
                 description="Return one service's knowledge graph (or its agent-defined view when one exists): service + technologies + endpoints + code/config files + components + findings + CVEs.",
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "service": {"type": "string"}, "max_nodes": {"type": "integer"}},
                     "required": ["target_id", "service"]},
                 fn=get_service_graph, mutating=False, tags=["graph"]),
    ]
