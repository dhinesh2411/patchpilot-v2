from __future__ import annotations

import io
import json
import tarfile
from urllib.parse import parse_qs, unquote, urlsplit

import httpx
import pytest

from app.config import CIProviderConfig, CIRepoConfig
from app.tools.base import ToolFailure
from app.tools.ci import GitHubClient, GitLabClient


def _router(routes):
    """routes: list of (method, path_substring, callable(request|None, query)->httpx.Response)"""
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        parsed = urlsplit(str(request.url))
        path = unquote(parsed.path)
        query = parse_qs(parsed.query)
        calls.append((request.method, path, query, request))
        for method, frag, fn in routes:
            if request.method == method and frag in path:
                return fn(request, query)
        return httpx.Response(404, json={"message": f"no route for {request.method} {path}"})

    return httpx.MockTransport(handler), calls


GH = "https://api.github.com"
repo = CIRepoConfig(id="gh", owner="acme", name="juice-shop", defaultBranch="main")
prov = CIProviderConfig(enabled=True, apiUrl=GH, token="t")


def _gh_routes():
    blob_counter = {"n": 0}

    def raw_text(req, q):
        return httpx.Response(200, text='{"name":"juice-shop","version":"1.0.0"}')

    def create_blob(req, q):
        blob_counter["n"] += 1
        return httpx.Response(201, json={"sha": f"blob{blob_counter['n']}"})

    return [
        ("GET", "/repos/acme/juice-shop/git/trees/main",
         lambda r, q: httpx.Response(200, json={"tree": [
             {"path": "package.json", "type": "blob", "sha": "a"}, {"path": "Dockerfile", "type": "blob", "sha": "b"},
             {"path": ".github/workflows/ci.yml", "type": "blob", "sha": "c"}], "truncated": False})),
        ("GET", "/repos/acme/juice-shop/contents/package.json", raw_text),
        ("GET", "/repos/acme/juice-shop/git/ref/heads/main", lambda r, q: httpx.Response(200, json={"object": {"sha": "basesha"}})),
        ("GET", "/repos/acme/juice-shop/git/ref/heads/fix/x", lambda r, q: httpx.Response(200, json={"object": {"sha": "basesha"}})),
        ("POST", "/repos/acme/juice-shop/git/refs", lambda r, q: httpx.Response(201, json={"ref": "refs/heads/fix/x"})),
        ("GET", "/repos/acme/juice-shop/git/commits/basesha", lambda r, q: httpx.Response(200, json={"sha": "basesha", "tree": {"sha": "basetree"}})),
        ("POST", "/repos/acme/juice-shop/git/blobs", create_blob),
        ("POST", "/repos/acme/juice-shop/git/trees", lambda r, q: httpx.Response(201, json={"sha": "newtree"})),
        ("POST", "/repos/acme/juice-shop/git/commits", lambda r, q: httpx.Response(201, json={"sha": "newcommit", "html_url": "https://gh/commit/newcommit"})),
        ("PATCH", "/repos/acme/juice-shop/git/refs/heads/fix/x", lambda r, q: httpx.Response(200, json={})),
        ("GET", "/repos/acme/juice-shop/pulls/7", lambda r, q: httpx.Response(200, json={
            "number": 7, "state": "open", "merged": False, "mergeable": True, "title": "Fix dep",
            "html_url": "https://gh/pr/7", "head": {"sha": "newcommit", "ref": "fix/x"}, "base": {"ref": "main"}})),
        ("GET", "/repos/acme/juice-shop/pulls", lambda r, q: httpx.Response(200, json=[])),
        ("POST", "/repos/acme/juice-shop/pulls", lambda r, q: httpx.Response(201, json={"number": 7, "html_url": "https://gh/pr/7", "state": "open", "title": "Fix dep"})),
        ("GET", "/repos/acme/juice-shop/commits/newcommit/check-runs", lambda r, q: httpx.Response(200, json={"check_runs": [
            {"name": "test", "status": "completed", "conclusion": "success", "html_url": "https://gh/check/1"}]})),
        ("GET", "/repos/acme/juice-shop/commits/newcommit/status", lambda r, q: httpx.Response(200, json={"state": "success", "statuses": []})),
        ("GET", "/repos/acme/juice-shop/actions/runs", lambda r, q: httpx.Response(200, json={"workflow_runs": [
            {"id": 99, "name": "CI", "status": "completed", "conclusion": "success", "html_url": "https://gh/run/99", "head_branch": "fix/x", "head_sha": "newcommit", "event": "pull_request"}]})),
        ("PUT", "/repos/acme/juice-shop/pulls/7/merge", lambda r, q: httpx.Response(200, json={"merged": True, "message": "merged", "sha": "mergesha"})),
        ("GET", "/repos/acme/juice-shop/actions/workflows", lambda r, q: httpx.Response(200, json={"workflows": [
            {"id": 1, "name": "CI", "path": ".github/workflows/ci.yml", "state": "active"}]})),
        ("POST", "/repos/acme/juice-shop/actions/workflows/1/dispatches", lambda r, q: httpx.Response(204)),
    ]


def test_github_client_full_flow():
    transport, calls = _router(_gh_routes())
    c = GitHubClient(repo, prov, "tok", GH, transport=transport)
    tree = c.list_tree("main")
    assert [t["path"] for t in tree] == ["package.json", "Dockerfile", ".github/workflows/ci.yml"]
    assert c.get_file("package.json") .startswith('{"name"')
    br = c.create_branch("fix/x", "main")
    assert br["branch"] == "fix/x" and br["sha"] == "basesha"
    cm = c.commit_files("fix/x", {"package.json": '{"version":"2"}', "new.txt": "hi"}, "bump dependency", delete_paths=["old.txt"])
    assert cm["commit"] == "newcommit" and cm["files"] == ["new.txt", "package.json"] and cm["deleted"] == ["old.txt"]
    tree_req = next(r for m, p, q, r in calls if m == "POST" and p.endswith("/git/trees"))
    tree_body = json.loads(tree_req.content)
    assert tree_body["base_tree"] == "basetree"
    assert any(e["path"] == "old.txt" and e["sha"] is None for e in tree_body["tree"])
    pr = c.open_change_request("fix/x", "main", "Fix dep", "body")
    assert pr["number"] == 7 and pr["existing"] is False
    st = c.change_request_status(7)
    assert st["merged"] is False and st["checks"]["total"] == 1 and st["checks"]["byConclusion"] == {"success": 1}
    assert st["workflowRuns"][0]["conclusion"] == "success"
    merged = c.merge_change_request(7, method="squash")
    assert merged["merged"] is True and merged["sha"] == "mergesha"
    wf = c.list_workflows()
    assert wf[0]["id"] == 1 and wf[0]["path"].endswith("ci.yml")
    trig = c.trigger_pipeline("fix/x")
    assert trig["triggered"] is True and trig["workflow"]["id"] == 1
    pls = c.list_pipelines("fix/x", limit=5)
    assert pls[0]["id"] == 99 and pls[0]["conclusion"] == "success"


def test_github_auth_header_and_error():
    def handler(request):
        assert request.headers["Authorization"] == "Bearer tok"
        return httpx.Response(500, json={"message": "boom"})

    transport = httpx.MockTransport(handler)
    c = GitHubClient(repo, prov, "tok", GH, transport=transport)
    with pytest.raises(ToolFailure) as ei:
        c.list_tree("main")
    assert "HTTP 500" in str(ei.value)


GL = "https://gitlab.com/api/v4"
gl_repo = CIRepoConfig(id="gl", projectPath="acme/juice-shop", defaultBranch="main")
gl_prov = CIProviderConfig(enabled=True, apiUrl=GL, token="t")


def _gl_routes():
    pid = "/projects/acme/juice-shop"

    def tree(req, q):
        page = int((q.get("page") or ["1"])[0])
        if page == 1:
            return httpx.Response(200, headers={"x-next-page": ""}, json=[
                {"path": "package.json", "type": "blob", "id": "1"}, {"path": ".gitlab-ci.yml", "type": "blob", "id": "2"}])
        return httpx.Response(200, headers={"x-next-page": ""}, json=[])

    def head_file(req, q):
        return httpx.Response(200 if "package.json" in req.url.path else 404)

    return [
        ("GET", f"{pid}/repository/tree", tree),
        ("GET", f"{pid}/repository/files/package.json/raw", lambda r, q: httpx.Response(200, text='{"version":"1.0.0"}')),
        ("HEAD", f"{pid}/repository/files/package.json", head_file),
        ("HEAD", f"{pid}/repository/files/new.txt", head_file),
        ("GET", f"{pid}/repository/branches/main", lambda r, q: httpx.Response(200, json={"name": "main", "commit": {"id": "basesha"}})),
        ("POST", f"{pid}/repository/branches", lambda r, q: httpx.Response(201, json={"name": "fix/x", "commit": {"id": "basesha"}})),
        ("POST", f"{pid}/repository/commits", lambda r, q: httpx.Response(201, json={"id": "newcommit", "web_url": "https://gl/commit/newcommit"})),
        ("GET", f"{pid}/merge_requests/3", lambda r, q: httpx.Response(200, json={
            "iid": 3, "state": "opened", "title": "Fix dep", "web_url": "https://gl/mr/3", "source_branch": "fix/x",
            "target_branch": "main", "sha": "newcommit", "detailed_merge_status": "mergeable",
            "head_pipeline": {"id": 55, "status": "success", "web_url": "https://gl/pipeline/55", "sha": "newcommit"}})),
        ("GET", f"{pid}/merge_requests", lambda r, q: httpx.Response(200, json=[])),
        ("POST", f"{pid}/merge_requests", lambda r, q: httpx.Response(201, json={"iid": 3, "web_url": "https://gl/mr/3", "state": "opened", "title": "Fix dep"})),
        ("GET", f"{pid}/pipelines/55/jobs", lambda r, q: httpx.Response(200, json=[
            {"id": 1, "name": "test", "stage": "test", "status": "success", "web_url": "https://gl/job/1"}])),
        ("PUT", f"{pid}/merge_requests/3/merge", lambda r, q: httpx.Response(200, json={
            "iid": 3, "state": "merged", "merged_at": "2026-01-01T00:00:00Z", "web_url": "https://gl/mr/3", "merge_commit_sha": "mcommitsha"})),
        ("POST", f"{pid}/pipeline", lambda r, q: httpx.Response(201, json={"id": 56, "status": "created", "web_url": "https://gl/pipeline/56", "sha": "newcommit"})),
        ("GET", f"{pid}/pipelines", lambda r, q: httpx.Response(200, json=[
            {"id": 55, "status": "success", "ref": "main", "sha": "newcommit", "web_url": "https://gl/pipeline/55"}])),
    ]


def test_gitlab_client_full_flow():
    transport, calls = _router(_gl_routes())
    c = GitLabClient(gl_repo, gl_prov, "gltok", GL, transport=transport)
    tree = c.list_tree("main")
    assert [t["path"] for t in tree] == ["package.json", ".gitlab-ci.yml"]
    assert c.get_file("package.json") == '{"version":"1.0.0"}'
    assert c.get_branch_sha("main") == "basesha"
    br = c.create_branch("fix/x", "main")
    assert br["branch"] == "fix/x" and br["sha"] == "basesha"
    cm = c.commit_files("fix/x", {"package.json": '{"version":"2"}', "new.txt": "hi"}, "bump dep", delete_paths=["old.txt"])
    assert cm["commit"] == "newcommit" and cm["files"] == ["new.txt", "package.json"]
    commit_req = next(r for m, p, q, r in calls if m == "POST" and p.endswith("/repository/commits"))
    actions = json.loads(commit_req.content)["actions"]
    assert {"action": "update", "file_path": "package.json", "content": '{"version":"2"}'} in actions
    assert {"action": "create", "file_path": "new.txt", "content": "hi"} in actions
    assert {"action": "delete", "file_path": "old.txt"} in actions
    mr = c.open_change_request("fix/x", "main", "Fix dep", "body")
    assert mr["number"] == 3 and mr["iid"] == 3
    st = c.change_request_status(3)
    assert st["merged"] is False and st["pipeline"]["status"] == "success" and st["jobs"][0]["status"] == "success"
    merged = c.merge_change_request(3, sha="newcommit")
    assert merged["merged"] is True and merged["mergeCommitSha"] == "mcommitsha"
    trig = c.trigger_pipeline("fix/x", inputs={"ENV": "lab"})
    assert trig["triggered"] is True and trig["pipelineId"] == 56
    pls = c.list_pipelines("main")
    assert pls[0]["id"] == 55
    # header check
    req = next(r for m, p, q, r in calls if m == "GET")
    assert req.headers["PRIVATE-TOKEN"] == "gltok"


class _SandboxCI(GitHubClient):
    def __init__(self, archive_bytes: bytes):
        self._archive_bytes = archive_bytes
        super().__init__(repo, prov, "tok", GH, transport=httpx.MockTransport(lambda r: httpx.Response(500)))

    def _archive(self, ref: str) -> bytes:
        return self._archive_bytes


def _tar_with_file(name: str, content: str) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        data = content.encode()
        info = tarfile.TarInfo(f"repo-{name}/{name}")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
        info2 = tarfile.TarInfo(f"repo-{name}/keep.txt")
        info2.size = 5
        tf.addfile(info2, io.BytesIO(b"hello"))
    return buf.getvalue()


def test_ci_sandbox_run_changes_and_failure():
    c = _SandboxCI(_tar_with_file("package.json", '{"version":"1.0.0"}'))
    res = c.sandbox_run("main", ["echo fixed> package.json"])
    assert res["stoppedOnFailure"] is False
    changed = {f["path"]: f for f in res["changedFiles"]}
    assert "package.json" in changed and changed["package.json"]["status"] == "modified"
    assert "fixed" in changed["package.json"]["content"]
    # failing command stops sequence and surfaces exit code
    c2 = _SandboxCI(_tar_with_file("package.json", "x"))
    res2 = c2.sandbox_run("main", ["exit 3", "echo never> never.txt"])
    assert res2["stoppedOnFailure"] is True and res2["commands"][0]["exitCode"] == 3
    assert len(res2["commands"]) == 1 and res2["changedFiles"] == []
    # disabled sandbox
    prov_off = CIProviderConfig(enabled=True, apiUrl=GH, token="t", sandboxEnabled=False)
    c3 = GitHubClient(repo, prov_off, "tok", GH, transport=httpx.MockTransport(lambda r: httpx.Response(500)))
    with pytest.raises(ToolFailure) as ei:
        c3.sandbox_run("main", ["echo hi"])
    assert "disabled" in str(ei.value)
