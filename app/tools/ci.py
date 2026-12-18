"""GitHub + GitLab CI/CD client tools: discover repos, read files, branch, commit, PR/MR, checks, merge, pipelines, sandbox."""
from __future__ import annotations

import base64
import hashlib
import io
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

from ..config import AppConfig, CIRepoConfig, CIProviderConfig
from ..models import ToolResult
from .base import ToolContext, ToolFailure, ToolSpec

_BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,200}$")
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache", "dist", "build", ".next", ".cache", ".tox", "target", ".mypy_cache"}


def _check_branch(name: str) -> str:
    s = str(name or "").strip()
    if not _BRANCH_RE.match(s) or ".." in s or s.endswith("/"):
        raise ToolFailure(f"invalid branch name: {name!r}")
    return s


def _check_path(path: str) -> str:
    p = str(path or "").strip().lstrip("/")
    if not p or ".." in p.split("/") or "\x00" in p or len(p) > 600:
        raise ToolFailure(f"invalid repository path: {path!r}")
    return p


class _BaseCI:
    provider = "base"

    def __init__(self, repo: CIRepoConfig, provider_cfg: CIProviderConfig, token: str, api_url: str,
                 http: httpx.Client | None = None, transport: httpx.BaseTransport | None = None):
        self.repo = repo
        self.provider_cfg = provider_cfg
        self.token = token
        self.api_url = (api_url or "").rstrip("/")
        self.http = http or httpx.Client(base_url=self.api_url, timeout=60.0, follow_redirects=True, transport=transport)
        self.http.headers.update(self._default_headers())

    def _default_headers(self) -> dict[str, str]:
        return {}

    def _request(self, method: str, path: str, *, params: dict[str, Any] | None = None,
                 json_body: Any = None, headers: dict[str, str] | None = None, timeout: float | None = None,
                 retries: int = 2) -> httpx.Response:
        h = dict(headers or {})
        last: Exception | None = None
        for attempt in range(retries + 1):
            try:
                resp = self.http.request(method, path, params=params, json=json_body, headers=h,
                                         timeout=float(timeout or 60.0))
            except Exception as exc:
                last = exc
                if attempt < retries:
                    time.sleep(0.5 * (attempt + 1))
                    continue
                raise ToolFailure(f"{self.provider} {method} {path} failed: {type(exc).__name__}: {str(exc)[:300]}") from None
            if resp.status_code in {429, 500, 502, 503, 504} and attempt < retries:
                time.sleep(0.5 * (attempt + 1))
                continue
            return resp
        raise ToolFailure(f"{self.provider} request failed: {last}")

    def _json(self, resp: httpx.Response, label: str) -> Any:
        if resp.status_code >= 400:
            raise ToolFailure(f"{self.provider} {label} HTTP {resp.status_code}: {resp.text[:500]}")
        if resp.status_code == 204 or not resp.content:
            return {}
        try:
            return resp.json()
        except Exception:
            raise ToolFailure(f"{self.provider} {label} returned non-JSON: {resp.text[:300]}") from None

    # abstract interface
    def list_tree(self, ref: str | None = None) -> list[dict[str, Any]]:
        raise NotImplementedError

    def get_file(self, path: str, ref: str | None = None) -> str:
        raise NotImplementedError

    def get_branch_sha(self, branch: str) -> str:
        raise NotImplementedError

    def create_branch(self, branch: str, from_ref: str | None = None) -> dict[str, Any]:
        raise NotImplementedError

    def commit_files(self, branch: str, files: dict[str, str], message: str, delete_paths: list[str] | None = None) -> dict[str, Any]:
        raise NotImplementedError

    def open_change_request(self, head: str, base: str, title: str, body: str = "") -> dict[str, Any]:
        raise NotImplementedError

    def change_request_status(self, number: int | str) -> dict[str, Any]:
        raise NotImplementedError

    def merge_change_request(self, number: int | str, *, method: str = "merge", sha: str | None = None) -> dict[str, Any]:
        raise NotImplementedError

    def list_workflows(self) -> list[dict[str, Any]]:
        raise NotImplementedError

    def trigger_pipeline(self, ref: str, workflow_id: str | int | None = None,
                         inputs: dict[str, Any] | None = None) -> dict[str, Any]:
        raise NotImplementedError

    def list_pipelines(self, ref: str | None = None, limit: int = 10) -> list[dict[str, Any]]:
        raise NotImplementedError

    def sandbox_run(self, ref: str | None, commands: list[str]) -> dict[str, Any]:
        raise NotImplementedError

    def _archive(self, ref: str) -> bytes:
        raise NotImplementedError


class GitHubClient(_BaseCI):
    provider = "github"

    def __init__(self, repo: CIRepoConfig, provider_cfg: CIProviderConfig, token: str, api_url: str,
                 http: httpx.Client | None = None, transport: httpx.BaseTransport | None = None):
        if not (repo.owner and repo.name):
            raise ToolFailure(f"github repo '{repo.id}' needs owner and name")
        super().__init__(repo, provider_cfg, token, api_url or "https://api.github.com", http, transport)

    def _default_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}", "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "PatchPilot-v2/2.0"}

    @property
    def _slug(self) -> str:
        return f"/repos/{self.repo.owner}/{self.repo.name}"

    def list_tree(self, ref: str | None = None) -> list[dict[str, Any]]:
        ref = ref or self.repo.defaultBranch
        resp = self._request("GET", f"{self._slug}/git/trees/{quote(ref, safe='/')}", params={"recursive": "1"})
        data = self._json(resp, "list tree")
        return [{"path": t.get("path"), "type": t.get("type"), "sha": t.get("sha"), "size": t.get("size")}
                for t in (data.get("tree") or []) if isinstance(t, dict)]

    def get_file(self, path: str, ref: str | None = None) -> str:
        p = _check_path(path)
        resp = self._request("GET", f"{self._slug}/contents/{quote(p, safe='/')}",
                             params={"ref": ref or self.repo.defaultBranch},
                             headers={"Accept": "application/vnd.github.v3.raw"})
        if resp.status_code >= 400:
            raise ToolFailure(f"github get_file '{p}' HTTP {resp.status_code}: {resp.text[:300]}")
        return resp.text

    def get_branch_sha(self, branch: str) -> str:
        b = _check_branch(branch)
        resp = self._request("GET", f"{self._slug}/git/ref/heads/{quote(b, safe='/')}")
        data = self._json(resp, f"get branch {b}")
        sha = (data.get("object") or {}).get("sha")
        if not sha:
            raise ToolFailure(f"github branch '{b}' not found")
        return str(sha)

    def create_branch(self, branch: str, from_ref: str | None = None) -> dict[str, Any]:
        b = _check_branch(branch)
        base = from_ref or self.repo.defaultBranch
        sha = self.get_branch_sha(base)
        resp = self._request("POST", f"{self._slug}/git/refs", json_body={"ref": f"refs/heads/{b}", "sha": sha})
        data = self._json(resp, f"create branch {b}")
        return {"provider": "github", "branch": b, "from": base, "sha": sha, "ref": data.get("ref") or f"refs/heads/{b}"}

    def commit_files(self, branch: str, files: dict[str, str], message: str, delete_paths: list[str] | None = None) -> dict[str, Any]:
        b = _check_branch(branch)
        if not files and not delete_paths:
            raise ToolFailure("commit_files requires at least one file or delete path")
        if not str(message or "").strip():
            raise ToolFailure("commit message is required")
        head_sha = self.get_branch_sha(b)
        commit = self._json(self._request("GET", f"{self._slug}/git/commits/{head_sha}"), "get commit")
        base_tree = ((commit.get("tree") or {}).get("sha"))
        entries: list[dict[str, Any]] = []
        for path, content in (files or {}).items():
            p = _check_path(path)
            blob = self._json(self._request("POST", f"{self._slug}/git/blobs",
                                            json_body={"content": str(content), "encoding": "utf-8"}), f"create blob {p}")
            entries.append({"path": p, "mode": "100644", "type": "blob", "sha": blob.get("sha")})
        for path in (delete_paths or []):
            entries.append({"path": _check_path(path), "mode": "100644", "type": "blob", "sha": None})
        tree = self._json(self._request("POST", f"{self._slug}/git/trees",
                                        json_body={"base_tree": base_tree, "tree": entries}), "create tree")
        new_commit = self._json(self._request("POST", f"{self._slug}/git/commits",
                                              json_body={"message": str(message), "tree": tree.get("sha"),
                                                         "parents": [head_sha]}), "create commit")
        sha = new_commit.get("sha")
        self._json(self._request("PATCH", f"{self._slug}/git/refs/heads/{quote(b, safe='/')}",
                                 json_body={"sha": sha, "force": False}), f"update branch {b}")
        return {"provider": "github", "branch": b, "commit": sha, "files": sorted(_check_path(p) for p in (files or {})),
                "deleted": sorted(_check_path(p) for p in (delete_paths or [])), "url": new_commit.get("html_url")}

    def open_change_request(self, head: str, base: str, title: str, body: str = "") -> dict[str, Any]:
        h = _check_branch(head)
        b = _check_branch(base)
        if not str(title or "").strip():
            raise ToolFailure("title is required")
        existing = self._json(self._request("GET", f"{self._slug}/pulls",
                                            params={"state": "open", "head": f"{self.repo.owner}:{h}", "base": b}),
                              "list pull requests")
        if isinstance(existing, list) and existing:
            pr = existing[0]
            return {"provider": "github", "number": pr.get("number"), "url": pr.get("html_url"),
                    "state": pr.get("state"), "title": pr.get("title"), "existing": True}
        resp = self._request("POST", f"{self._slug}/pulls",
                             json_body={"title": str(title), "body": str(body or ""), "head": h, "base": b})
        pr = self._json(resp, "create pull request")
        return {"provider": "github", "number": pr.get("number"), "url": pr.get("html_url"), "state": pr.get("state"),
                "title": pr.get("title"), "existing": False}

    def change_request_status(self, number: int | str) -> dict[str, Any]:
        pr = self._json(self._request("GET", f"{self._slug}/pulls/{number}"), f"get pull #{number}")
        head_sha = ((pr.get("head") or {}).get("sha"))
        checks: dict[str, Any] = {"total": 0, "runs": [], "byConclusion": {}}
        if head_sha:
            cr = self._json(self._request("GET", f"{self._slug}/commits/{head_sha}/check-runs"), "check runs")
            runs = cr.get("check_runs") or []
            checks["total"] = len(runs)
            by: dict[str, int] = {}
            for r in runs:
                if not isinstance(r, dict):
                    continue
                concl = str(r.get("conclusion") or r.get("status") or "unknown")
                by[concl] = by.get(concl, 0) + 1
                checks["runs"].append({"name": r.get("name"), "status": r.get("status"), "conclusion": r.get("conclusion"),
                                       "url": r.get("html_url")})
            checks["byConclusion"] = by
            sr = self._json(self._request("GET", f"{self._slug}/commits/{head_sha}/status"), "commit status")
            checks["combinedStatus"] = sr.get("state")
            checks["statuses"] = [{"context": s.get("context"), "state": s.get("state"), "description": s.get("description")}
                                  for s in (sr.get("statuses") or []) if isinstance(s, dict)]
            runs_resp = self._json(self._request("GET", f"{self._slug}/actions/runs", params={"head_sha": head_sha, "per_page": 10}), "workflow runs")
            workflow_runs = [{"id": w.get("id"), "name": w.get("name"), "status": w.get("status"), "conclusion": w.get("conclusion"),
                              "url": w.get("html_url"), "event": w.get("event")}
                             for w in ((runs_resp or {}).get("workflow_runs") or []) if isinstance(w, dict)]
        else:
            workflow_runs = []
        return {"provider": "github", "number": int(number) if str(number).isdigit() else number, "state": pr.get("state"),
                "draft": pr.get("draft"), "merged": bool(pr.get("merged")), "mergeable": pr.get("mergeable"),
                "mergeableState": pr.get("mergeable_state"), "title": pr.get("title"), "url": pr.get("html_url"),
                "headSha": head_sha, "headBranch": (pr.get("head") or {}).get("ref"),
                "baseBranch": (pr.get("base") or {}).get("ref"), "checks": checks, "workflowRuns": workflow_runs}

    def merge_change_request(self, number: int | str, *, method: str = "merge", sha: str | None = None) -> dict[str, Any]:
        m = str(method or "merge").lower()
        if m not in {"merge", "squash", "rebase"}:
            raise ToolFailure("method must be merge|squash|rebase")
        body: dict[str, Any] = {"merge_method": m}
        if sha:
            body["sha"] = sha
        data = self._json(self._request("PUT", f"{self._slug}/pulls/{number}/merge", json_body=body), f"merge pull #{number}")
        return {"provider": "github", "number": number, "merged": bool(data.get("merged")),
                "message": data.get("message"), "sha": data.get("sha")}

    def list_workflows(self) -> list[dict[str, Any]]:
        data = self._json(self._request("GET", f"{self._slug}/actions/workflows"), "list workflows")
        return [{"id": w.get("id"), "name": w.get("name"), "path": w.get("path"), "state": w.get("state")}
                for w in (data.get("workflows") or []) if isinstance(w, dict)]

    def trigger_pipeline(self, ref: str, workflow_id: str | int | None = None,
                         inputs: dict[str, Any] | None = None) -> dict[str, Any]:
        r = _check_branch(ref)
        workflows = self.list_workflows()
        chosen = None
        if workflow_id is not None:
            chosen = next((w for w in workflows if str(w.get("id")) == str(workflow_id) or w.get("path", "").endswith(str(workflow_id))), None)
            if chosen is None:
                raise ToolFailure(f"github workflow '{workflow_id}' not found. Available: {[w.get('id') for w in workflows]}")
        elif len(workflows) == 1:
            chosen = workflows[0]
        else:
            return {"provider": "github", "triggered": False, "workflows": workflows,
                    "message": "multiple or zero workflows; pass workflow_id"}
        resp = self._request("POST", f"{self._slug}/actions/workflows/{chosen['id']}/dispatches",
                             json_body={"ref": r, "inputs": {str(k): str(v) for k, v in (inputs or {}).items()}})
        if resp.status_code >= 400:
            raise ToolFailure(f"github workflow dispatch HTTP {resp.status_code}: {resp.text[:400]}")
        return {"provider": "github", "triggered": True, "workflow": chosen, "ref": r}

    def list_pipelines(self, ref: str | None = None, limit: int = 10) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"per_page": max(1, min(int(limit or 10), 50))}
        if ref:
            params["branch"] = ref
        data = self._json(self._request("GET", f"{self._slug}/actions/runs", params=params), "list workflow runs")
        return [{"id": w.get("id"), "name": w.get("name"), "status": w.get("status"), "conclusion": w.get("conclusion"),
                 "url": w.get("html_url"), "branch": w.get("head_branch"), "sha": w.get("head_sha"),
                 "createdAt": w.get("created_at")} for w in (data.get("workflow_runs") or []) if isinstance(w, dict)]

    def _archive(self, ref: str) -> bytes:
        resp = self._request("GET", f"{self._slug}/tarball/{quote(ref, safe='/')}", timeout=180.0)
        if resp.status_code >= 400:
            raise ToolFailure(f"github archive download HTTP {resp.status_code}: {resp.text[:300]}")
        return resp.content

    def sandbox_run(self, ref: str | None, commands: list[str]) -> dict[str, Any]:
        return _run_sandbox(self, ref or self.repo.defaultBranch, commands, self.provider_cfg)


class GitLabClient(_BaseCI):
    provider = "gitlab"

    def __init__(self, repo: CIRepoConfig, provider_cfg: CIProviderConfig, token: str, api_url: str,
                 http: httpx.Client | None = None, transport: httpx.BaseTransport | None = None):
        super().__init__(repo, provider_cfg, token, api_url or "https://gitlab.com/api/v4", http, transport)

    def _default_headers(self) -> dict[str, str]:
        return {"PRIVATE-TOKEN": self.token, "User-Agent": "PatchPilot-v2/2.0"}

    @property
    def _pid(self) -> str:
        if self.repo.projectId is not None:
            return str(self.repo.projectId)
        if self.repo.projectPath:
            return quote(self.repo.projectPath, safe="")
        raise ToolFailure(f"gitlab repo '{self.repo.id}' has no projectPath/projectId")

    def list_tree(self, ref: str | None = None) -> list[dict[str, Any]]:
        r = ref or self.repo.defaultBranch
        out: list[dict[str, Any]] = []
        page = 1
        while page <= 100:
            resp = self._request("GET", f"/projects/{self._pid}/repository/tree",
                                 params={"ref": r, "recursive": "true", "per_page": 100, "page": page})
            data = self._json(resp, "list tree")
            if not isinstance(data, list):
                raise ToolFailure("gitlab tree response was not a list")
            out.extend({"path": t.get("path"), "type": t.get("type"), "id": t.get("id")} for t in data if isinstance(t, dict))
            next_page = resp.headers.get("x-next-page")
            if not next_page or len(data) < 100:
                break
            page = int(next_page)
        return out

    def get_file(self, path: str, ref: str | None = None) -> str:
        p = _check_path(path)
        resp = self._request("GET", f"/projects/{self._pid}/repository/files/{quote(p, safe='')}/raw",
                             params={"ref": ref or self.repo.defaultBranch})
        if resp.status_code >= 400:
            raise ToolFailure(f"gitlab get_file '{p}' HTTP {resp.status_code}: {resp.text[:300]}")
        return resp.text

    def _file_exists(self, path: str, ref: str) -> bool:
        resp = self._request("GET", f"/projects/{self._pid}/repository/files/{quote(_check_path(path), safe='')}/raw",
                             params={"ref": ref})
        return resp.status_code == 200

    def get_branch_sha(self, branch: str) -> str:
        b = _check_branch(branch)
        data = self._json(self._request("GET", f"/projects/{self._pid}/repository/branches/{quote(b, safe='/')}"),
                          f"get branch {b}")
        sha = (data.get("commit") or {}).get("id")
        if not sha:
            raise ToolFailure(f"gitlab branch '{b}' not found")
        return str(sha)

    def create_branch(self, branch: str, from_ref: str | None = None) -> dict[str, Any]:
        b = _check_branch(branch)
        base = from_ref or self.repo.defaultBranch
        data = self._json(self._request("POST", f"/projects/{self._pid}/repository/branches",
                                        params={"branch": b, "ref": base}), f"create branch {b}")
        return {"provider": "gitlab", "branch": b, "from": base, "sha": (data.get("commit") or {}).get("id"), "name": data.get("name")}

    def commit_files(self, branch: str, files: dict[str, str], message: str, delete_paths: list[str] | None = None) -> dict[str, Any]:
        b = _check_branch(branch)
        if not files and not delete_paths:
            raise ToolFailure("commit_files requires at least one file or delete path")
        if not str(message or "").strip():
            raise ToolFailure("commit message is required")
        actions: list[dict[str, Any]] = []
        for path, content in (files or {}).items():
            p = _check_path(path)
            exists = self._file_exists(p, b)
            actions.append({"action": "update" if exists else "create", "file_path": p, "content": str(content)})
        for path in (delete_paths or []):
            actions.append({"action": "delete", "file_path": _check_path(path)})
        data = self._json(self._request("POST", f"/projects/{self._pid}/repository/commits",
                                        json_body={"branch": b, "commit_message": str(message), "actions": actions}),
                          "create commit")
        return {"provider": "gitlab", "branch": b, "commit": data.get("id"), "webUrl": data.get("web_url"),
                "files": sorted(_check_path(p) for p in (files or {})), "deleted": sorted(_check_path(p) for p in (delete_paths or []))}

    def open_change_request(self, head: str, base: str, title: str, body: str = "") -> dict[str, Any]:
        h = _check_branch(head)
        b = _check_branch(base)
        if not str(title or "").strip():
            raise ToolFailure("title is required")
        existing = self._json(self._request("GET", f"/projects/{self._pid}/merge_requests",
                                            params={"state": "opened", "source_branch": h, "target_branch": b}),
                              "list merge requests")
        if isinstance(existing, list) and existing:
            mr = existing[0]
            return {"provider": "gitlab", "number": mr.get("iid"), "iid": mr.get("iid"), "url": mr.get("web_url"),
                    "state": mr.get("state"), "title": mr.get("title"), "existing": True}
        mr = self._json(self._request("POST", f"/projects/{self._pid}/merge_requests",
                                      json_body={"source_branch": h, "target_branch": b, "title": str(title),
                                                 "description": str(body or "")}), "create merge request")
        return {"provider": "gitlab", "number": mr.get("iid"), "iid": mr.get("iid"), "url": mr.get("web_url"),
                "state": mr.get("state"), "title": mr.get("title"), "existing": False}

    def change_request_status(self, number: int | str) -> dict[str, Any]:
        mr = self._json(self._request("GET", f"/projects/{self._pid}/merge_requests/{number}"), f"get MR !{number}")
        pipeline = mr.get("head_pipeline") if isinstance(mr.get("head_pipeline"), dict) else None
        if not pipeline:
            pls = self._json(self._request("GET", f"/projects/{self._pid}/pipelines",
                                           params={"ref": mr.get("source_branch"), "per_page": 1}), "list pipelines")
            if isinstance(pls, list) and pls:
                pipeline = pls[0]
        jobs: list[dict[str, Any]] = []
        if pipeline and pipeline.get("id"):
            try:
                jdata = self._json(self._request("GET", f"/projects/{self._pid}/pipelines/{pipeline['id']}/jobs"), "pipeline jobs")
                jobs = [{"id": j.get("id"), "name": j.get("name"), "stage": j.get("stage"), "status": j.get("status"),
                         "url": j.get("web_url")} for j in jdata if isinstance(j, dict)] if isinstance(jdata, list) else []
            except ToolFailure:
                jobs = []
        return {"provider": "gitlab", "number": int(number) if str(number).isdigit() else number, "iid": mr.get("iid"),
                "state": mr.get("state"), "merged": mr.get("state") == "merged" or bool(mr.get("merged_at")),
                "mergeStatus": mr.get("detailed_merge_status") or mr.get("merge_status"),
                "title": mr.get("title"), "url": mr.get("web_url"),
                "headSha": mr.get("sha") or (mr.get("diff_refs") or {}).get("head_sha"),
                "headBranch": mr.get("source_branch"), "baseBranch": mr.get("target_branch"),
                "pipeline": ({"id": pipeline.get("id"), "status": pipeline.get("status"), "url": pipeline.get("web_url"),
                              "sha": pipeline.get("sha")} if pipeline else None),
                "jobs": jobs}

    def merge_change_request(self, number: int | str, *, method: str = "merge", sha: str | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {}
        if sha:
            body["sha"] = sha
        mr = self._json(self._request("PUT", f"/projects/{self._pid}/merge_requests/{number}/merge", json_body=body),
                        f"merge MR !{number}")
        return {"provider": "gitlab", "number": number, "iid": mr.get("iid"), "state": mr.get("state"),
                "merged": mr.get("state") == "merged" or bool(mr.get("merged_at")), "mergedAt": mr.get("merged_at"),
                "url": mr.get("web_url"), "mergeCommitSha": mr.get("merge_commit_sha")}

    def list_workflows(self) -> list[dict[str, Any]]:
        return []

    def trigger_pipeline(self, ref: str, workflow_id: str | int | None = None,
                         inputs: dict[str, Any] | None = None) -> dict[str, Any]:
        r = _check_branch(ref)
        body: dict[str, Any] = {"ref": r}
        if inputs:
            body["variables"] = [{"key": str(k), "value": str(v)} for k, v in inputs.items()]
        data = self._json(self._request("POST", f"/projects/{self._pid}/pipeline", json_body=body), "trigger pipeline")
        return {"provider": "gitlab", "triggered": True, "ref": r, "pipelineId": data.get("id"),
                "status": data.get("status"), "url": data.get("web_url"), "sha": data.get("sha")}

    def list_pipelines(self, ref: str | None = None, limit: int = 10) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"per_page": max(1, min(int(limit or 10), 50))}
        if ref:
            params["ref"] = ref
        data = self._json(self._request("GET", f"/projects/{self._pid}/pipelines", params=params), "list pipelines")
        return [{"id": p.get("id"), "status": p.get("status"), "ref": p.get("ref"), "sha": p.get("sha"),
                 "url": p.get("web_url"), "createdAt": p.get("created_at")} for p in data if isinstance(p, dict)] if isinstance(data, list) else []

    def _archive(self, ref: str) -> bytes:
        resp = self._request("GET", f"/projects/{self._pid}/repository/archive.tar.gz", params={"sha": ref}, timeout=180.0)
        if resp.status_code >= 400:
            raise ToolFailure(f"gitlab archive download HTTP {resp.status_code}: {resp.text[:300]}")
        return resp.content

    def sandbox_run(self, ref: str | None, commands: list[str]) -> dict[str, Any]:
        return _run_sandbox(self, ref or self.repo.defaultBranch, commands, self.provider_cfg)


def _safe_extract_tar(data: bytes, dest: Path) -> None:
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
    except Exception as exc:
        raise ToolFailure(f"cannot open repository archive: {type(exc).__name__}: {exc}") from None
    with tf:
        members = tf.getmembers()
        dest_resolved = dest.resolve()
        for m in members:
            target = (dest / m.name).resolve()
            if dest_resolved not in target.parents and target != dest_resolved:
                raise ToolFailure(f"unsafe path in repository archive: {m.name}")
        try:
            tf.extractall(path=dest, filter="data")
        except TypeError:
            tf.extractall(path=dest)


def _hash_tree(root: Path, skip_dirs: set[str], max_size: int) -> dict[str, str]:
    out: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        for fn in filenames:
            p = Path(dirpath) / fn
            try:
                if p.is_symlink() or not p.is_file():
                    continue
                size = p.stat().st_size
                if size > max_size:
                    out[p.relative_to(root).as_posix()] = f"<large:{size}>"
                    continue
                h = hashlib.sha256(p.read_bytes()).hexdigest()
                out[p.relative_to(root).as_posix()] = h
            except OSError:
                continue
    return out


def _run_sandbox(client: _BaseCI, ref: str, commands: list[str], cfg: CIProviderConfig) -> dict[str, Any]:
    if not cfg.sandboxEnabled:
        raise ToolFailure("CI sandbox execution is disabled in config (ci.*.sandboxEnabled=false)")
    if not isinstance(commands, list) or not commands or not all(isinstance(c, str) and c.strip() for c in commands):
        raise ToolFailure("commands must be a non-empty list of shell command strings")
    if any("\x00" in c for c in commands):
        raise ToolFailure("invalid command")
    archive = client._archive(ref)
    tmp = Path(tempfile.mkdtemp(prefix="pp-v2-ci-"))
    try:
        _safe_extract_tar(archive, tmp)
        entries = [p for p in tmp.iterdir() if p.name != "__MACOSX"]
        workspace = entries[0] if len(entries) == 1 and entries[0].is_dir() else tmp
        max_bytes = int(cfg.sandboxMaxFileBytes)
        before = _hash_tree(workspace, _SKIP_DIRS, max_bytes)
        results: list[dict[str, Any]] = []
        deadline = time.monotonic() + float(cfg.sandboxTimeoutSeconds)
        stopped_on_failure = False
        for command in commands:
            remaining = deadline - time.monotonic()
            if remaining <= 1:
                results.append({"command": command, "exitCode": -1, "stdoutTail": "", "stderrTail": "sandbox timeout exhausted", "timedOut": True})
                stopped_on_failure = True
                break
            started = time.perf_counter()
            try:
                proc = subprocess.run(command, shell=True, cwd=str(workspace), capture_output=True, text=True,
                                      encoding="utf-8", errors="replace", timeout=remaining)
                results.append({"command": command, "exitCode": proc.returncode,
                                "stdoutTail": (proc.stdout or "")[-4000:], "stderrTail": (proc.stderr or "")[-4000:],
                                "durationMs": int((time.perf_counter() - started) * 1000)})
                if proc.returncode != 0:
                    stopped_on_failure = True
                    break
            except subprocess.TimeoutExpired:
                results.append({"command": command, "exitCode": -1, "stdoutTail": "", "stderrTail": "command timed out",
                                "timedOut": True, "durationMs": int((time.perf_counter() - started) * 1000)})
                stopped_on_failure = True
                break
            except Exception as exc:
                results.append({"command": command, "exitCode": -1, "stdoutTail": "", "stderrTail": f"{type(exc).__name__}: {str(exc)[:300]}",
                                "durationMs": int((time.perf_counter() - started) * 1000)})
                stopped_on_failure = True
                break
        after = _hash_tree(workspace, _SKIP_DIRS, max_bytes)
        changed: list[dict[str, Any]] = []
        skipped: list[dict[str, Any]] = []
        for path in sorted(set(before) | set(after)):
            b, a = before.get(path), after.get(path)
            if b == a:
                continue
            status = "added" if b is None else ("deleted" if a is None else "modified")
            entry: dict[str, Any] = {"path": path, "status": status}
            if status != "deleted":
                fp = workspace / path
                try:
                    raw = fp.read_bytes()
                    if len(raw) > max_bytes or b"\x00" in raw[:4096]:
                        skipped.append({"path": path, "reason": "binary or larger than sandboxMaxFileBytes"})
                        changed.append(entry | {"content": None})
                        continue
                    entry["content"] = raw.decode("utf-8")
                except Exception as exc:
                    skipped.append({"path": path, "reason": f"unreadable: {type(exc).__name__}"})
                    entry["content"] = None
            changed.append(entry)
        return {"provider": client.provider, "ref": ref, "commands": results, "stoppedOnFailure": stopped_on_failure,
                "changedFiles": changed, "skippedFiles": skipped,
                "note": "Workspace is temporary and discarded. Use ci_commit_files with changedFiles content to persist selected edits."}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def build_ci_clients(config: AppConfig, *, transport: httpx.BaseTransport | None = None) -> list[_BaseCI]:
    clients: list[_BaseCI] = []
    for prov_name, prov, cls, default_url in (
        ("github", config.ci.github, GitHubClient, "https://api.github.com"),
        ("gitlab", config.ci.gitlab, GitLabClient, "https://gitlab.com/api/v4"),
    ):
        if not prov.enabled:
            continue
        for repo in prov.repositories:
            if not repo.enabled:
                continue
            token = config.ci_token(prov_name, repo.id)
            if not token:
                # keep client construction lazy-error: raise at use time would be nice, but build immediately fails clearly.
                raise ToolFailure(f"CI provider '{prov_name}' repo '{repo.id}' has no resolvable token (set token/tokenFile/tokenEnv or provider token)")
            clients.append(cls(repo, prov, token, repo.apiUrl or prov.apiUrl or default_url, transport=transport))
    return clients


def build_ci_tools(config: AppConfig) -> list[ToolSpec]:
    def _client(repo_id: str) -> _BaseCI:
        try:
            clients = build_ci_clients(config)
        except ToolFailure:
            raise
        for c in clients:
            if c.repo.id == repo_id:
                return c
        enabled = [c.repo.id for c in clients] or "(none enabled/configured)"
        raise ToolFailure(f"unknown or disabled CI repository '{repo_id}'. Enabled repositories: {enabled}")

    def _writable_client(repo_id: str) -> _BaseCI:
        c = _client(repo_id)
        if c.repo.access == "read":
            raise ToolFailure(f"CI repository '{repo_id}' is configured with read-only access; mutating CI operations are not allowed for it.")
        return c

    def ci_repositories(ctx: ToolContext) -> ToolResult:
        out = []
        for pname, prov in (("github", config.ci.github), ("gitlab", config.ci.gitlab)):
            if not prov.enabled:
                continue
            for r in prov.repositories:
                if not r.enabled:
                    continue
                out.append({"provider": pname, "id": r.id, "owner": r.owner, "name": r.name,
                            "projectPath": r.projectPath, "projectId": r.projectId, "defaultBranch": r.defaultBranch,
                            "enabled": r.enabled, "access": r.access, "apiUrl": r.apiUrl,
                            "tokenConfigured": bool(config.ci_token(pname, r.id))})
        return ToolResult(ok=True, data={"repositories": out})

    def ci_list_tree(ctx: ToolContext, repo_id: str = "", ref: str | None = None, path_prefix: str = "",
                     limit: int = 500) -> ToolResult:
        c = _client(repo_id)
        tree = c.list_tree(ref)
        if path_prefix:
            tree = [t for t in tree if str(t.get("path", "")).startswith(path_prefix)]
        lim = max(1, min(int(limit or 500), 5000))
        return ToolResult(ok=True, data={"provider": c.provider, "repo": repo_id, "ref": ref or c.repo.defaultBranch,
                                         "total": len(tree), "truncated": len(tree) > lim, "items": tree[:lim]})

    def ci_get_file(ctx: ToolContext, repo_id: str = "", path: str = "", ref: str | None = None) -> ToolResult:
        c = _client(repo_id)
        content = c.get_file(path, ref)
        snap = ctx.snapshot(None, "ci_file", content, {"repo": repo_id, "path": path, "ref": ref})
        return ToolResult(ok=True, data={"provider": c.provider, "repo": repo_id, "path": path,
                                         "ref": ref or c.repo.defaultBranch, "length": len(content),
                                         "content": content[:60000], "truncated": len(content) > 60000, "snapshotId": snap})

    def ci_create_branch(ctx: ToolContext, repo_id: str = "", branch: str = "", from_ref: str | None = None) -> ToolResult:
        return ToolResult(ok=True, data=_writable_client(repo_id).create_branch(branch, from_ref))

    def ci_commit_files(ctx: ToolContext, repo_id: str = "", branch: str = "", message: str = "",
                        files: Any = None, delete_paths: list[str] | None = None, **extra: Any) -> ToolResult:
        fmap: dict[str, str] = {}
        if isinstance(files, dict):
            fmap = {str(k): str(v) for k, v in files.items()}
        elif isinstance(files, list):
            for item in files:
                if isinstance(item, dict) and item.get("path"):
                    fmap[str(item["path"])] = str(item.get("content", ""))
        return ToolResult(ok=True, data=_writable_client(repo_id).commit_files(branch, fmap, message,
                                                                     [str(p) for p in (delete_paths or [])] or None))

    def ci_open_change_request(ctx: ToolContext, repo_id: str = "", head_branch: str = "", base_branch: str | None = None,
                               title: str = "", body: str = "", **extra: Any) -> ToolResult:
        c = _writable_client(repo_id)
        return ToolResult(ok=True, data=c.open_change_request(head_branch, base_branch or c.repo.defaultBranch, title, body))

    def ci_change_request_status(ctx: ToolContext, repo_id: str = "", number: Any = None) -> ToolResult:
        return ToolResult(ok=True, data=_client(repo_id).change_request_status(number))

    def ci_merge_change_request(ctx: ToolContext, repo_id: str = "", number: Any = None, method: str = "merge",
                                sha: str | None = None) -> ToolResult:
        return ToolResult(ok=True, data=_writable_client(repo_id).merge_change_request(number, method=method, sha=sha))

    def ci_list_workflows(ctx: ToolContext, repo_id: str = "") -> ToolResult:
        c = _client(repo_id)
        return ToolResult(ok=True, data={"provider": c.provider, "repo": repo_id, "workflows": c.list_workflows()})

    def ci_trigger_pipeline(ctx: ToolContext, repo_id: str = "", ref: str = "", workflow_id: Any = None,
                            inputs: dict[str, Any] | None = None) -> ToolResult:
        return ToolResult(ok=True, data=_writable_client(repo_id).trigger_pipeline(ref, workflow_id, inputs))

    def ci_list_pipelines(ctx: ToolContext, repo_id: str = "", ref: str | None = None, limit: int = 10) -> ToolResult:
        c = _client(repo_id)
        return ToolResult(ok=True, data={"provider": c.provider, "repo": repo_id, "pipelines": c.list_pipelines(ref, limit)})

    def ci_sandbox_run(ctx: ToolContext, repo_id: str = "", ref: str | None = None, commands: list[str] | None = None,
                       **extra: Any) -> ToolResult:
        c = _client(repo_id)
        res = c.sandbox_run(ref, list(commands or []))
        return ToolResult(ok=True, data=res)

    return [
        ToolSpec(name="ci_repositories",
                 description="List enabled GitHub/GitLab repositories available to the CI tools.",
                 parameters={"type": "object", "properties": {}}, fn=ci_repositories, mutating=False, tags=["ci"]),
        ToolSpec(name="ci_list_tree",
                 description="List files/directories in a configured GitHub or GitLab repository at a ref (branch/commit).",
                 parameters={"type": "object", "properties": {
                     "repo_id": {"type": "string"}, "ref": {"type": "string"}, "path_prefix": {"type": "string"},
                     "limit": {"type": "integer"}}, "required": ["repo_id"]},
                 fn=ci_list_tree, mutating=False, tags=["ci"]),
        ToolSpec(name="ci_get_file",
                 description="Read a text file from a configured GitHub/GitLab repository at a ref.",
                 parameters={"type": "object", "properties": {
                     "repo_id": {"type": "string"}, "path": {"type": "string"}, "ref": {"type": "string"}},
                     "required": ["repo_id", "path"]},
                 fn=ci_get_file, mutating=False, tags=["ci"]),
        ToolSpec(name="ci_create_branch",
                 description="Create a new branch in a GitHub/GitLab repository from a base ref (default branch if omitted).",
                 parameters={"type": "object", "properties": {
                     "repo_id": {"type": "string"}, "branch": {"type": "string"}, "from_ref": {"type": "string"}},
                     "required": ["repo_id", "branch"]},
                 fn=ci_create_branch, mutating=True, tags=["ci"]),
        ToolSpec(name="ci_commit_files",
                 description="Commit multiple file changes (and optional deletions) to a branch in GitHub or GitLab with a commit message.",
                 parameters={"type": "object", "properties": {
                     "repo_id": {"type": "string"}, "branch": {"type": "string"}, "message": {"type": "string"},
                     "files": {"oneOf": [{"type": "object"}, {"type": "array", "items": {"type": "object"}}]},
                     "delete_paths": {"type": "array", "items": {"type": "string"}}},
                     "required": ["repo_id", "branch", "message"]},
                 fn=ci_commit_files, mutating=True, tags=["ci"]),
        ToolSpec(name="ci_open_change_request",
                 description="Open (or return existing) pull request (GitHub) / merge request (GitLab) for a branch.",
                 parameters={"type": "object", "properties": {
                     "repo_id": {"type": "string"}, "head_branch": {"type": "string"},
                     "base_branch": {"type": "string"}, "title": {"type": "string"}, "body": {"type": "string"}},
                     "required": ["repo_id", "head_branch", "title"]},
                 fn=ci_open_change_request, mutating=True, tags=["ci"]),
        ToolSpec(name="ci_change_request_status",
                 description="Get PR/MR status with CI checks/workflow runs (GitHub) or pipeline/jobs (GitLab).",
                 parameters={"type": "object", "properties": {
                     "repo_id": {"type": "string"}, "number": {"oneOf": [{"type": "integer"}, {"type": "string"}]}},
                     "required": ["repo_id", "number"]},
                 fn=ci_change_request_status, mutating=False, tags=["ci"]),
        ToolSpec(name="ci_merge_change_request",
                 description="Merge a PR (GitHub: merge/squash/rebase) or MR (GitLab after pipeline success).",
                 parameters={"type": "object", "properties": {
                     "repo_id": {"type": "string"}, "number": {"oneOf": [{"type": "integer"}, {"type": "string"}]},
                     "method": {"type": "string"}, "sha": {"type": "string"}},
                     "required": ["repo_id", "number"]},
                 fn=ci_merge_change_request, mutating=True, tags=["ci"]),
        ToolSpec(name="ci_list_workflows",
                 description="List CI workflows (GitHub Actions workflows; empty for GitLab).",
                 parameters={"type": "object", "properties": {"repo_id": {"type": "string"}}, "required": ["repo_id"]},
                 fn=ci_list_workflows, mutating=False, tags=["ci"]),
        ToolSpec(name="ci_trigger_pipeline",
                 description="Trigger a CI pipeline/workflow: GitHub Actions workflow dispatch (workflow_id optional if only one workflow) or GitLab pipeline for ref.",
                 parameters={"type": "object", "properties": {
                     "repo_id": {"type": "string"}, "ref": {"type": "string"},
                     "workflow_id": {"oneOf": [{"type": "integer"}, {"type": "string"}]},
                     "inputs": {"type": "object"}},
                     "required": ["repo_id", "ref"]},
                 fn=ci_trigger_pipeline, mutating=True, tags=["ci"]),
        ToolSpec(name="ci_list_pipelines",
                 description="List recent CI pipeline/workflow runs, optionally filtered by ref.",
                 parameters={"type": "object", "properties": {
                     "repo_id": {"type": "string"}, "ref": {"type": "string"}, "limit": {"type": "integer"}},
                     "required": ["repo_id"]},
                 fn=ci_list_pipelines, mutating=False, tags=["ci"]),
        ToolSpec(name="ci_sandbox_run",
                 description=("Download a repo archive at a ref into a temporary workspace, run shell commands there (e.g. npm install/npm audit fix/pip-compile/tests), "
                              "and return command outputs plus changed text files with contents. Use ci_commit_files to persist selected edits."),
                 parameters={"type": "object", "properties": {
                     "repo_id": {"type": "string"}, "ref": {"type": "string"},
                     "commands": {"type": "array", "items": {"type": "string"}}},
                     "required": ["repo_id", "commands"]},
                 fn=ci_sandbox_run, mutating=True, tags=["ci"]),
    ]
