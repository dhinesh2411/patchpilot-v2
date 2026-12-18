"""Real Windows Update / KB tools over WinRM (PowerShell + Microsoft.Update COM API)."""
from __future__ import annotations

import re
from typing import Any

from ..config import AppConfig, TargetConfig
from ..models import ToolResult
from ..normalize import parse_json_tolerant
from .base import ToolContext, ToolFailure, ToolSpec
from .winrm import WinRMTransport

_KB_RE = re.compile(r"^(?:KB)?[-\s]?(\d{4,8})$", re.I)


def _norm_kb(value: str) -> str:
    m = _KB_RE.match(str(value or "").strip())
    if not m:
        raise ToolFailure(f"invalid KB article id: {value!r}")
    return "KB" + m.group(1)


class WindowsPatchService:
    def __init__(self, config: AppConfig, winrm: WinRMTransport):
        self.config = config
        self.winrm = winrm

    def _target(self, ctx: ToolContext, target_id: str) -> TargetConfig:
        t = ctx.target(target_id)
        if t.kind != "windows" or t.winrm is None:
            raise ToolFailure(f"target '{t.id}' is not a Windows WinRM target")
        return t

    def _parse(self, res: dict[str, Any], label: str) -> dict[str, Any]:
        data = parse_json_tolerant(res.get("stdout"))
        if not isinstance(data, dict):
            raise ToolFailure(f"{label} returned non-JSON output (exit {res.get('exitCode')}): "
                              f"{str(res.get('stdout'))[:400]} {str(res.get('stderr'))[:200]}")
        return data

    def list_updates(self, ctx: ToolContext, target_id: str) -> dict[str, Any]:
        t = self._target(ctx, target_id)
        script = r"""
$ErrorActionPreference = 'SilentlyContinue'
$session = New-Object -ComObject Microsoft.Update.Session
$searcher = $session.CreateUpdateSearcher()
$result = $searcher.Search("IsInstalled=0 and Type='Software'")
$updates = @()
foreach ($u in $result.Updates) {
  $updates += [pscustomobject]@{
    title = $u.Title
    kb = @($u.KBArticleIDs | ForEach-Object { "KB$_" })
    severity = $u.MsrcSeverity
    sizeBytes = $u.MaxDownloadSize
    rebootBehavior = $u.InstallationBehavior.RebootBehavior
    canRequestUserInput = $u.InstallationBehavior.CanRequestUserInput
    eulaAccepted = $u.EulaAccepted
  }
}
$hotfix = @(Get-HotFix | Select-Object -First 300 HotFixID, Description, InstalledOn)
$rb = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
[pscustomobject]@{ updates = $updates; hotfixes = $hotfix; updateCount = $result.Updates.Count; resultCode = $result.ResultCode; rebootPending = [bool]$rb } | ConvertTo-Json -Depth 6 -Compress
"""
        res = self.winrm.run_ps_retry(t, script, retries=1)
        data = self._parse(res, f"windows_list_updates on {t.id}")
        def _list(v: Any) -> list[Any]:
            if v is None:
                return []
            return v if isinstance(v, list) else [v]
        updates = []
        for u in _list(data.get("updates")):
            if not isinstance(u, dict):
                continue
            kbs = u.get("kb")
            kbs = kbs if isinstance(kbs, list) else ([kbs] if kbs else [])
            updates.append({"title": u.get("title"), "kbs": [str(k) for k in kbs if k],
                            "severity": u.get("severity"), "sizeBytes": u.get("sizeBytes"),
                            "rebootBehavior": u.get("rebootBehavior"),
                            "canRequestUserInput": bool(u.get("canRequestUserInput")),
                            "eulaAccepted": bool(u.get("eulaAccepted"))})
        hotfixes = []
        for h in _list(data.get("hotfixes")):
            if isinstance(h, dict) and h.get("HotFixID"):
                hotfixes.append({"id": h.get("HotFixID"), "description": h.get("Description"),
                                 "installedOn": str(h.get("InstalledOn") or "")})
        return {"targetId": t.id, "updateCount": data.get("updateCount", len(updates)), "updates": updates,
                "hotfixes": hotfixes[-100:], "rebootPending": bool(data.get("rebootPending"))}

    def install_updates(self, ctx: ToolContext, target_id: str, kb_articles: list[str] | None, all_updates: bool) -> dict[str, Any]:
        t = self._target(ctx, target_id)
        kbs = sorted({_norm_kb(k) for k in (kb_articles or [])})
        if not kbs and not all_updates:
            raise ToolFailure("provide kb_articles (e.g. ['KB5041585']) or set all_updates=true")
        kb_ps = "@(" + ",".join("'" + k + "'" for k in kbs) + ")"
        filter_all = "$true" if all_updates else "$false"
        script = f"""
$ErrorActionPreference = 'SilentlyContinue'
$kbFilter = {kb_ps}
$installAll = {filter_all}
$session = New-Object -ComObject Microsoft.Update.Session
$searcher = $session.CreateUpdateSearcher()
$searchResult = $searcher.Search("IsInstalled=0 and Type='Software'")
$toInstall = New-Object -ComObject Microsoft.Update.UpdateColl
$matched = @()
foreach ($u in $searchResult.Updates) {{
  $kbs = @($u.KBArticleIDs | ForEach-Object {{ "KB$_" }})
  if (-not $installAll) {{
    $hit = $false
    foreach ($k in $kbs) {{ if ($kbFilter -contains $k) {{ $hit = $true }} }}
    if (-not $hit) {{ continue }}
  }}
  if (-not $u.EulaAccepted) {{ try {{ $u.AcceptEula() }} catch {{}} }}
  $toInstall.Add($u) | Out-Null
  $matched += [pscustomobject]@{{ title = $u.Title; kbs = $kbs }}
}}
if ($toInstall.Count -eq 0) {{
  [pscustomobject]@{{ matched = @(); installed = @(); failed = @(); rebootRequired = $false; message = 'no matching pending updates'; installResultCode = 0 }} | ConvertTo-Json -Depth 6 -Compress
  exit 0
}}
$downloader = $session.CreateUpdateDownloader()
$downloader.Updates = $toInstall
$dl = $downloader.Download()
$installer = $session.CreateUpdateInstaller()
$installer.Updates = $toInstall
$inst = $installer.Install()
$installed = @()
$failed = @()
for ($i = 0; $i -lt $toInstall.Count; $i++) {{
  $u = $toInstall.Item($i)
  $r = $inst.GetUpdateResult($i)
  $kbs = @($u.KBArticleIDs | ForEach-Object {{ "KB$_" }})
  $item = [pscustomobject]@{{ title = $u.Title; kbs = $kbs; resultCode = $r.ResultCode; hResult = $r.HResult }}
  if ($r.ResultCode -eq 2 -or $r.ResultCode -eq 3) {{ $installed += $item }} else {{ $failed += $item }}
}}
$rb = Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending'
[pscustomobject]@{{ matched = $matched; downloadResultCode = $dl.ResultCode; installResultCode = $inst.ResultCode; rebootRequired = ([bool]$inst.RebootRequired -or [bool]$rb); installed = $installed; failed = $failed }} | ConvertTo-Json -Depth 6 -Compress
"""
        res = self.winrm.run_ps_retry(t, script, retries=0)
        data = self._parse(res, f"windows_install_updates on {t.id}")
        return {"targetId": t.id, "requestedKbs": kbs, "allUpdates": bool(all_updates), **data,
                "note": "Reboots are never performed automatically; rebootRequired indicates a pending restart."}

    def verify_kb(self, ctx: ToolContext, target_id: str, kb: str) -> dict[str, Any]:
        t = self._target(ctx, target_id)
        k = _norm_kb(kb)
        num = k[2:]
        script = f"""
$ErrorActionPreference = 'SilentlyContinue'
$kb = '{k}'
$num = '{num}'
$h = Get-HotFix -Id $kb -ErrorAction SilentlyContinue
$qfe = Get-CimInstance Win32_QuickFixEngineering -Filter "HotFixID='$kb'" -ErrorAction SilentlyContinue
$installed = [bool]($h -or $qfe)
$rb = Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending'
[pscustomobject]@{{ kb = $kb; installed = $installed; hotfix = $h | Select-Object -First 1 HotFixID, Description, InstalledOn; rebootPending = [bool]$rb }} | ConvertTo-Json -Depth 4 -Compress
"""
        res = self.winrm.run_ps_retry(t, script, retries=0)
        data = self._parse(res, f"windows_verify_kb on {t.id}")
        return {"targetId": t.id, **data}

    def uninstall_kb(self, ctx: ToolContext, target_id: str, kb: str) -> dict[str, Any]:
        t = self._target(ctx, target_id)
        k = _norm_kb(kb)
        num = k[2:]
        script = f"""
$ErrorActionPreference = 'SilentlyContinue'
$p = Start-Process -FilePath 'wusa.exe' -ArgumentList '/uninstall','/kb:{num}','/quiet','/norestart' -Wait -PassThru
$rb = Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending'
[pscustomobject]@{{ kb = '{k}'; exitCode = $p.ExitCode; rebootPending = [bool]$rb }} | ConvertTo-Json -Compress
"""
        res = self.winrm.run_ps_retry(t, script, retries=0)
        data = self._parse(res, f"windows_uninstall_kb on {t.id}")
        return {"targetId": t.id, **data}


def build_windows_tools(config: AppConfig, winrm_transport: WinRMTransport) -> list[ToolSpec]:
    svc = WindowsPatchService(config, winrm_transport)

    def windows_list_updates(ctx: ToolContext, target_id: str = "") -> ToolResult:
        data = svc.list_updates(ctx, target_id)
        snap = ctx.snapshot(target_id, "windows_updates", data, data)
        data["snapshotId"] = snap
        return ToolResult(ok=True, data=data)

    def windows_install_updates(ctx: ToolContext, target_id: str = "", kb_articles: list[str] | None = None,
                                all_updates: bool = False, **extra: Any) -> ToolResult:
        if isinstance(kb_articles, str):
            kb_articles = [k.strip() for k in kb_articles.split(",") if k.strip()]
        data = svc.install_updates(ctx, target_id, kb_articles, bool(all_updates))
        snap = ctx.snapshot(target_id, "windows_install", data, data)
        data["snapshotId"] = snap
        return ToolResult(ok=True, data=data)

    def windows_verify_kb(ctx: ToolContext, target_id: str = "", kb: str = "") -> ToolResult:
        return ToolResult(ok=True, data=svc.verify_kb(ctx, target_id, kb))

    def windows_uninstall_kb(ctx: ToolContext, target_id: str = "", kb: str = "") -> ToolResult:
        data = svc.uninstall_kb(ctx, target_id, kb)
        snap = ctx.snapshot(target_id, "windows_uninstall", data, data)
        data["snapshotId"] = snap
        return ToolResult(ok=True, data=data)

    return [
        ToolSpec(name="windows_list_updates",
                 description="List pending Windows software updates (with KB ids, severity, reboot behaviour) and installed hotfixes over WinRM.",
                 parameters={"type": "object", "properties": {"target_id": {"type": "string"}}, "required": ["target_id"]},
                 fn=windows_list_updates, mutating=False, tags=["windows"]),
        ToolSpec(name="windows_install_updates",
                 description=("Download and install pending Windows updates via Microsoft.Update COM API over WinRM. Provide kb_articles (e.g. ['KB5041585']) "
                              "or all_updates=true. Never reboots; reports rebootRequired."),
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "kb_articles": {"type": "array", "items": {"type": "string"}},
                     "all_updates": {"type": "boolean"}}, "required": ["target_id"]},
                 fn=windows_install_updates, mutating=True, tags=["windows"]),
        ToolSpec(name="windows_verify_kb",
                 description="Verify whether a KB is installed on a Windows target (Get-HotFix / Win32_QuickFixEngineering).",
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "kb": {"type": "string"}}, "required": ["target_id", "kb"]},
                 fn=windows_verify_kb, mutating=False, tags=["windows"]),
        ToolSpec(name="windows_uninstall_kb",
                 description="Uninstall a KB with wusa /uninstall (rollback helper; does not reboot).",
                 parameters={"type": "object", "properties": {
                     "target_id": {"type": "string"}, "kb": {"type": "string"}}, "required": ["target_id", "kb"]},
                 fn=windows_uninstall_kb, mutating=True, tags=["windows"]),
    ]
