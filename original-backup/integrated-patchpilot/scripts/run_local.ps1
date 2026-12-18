# Starts the PatchPilot patch-management backend locally on http://127.0.0.1:8002.
# This backend lives inside the SOCBench repo (aisocbench-main/patchpilot) and is consumed by the
# SOCBench frontend at Security Operations -> Patch Management (run separately on :4190).
# Usage:  .\scripts\run_local.ps1
#         .\scripts\run_local.ps1 -Bind 0.0.0.0
#         .\scripts\run_local.ps1 -Port 8012
param(
    [int]$Port = 8002,
    [string]$Bind = '127.0.0.1',
    [switch]$Rebuild,
    [switch]$Dev
)
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $Root

$NodeDir = Join-Path $env:LOCALAPPDATA 'Programs\nodejs'
if ((Test-Path (Join-Path $NodeDir 'node.exe')) -and $env:PATH -notlike "*$NodeDir*") { $env:PATH = "$NodeDir;$env:PATH" }

$VenvPython = Join-Path $Root '.venv\Scripts\python.exe'
if (-not (Test-Path $VenvPython)) {
    Write-Host '==> Creating virtual environment and installing backend dependencies...'
    $py = (Get-Command python -ErrorAction SilentlyContinue)
    if (-not $py) { $py = Join-Path $env:LOCALAPPDATA 'Programs\Python\python312\python.exe' }
    if (-not (Test-Path $py)) { throw 'Python 3.12+ not found. Install Python or run first-time setup.' }
    & $py -m venv (Join-Path $Root '.venv')
    & $VenvPython -m pip install --quiet --disable-pip-version-check -r (Join-Path $Root 'backend\requirements.txt')
}

# Optional standalone PatchPilot console: only built/served when a `frontend/` folder exists.
# In the SOCBench repo the UI is the original SOCBench frontend (Security Operations -> Patch Management on :4190).
$Frontend = Join-Path $Root 'frontend'
if (Test-Path (Join-Path $Frontend 'package.json')) {
    $Dist = Join-Path $Frontend 'dist\index.html'
    if ($Rebuild -or -not (Test-Path $Dist)) {
        Write-Host '==> Building standalone console (frontend)...'
        Push-Location $Frontend
        try {
            if (-not (Test-Path 'node_modules')) { npm install --no-audit --no-fund | Out-Null }
            npm run build | Out-Null
        } finally { Pop-Location }
    }
}

New-Item -ItemType Directory -Force -Path (Join-Path $Root 'logs') | Out-Null
$occupied = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
if ($occupied) {
    $pids = $occupied | Select-Object -ExpandProperty OwningProcess -Unique
    Write-Host "==> Port $Port already in use by PID $($pids -join ', '). Stop it first or pass -Port."
    exit 1
}

Write-Host "==> Starting PatchPilot backend API on http://${Bind}:$Port/"
$proc = Start-Process -FilePath $VenvPython -ArgumentList @('-m', 'uvicorn', 'app.main:app', '--host', $Bind, '--port', "$Port", '--app-dir', 'backend') `
    -WorkingDirectory $Root -WindowStyle Hidden -PassThru `
    -RedirectStandardOutput (Join-Path $Root 'logs\backend.out.log') -RedirectStandardError (Join-Path $Root 'logs\backend.err.log')
Set-Content (Join-Path $Root 'logs\pids.txt') "backend=$($proc.Id)"

$ready = $false
for ($i = 0; $i -lt 40; $i++) {
    try {
        $h = Invoke-WebRequest "http://127.0.0.1:$Port/api/health" -UseBasicParsing -TimeoutSec 2
        if ($h.StatusCode -eq 200) { $ready = $true; break }
    } catch { }
    Start-Sleep -Milliseconds 500
}
if (-not $ready) {
    Get-Content (Join-Path $Root 'logs\backend.err.log') -Tail 20 -ErrorAction SilentlyContinue
    throw 'PatchPilot backend did not become healthy.'
}
Write-Host "  API        : http://${Bind}:$Port/  (docs: /docs)"
Write-Host '  SOCBench UI: http://127.0.0.1:4190/  -> Security Operations -> Patch Management'
Write-Host "  LLM status : (Invoke-RestMethod http://127.0.0.1:$Port/api/meta).mode"
Write-Host "  Logs       : $(Join-Path $Root 'logs')  (PID $($proc.Id) written to logs\pids.txt)"
if ($Bind -eq '0.0.0.0') {
    Write-Host '  Firewall: allow TCP 8002 from the scanner IP only, e.g.  New-NetFirewallRule -DisplayName "PatchPilot 8002" -Direction Inbound -Protocol TCP -LocalPort 8002 -Action Allow -RemoteAddress <scanner-ip>'
}
