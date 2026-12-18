# Starts the complete PatchPilot v2 stack (all inside patchpilot-v2, independent of the original folders):
#   - PatchPilot agentic backend          127.0.0.1:8012 (binds 0.0.0.0)
#   - aisocbench backend (SOCBench API)   127.0.0.1:8100
#   - aisocbench ai-agents service        127.0.0.1:8181
#   - aisocbench worker                   127.0.0.1:4274
#   - aisocbench frontend (Vite)          127.0.0.1:4290  <-- open this in the browser
#
# Original stack (4190 / 8000 / 8002 / 4174 / 8081) is never touched.
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Soc = Join-Path $Root 'aisocbench'
$Py = Join-Path $Root '.venv\Scripts\python.exe'
$SocPy = Join-Path $Soc '.venv\Scripts\python.exe'
$Node = (Get-Command node -ErrorAction SilentlyContinue).Source
if (-not $Node) { $Node = Join-Path $env:LOCALAPPDATA 'Programs\nodejs\node.exe' }
foreach ($p in @($Py, $SocPy, $Node, (Join-Path $Soc 'frontend\node_modules\vite\bin\vite.js'), (Join-Path $Soc 'workers\main.mjs'))) {
    if (-not (Test-Path $p)) { throw "Missing required file: $p" }
}

$Ports = @(8012, 8100, 8181, 4274, 4290)
$SocDb = Join-Path $Soc 'data\local\investigations.db'
$LogDir = Join-Path $Root 'data\logs'
$SocLogDir = Join-Path $Soc 'data\local\logs'
New-Item -ItemType Directory -Force -Path $LogDir, $SocLogDir, (Split-Path -Parent $SocDb) | Out-Null

# Stop previous v2 processes on our ports (only processes started from patchpilot-v2).
$occupied = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -in $Ports }
foreach ($conn in $occupied) {
    $proc = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessId -eq $conn.OwningProcess }
    if ($proc -and ($proc.CommandLine -match 'patchpilot-v2')) {
        Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
    } else {
        throw "Port $($conn.LocalPort) is held by a process outside patchpilot-v2 (PID $($conn.OwningProcess))."
    }
}
if ($occupied) { Start-Sleep -Milliseconds 900 }

function Start-Svc {
    param([string]$File, [string[]]$ArgList, [string]$WorkDir, [string]$OutLog, [string]$ErrLog)
    $p = Start-Process -FilePath $File -ArgumentList $ArgList -WorkingDirectory $WorkDir -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput $OutLog -RedirectStandardError $ErrLog
    return $p
}

# Shared env for the aisocbench services in this v2 copy.
$env:SOC_DB = $SocDb
$env:SOC_SECURE_COOKIES = '0'
$env:SOC_PUBLIC_ORIGIN = 'http://127.0.0.1:4290'
$env:SOC_AGENT_ORIGIN = 'http://127.0.0.1:8181'
$env:SOC_RESEARCH_AGENT_ORIGIN = 'http://127.0.0.1:8181'

# 1) PatchPilot agentic backend (API used by the Patch Management screens)
Remove-Item Env:\PYTHONPATH -ErrorAction SilentlyContinue
$pPatch = Start-Svc $Py @('run.py', 'serve', '-c', 'config.yaml', '--host', '0.0.0.0', '--port', '8012') $Root `
    (Join-Path $LogDir 'server-8012.out.log') (Join-Path $LogDir 'server-8012.err.log')

# 2) aisocbench backend (SOCBench API: auth, dashboard, cases, etc.)
$env:PYTHONPATH = Join-Path $Soc 'backend'
$pBackend = Start-Svc $SocPy @('-m', 'uvicorn', 'app.main:app', '--host', '127.0.0.1', '--port', '8100', '--no-access-log') $Soc `
    (Join-Path $SocLogDir 'v2-backend.out.log') (Join-Path $SocLogDir 'v2-backend.err.log')

# 3) aisocbench ai-agents service (chat/research inference proxy)
$env:PYTHONPATH = Join-Path $Soc 'ai-agents'
$pAgent = Start-Svc $SocPy @('-c', '"import service;service.serve(port=8181)"') (Join-Path $Soc 'ai-agents') `
    (Join-Path $SocLogDir 'v2-agent.out.log') (Join-Path $SocLogDir 'v2-agent.err.log')

# 4) aisocbench worker (background ingestion/detection loops on the v2 DB)
Remove-Item Env:\PYTHONPATH -ErrorAction SilentlyContinue
$env:SOC_WORKER_HEALTH_PORT = '4274'
$pWorker = Start-Svc $Node @((Join-Path $Soc 'workers\main.mjs')) $Soc `
    (Join-Path $SocLogDir 'v2-worker.out.log') (Join-Path $SocLogDir 'v2-worker.err.log')

# 5) aisocbench frontend (Vite dev server proxying /api to the v2 backend, Patch Management -> PatchPilot :8012)
$env:API_ORIGIN = 'http://127.0.0.1:8100'
$env:VITE_PATCHPILOT_BASE = 'http://127.0.0.1:8012'
$pFront = Start-Svc $Node @((Join-Path $Soc 'frontend\node_modules\vite\bin\vite.js'), '--host', '127.0.0.1', '--port', '4290', '--strictPort', '--bypass-lock') (Join-Path $Soc 'frontend') `
    (Join-Path $SocLogDir 'v2-frontend.out.log') (Join-Path $SocLogDir 'v2-frontend.err.log')

$pids = [ordered]@{
    patchpilot = $pPatch.Id; backend = $pBackend.Id; agent = $pAgent.Id; worker = $pWorker.Id; frontend = $pFront.Id
}
$pids | ConvertTo-Json | Set-Content -Path (Join-Path $LogDir 'v2-stack.pids') -Encoding UTF8

$checks = @(
    @{ Name = 'PatchPilot API'; Url = 'http://127.0.0.1:8012/healthz'; Proc = $pPatch },
    @{ Name = 'SOCBench API'; Url = 'http://127.0.0.1:8100/api/health'; Proc = $pBackend },
    @{ Name = 'AI agents'; Url = 'http://127.0.0.1:8181/health'; Proc = $pAgent },
    @{ Name = 'Worker'; Url = 'http://127.0.0.1:4274/health'; Proc = $pWorker },
    @{ Name = 'Frontend'; Url = 'http://127.0.0.1:4290/'; Proc = $pFront }
)
$allOk = $true
foreach ($c in $checks) {
    $ok = $false
    for ($i = 0; $i -lt 60; $i++) {
        Start-Sleep -Milliseconds 500
        if ($c.Proc.HasExited) { break }
        try { Invoke-WebRequest $c.Url -UseBasicParsing -TimeoutSec 2 | Out-Null; $ok = $true; break } catch {}
    }
    if ($ok) { Write-Host ("  [OK]   {0,-14} {1}" -f $c.Name, $c.Url) -ForegroundColor Green }
    else { $allOk = $false; Write-Host ("  [FAIL] {0,-14} {1} (see logs in {2} / {3})" -f $c.Name, $c.Url, $LogDir, $SocLogDir) -ForegroundColor Red }
}
if (-not $allOk) { Write-Host 'Some v2 services did not become healthy. Check the log files above.' -ForegroundColor Yellow; exit 1 }
Write-Host ''
Write-Host 'PatchPilot v2 is running (complete copy inside patchpilot-v2):' -ForegroundColor Cyan
Write-Host '  Console       : http://127.0.0.1:4290/  (aisocbench frontend)' -ForegroundColor Green
Write-Host '  PatchPilot API: http://127.0.0.1:8012/  (docs: /docs, health: /healthz)' -ForegroundColor Green
Write-Host '  SOCBench API  : http://127.0.0.1:8100/api/health' -ForegroundColor Green
Write-Host '  AI agents     : http://127.0.0.1:8181/health' -ForegroundColor Green
Write-Host '  Worker        : http://127.0.0.1:4274/health' -ForegroundColor Green
Write-Host '  Login         : admin@example.test / SocAdmin@2026!' -ForegroundColor Green
Write-Host '  Stop with     : .\stop_v2.ps1' -ForegroundColor DarkGray
