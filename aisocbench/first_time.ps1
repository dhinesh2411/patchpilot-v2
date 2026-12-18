$ErrorActionPreference = 'Stop'

$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RootDir

$envCandidates = @()
if ($env:SOC_ENV_FILE) {
    $envCandidates += if ([System.IO.Path]::IsPathRooted($env:SOC_ENV_FILE)) { $env:SOC_ENV_FILE } else { Join-Path $RootDir $env:SOC_ENV_FILE }
}
$envCandidates += (Join-Path $RootDir '.env'), (Join-Path $RootDir 'detections\.env')
foreach ($envFile in ($envCandidates | Select-Object -Unique)) {
    if (-not (Test-Path $envFile)) { continue }
    foreach ($rawLine in Get-Content -Path $envFile -Encoding UTF8) {
        $line = $rawLine.Trim()
        if (-not $line -or $line.StartsWith('#')) { continue }
        $idx = $line.IndexOf('=')
        if ($idx -le 0) { continue }
        $key = $line.Substring(0, $idx).Trim()
        if ($key -notmatch '^[A-Za-z_][A-Za-z0-9_]*$') { continue }
        $val = $line.Substring($idx + 1).Trim()
        if (($val.StartsWith('"') -and $val.EndsWith('"')) -or ($val.StartsWith("'") -and $val.EndsWith("'"))) {
            if ($val.Length -ge 2) { $val = $val.Substring(1, $val.Length - 2) }
        }
        if ($null -eq [Environment]::GetEnvironmentVariable($key, 'Process')) {
            [Environment]::SetEnvironmentVariable($key, $val, 'Process')
        }
    }
}

$portableNode = Join-Path $env:LOCALAPPDATA 'Programs\nodejs'
if ((Test-Path (Join-Path $portableNode 'node.exe')) -and $env:PATH -notlike "*$portableNode*") {
    $env:PATH = "$portableNode;$env:PATH"
}

if (-not $env:PYTHON_BIN) {
    $venvPython = Join-Path $RootDir '.venv\Scripts\python.exe'
    if (Test-Path $venvPython) {
        $PythonBin = $venvPython
    } else {
        $pythonCommand = Get-Command python -ErrorAction SilentlyContinue
        if (-not $pythonCommand) {
            throw 'Python 3.11 or newer is required. Install Python and ensure python.exe is on PATH.'
        }
        $PythonBin = $pythonCommand.Source
    }

    if (-not (Test-Path $venvPython)) {
        Write-Host '==> Creating virtual environment (.venv)...'
        & $PythonBin -m venv (Join-Path $RootDir '.venv')
        if ($LASTEXITCODE -ne 0) { throw 'Could not create the Python virtual environment.' }
    }
    $PythonBin = $venvPython
} else {
    $PythonBin = $env:PYTHON_BIN
}

$pythonVersion = & $PythonBin -c 'import sys; print(str(sys.version_info.major) + chr(46) + str(sys.version_info.minor))'
if ($LASTEXITCODE -ne 0) {
    throw "Could not determine Python version from $PythonBin."
}
if ([version]$pythonVersion -lt [version]'3.11') {
    throw "Python 3.11 or newer is required; found $pythonVersion."
}

$nodeCommand = Get-Command node -ErrorAction SilentlyContinue
$npmCommand = Get-Command npm.cmd -ErrorAction SilentlyContinue
if (-not $nodeCommand -or -not $npmCommand) {
    throw 'Node.js 24.7 or newer and npm are required. Install Node.js from https://nodejs.org/ and reopen PowerShell.'
}
$nodeVersion = (& $nodeCommand.Source --version).Trim().TrimStart('v')
if ([version]$nodeVersion -lt [version]'24.7') {
    throw "Node.js 24.7 or newer is required; found $nodeVersion."
}

$env:SOC_DB = if ($env:SOC_DB) { $env:SOC_DB } else { Join-Path $RootDir 'data\local\investigations.db' }
$env:SOC_LOGIN_FILE = if ($env:SOC_LOGIN_FILE) { $env:SOC_LOGIN_FILE } else { Join-Path $RootDir 'secrets\local\login.json' }
$tenant = if ($env:SOC_TENANT) { $env:SOC_TENANT } else { 'local' }
$email = if ($env:SOC_ADMIN_EMAIL) { $env:SOC_ADMIN_EMAIL } else { 'admin@example.test' }
$env:PYTHONPATH = Join-Path $RootDir 'backend'

Write-Host '==> Installing Python dependencies...'
& $PythonBin -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) { throw 'Could not upgrade pip.' }
& $PythonBin -m pip install -r (Join-Path $RootDir 'backend\requirements.txt')
if ($LASTEXITCODE -ne 0) { throw 'Could not install backend Python dependencies.' }
& $PythonBin -m pip install -r (Join-Path $RootDir 'ai-agents\requirements.txt')
if ($LASTEXITCODE -ne 0) { throw 'Could not install inference Python dependencies.' }

Write-Host '==> Installing Node dependencies...'
& $npmCommand.Source ci --prefix (Join-Path $RootDir 'workers')
if ($LASTEXITCODE -ne 0) { throw 'Could not install worker Node dependencies.' }
& $npmCommand.Source ci --prefix (Join-Path $RootDir 'frontend')
if ($LASTEXITCODE -ne 0) { throw 'Could not install frontend Node dependencies.' }

Write-Host '==> Preparing database and migrations...'
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $env:SOC_DB) | Out-Null
& $PythonBin -m app.manage migrate
if ($LASTEXITCODE -ne 0) { throw 'Database migrations failed.' }

$hasUsers = & $PythonBin -c "import os, sqlite3; c=sqlite3.connect(os.environ['SOC_DB']); print('1' if c.execute('SELECT 1 FROM users LIMIT 1').fetchone() else '0')"
if ($LASTEXITCODE -ne 0) { throw 'Could not inspect the local user database.' }
if ($hasUsers.Trim() -eq '0') {
    $password = if ($env:SOC_INITIAL_PASSWORD) { $env:SOC_INITIAL_PASSWORD } elseif ($env:SOC_ADMIN_PASSWORD) { $env:SOC_ADMIN_PASSWORD } else { 'admin-local-dev-2026' }
    Write-Host "==> Provisioning initial tenant_admin ($email in tenant '$tenant')..."
    $env:SOC_INITIAL_PASSWORD = $password
    try {
        & $PythonBin -m app.manage provision --tenant $tenant --email $email --role tenant_admin
        if ($LASTEXITCODE -ne 0) { throw 'Could not provision the initial administrator.' }
    } finally {
        Remove-Item Env:\SOC_INITIAL_PASSWORD -ErrorAction SilentlyContinue
    }

    $loginDir = Split-Path -Parent $env:SOC_LOGIN_FILE
    New-Item -ItemType Directory -Force -Path $loginDir | Out-Null
    $loginJson = (@{ tenant = $tenant; email = $email; password = $password } | ConvertTo-Json) + "`n"
    [System.IO.File]::WriteAllText($env:SOC_LOGIN_FILE, $loginJson, [System.Text.UTF8Encoding]::new($false))
    Write-Host "==> Saved local login credentials to $($env:SOC_LOGIN_FILE)"
} else {
    Write-Host "==> Existing account(s) found in $($env:SOC_DB); skipping user provisioning."
}

Write-Host '==> First-time setup complete. Run .\start_dashboard.ps1 to launch the workbench.'
