<#
.SYNOPSIS
  Registers a Linux host as a REAL PatchPilot SSH target on this Windows machine.

.DESCRIPTION
  1. Adds the host's SSH key to secrets\known_hosts with ssh-keyscan (strict host-key check).
  2. Adds an entry for the host in secrets\targets.json using the PatchPilot private key
     (secrets\trivy-host_ed25519) and the least-privilege account "patchpilot" (sudo, no password).
  3. Runs the read-only probe scripts\check_targets.py to verify SSH + sudo work.
  After this, findings for this host use execution_mode = real (SSH) instead of the demo sandbox.

.EXAMPLE
  .\scripts\add_linux_target.ps1 -HostAddress 10.237.1.42 -Hostname trivy-host
  .\scripts\add_linux_target.ps1 -HostAddress 10.237.1.42 -Hostname trivy-host -User patchpilot -Port 22
  .\scripts\add_linux_target.ps1 -HostAddress 10.237.1.42 -Hostname trivy-host -SkipKeyscan -SkipProbe
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [Alias('Ip', 'Address')]
  [string]$HostAddress,
  [Parameter(Mandatory = $true)]
  [string]$Hostname,
  [string]$User = 'patchpilot',
  [int]$Port = 22,
  [string]$PrivateKeyFile = '',
  [switch]$SkipKeyscan,
  [switch]$SkipProbe
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Secrets = Join-Path $Root 'secrets'
New-Item -ItemType Directory -Force -Path $Secrets | Out-Null

if (-not $PrivateKeyFile) { $PrivateKeyFile = Join-Path $Secrets 'trivy-host_ed25519' }
if (-not (Test-Path $PrivateKeyFile)) { throw "Private key not found: $PrivateKeyFile (expected the PatchPilot SSH key)" }

$KnownHosts = Join-Path $Secrets 'known_hosts'
if (-not $SkipKeyscan) {
  Write-Host "==> Recording SSH host key: ssh-keyscan -p $Port -H $HostAddress"
  $lines = & ssh-keyscan -p $Port -T 10 -H $HostAddress 2>$null
  $keyLines = @($lines | Where-Object { $_ -and $_ -notmatch '^\s*#' })
  if (-not $keyLines) {
    Write-Host "    WARN: ssh-keyscan returned no host keys (is sshd running on $HostAddress and TCP $Port reachable from this machine?)" -ForegroundColor Yellow
  } else {
    $existing = @()
    if (Test-Path $KnownHosts) { $existing = @(Get-Content $KnownHosts -ErrorAction SilentlyContinue) }
    $new = @($keyLines | Where-Object { $existing -notcontains $_ })
    if ($new.Count -gt 0) { Add-Content -Path $KnownHosts -Value $new -Encoding ascii }
    Write-Host "    added $($new.Count) host key line(s) to secrets\known_hosts"
  }
}

$TargetsPath = Join-Path $Secrets 'targets.json'
$targets = @{}
if (Test-Path $TargetsPath) {
  $parsed = Get-Content $TargetsPath -Raw | ConvertFrom-Json
  if ($parsed) { $parsed.PSObject.Properties | ForEach-Object { $targets[$_.Name] = $_.Value } }
  Write-Host "==> Updating existing secrets\targets.json ($($targets.Count) existing target(s))"
} else {
  Write-Host '==> Creating secrets\targets.json'
}
$keyPath = $PrivateKeyFile -replace '\\', '/'
$knownPath = $KnownHosts -replace '\\', '/'
$targets[$Hostname] = [ordered]@{
  protocol       = 'ssh'
  host           = $HostAddress
  port           = [int]$Port
  username       = $User
  privateKeyFile = $keyPath
  useSudo        = $true
  knownHostsFile = $knownPath
}
($targets | ConvertTo-Json -Depth 6) | Set-Content -Path $TargetsPath -Encoding UTF8
Write-Host "    target '$Hostname' -> $User@${HostAddress}:$Port (real SSH transport)"

if (-not $SkipProbe) {
  $py = Join-Path $Root '.venv\Scripts\python.exe'
  if (-not (Test-Path $py)) { throw "Python venv not found at $py - run scripts\run_local.ps1 first." }
  Write-Host "==> Read-only probe: scripts\check_targets.py --hostname $Hostname"
  & $py (Join-Path $Root 'scripts\check_targets.py') --hostname $Hostname
  if ($LASTEXITCODE -ne 0) {
    Write-Host '    Probe failed. On the Linux host check: key authorised, /etc/sudoers.d/patchpilot installed, sshd running, firewall allows 10.237.1.15:22.' -ForegroundColor Yellow
    exit 1
  }
}

Write-Host ''
Write-Host 'Done. GET http://127.0.0.1:8002/api/transport shows the registered target.'
Write-Host 'New Trivy pushes for this host are scored by policy and patched for real over SSH when executed (zero-HITL + autopilot).'
