# Stops the PatchPilot v2 stack (ports 8012, 8100, 8181, 4274, 4290) started from this folder.
# The original stack on 4190 / 8000 / 8002 / 4174 / 8081 is not touched.
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Ports = @(8012, 8100, 8181, 4274, 4290)
$stopped = @()
$pidFile = Join-Path $Root 'data\logs\v2-stack.pids'
if (Test-Path $pidFile) {
    try {
        $saved = Get-Content $pidFile -Raw | ConvertFrom-Json
        foreach ($prop in $saved.PSObject.Properties) {
            $proc = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessId -eq $prop.Value }
            if ($proc) {
                Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
                $stopped += "$($prop.Name) (PID $($proc.ProcessId))"
            }
        }
    } catch {}
    Remove-Item $pidFile -Force -ErrorAction SilentlyContinue
}
foreach ($conn in (Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -in $Ports })) {
    $proc = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessId -eq $conn.OwningProcess }
    if ($proc) {
        Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
        if (-not ($stopped -match "PID $($proc.ProcessId)")) { $stopped += "port $($conn.LocalPort) (PID $($proc.ProcessId))" }
    }
}
if ($stopped.Count) { Write-Host "Stopped v2 services: $($stopped -join ', ')" }
else { Write-Host 'No v2 services were running.' }
