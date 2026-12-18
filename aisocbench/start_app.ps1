# PatchPilot v2: use the v2 launcher, which starts the complete stack on the v2 ports
# (frontend :4290, backend :8100, ai-agents :8181, worker :4274, PatchPilot backend :8012).
$v2 = Join-Path (Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)) 'start_v2.ps1'
if (-not (Test-Path $v2)) { throw "v2 launcher not found: $v2" }
& $v2
