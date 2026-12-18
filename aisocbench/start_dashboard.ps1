# PatchPilot v2: this copied aisocbench stack is configured for the v2 ports via ..\start_v2.ps1
# (frontend :4290, backend :8100, ai-agents :8181, worker :4274, PatchPilot backend :8012).
# The original stack on :4190 / :8000 / :8002 / :4174 / :8081 belongs to the original folders and is
# intentionally not started from this copy.
$v2 = Join-Path (Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)) 'start_v2.ps1'
if (-not (Test-Path $v2)) { throw "v2 launcher not found: $v2" }
& $v2
