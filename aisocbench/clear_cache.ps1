[CmdletBinding()]
param(
    [Alias('n')]
    [switch]$DryRun,
    [Alias('h')]
    [switch]$Help,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ExtraArgs
)

$ErrorActionPreference = 'Stop'

$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if ([string]::IsNullOrWhiteSpace($RootDir) -or $RootDir -eq [System.IO.Path]::GetPathRoot($RootDir)) {
    [Console]::Error.WriteLine("Error: refusing to run with unsafe ROOT_DIR='$RootDir'.")
    exit 1
}

$isDryRun = [bool]$DryRun
$showHelp = [bool]$Help

foreach ($arg in ($ExtraArgs | Where-Object { $null -ne $_ })) {
    switch ($arg) {
        '--dry-run' { $isDryRun = $true }
        '-n'        { $isDryRun = $true }
        '--help'    { $showHelp = $true }
        '-h'        { $showHelp = $true }
        default {
            [Console]::Error.WriteLine("Error: unknown option '$arg'. Use --help for usage.")
            exit 1
        }
    }
}

if ($showHelp) {
    Write-Output @'
Usage: .\clear_cache.ps1 [-DryRun|-n|--dry-run] [-Help|-h|--help]

Clears local runtime data, databases, secrets, build artifacts, and caches
while preserving .venv, node_modules, .env, .git, .worktrees, and tracked source files.

Options:
  -n, -DryRun, --dry-run   Show what would be removed without deleting anything
  -h, -Help, --help        Show this help message
'@
    exit 0
}

$prunedNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
foreach ($name in @('.git', '.venv', 'node_modules', '.worktrees')) {
    [void]$prunedNames.Add($name)
}

$targetDirNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
foreach ($name in @(
    '__pycache__', '.pytest_cache', '.ruff_cache', '.mypy_cache',
    'dist', '.vite', '.vitest', '.cache', 'coverage', 'htmlcov',
    'artifacts', 'playwright-report', 'test-results', '.eggs'
)) {
    [void]$targetDirNames.Add($name)
}

$targetFileNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
foreach ($name in @('.eslintcache', '.coverage')) {
    [void]$targetFileNames.Add($name)
}

$targetFileSuffixes = @(
    '.pyc', '.pyo', '.tsbuildinfo',
    '.db', '.db-wal', '.db-shm', '.db-journal',
    '.sqlite', '.sqlite3',
    '.sqlite-wal', '.sqlite-shm', '.sqlite-journal',
    '.sqlite3-wal', '.sqlite3-shm', '.sqlite3-journal'
)

function Test-TargetFileName {
    param([string]$Name)
    if ($targetFileNames.Contains($Name) -or $Name.StartsWith('.coverage.', [System.StringComparison]::Ordinal)) {
        return $true
    }
    foreach ($suffix in $targetFileSuffixes) {
        if ($Name.EndsWith($suffix, [System.StringComparison]::Ordinal)) {
            return $true
        }
    }
    return $false
}

$targets = [System.Collections.Generic.List[string]]::new()

foreach ($rel in @('data', 'secrets')) {
    if (Test-Path -LiteralPath (Join-Path $RootDir $rel)) {
        $targets.Add($rel)
    }
}

$stack = [System.Collections.Generic.Stack[string]]::new()
$stack.Push($RootDir)

while ($stack.Count -gt 0) {
    $current = $stack.Pop()
    $isRoot = ($current -eq $RootDir)

    foreach ($dirPath in [System.IO.Directory]::GetDirectories($current)) {
        $name = [System.IO.Path]::GetFileName($dirPath)
        if ($prunedNames.Contains($name) -or ($isRoot -and ($name -eq 'data' -or $name -eq 'secrets'))) {
            continue
        }
        if ($targetDirNames.Contains($name) -or $name.EndsWith('.egg-info', [System.StringComparison]::Ordinal)) {
            $relPath = $dirPath.Substring($RootDir.Length).TrimStart('\', '/')
            $targets.Add($relPath)
            continue
        }
        $stack.Push($dirPath)
    }

    foreach ($filePath in [System.IO.Directory]::GetFiles($current)) {
        $name = [System.IO.Path]::GetFileName($filePath)
        if (Test-TargetFileName -Name $name) {
            $relPath = $filePath.Substring($RootDir.Length).TrimStart('\', '/')
            $targets.Add($relPath)
        }
    }
}

if ($isDryRun) {
    Write-Output "==> Dry run: inspecting caches and local data in $RootDir..."
} else {
    Write-Output "==> Clearing caches and local data in $RootDir..."
}

$count = 0
foreach ($relPath in $targets) {
    $fullPath = Join-Path $RootDir $relPath
    if ($isDryRun) {
        Write-Output "  [dry-run] $relPath"
    } else {
        Remove-Item -LiteralPath $fullPath -Recurse -Force
        Write-Output "  removed: $relPath"
    }
    $count++
}

if ($isDryRun) {
    Write-Output "==> Dry run complete ($count item(s) would be removed)."
} else {
    Write-Output "==> Fresh start clean complete ($count item(s) removed)."
    Write-Output '==> Preserved: .venv, node_modules, .env*, and tracked source files.'
    Write-Output '==> Run .\first_time.ps1 to re-initialize the database and local credentials.'
}
