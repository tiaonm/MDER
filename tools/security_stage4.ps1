param(
    [Parameter(Mandatory=$true)]
    [ValidateSet('StopPrevious','Build','Start','Status','PrepareEngine','ConfirmEngine','ToolStatus','Check','Stop')]
    [string]$Action,
    [string]$NodeExecutable = ''
)
# ASCII-only to avoid Windows PowerShell encoding ambiguity.
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
$python = Join-Path $root 'env/d2/Scripts/python.exe'
if (-not (Test-Path -LiteralPath $python -PathType Leaf)) { throw 'Existing project Python is required.' }
Push-Location -LiteralPath $root
try {
    switch ($Action) {
        'StopPrevious' { & $python -X utf8 -B -m product_console stop --expected-version '0.16.0rc3' }
        'Build' {
            if (-not $NodeExecutable) { $NodeExecutable = Join-Path $env:USERPROFILE '.cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node.exe' }
            if (-not (Test-Path -LiteralPath $NodeExecutable -PathType Leaf)) { throw 'Supply the absolute Node path with -NodeExecutable.' }
            & $NodeExecutable (Join-Path $root 'frontend/build.mjs')
        }
        'Start' { & $python -X utf8 -B -m product_console start }
        'Status' { & $python -X utf8 -B -m product_console status }
        'PrepareEngine' { & $python -X utf8 -B -m product_console.security.semgrep_cli prepare --execute }
        'ConfirmEngine' { & $python -X utf8 -B -m product_console.security.semgrep_cli prepare --local-only --execute }
        'ToolStatus' { & $python -X utf8 -B -m product_console.security.semgrep_cli status }
        'Check' { & $python -X utf8 -B -m unittest verification.test_d26_semgrep -v }
        'Stop' { & $python -X utf8 -B -m product_console stop }
    }
    if ($LASTEXITCODE -ne 0) { throw "Action failed (exit $LASTEXITCODE). Retain originals; no automatic reset." }
} finally { Pop-Location }
