param(
    [Parameter(Mandatory=$true)]
    [ValidateSet('StopPrevious','Build','Start','Status','Stop')]
    [string]$Action,
    [string]$NodeExecutable = ''
)
# Explicit lifecycle only. No test, engine, prepare, migration or auto-upgrade.
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
$python = Join-Path $root 'env/d2/Scripts/python.exe'
if (-not (Test-Path -LiteralPath $python -PathType Leaf)) { throw 'Existing project Python is required.' }
Push-Location -LiteralPath $root
try {
    switch ($Action) {
        'StopPrevious' { & $python -X utf8 -B -m product_console stop --expected-version '0.17.0rc4' }
        'Build' {
            if (-not $NodeExecutable) { $NodeExecutable = Join-Path $env:USERPROFILE '.cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node.exe' }
            if (-not (Test-Path -LiteralPath $NodeExecutable -PathType Leaf)) { throw 'Supply the absolute Node path with -NodeExecutable.' }
            & $NodeExecutable (Join-Path $root 'frontend/build.mjs')
        }
        'Start' { & $python -X utf8 -B -m product_console start }
        'Status' { & $python -X utf8 -B -m product_console status }
        'Stop' { & $python -X utf8 -B -m product_console stop }
    }
    if ($LASTEXITCODE -ne 0) { throw "Action failed (exit $LASTEXITCODE). Retain original data; no automatic reset." }
} finally { Pop-Location }
