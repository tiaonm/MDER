param(
    [Parameter(Mandatory=$true)]
    [ValidateSet('StopPrevious','Build','Start','Prepare','InstallTool','ToolStatus','Check','Stop','Status')]
    [string]$Action,
    [string]$NodeExecutable = ''
)
# ASCII-only: compatible with Windows PowerShell without an encoding rewrite.
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
$python = Join-Path $root 'env/d2/Scripts/python.exe'
if (-not (Test-Path -LiteralPath $python -PathType Leaf)) { throw 'Existing project Python is missing.' }
Push-Location -LiteralPath $root
try {
    switch ($Action) {
        'StopPrevious' { & $python -X utf8 -B -m product_console stop --expected-version '0.15.0rc1' }
        'Build' {
            if (-not $NodeExecutable) { $NodeExecutable = Join-Path $env:USERPROFILE '.cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node.exe' }
            if (-not (Test-Path -LiteralPath $NodeExecutable -PathType Leaf)) { throw 'Supply the absolute Node path with -NodeExecutable.' }
            & $NodeExecutable (Join-Path $root 'frontend/build.mjs')
        }
        'Start' { & $python -X utf8 -B -m product_console start }
        'Prepare' { & $python -X utf8 -B -m product_console.security.manage prepare --stage3 --execute }
        'InstallTool' { & $python -X utf8 -B -m product_console.security.osv_cli install --execute }
        'ToolStatus' { & $python -X utf8 -B -m product_console.security.osv_cli status }
        'Check' { & $python -X utf8 -B -m unittest verification.test_d25_osv -v }
        'Stop' { & $python -X utf8 -B -m product_console stop }
        'Status' { & $python -X utf8 -B -m product_console status }
    }
    if ($LASTEXITCODE -ne 0) { throw "Action failed (exit $LASTEXITCODE). Retain the output. No automatic reset or forced cleanup." }
} finally { Pop-Location }
