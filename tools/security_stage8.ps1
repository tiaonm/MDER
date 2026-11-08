param(
    [Parameter(Mandatory=$true)]
    [ValidateSet('StopPrevious','Check','CheckRelated','Build','PrepareEngine','ToolStatus','Start','Status','Stop')]
    [string]$Action,
    [string]$Downloads = 'D:\SecuritySamples\Stage8-20261030\downloads',
    [string]$NodeExecutable = ''
)
# User-invoked actions only. No action automatically runs another action.
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
$python = Join-Path $root 'env/d2/Scripts/python.exe'
if (-not (Test-Path -LiteralPath $python -PathType Leaf)) { throw 'Existing project Python is required.' }
function Require-Exit {
    if ($LASTEXITCODE -ne 0) { throw "Action failed (exit $LASTEXITCODE). Retain originals and report the error." }
}
function Require-Node {
    if (-not $script:NodeExecutable) {
        $script:NodeExecutable = Join-Path $env:USERPROFILE '.cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node.exe'
    }
    if (-not (Test-Path -LiteralPath $script:NodeExecutable -PathType Leaf)) {
        throw 'Supply an existing absolute Node path with -NodeExecutable. No automatic install.'
    }
}
Push-Location -LiteralPath $root
try {
    switch ($Action) {
        'StopPrevious' {
            & $python -X utf8 -B -m product_console stop --expected-version '0.20.0rc1'
            Require-Exit
        }
        'Check' {
            Require-Node
            & $python -X utf8 -B -m unittest verification.test_d31_http -v
            Require-Exit
            & $script:NodeExecutable --test (Join-Path $root 'verification/test_d31_http_intake.mjs')
            Require-Exit
        }
        'Build' {
            Require-Node
            $backup = Join-Path $root ('runtime/d31/build-backups/' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $backup | Out-Null
            $members = @()
            foreach ($relative in @('product_console/static/security.js','product_console/static/security.css','frontend/build-meta.json')) {
                $source = Join-Path $root $relative
                if (Test-Path -LiteralPath $source -PathType Leaf) {
                    $filename = $relative.Replace('/','__')
                    Copy-Item -LiteralPath $source -Destination (Join-Path $backup $filename)
                    $members += [pscustomobject]@{path=$relative; backup=$filename; sha256=(Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant()}
                }
            }
            ConvertTo-Json -InputObject @($members) -Depth 4 |
                Set-Content -LiteralPath (Join-Path $backup 'manifest.json') -Encoding UTF8
            Write-Host ('Previous generated assets retained: ' + $backup)
            & $script:NodeExecutable (Join-Path $root 'frontend/build.mjs')
            Require-Exit
        }
        'CheckRelated' {
            & $python -X utf8 -B -m unittest verification.test_d26_docker_preparation verification.test_d26_image_identity verification.test_d26_environment_profile verification.test_d27_findings verification.test_d28_assessments verification.test_d29_retests -v
            Require-Exit
        }
        'PrepareEngine' {
            & $python -X utf8 -B -m product_console.security.http_prepare --downloads $Downloads --execute
            Require-Exit
        }
        'ToolStatus' {
            & $python -X utf8 -B -m product_console.security.http_prepare --status
            Require-Exit
        }
        'Start' {
            & $python -X utf8 -B -m product_console start
            Require-Exit
        }
        'Status' {
            & $python -X utf8 -B -m product_console status
            Require-Exit
        }
        'Stop' {
            & $python -X utf8 -B -m product_console stop
            Require-Exit
        }
    }
} finally { Pop-Location }

