param(
    [Parameter(Mandatory=$true)]
    [ValidateSet('StopPrevious','Build','Start','Prepare','Check','Stop','Status')]
    [string]$Action,
    [string]$NodeExecutable = ''
)
$ErrorActionPreference = 'Stop'
$stageRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
$stagePython = Join-Path $stageRoot 'env/d2/Scripts/python.exe'
if (-not (Test-Path -LiteralPath $stagePython -PathType Leaf)) {
    throw '缺少项目既有Python环境；本脚本不会自动安装。'
}
Push-Location -LiteralPath $stageRoot
try {
    switch ($Action) {
        'StopPrevious' {
            $previousRelease = Join-Path $stageRoot 'releases/product-console-0.14.0rc1/product_console/__main__.py'
            if (-not (Test-Path -LiteralPath $previousRelease -PathType Leaf)) { throw '找不到旧版生命周期代码，未尝试替代停止。' }
            # Reconcile expired cold-service markers before the frozen stop
            # path. This does not start services or manufacture exit journals.
            & $stagePython -X utf8 -B -m product_console.security.service_recovery --root $stageRoot --expected-version '0.14.0rc1' --execute
            if ($LASTEXITCODE -ne 0) { throw 'Expired service marker recovery was not confirmed; retain the output and do not continue.' }
            $stopCode = 'import sys,json; from pathlib import Path; r=Path.cwd(); sys.path.insert(0,str(r/sys.argv[1])); from product_console.__main__ import ConsoleLifecycle; print(json.dumps(ConsoleLifecycle(r).stop(),ensure_ascii=False))'
            & $stagePython -X utf8 -B -c $stopCode 'releases/product-console-0.14.0rc1'
        }
        'Build' {
            if (-not $NodeExecutable) {
                $NodeExecutable = Join-Path $env:USERPROFILE '.cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node.exe'
            }
            if (-not (Test-Path -LiteralPath $NodeExecutable -PathType Leaf)) { throw '请通过-NodeExecutable提供本机Node可执行文件路径。' }
            & $NodeExecutable (Join-Path $stageRoot 'frontend/build.mjs')
        }
        'Start' { & $stagePython -X utf8 -B -m product_console start }
        'Prepare' { & $stagePython -X utf8 -B -m product_console.security.manage prepare --execute }
        'Check' { & $stagePython -X utf8 -B -m unittest verification.test_d24_security -v }
        'Stop' { & $stagePython -X utf8 -B -m product_console stop }
        'Status' { & $stagePython -X utf8 -B -m product_console status }
    }
    if ($LASTEXITCODE -ne 0) { throw "所选用户操作失败（退出码 $LASTEXITCODE），请保留输出及恢复回执；未自动重建数据库或强制结束进程。" }
}
finally { Pop-Location }
