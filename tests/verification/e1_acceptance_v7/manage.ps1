# 具名E1阶段的显式管理入口，有真实子进程副作用；本次只注释，未调用任何Phase。
[CmdletBinding()]
param(
    [ValidateSet('Adapter32','Materialize','Public100','Engine80')][string]$Phase,
    [string]$Plan,
    [string]$MaterializedBinding,
    [string]$PublicReceipt,
    [string]$RunId,
    [string]$AuthorBindingSha256,
    [string]$ApprovalFile,
    [string]$ApprovalSha256
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# Explicit invocation only. No installer, dot-sourced helpers, or global settings.
# 先要求阶段、运行ID、作者绑定与外部批准摘要；缺一个就不派发，脚本自身不签发批准。
if ([string]::IsNullOrWhiteSpace($Phase) -or
    $RunId -notmatch '^[a-z0-9][a-z0-9-]{0,63}$' -or
    $AuthorBindingSha256 -notmatch '^[0-9a-f]{64}$' -or
    $ApprovalSha256 -notmatch '^[0-9a-f]{64}$' -or
    [string]::IsNullOrWhiteSpace($ApprovalFile)) {
    throw 'Explicit phase, run, actual author binding, and externally supplied approval receipt are required. No action taken.'
}
# 根目录按脚本位置固定，并核当前启动目录一致；不自动挑其他副本。
$Root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
if ([IO.Path]::GetFullPath((Get-Location).ProviderPath) -ne $Root) {
    throw 'Start from the frozen project root; no alternate copy is selected.'
}
$Python = Join-Path $Root 'env/d2/Scripts/python.exe'
$Collector = Join-Path $PSScriptRoot 'collect_once.py'
if (-not [IO.File]::Exists($Python)) { throw 'Existing host Python is missing; installation is not authorized.' }
if ([string]::IsNullOrWhiteSpace($Plan)) {
    $Plan = Join-Path $Root '规划/冻结计划/D59_E1_environment_acceptance_plan_v1.json'
}
# 使用已存在解释器及独立／禁site／禁字节码选项，参数数组传递，缺解释器不自动安装。
$Arguments = @('-I','-S','-B','-X','utf8',$Collector,'--host-phase',$Phase,
    '--root',$Root,'--plan',$Plan,'--run-id',$RunId,
    '--author-sha',$AuthorBindingSha256,'--approval-file',$ApprovalFile,
    '--approval-sha',$ApprovalSha256)
if ($MaterializedBinding) { $Arguments += @('--materialized-binding',$MaterializedBinding) }
if ($PublicReceipt) { $Arguments += @('--public-receipt',$PublicReceipt) }
# 只在全部显式参数就绪后调用同目录collector；退出码必须真实观察，未观察不能补0。
& $Python @Arguments
$ObservedExitCode = $LASTEXITCODE
if ($null -eq $ObservedExitCode) { throw 'Host observer exit code was not observed.' }
exit $ObservedExitCode
