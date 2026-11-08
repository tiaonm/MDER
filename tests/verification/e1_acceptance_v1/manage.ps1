[CmdletBinding()]
param(
    [ValidateSet('Materialize','Public100','Engine80')][string]$Phase,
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
if ([string]::IsNullOrWhiteSpace($Phase) -or
    $RunId -notmatch '^[a-z0-9][a-z0-9-]{0,63}$' -or
    $AuthorBindingSha256 -notmatch '^[0-9a-f]{64}$' -or
    $ApprovalSha256 -notmatch '^[0-9a-f]{64}$' -or
    [string]::IsNullOrWhiteSpace($ApprovalFile)) {
    throw 'Explicit phase, run, actual author binding, and externally supplied approval receipt are required. No action taken.'
}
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
$Arguments = @('-I','-S','-B','-X','utf8',$Collector,'--host-phase',$Phase,
    '--root',$Root,'--plan',$Plan,'--run-id',$RunId,
    '--author-sha',$AuthorBindingSha256,'--approval-file',$ApprovalFile,
    '--approval-sha',$ApprovalSha256)
if ($MaterializedBinding) { $Arguments += @('--materialized-binding',$MaterializedBinding) }
if ($PublicReceipt) { $Arguments += @('--public-receipt',$PublicReceipt) }
& $Python @Arguments
$ObservedExitCode = $LASTEXITCODE
if ($null -eq $ObservedExitCode) { throw 'Host observer exit code was not observed.' }
exit $ObservedExitCode
