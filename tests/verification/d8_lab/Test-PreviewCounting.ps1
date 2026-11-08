[CmdletBinding()]
param([string]$WorkspaceRoot=(Get-Location).Path,[string]$ToolPath=(Join-Path (Get-Location) 'tools/security_delivery_v2'),[Parameter(Mandatory)][string]$ResultPath)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$module=Import-Module (Join-Path $ToolPath 'SecurityV2.psm1') -Force -PassThru
$checks=[Collections.Generic.List[object]]::new()
function Test-Check([string]$Name,[scriptblock]$Body){
    $ok=$false
    try {$ok=(& $Body) -eq $true} catch {$ok=$false}
    $checks.Add([ordered]@{name=$Name;passed=$ok;scope='offline helper fixtures only'})
}
function New-Example([string]$Origin,[string]$Code,[string]$Label,[int]$Count){
    return @{analysis_id='counting-fixture';sample_id='V';evidence_origin=$Origin;real_sample_executions=$Count;raw_code='confirmed_in_lab';raw_verdict='实验确认';normalized_code=$Code;verdict=$Label;candidate=$false;retest=@{status='not_bound'};generated_at='2026-10-25T00:00:00Z'}
}
$fixture=& $module {param($r) ConvertTo-D8PreviewItem $r ('a'*64)} (New-Example 'offline_fixture' 'finding' '发现' 0)
$real=& $module {param($r) ConvertTo-D8PreviewItem $r ('b'*64)} (New-Example 'controlled_run' 'no_finding' '本方法未发现' 1)
Test-Check 'fixture_normalized_fields_are_null' {$null -eq $fixture.normalized_code -and $null -eq $fixture.normalized_verdict}
Test-Check 'fixture_keeps_raw_verdict_and_separate_fixture_evaluation' {$fixture.raw_verdict -ceq '实验确认' -and $fixture.fixture_evaluation.code -ceq 'finding'}
Test-Check 'fixture_only_has_zero_real_denominator_and_no_real_counts' {
    $group=& $module {param($items) Get-D8PreviewGroup $items @('V','N','F','I')} @($fixture)
    $group.denominator -eq 0 -and $group.offline_fixture_count -eq 1 -and @($group.counts.Values|Where-Object {$null -ne $_}).Count -eq 0
}
Test-Check 'mixed_input_counts_only_real_execution' {
    $group=& $module {param($items) Get-D8PreviewGroup $items @('V','N','F','I')} @($fixture,$real)
    $group.denominator -eq 1 -and $group.counts.finding -eq 0 -and $group.counts.no_finding -eq 1 -and $group.offline_fixture_count -eq 1
}
Test-Check 'fixture_with_injected_real_summary_code_is_rejected' {
    $copy=@{};foreach($k in $fixture.Keys){$copy[$k]=$fixture[$k]};$copy.normalized_code='finding'
    try {$null=& $module {param($items) Get-D8PreviewGroup $items @('V','N','F','I')} @($copy);$false}catch{$_.ToString().Contains('fixture_has_real_summary_value')}
}
Test-Check 'origin_execution_count_mismatch_is_rejected' {
    try {$null=& $module {param($r) ConvertTo-D8PreviewItem $r ('a'*64)} (New-Example 'offline_fixture' 'finding' '发现' 1);$false}catch{$_.ToString().Contains('origin_execution_count_mismatch')}
}
Test-Check 'unknown_origin_cannot_enter_summary' {
    try {$null=& $module {param($r) ConvertTo-D8PreviewItem $r ('a'*64)} (New-Example 'unknown' 'finding' '发现' 0);$false}catch{$_.ToString().Contains('origin_execution_count_mismatch')}
}
Test-Check 'preview_cannot_write_under_formal_delivery_directory' {
    $outside=Join-Path $WorkspaceRoot 'runtime/security-delivery/forbidden-preview'
    try {$null=New-SecurityV2Preview -WorkspaceRoot $WorkspaceRoot -D8Archives @('unused') -D8Sha256 @('unused') -OutputDirectory $outside;$false}catch{$_.ToString().Contains('preview_output_outside_offline_preview') -and -not(Test-Path -LiteralPath $outside)}
}
$result=[ordered]@{schema='d8-preview-counting-checks/v1';checks=$checks.ToArray();module_sha256=(Get-FileHash -LiteralPath (Join-Path $ToolPath 'SecurityV2.psm1') -Algorithm SHA256).Hash.ToLowerInvariant();real_sample_executions=0;target_requests=0;note='controlled_run in unit fixtures is a counting input only, never a real run receipt'}
if(Test-Path -LiteralPath $ResultPath){throw 'refuse test result overwrite'}
$result|ConvertTo-Json -Depth 12|Set-Content -LiteralPath $ResultPath -Encoding utf8NoBOM
$result|ConvertTo-Json -Depth 12
if(@($checks|Where-Object {!$_.passed}).Count){exit 1}
