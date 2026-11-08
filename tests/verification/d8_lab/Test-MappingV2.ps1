[CmdletBinding()]
param([string]$WorkspaceRoot=(Get-Location).Path,[string]$ToolPath=(Join-Path (Get-Location).Path 'tools/security_delivery_v2'))
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$old=Join-Path $WorkspaceRoot 'releases/security-delivery-0.1.0rc1/mapping.v1.json'
$diag=Join-Path $WorkspaceRoot ('runtime/d8/mapping-checks/'+[Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($diag)|Out-Null
$cases=@(
 @{name='old_eight_edges_and_new_four_edges_preserved';change=$null;reject=$false},
 @{name='edited_old_edge_rejected';change={param($m)$m.d6['命中']='no_finding'};reject=$true},
 @{name='extra_mapping_field_rejected';change={param($m)$m.extra=$true};reject=$true},
 @{name='missing_d8_edge_rejected';change={param($m)$m.d8.Remove('not_run')};reject=$true},
 @{name='missing_evidence_not_promoted';change={param($m)$m.d8.inconclusive='finding'};reject=$true},
 @{name='native_evaluation_cannot_be_claimed';change={param($m)$m.native_evaluation=$true};reject=$true}
)
$results=@()
foreach ($case in $cases) {
 $folder=Join-Path $diag $case.name;[IO.Directory]::CreateDirectory($folder)|Out-Null
 Copy-Item -LiteralPath (Join-Path $ToolPath 'SecurityV2.psm1') -Destination (Join-Path $folder 'SecurityV2.psm1')
 $map=Get-Content -LiteralPath (Join-Path $ToolPath 'mapping.v2.json') -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable
 if ($null -ne $case.change) {$null=& $case.change $map}
 $map | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath (Join-Path $folder 'mapping.v2.json') -Encoding utf8
 Import-Module (Join-Path $folder 'SecurityV2.psm1') -Force
 $rejected=$false
 try {$result=Read-V2Mapping $old;if ($result.d6.Count+$result.d7.Count -ne 8 -or $result.d8.Count -ne 4) {throw 'edge count'}} catch {$rejected=$true}
 $results+= [ordered]@{name=$case.name;passed=($rejected -eq $case.reject);expected_rejection=$case.reject}
 Remove-Module SecurityV2
}
$output=[ordered]@{schema='security-v2-mapping-checks/v1';checks=$results;target_requests=0;scope='offline copied mapping fixtures; diagnostic files retained'}
$output | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $diag 'result.json') -Encoding utf8
$output | ConvertTo-Json -Depth 8
Write-Output ('CHECK_ROOT='+$diag)
if (@($results | Where-Object {!$_.passed}).Count) {exit 1}
