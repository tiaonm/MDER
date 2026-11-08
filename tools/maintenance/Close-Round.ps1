# 每轮一个入口：按既定政策批量计划/归档/移除，不逐文件让用户选择。
[CmdletBinding()]
param([switch]$Execute)
$ErrorActionPreference='Stop'
$Root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$Python=Join-Path $Root 'env\d2\Scripts\python.exe'
$Tool=Join-Path $PSScriptRoot 'retention.py'
$Plan=& $Python -I -B -X utf8 $Tool plan | ConvertFrom-Json
if($LASTEXITCODE -ne 0){throw 'RETENTION_PLAN_FAILED'}
if(-not $Execute){$Plan | ConvertTo-Json;return}
if(-not $Plan.guard_clear){throw 'CURRENT_ACTIVITY_OR_UNRESOLVED_RESPONSIBILITY_HELD'}
if($Plan.eligible_units -eq 0){$Plan | ConvertTo-Json;return}
$Archive=& $Python -I -B -X utf8 $Tool archive --plan $Plan.plan | ConvertFrom-Json
if($LASTEXITCODE -ne 0 -or -not $Archive.verified){throw 'ARCHIVE_NOT_VERIFIED_NO_REMOVAL'}
& (Join-Path $PSScriptRoot 'Apply-RetentionPlan.ps1') -Receipt $Archive.receipt -Execute
