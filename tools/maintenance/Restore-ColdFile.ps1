# 恢复本轮唯一获准转存的历史归档；默认核验，不覆盖不同内容，不执行归档内代码。
[CmdletBinding()]
param([switch]$Execute)
$ErrorActionPreference='Stop'
$Root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$IndexPath=Join-Path $Root 'runtime\maintenance\cold-files\unpacked-recovery-20261031.json'
$ExpectedSha='c827701e035aec17cc95fe5e1f346a06e12c9996899b46b904b67900bdc24f65'
$ExpectedBytes=290218824
function Ordinary([string]$Value) {
    $Full=[IO.Path]::GetFullPath($Value)
    $Current=$Full
    while($Current) {
        if(Test-Path -LiteralPath $Current) {
            $Item=Get-Item -LiteralPath $Current -Force
            if(($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'COLD_REPARSE_PATH'}
        }
        $Current=[IO.Path]::GetDirectoryName($Current)
    }
    return $Full
}
$Index=Get-Content -LiteralPath (Ordinary $IndexPath) -Raw -Encoding UTF8 | ConvertFrom-Json
if($Index.schema -cne 'workspace-cold-file/1' -or $Index.sha256 -cne $ExpectedSha -or $Index.bytes -ne $ExpectedBytes){throw 'COLD_INDEX_IDENTITY'}
if(-not[string]::Equals($Index.workspace,$Root,[StringComparison]::OrdinalIgnoreCase)){throw 'COLD_WORKSPACE_CHANGED'}
if($Index.original_relative_path -cne '_work/cleanup-successful-unpacked-20261031/unpacked-recovery.zip'){throw 'COLD_ORIGINAL_PATH'}
$Archive=Ordinary $Index.archive
$Allowed=Ordinary 'D:\ProjectArchives\quality-security-workspace'
if(-not $Archive.StartsWith($Allowed+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'COLD_ARCHIVE_OUTSIDE_APPROVED_ROOT'}
if((Get-Item -LiteralPath $Archive).Length -ne $ExpectedBytes -or (Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ExpectedSha){throw 'COLD_ARCHIVE_CHANGED'}
$Destination=Ordinary (Join-Path $Root $Index.original_relative_path.Replace('/','\'))
if(-not $Destination.StartsWith($Root+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'COLD_DESTINATION_ESCAPE'}
if(-not $Execute){@{verified=$true;archive=$Archive;restore_destination=$Destination;restored=$false}|ConvertTo-Json;return}
if(Test-Path -LiteralPath $Destination){
    if((Get-Item -LiteralPath $Destination).Length -ne $ExpectedBytes -or (Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ExpectedSha){throw 'COLD_DESTINATION_DIFFERENT_NO_OVERWRITE'}
    @{verified=$true;restored=$true;already_present=$true;destination=$Destination}|ConvertTo-Json;return
}
# 恢复也保留C盘原2GiB，不为读取旧归档而悄悄突破同一安全余量。
if((Get-PSDrive -Name C).Free -lt (2147483648+$ExpectedBytes)){throw 'COLD_RESTORE_NEEDS_SPACE_PLUS_2GIB'}
$Parent=Ordinary ([IO.Path]::GetDirectoryName($Destination))
New-Item -ItemType Directory -Path $Parent -Force | Out-Null
$Partial=Ordinary ($Destination+'.restore-'+[Guid]::NewGuid().ToString('N')+'.partial')
Copy-Item -LiteralPath $Archive -Destination $Partial
if((Get-Item -LiteralPath $Partial).Length -ne $ExpectedBytes -or (Get-FileHash -LiteralPath $Partial -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ExpectedSha){throw 'COLD_RESTORED_BYTES_CHANGED_PARTIAL_RETAINED'}
# 原生PowerShell单一shell内按已核绝对路径移动，不覆盖旧原件。
if(Test-Path -LiteralPath $Destination){throw 'COLD_DESTINATION_APPEARED'}
Move-Item -LiteralPath $Partial -Destination $Destination
@{verified=$true;restored=$true;already_present=$false;destination=$Destination}|ConvertTo-Json
