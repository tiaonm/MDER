# 只移除已逐成员核验的冷归档热副本；不改Docker/WSL/代理，不按文件名猜缓存。
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Receipt,[switch]$Execute)
$ErrorActionPreference='Stop'
$Root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$Python=Join-Path $Root 'env\d2\Scripts\python.exe'
$Tool=Join-Path $PSScriptRoot 'retention.py'
$MaintenanceRoot=Join-Path $Root 'runtime\maintenance'
function Assert-Ordinary([string]$Path){
    $Item=Get-Item -LiteralPath $Path -Force
    for($Cursor=$Item;$null -ne $Cursor;){
        if(($Cursor.Attributes -band [IO.FileAttributes]::ReparsePoint)-ne 0){throw 'REPARSE_POINT'}
        $Cursor=if($Cursor -is [IO.FileInfo]){$Cursor.Directory}else{$Cursor.Parent}
    }
    return $Item
}
function Assert-Unit([string]$Relative){
    $Patterns=@('^releases/[^/]+/[^/]+\.zip$',
      '^runtime/security/native-engine/v1/compositions/[^/]+/(?!composition-manifest\.json$|context-manifest\.json$)[^/]+$',
      '^runtime/d31/preparation/[0-9a-f]{32}/tool-context/jre\.tar$',
      '^runtime/d[0-9]+/[^/]+/.+$')
    if(-not ($Patterns | Where-Object {$Relative -cmatch $_})){throw 'UNIT_NOT_REGISTERED'}
    if($Relative.Contains('..') -or $Relative.Contains('\') -or $Relative.Contains(':')){throw 'UNSAFE_RELATIVE_PATH'}
    $Full=[IO.Path]::GetFullPath((Join-Path $Root $Relative))
    if(-not $Full.StartsWith($Root+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'OUTSIDE_WORKSPACE'}
    return $Full
}
$Receipt=(Resolve-Path -LiteralPath $Receipt).Path
if(-not $Receipt.StartsWith($MaintenanceRoot+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'UNOWNED_RECEIPT'}
$Lock=[IO.File]::Open((Join-Path $MaintenanceRoot 'maintenance.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
$ArchiveLease=$null
$Out=Join-Path $MaintenanceRoot ('removal-'+(Get-Date -Format 'yyyyMMdd-HHmmss')+'-'+[Guid]::NewGuid().ToString('N').Substring(0,8)+'.json')
$Removed=[Collections.Generic.List[object]]::new();$Before=[IO.DriveInfo]::new('C:\').AvailableFreeSpace
try{
    $TicketPath=(& $Python -I -B -X utf8 $Tool ticket --receipt $Receipt --resume | ConvertFrom-Json).ticket
    if($LASTEXITCODE -ne 0 -or -not $TicketPath){throw 'NO_VERIFIED_TICKET'}
    $Ticket=Get-Content -LiteralPath $TicketPath -Raw | ConvertFrom-Json
    if($Ticket.root -cne $Root){throw 'ROOT_IDENTITY_CHANGED'}
    $null=Assert-Ordinary $Ticket.archive
    # 持有只读租约，防止核验后归档被改写或移走；只删除源热副本。
    $ArchiveLease=[IO.File]::Open($Ticket.archive,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    if((Get-FileHash -LiteralPath $Ticket.archive -Algorithm SHA256).Hash.ToLower() -cne $Ticket.archive_sha256){throw 'ARCHIVE_CHANGED'}
    foreach($Relative in $Ticket.paths){
        $Full=Assert-Unit $Relative;$null=Assert-Ordinary $Full
        $Expected=@($Ticket.files | Where-Object {$_.path -ceq $Relative -or $_.path.StartsWith($Relative+'/',[StringComparison]::Ordinal)})
        $Actual=if((Get-Item -LiteralPath $Full).PSIsContainer){@(Get-ChildItem -LiteralPath $Full -File -Recurse -Force)}else{@(Get-Item -LiteralPath $Full)}
        if($Actual.Count -ne $Expected.Count){throw 'SOURCE_SET_CHANGED'}
        foreach($File in $Actual){
            $null=Assert-Ordinary $File.FullName
            $Name=$File.FullName.Substring($Root.Length+1).Replace('\','/')
            $Row=@($Expected | Where-Object {$_.path -ceq $Name})
            if($Row.Count -ne 1 -or $File.Length -ne $Row[0].bytes -or (Get-FileHash -LiteralPath $File.FullName -Algorithm SHA256).Hash.ToLower() -cne $Row[0].sha256){throw 'SOURCE_CHANGED'}
        }
        foreach($Item in @(Get-ChildItem -LiteralPath $Full -Recurse -Force -ErrorAction Stop)){$null=Assert-Ordinary $Item.FullName}
    }
    if($Execute){
        foreach($Relative in $Ticket.paths){
            # 长批处理中后续单元可能变化：临删除再核精确文件/目录与SHA，不能吞掉新内容。
            $Guard=& $Python -I -B -X utf8 $Tool guard --ticket $TicketPath --unit $Relative
            if($LASTEXITCODE -ne 0){throw 'NEW_REFERENCE_OR_ACTIVITY'}
            $Full=Assert-Unit $Relative;$Item=Assert-Ordinary $Full
            if($Item.PSIsContainer){Remove-Item -LiteralPath $Full -Recurse -Force -ErrorAction Stop}
            else{Remove-Item -LiteralPath $Full -Force -ErrorAction Stop}
            $Removed.Add(@{path=$Relative;removed=$true;archive_sha256=$Ticket.archive_sha256})
        }
    }
    $Status='completed'
}catch{$Status='interrupted';$Failure=$_.Exception.Message;throw}
finally{
    if($ArchiveLease){$ArchiveLease.Dispose()};$Lock.Dispose()
    @{schema='workspace-retention-removal/1';status=$Status;executed=[bool]$Execute;receipt=$Receipt;ticket=$TicketPath;
      removed=@($Removed.ToArray());already_absent=$Ticket.already_absent;failure=$Failure;
      free_before=$Before;free_after=[IO.DriveInfo]::new('C:\').AvailableFreeSpace;
      archived_originals_preserved=$true;docker_wsl_proxy_actions=$false} | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $Out -Encoding utf8NoBOM
    Write-Output $Out
}
