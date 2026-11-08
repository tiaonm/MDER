# 只清理可重建下载缓存；项目历史和系统服务不属于本工具范围。
[CmdletBinding()]
param([switch]$Execute)
$ErrorActionPreference = 'Stop'
$Workspace = 'C:\Users\hegua\Documents\ChatGPT\测试'
$Out = Join-Path $Workspace ('runtime\d120\cache-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Path $Out -ErrorAction Stop | Out-Null
$Cutoff = [DateTime]::UtcNow.AddDays(-1)
$Roots = @('C:\Users\hegua\AppData\Local\pip\Cache\http-v2', 'C:\Users\hegua\AppData\Local\npm-cache\_cacache')
function Assert-Ordinary([string]$Path) {
    # 每级祖先均核验，拒绝junction/符号链接；不沿链接处理外部路径。
    $Item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    for ($Cursor = $Item; $null -ne $Cursor;) {
        if (($Cursor.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "REPARSE_POINT: $Path" }
        # FileInfo使用Directory，DirectoryInfo才有Parent；两者都必须走到盘根。
        $Cursor = if ($Cursor -is [IO.FileInfo]) { $Cursor.Directory } else { $Cursor.Parent }
    }
    return $Item
}
$Files = [Collections.Generic.List[object]]::new()
$Issues = [Collections.Generic.List[object]]::new()
foreach ($Root in $Roots) {
    if (-not (Test-Path -LiteralPath $Root)) { continue }
    $Resolved = (Resolve-Path -LiteralPath $Root).Path
    if ($Resolved -cne $Root -or -not $Resolved.StartsWith('C:\Users\hegua\AppData\Local\', [StringComparison]::OrdinalIgnoreCase)) { throw 'CACHE_ROOT_CHANGED' }
    $null = Assert-Ordinary $Root
    $Pending = [Collections.Generic.Stack[string]]::new(); $Pending.Push($Root)
    while ($Pending.Count) {
        foreach ($Item in Get-ChildItem -LiteralPath $Pending.Pop() -Force) {
            if (($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { $Issues.Add(@{path=$Item.FullName;reason='reparse_skipped'}); continue }
            if ($Item.PSIsContainer) { $Pending.Push($Item.FullName); continue }
            $Files.Add(@{root=$Root;path=$Item.FullName;bytes=[long]$Item.Length;write_utc=$Item.LastWriteTimeUtc.ToString('o');eligible=($Item.LastWriteTimeUtc -lt $Cutoff)})
        }
    }
}
$Before = [IO.DriveInfo]::new('C:\').AvailableFreeSpace
# 精确候选清单先落盘；不备份可重建缓存，否则不会腾出空间。
@{schema='d120-rebuildable-cache-inventory/1';cutoff_utc=$Cutoff.ToString('o');free_before=$Before;files=@($Files.ToArray());issues=@($Issues.ToArray());historical_artifacts_selected=0} | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $Out 'inventory.json') -Encoding utf8NoBOM
$Results = [Collections.Generic.List[object]]::new()
if ($Execute) {
    if (@(Get-Process -Name pip,pip3,npm,msiexec -ErrorAction SilentlyContinue).Count) { throw 'PACKAGE_MANAGER_OR_INSTALLER_ACTIVE' }
    foreach ($Row in $Files) {
        if (-not $Row.eligible) { continue }
        try {
            $Item = Assert-Ordinary $Row.path
            $Resolved = (Resolve-Path -LiteralPath $Item.FullName).Path
            if (-not $Resolved.StartsWith($Row.root + '\', [StringComparison]::OrdinalIgnoreCase) -or $Item.Length -ne $Row.bytes -or $Item.LastWriteTimeUtc.ToString('o') -cne $Row.write_utc) { throw 'CACHE_ENTRY_CHANGED' }
            # 占用文件保留；核对后只删除单个准确文件，不递归删目录。
            $Handle = [IO.File]::Open($Resolved, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
            $Handle.Dispose()
            Remove-Item -LiteralPath $Resolved -Force -ErrorAction Stop
            $Results.Add(@{path=$Resolved;bytes=$Row.bytes;removed=$true})
        } catch { $Results.Add(@{path=$Row.path;removed=$false;reason=$_.Exception.Message}) }
    }
}
$After = [IO.DriveInfo]::new('C:\').AvailableFreeSpace
$Result = @{schema='d120-cache-cleanup/1';executed=[bool]$Execute;roots=$Roots;free_before=$Before;free_after=$After;removed_bytes=[long](($Results | Where-Object removed | Measure-Object bytes -Sum).Sum);removed_files=@($Results | Where-Object removed).Count;retained_recent=@($Files | Where-Object {-not $_.eligible}).Count;results=@($Results.ToArray());issues=@($Issues.ToArray());project_history_touched=$false;docker_wsl_proxy_touched=$false}
$Result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $Out 'result.json') -Encoding utf8NoBOM
@{result=(Join-Path $Out 'result.json');removed_files=$Result.removed_files;removed_bytes=$Result.removed_bytes;free_after=$After} | ConvertTo-Json
