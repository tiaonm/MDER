[CmdletBinding()]
param([Parameter(Mandatory)][string]$WorkspaceRoot,[Parameter(Mandatory)][string]$BaselinePath,[Parameter(Mandatory)][string]$OutputDirectory)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$clock=[Diagnostics.Stopwatch]::StartNew()
foreach ($localPath in @($WorkspaceRoot,$BaselinePath,$OutputDirectory)) {
    if ($localPath -match '^(\\\\|//)|^[A-Za-z][A-Za-z0-9+.-]*://') { throw 'local_paths_only_no_network_shares' }
}
$root=[IO.Path]::GetFullPath($WorkspaceRoot)
$out=[IO.Path]::GetFullPath($OutputDirectory)
$allowed=[IO.Path]::GetFullPath((Join-Path $root 'runtime/security-delivery'))+[IO.Path]::DirectorySeparatorChar
if (-not $out.StartsWith($allowed,[StringComparison]::OrdinalIgnoreCase)) { throw 'output_must_be_new_security_delivery_workspace_child' }
$baseline=Get-Content -LiteralPath $BaselinePath -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable
$actual=@{}
foreach ($file in Get-ChildItem -LiteralPath $PSScriptRoot -Recurse -File) {
    if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'release_link_not_allowed' }
    $relative=[IO.Path]::GetRelativePath($PSScriptRoot,$file.FullName).Replace('\','/')
    $actual[$relative]=(Get-FileHash -Algorithm SHA256 -LiteralPath $file.FullName).Hash.ToLowerInvariant()
}
if ($actual.Count -ne $baseline.files.Count) { throw 'release_full_file_set_changed' }
foreach ($name in $actual.Keys) { if (-not $baseline.files.Contains($name) -or $actual[$name] -cne $baseline.files[$name]) { throw 'release_source_hash_changed' } }
Import-Module (Join-Path $PSScriptRoot 'SourceImport.psm1') -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'Normalize.psm1') -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'Export.psm1') -DisableNameChecking
$d6Path=Join-Path $root 'runtime/d6/delivery-v1/full-report-v1.zip'
$d7Path=Join-Path $root 'runtime/d7/D7_受控SQLi_证据包_v2.zip'
$d6=Read-SecurityArchive -Path $d6Path -Kind d6 -ExpectedSha256 '4a54f09c2e8319a30951ffe4b706b047f140ab319b7957e9a38ba39e07b7b71c' -Clock $clock
$d7=Read-SecurityArchive -Path $d7Path -Kind d7 -ExpectedSha256 '6cd8bce5a66991f62668cccb647961cb4e87093e60114e37c926309d390c2361' -Clock $clock
if (($d6.ExpandedBytes+$d7.ExpandedBytes) -gt 16777216 -or ($d6.MemberCount+$d7.MemberCount) -gt 4096 -or $clock.Elapsed.TotalSeconds -gt 300) { throw 'combined_source_budget_or_deadline_exceeded' }
$summary=ConvertTo-SecuritySummary -D6 $d6 -D7 $d7 -GeneratedAt ([DateTimeOffset]::UtcNow.ToString('o')) -Clock $clock
$summary['mapping_sha256']=(Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'mapping.v1.json') -Algorithm SHA256).Hash.ToLowerInvariant()
$summary['merger_version']=$baseline.version
$delivery=New-SecurityDelivery -D6 $d6 -D7 $d7 -Summary $summary -OutputDirectory $out -ToolVersion $baseline.version -Clock $clock
foreach ($pair in @(@($d6Path,$d6.ArchiveSha256),@($d7Path,$d7.ArchiveSha256))) {
    if ((Get-FileHash -LiteralPath $pair[0] -Algorithm SHA256).Hash.ToLowerInvariant() -cne $pair[1]) { throw 'source_archive_changed_during_export' }
}
$delivery | ConvertTo-Json -Depth 8
