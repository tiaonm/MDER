[CmdletBinding()]
param([string]$ModuleRoot=(Join-Path $PSScriptRoot '../../tools/security_delivery'),[string]$WorkspaceRoot=(Join-Path $PSScriptRoot '../..'),[string]$OutputPath)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath($WorkspaceRoot)
Import-Module (Join-Path $ModuleRoot 'SourceImport.psm1') -DisableNameChecking
Import-Module (Join-Path $ModuleRoot 'Normalize.psm1') -DisableNameChecking
Import-Module (Join-Path $ModuleRoot 'Export.psm1') -DisableNameChecking
$records=[Collections.Generic.List[object]]::new();$clock=[Diagnostics.Stopwatch]::StartNew()
function Assert-ExportTest([bool]$Condition,[string]$Reason) { if (-not $Condition) { throw $Reason } }
function Test-ExportCase([string]$Name,[scriptblock]$Action) {
    try { & $Action; $records.Add([ordered]@{name=$Name;status='passed'}) }
    catch { $records.Add([ordered]@{name=$Name;status='failed';reason=$_.Exception.Message}) }
}
function Assert-ExportReject([scriptblock]$Action,[string]$Reason) {
    $rejected=$false
    try { & $Action | Out-Null } catch { if ($_.Exception.Message -notlike ('*'+$Reason+'*')) { throw };$rejected=$true }
    Assert-ExportTest $rejected ('expected_rejection:'+ $Reason)
}
$d6=Read-SecurityArchive -Path (Join-Path $root 'runtime/d6/delivery-v1/full-report-v1.zip') -Kind d6 -ExpectedSha256 '4a54f09c2e8319a30951ffe4b706b047f140ab319b7957e9a38ba39e07b7b71c'
$d7=Read-SecurityArchive -Path (Join-Path $root 'runtime/d7/D7_受控SQLi_证据包_v2.zip') -Kind d7 -ExpectedSha256 '6cd8bce5a66991f62668cccb647961cb4e87093e60114e37c926309d390c2361'
$summary=ConvertTo-SecuritySummary -D6 $d6 -D7 $d7 -GeneratedAt ([DateTimeOffset]::UtcNow.ToString('o'))
$fixture=Join-Path $root ('runtime/security-delivery/verification/export-fixtures-'+[Guid]::NewGuid().ToString('N').Substring(0,12))
[IO.Directory]::CreateDirectory($fixture) | Out-Null
$archiveResult=$null
Test-ExportCase 'test_real_sources_export_manifest_links_and_original_bytes_roundtrip' {
    $script:archiveResult=New-SecurityDelivery -D6 $d6 -D7 $d7 -Summary $summary -OutputDirectory (Join-Path $fixture 'roundtrip') -ToolVersion 'component-test'
    Assert-ExportTest ($archiveResult.Members -eq 1358) 'expected_all_1353_original_members_and_five_new_members'
    $actualLinks=0
    foreach ($md in Get-ChildItem -LiteralPath $archiveResult.OutputDirectory -Recurse -File -Filter '*.md') {
        foreach ($m in [regex]::Matches([IO.File]::ReadAllText($md.FullName),'(?<!!)\[[^\]]*\]\(([^)]+)\)')) {
            $href=$m.Groups[1].Value
            if ($href -match '^https?://') { continue }
            $actualLinks++
            $target=[IO.Path]::GetFullPath((Join-Path $md.DirectoryName ($href.Split('#')[0])))
            Assert-ExportTest ([IO.File]::Exists($target)) 'all_nested_original_report_links_must_resolve'
        }
    }
    Assert-ExportTest ($actualLinks -gt 0 -and $archiveResult.RelativeLinks -eq $actualLinks) 'reported_link_count_must_match_all_actual_links'
    $z=[IO.Compression.ZipFile]::OpenRead($archiveResult.ZipPath)
    try {
        foreach ($source in @($d6,$d7)) {
            foreach ($name in $source.Entries.Keys) {
                $entry=$z.GetEntry('original/sources/'+$source.Kind+'/'+$name);Assert-ExportTest ($null -ne $entry) 'source_member_missing'
                $reader=$entry.Open();$memory=[IO.MemoryStream]::new()
                try { $reader.CopyTo($memory);Assert-ExportTest ((Get-BytesSha256 $memory.ToArray()) -ceq (Get-BytesSha256 $source.Entries[$name])) 'original_member_changed' }
                finally { $reader.Dispose();$memory.Dispose() }
            }
        }
    } finally { $z.Dispose() }
}
Test-ExportCase 'test_export_does_not_overwrite_existing_directory_or_archive' {
    Assert-ExportReject { New-SecurityDelivery -D6 $d6 -D7 $d7 -Summary $summary -OutputDirectory (Join-Path $fixture 'roundtrip') } 'output_already_exists'
}
Test-ExportCase 'test_saved_normalized_result_cannot_upgrade_missing_trace' {
    $item=@($summary.items | Where-Object { $_.source_kind -eq 'd7' -and $_.sample_id -eq 'I' })[0]
    $oldCode=$item.normalized_code;$oldVerdict=$item.normalized_verdict
    try {
        $item.normalized_code='finding';$item.normalized_verdict='发现'
        Assert-ExportReject { New-SecurityDelivery -D6 $d6 -D7 $d7 -Summary $summary -OutputDirectory (Join-Path $fixture 'tampered') } 'saved_summary_cannot_override_original_facts'
        Assert-ExportTest (-not [IO.Directory]::Exists((Join-Path $fixture 'tampered'))) 'tampered_output_should_not_exist'
    } finally { $item.normalized_code=$oldCode;$item.normalized_verdict=$oldVerdict }
}
Test-ExportCase 'test_changed_parsed_cache_is_not_used_for_customer_report' {
    $component=@($d6.Result.components | Where-Object conclusion -eq '命中')[0];$oldName=$component.name
    try {
        $component.name='FORGED-CACHE-VALUE'
        $r=New-SecurityDelivery -D6 $d6 -D7 $d7 -Summary $summary -OutputDirectory (Join-Path $fixture 'cache') -ToolVersion 'component-test'
        $report=[IO.File]::ReadAllText((Join-Path $r.OutputDirectory 'report.md'))
        Assert-ExportTest (-not $report.Contains('FORGED-CACHE-VALUE')) 'cached_value_replaced_original_fact'
    } finally { $component.name=$oldName }
}
Test-ExportCase 'test_two_source_combined_budget_is_enforced_before_output' {
    $oldSize=$d6.ExpandedBytes
    try {
        $d6.ExpandedBytes=16777216
        Assert-ExportReject { New-SecurityDelivery -D6 $d6 -D7 $d7 -Summary $summary -OutputDirectory (Join-Path $fixture 'overbudget') } 'combined_source_budget_exceeded'
    } finally { $d6.ExpandedBytes=$oldSize }
}
Test-ExportCase 'test_network_output_path_is_rejected_before_filesystem_use' {
    Assert-ExportReject { New-SecurityDelivery -D6 $d6 -D7 $d7 -Summary $summary -OutputDirectory '\\uncontacted.invalid\share\output' } 'local_delivery_path_required'
}
Test-ExportCase 'test_output_ancestor_junction_cannot_escape_designated_directory' {
    $target=Join-Path $fixture 'junction-target';$junction=Join-Path $fixture 'junction'
    [IO.Directory]::CreateDirectory($target) | Out-Null
    New-Item -ItemType Junction -Path $junction -Target $target -ErrorAction Stop | Out-Null
    Assert-ExportReject { New-SecurityDelivery -D6 $d6 -D7 $d7 -Summary $summary -OutputDirectory (Join-Path $junction 'must-not-write') } 'output_ancestor_link_or_reparse_rejected'
    Assert-ExportTest (-not [IO.Directory]::Exists((Join-Path $target 'must-not-write'))) 'junction_was_followed'
    [IO.Directory]::Delete($junction,$false)
}
$failed=@($records | Where-Object status -ne 'passed').Count
$body=[ordered]@{schema='security-merge-export-tests/v1';checks=$records.ToArray();passed=($records.Count-$failed);failed=$failed;skipped=0;elapsed_seconds=$clock.Elapsed.TotalSeconds;fixtures_retained=$fixture;scope='local component export only; no detection, network or VM'}
if ($OutputPath) {
    $parent=[IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($OutputPath));[IO.Directory]::CreateDirectory($parent) | Out-Null
    $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($body | ConvertTo-Json -Depth 20)+"`n")
    $handle=[IO.File]::Open($OutputPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $handle.Write($bytes);$handle.Flush($true) } finally { $handle.Dispose() }
}
$body | ConvertTo-Json -Depth 12
if ($failed) { throw "export_component_failures:$failed" }
