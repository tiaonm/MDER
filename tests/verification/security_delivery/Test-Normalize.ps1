param([string]$ToolRoot = (Join-Path $PSScriptRoot '../../tools/security_delivery'), [string]$OutputPath)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $ToolRoot 'Normalize.psm1') -Force
Import-Module (Join-Path $ToolRoot 'SourceImport.psm1')
$workspace = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$d6 = Read-SecurityArchive -Path (Join-Path $workspace 'runtime/d6/delivery-v1/full-report-v1.zip') -Kind d6 -ExpectedSha256 '4a54f09c2e8319a30951ffe4b706b047f140ab319b7957e9a38ba39e07b7b71c'
$d7 = Read-SecurityArchive -Path (Join-Path $workspace 'runtime/d7/D7_受控SQLi_证据包_v2.zip') -Kind d7 -ExpectedSha256 '6cd8bce5a66991f62668cccb647961cb4e87093e60114e37c926309d390c2361'
$generated = '2026-10-25T06:00:00Z'
$checks = [Collections.Generic.List[object]]::new()

function Assert-True([bool]$Condition,[string]$Reason='assertion_failed') { if (-not $Condition) { throw $Reason } }
function Assert-Rejected([scriptblock]$Action,[string]$Pattern) {
    $rejected=$false
    try { $null=& $Action } catch { $rejected=$true; if ($Pattern -and $_.Exception.Message -notmatch $Pattern) { throw "unexpected_rejection:$($_.Exception.Message)" } }
    Assert-True $rejected 'invalid_source_was_accepted'
}
function Run-Check([string]$Name,[scriptblock]$Action) {
    try { & $Action; $checks.Add([ordered]@{name=$Name;passed=$true;error=$null}) }
    catch { $checks.Add([ordered]@{name=$Name;passed=$false;error=$_.Exception.Message}) }
}
function Copy-TestArchive($Source) {
    $entries=[Collections.Generic.Dictionary[string,byte[]]]::new([StringComparer]::Ordinal)
    foreach ($name in $Source.Entries.Keys) { $entries.Add($name,[byte[]]$Source.Entries[$name].Clone()) }
    $manifest=ConvertFrom-Json -InputObject ($Source.Manifest | ConvertTo-Json -Depth 64 -Compress) -AsHashtable -DateKind String
    return [pscustomobject]@{Kind=$Source.Kind;ArchiveSha256=$Source.ArchiveSha256;Entries=$entries;Manifest=$manifest;Result=$Source.Result;ExpandedBytes=$Source.ExpandedBytes;MemberCount=$Source.MemberCount}
}
function Set-TestEntry($Archive,[string]$Name,[scriptblock]$Change) {
    $value=ConvertFrom-StrictJsonBytes -Bytes $Archive.Entries[$Name]
    & $Change $value
    [byte[]]$raw=[Text.Encoding]::UTF8.GetBytes(($value | ConvertTo-Json -Depth 64 -Compress))
    $Archive.Entries[$Name]=$raw
    $Archive.Manifest['files'][$Name]['sha256']=Get-BytesSha256 -Bytes $raw
    if ($Archive.Manifest['files'][$Name].Contains('bytes')) { $Archive.Manifest['files'][$Name]['bytes']=$raw.Length }
    else { $Archive.Manifest['files'][$Name]['size_bytes']=$raw.Length }
}

$actual = ConvertTo-SecuritySummary -D6 $d6 -D7 $d7 -GeneratedAt $generated
Run-Check 'test_real_archives_normalize_without_new_detection' {
    Assert-True ($actual['items'].Count -eq 169)
    Assert-True ($actual['new_queries'] -eq 0 -and $actual['new_probes'] -eq 0 -and $actual['native_platform_run'] -eq $false)
}
Run-Check 'test_targets_and_snapshots_never_merge' {
    $d6Items=@($actual['items'] | Where-Object {$_['source_kind'] -eq 'd6'})
    $d7Items=@($actual['items'] | Where-Object {$_['source_kind'] -eq 'd7'})
    Assert-True ($d6Items.Count -eq 165 -and $d7Items.Count -eq 4)
    Assert-True (@($d6Items | Where-Object {$_['synthetic'] -ne $false -or $_['target_ref'] -ne 'project:inventree:dependencies'}).Count -eq 0)
    Assert-True (@($d7Items | Where-Object {$_['synthetic'] -ne $true -or $_['target_ref'] -ne 'd7_sqlite_items'}).Count -eq 0)
    Assert-True (@($actual['items'] | ForEach-Object {$_['item_key']} | Select-Object -Unique).Count -eq 169)
}
Run-Check 'test_advisory_match_is_not_runtime_confirmation' {
    $matches=@($actual['items'] | Where-Object {$_['source_kind'] -eq 'd6' -and $_['normalized_code'] -eq 'finding'})
    Assert-True ($matches.Count -eq 3)
    Assert-True (@($matches | Where-Object {$_['raw_verdict'] -ne '命中' -or $_['decision_basis'] -ne 'advisory_affected_range'}).Count -eq 0)
}
Run-Check 'test_missing_trace_candidate_never_becomes_finding' {
    $i=@($actual['items'] | Where-Object {$_['source_kind'] -eq 'd7' -and $_['sample_id'] -eq 'I'})[0]
    Assert-True ($i['candidate'] -eq $true -and $i['normalized_code'] -eq 'inconclusive' -and $i['raw_verdict'] -eq '证据不足')
}
Run-Check 'test_candidate_true_is_not_a_final_verdict' {
    $candidates=@($actual['items'] | Where-Object {$_['source_kind'] -eq 'd7' -and $_['candidate'] -eq $true})
    Assert-True ($candidates.Count -eq 2)
    Assert-True (@($candidates | Where-Object {$_['normalized_code'] -eq 'finding'}).Count -eq 1)
}
Run-Check 'test_units_and_denominators_stay_separate' {
    Assert-True ($actual['groups']['d6']['unit'] -eq 'component' -and $actual['groups']['d6']['denominator'] -eq 165)
    Assert-True ($actual['groups']['d7']['unit'] -eq 'synthetic_sample' -and $actual['groups']['d7']['denominator'] -eq 4)
    Assert-True ($actual['groups']['d6']['advisory_record_count'] -eq 6 -and $actual['groups']['d6']['advisory_alias_groups'] -eq 5)
    Assert-True ($actual['groups']['d7']['formal_requests'] -eq 48 -and $actual['groups']['d7']['input_points'] -eq 1)
    Assert-True (-not $actual.Contains('total_vulnerabilities') -and -not $actual.Contains('overall_security_score'))
}
Run-Check 'test_source_times_are_not_generation_time' {
    $hit=@($actual['items'] | Where-Object {$_['source_kind'] -eq 'd6' -and $_['normalized_code'] -eq 'finding'})[0]
    Assert-True ($hit['source_times']['started_at'] -is [string] -and $hit['source_times']['started_at'] -cne $generated)
    Assert-True ($hit['source_times']['advisory_sources'][0]['queried_at'] -is [string])
    $sourceHit=@($d6.Result['components'] | Where-Object {$_['conclusion'] -eq '命中'})[0]
    Assert-True ($hit['source_times']['advisory_sources'][0]['queried_at'] -ceq $sourceHit['advisories'][0]['source_refs'][0]['queried_at'])
}
Run-Check 'test_bound_retest_keeps_original_scope' {
    $fixed=@($actual['items'] | Where-Object {$_['source_kind'] -eq 'd7' -and $_['sample_id'] -eq 'F'})[0]
    Assert-True ($fixed['retest']['retest_of'] -ceq 'd7-v-10166ddb3db0')
    Assert-True ($fixed['retest']['original_evidence_sha256'].Count -eq 3)
    Assert-True ($actual['groups']['d6']['retest'] -eq $null)
}
Run-Check 'test_unknown_fields_are_not_zero_filled' {
    Assert-True ($actual['groups']['d6']['project_total_dependencies'] -eq $null)
    Assert-True (-not [string]::IsNullOrEmpty($actual['groups']['d6']['project_total_unknown_reason']))
    $u=@($actual['items'] | Where-Object {$_['source_kind'] -eq 'd6' -and $_['normalized_code'] -eq 'inconclusive'})
    Assert-True ($u.Count -eq 15 -and @($u | Where-Object {$_['version'] -match 'b|post'}).Count -eq 15)
}
Run-Check 'test_evidence_references_keep_source_namespaces_and_hashes' {
    foreach ($item in $actual['items']) {
        Assert-True ($item['source_result_ref']['path'].StartsWith('original/sources/'+$item['source_kind']+'/'))
        foreach ($reference in $item['evidence']) { Assert-True ($reference['path'].StartsWith('original/sources/'+$item['source_kind']+'/') -and $reference['sha256'] -cmatch '^[0-9a-f]{64}$') }
    }
}
Run-Check 'test_missing_or_hash_mismatched_evidence_blocks_projection' {
    $bad=Copy-TestArchive $d6
    $bad.Entries.Remove('original/input/requirements.txt') | Out-Null
    Assert-Rejected {ConvertTo-SecuritySummary -D6 $bad -D7 $d7 -GeneratedAt $generated} 'source_entry_missing'
    $bad=Copy-TestArchive $d6
    $bad.Entries['original/input/requirements.txt']=[Text.Encoding]::UTF8.GetBytes('tampered')
    Assert-Rejected {ConvertTo-SecuritySummary -D6 $bad -D7 $d7 -GeneratedAt $generated} 'source_entry_hash_mismatch'
}
Run-Check 'test_incomplete_query_cannot_be_no_finding' {
    $bad=Copy-TestArchive $d6
    Set-TestEntry $bad 'original/result.json' {param($r) $r['components'][0]['query_complete']=$false}
    Assert-Rejected {ConvertTo-SecuritySummary -D6 $bad -D7 $d7 -GeneratedAt $generated} 'query_incomplete'
}
Run-Check 'test_scope_labels_cannot_promote_missing_trace' {
    $bad=Copy-TestArchive $d7
    Set-TestEntry $bad 'cases/I/original/scope.json' {param($r) $r['case_id']='V';$r['query_module']='fixed';$r['trace_delivery']='enabled'}
    # The evidence hash references are updated only in this in-memory consistency test.
    $newHash=Get-BytesSha256 -Bytes $bad.Entries['cases/I/original/scope.json']
    Set-TestEntry $bad 'cases/I/result.json' {param($r) foreach($e in $r['evidence']) {if($e['path'] -eq 'original/scope.json') {$e['sha256']=$newHash;$e['size_bytes']=$bad.Entries['cases/I/original/scope.json'].Length}}}
    $summary=ConvertTo-SecuritySummary -D6 $d6 -D7 $bad -GeneratedAt $generated
    Assert-True (@($summary['items'] | Where-Object {$_['source_kind'] -eq 'd7' -and $_['sample_id'] -eq 'I'})[0]['normalized_code'] -eq 'inconclusive')
}
Run-Check 'test_saved_result_cache_is_not_source_truth' {
    $bad=Copy-TestArchive $d7
    $bad.Result=@{samples=@(@{code='confirmed_in_lab';verdict='实验确认'})}
    $summary=ConvertTo-SecuritySummary -D6 $d6 -D7 $bad -GeneratedAt $generated
    Assert-True ($summary['groups']['d7']['counts']['inconclusive'] -eq 1)
}
Run-Check 'test_raw_code_and_label_conflict_is_rejected' {
    $bad=Copy-TestArchive $d7
    Set-TestEntry $bad 'cases/I/result.json' {param($r) $r['verdict']='实验确认'}
    Assert-Rejected {ConvertTo-SecuritySummary -D6 $d6 -D7 $bad -GeneratedAt $generated} 'raw_code_label_conflict'
}
Run-Check 'test_missing_trace_cannot_be_forged_into_confirmation' {
    $bad=Copy-TestArchive $d7
    Set-TestEntry $bad 'cases/I/result.json' {param($r) $r['code']='confirmed_in_lab';$r['verdict']='实验确认'}
    Set-TestEntry $bad 'result.json' {param($r) foreach($s in $r['samples']) {if($s['sample'] -eq 'I') {$s['code']='confirmed_in_lab';$s['verdict']='实验确认'}}}
    Assert-Rejected {ConvertTo-SecuritySummary -D6 $d6 -D7 $bad -GeneratedAt $generated} 'without_sql_execution_evidence'
}
Run-Check 'test_bound_retest_unknown_original_is_rejected' {
    $bad=Copy-TestArchive $d7
    Set-TestEntry $bad 'cases/F/original/retest.json' {param($r) $r['retest_of']='unrelated-original'}
    Assert-Rejected {ConvertTo-SecuritySummary -D6 $d6 -D7 $bad -GeneratedAt $generated} 'bound_retest_unknown_original'
}
Run-Check 'test_bound_retest_original_hash_mismatch_is_rejected' {
    $bad=Copy-TestArchive $d7
    Set-TestEntry $bad 'cases/F/original/retest.json' {param($r) $r['original_evidence_sha256']['scope.json']='0'*64}
    Assert-Rejected {ConvertTo-SecuritySummary -D6 $d6 -D7 $bad -GeneratedAt $generated} 'evidence_reference_hash_mismatch'
}
Run-Check 'test_d6_target_identity_change_is_rejected' {
    $bad=Copy-TestArchive $d6
    Set-TestEntry $bad 'original/result.json' {param($r) $r['project_ref']='project:other'}
    Assert-Rejected {ConvertTo-SecuritySummary -D6 $bad -D7 $d7 -GeneratedAt $generated} 'target_identity_mismatch'
}
Run-Check 'test_unknown_verdict_is_rejected_without_fallback' {
    $bad=Copy-TestArchive $d6
    Set-TestEntry $bad 'original/result.json' {param($r) $r['components'][0]['conclusion']='安全'}
    Assert-Rejected {ConvertTo-SecuritySummary -D6 $bad -D7 $d7 -GeneratedAt $generated} 'unknown_d6_verdict'
}
Run-Check 'test_mapping_label_cannot_claim_safe' {
    $mapping=ConvertFrom-StrictJsonBytes -Bytes ([IO.File]::ReadAllBytes((Join-Path $ToolRoot 'mapping.v1.json')))
    $mapping['labels']['finding']='安全'
    $module=Get-Module Normalize
    Assert-Rejected { & $module {param($candidate) Assert-MappingContract $candidate} $mapping } 'mapping_v1_semantics_changed'
}
Run-Check 'test_unobserved_not_run_mapping_cannot_become_finding' {
    $mapping=ConvertFrom-StrictJsonBytes -Bytes ([IO.File]::ReadAllBytes((Join-Path $ToolRoot 'mapping.v1.json')))
    $mapping['d7']['not_run']='finding'
    $module=Get-Module Normalize
    Assert-Rejected { & $module {param($candidate) Assert-MappingContract $candidate} $mapping } 'mapping_v1_semantics_changed'
}
Run-Check 'test_normalizer_rejects_expired_shared_clock' {
    $expired=[Diagnostics.Stopwatch]::new()
    $elapsedField=[Diagnostics.Stopwatch].GetField('_elapsed',[Reflection.BindingFlags]'Instance,NonPublic')
    Assert-True ($null -ne $elapsedField) 'stopwatch_test_fixture_unavailable'
    $elapsedField.SetValue($expired,[long]([Diagnostics.Stopwatch]::Frequency*301L))
    Assert-Rejected {ConvertTo-SecuritySummary -D6 $d6 -D7 $d7 -GeneratedAt $generated -Clock $expired} 'shared_deadline_300_seconds_exceeded'
}
Run-Check 'test_normalizer_uses_callers_running_clock' {
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $summary=ConvertTo-SecuritySummary -D6 $d6 -D7 $d7 -GeneratedAt $generated -Clock $clock
    Assert-True ($clock.IsRunning -and $clock.Elapsed.TotalSeconds -gt 0 -and $summary['items'].Count -eq 169)
}

$report=[ordered]@{schema='security-delivery-normalizer-checks/v1';scope='离线真实源产消与内存负例，无新检测/VM/网络';checks=$checks.ToArray();passed=@($checks | Where-Object passed).Count;failed=@($checks | Where-Object {-not $_.passed}).Count}
$json=$report | ConvertTo-Json -Depth 10
if ($OutputPath) {
    $full=[IO.Path]::GetFullPath($OutputPath)
    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($full)) | Out-Null
    $stream=[IO.File]::Open($full,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {$bytes=[Text.UTF8Encoding]::new($false).GetBytes($json+"`n");$stream.Write($bytes);$stream.Flush($true)} finally {$stream.Dispose()}
}
$json
if ($report.failed -ne 0) { throw 'normalizer_component_checks_failed' }
