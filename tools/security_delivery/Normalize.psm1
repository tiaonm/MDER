Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'SourceImport.psm1')

function Assert-Normalize {
    param([bool]$Condition, [string]$Reason)
    if (-not $Condition) { throw "normalize:$Reason" }
}

function Assert-NormalizeDeadline {
    param([Parameter(Mandatory)][Diagnostics.Stopwatch]$Clock)
    Assert-Normalize ($Clock.Elapsed.TotalSeconds -lt 300) 'shared_deadline_300_seconds_exceeded'
    Assert-Normalize ($Clock.IsRunning) 'shared_clock_must_be_running'
}

function Get-NormalizeBytes {
    param($Archive, [string]$Name)
    $null = Assert-SafeArchivePath -Name $Name
    Assert-Normalize ($Archive.Entries.ContainsKey($Name)) "source_entry_missing:$Name"
    [byte[]]$bytes = $Archive.Entries[$Name]
    if ($Archive.Manifest['files'].Contains($Name)) {
        $declared = $Archive.Manifest['files'][$Name]
        Assert-Normalize ((Get-BytesSha256 -Bytes $bytes) -ceq $declared['sha256']) "source_entry_hash_mismatch:$Name"
    }
    return ,$bytes
}

function Get-NormalizeJson {
    param($Archive, [string]$Name)
    return ConvertFrom-StrictJsonBytes -Bytes (Get-NormalizeBytes $Archive $Name)
}

function Get-NormalizeEvidence {
    param($Archive, [string]$Name, [AllowNull()][string]$ExpectedHash)
    [byte[]]$bytes = Get-NormalizeBytes $Archive $Name
    $hash = Get-BytesSha256 -Bytes $bytes
    if ($ExpectedHash) { Assert-Normalize ($hash -ceq $ExpectedHash) "evidence_reference_hash_mismatch:$Name" }
    return [ordered]@{path="original/sources/$($Archive.Kind)/$Name";sha256=$hash;size_bytes=$bytes.Length;source_path=$Name}
}

function Get-NormalizeTime {
    param($Value, [string]$Reason)
    Assert-Normalize ($Value -is [string] -and -not [string]::IsNullOrWhiteSpace($Value)) "source_time_missing:$Reason"
    [DateTimeOffset]$parsed = [DateTimeOffset]::MinValue
    Assert-Normalize ([DateTimeOffset]::TryParse($Value, [ref]$parsed)) "source_time_invalid:$Reason"
    return $Value
}

function Add-NormalizeEvidence {
    param($Archive, [string]$Name, [AllowNull()][string]$ExpectedHash, $List, $Seen, [Diagnostics.Stopwatch]$Clock)
    Assert-NormalizeDeadline $Clock
    if ($Seen.Add($Name)) { $List.Add((Get-NormalizeEvidence $Archive $Name $ExpectedHash)) }
    elseif ($ExpectedHash) { $null = Get-NormalizeEvidence $Archive $Name $ExpectedHash }
}

function Assert-MappingContract {
    param($Mapping)
    Assert-Normalize ($Mapping['schema'] -ceq 'security-verdict-mapping/v1' -and $Mapping['version'] -ceq 'v1') 'unsupported_mapping_schema'
    Assert-Normalize ($Mapping.Count -eq 8 -and $Mapping['labels'].Count -eq 4 -and $Mapping['d6'].Count -eq 4 -and $Mapping['d7'].Count -eq 4) 'mapping_shape_not_closed'
    Assert-Normalize ($Mapping['keep_raw_verdict_and_decision_basis'] -eq $true -and $Mapping['never_add_component_sample_advisory_or_request_counts'] -eq $true -and $Mapping['native_evaluation'] -eq $false) 'mapping_guarantees_changed'
    # v1 has an approved semantic contract, including states absent in these sources.
    # The file is consumed below, but an edited v1 cannot silently redefine those meanings.
    $approved = @{
        labels=@{finding='发现';no_finding='本方法未发现';inconclusive='无法判定';not_run='未执行'}
        d6=@{'命中'='finding';'未命中'='no_finding';'无法判定'='inconclusive';'未执行'='not_run'}
        d7=@{confirmed_in_lab='finding';not_detected='no_finding';inconclusive='inconclusive';not_run='not_run'}
    }
    foreach ($section in @('labels','d6','d7')) {
        foreach ($key in $approved[$section].Keys) {
            Assert-Normalize ($Mapping[$section].Contains($key) -and $Mapping[$section][$key] -ceq $approved[$section][$key]) 'mapping_v1_semantics_changed'
        }
    }
}

function ConvertTo-SecuritySummary {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$D6, [Parameter(Mandatory)]$D7, [Parameter(Mandatory)][string]$GeneratedAt,
          [Diagnostics.Stopwatch]$Clock = [Diagnostics.Stopwatch]::StartNew())

    Assert-NormalizeDeadline $Clock
    $null = Get-NormalizeTime $GeneratedAt 'generated_at'
    Assert-Normalize ($D6.Kind -ceq 'd6' -and $D7.Kind -ceq 'd7') 'source_kind_mismatch'
    $d6Result = Get-NormalizeJson $D6 'original/result.json'
    $d7Summary = Get-NormalizeJson $D7 'result.json'
    Assert-Normalize ($d6Result['schema'] -ceq 'd6-advisory-analysis/v1') 'unsupported_d6_schema'
    Assert-Normalize ($d7Summary['schema'] -ceq 'd7-customer-summary/v2') 'unsupported_d7_schema'
    Assert-Normalize ($d6Result['project_ref'] -ceq 'project:inventree:dependencies') 'd6_target_identity_mismatch'
    Assert-Normalize ($d6Result['snapshot_ref'] -ceq 'source:inventree:b9793b0a1fb803f2d2833d58ac77e6020acc5381') 'd6_snapshot_identity_mismatch'
    Assert-Normalize ($d6Result['native_platform_run'] -eq $false -and $d6Result['independently_reviewed'] -eq $false) 'unsupported_d6_provenance'
    $d6Start = Get-NormalizeTime $d6Result['started_at'] 'd6_started_at'
    $d6Finish = Get-NormalizeTime $d6Result['finished_at'] 'd6_finished_at'
    $mappingPath = Join-Path $PSScriptRoot 'mapping.v1.json'
    $mapping = ConvertFrom-StrictJsonBytes -Bytes ([IO.File]::ReadAllBytes($mappingPath))
    Assert-MappingContract $mapping
    $labels = $mapping['labels'];$d6Map = $mapping['d6']
    $d7RawLabels = @{confirmed_in_lab='实验确认';not_detected='本方法未检出';inconclusive='证据不足';not_run='未执行'}
    $d7Map = @{}
    foreach ($rawCode in $d7RawLabels.Keys) {
        Assert-Normalize ($mapping['d7'].Contains($rawCode) -and $labels.Contains($mapping['d7'][$rawCode])) 'mapping_unknown_d7_state'
        $d7Map[$rawCode] = @($d7RawLabels[$rawCode],$mapping['d7'][$rawCode])
    }
    foreach ($label in @('命中','未命中','无法判定','未执行')) { Assert-Normalize ($d6Map.Contains($label) -and $labels.Contains($d6Map[$label])) 'mapping_unknown_d6_state' }
    Assert-Normalize ($d6Map['无法判定'] -ceq 'inconclusive' -and $mapping['d7']['inconclusive'] -ceq 'inconclusive') 'mapping_cannot_promote_insufficient_evidence'
    $items = [System.Collections.Generic.List[object]]::new()
    $keys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $d6Counts = [ordered]@{finding=0;no_finding=0;inconclusive=0;not_run=0}
    $d7Counts = [ordered]@{finding=0;no_finding=0;inconclusive=0;not_run=0}
    $advisoryCount = 0; $aliasCount = 0; $componentIndex = 0
    Assert-Normalize ($d6Result['components'].Count -eq 165) 'd6_component_denominator_changed'
    foreach ($component in $d6Result['components']) {
        Assert-NormalizeDeadline $Clock
        $raw = $component['conclusion']
        Assert-Normalize ($d6Map.ContainsKey($raw)) 'unknown_d6_verdict'
        $code = $d6Map[$raw]
        Assert-Normalize ($component['component_id'] -is [string] -and $component['name'] -is [string] -and $component['version'] -is [string]) 'd6_component_identity_missing'
        $key = "$($d6Result['snapshot_ref'])|pypi-advisory-range|$($d6Result['analysis_id'])|$($component['component_id'])"
        Assert-Normalize ($keys.Add($key)) 'duplicate_source_item_identity'
        if ($code -in @('finding','no_finding')) {
            Assert-Normalize ($component['queried'] -eq $true -and $component['query_complete'] -eq $true) 'd6_conclusive_query_incomplete'
            Assert-Normalize (-not $component.Contains('source_failures') -or $component['source_failures'].Count -eq 0) 'd6_source_failure_cannot_be_conclusive'
        }
        $refs = [System.Collections.Generic.List[object]]::new()
        $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        Add-NormalizeEvidence $D6 'original/result.json' $null $refs $seen $Clock
        Assert-Normalize ($component['source_refs'].Count -gt 0) 'component_source_reference_missing'
        foreach ($ref in $component['source_refs']) {
            Assert-NormalizeDeadline $Clock
            Add-NormalizeEvidence $D6 ('original/'+$ref['path']) $ref['sha256'] $refs $seen $Clock
        }
        if ($component.Contains('network_refs')) {
            foreach ($name in $component['network_refs']) { Add-NormalizeEvidence $D6 ('original/'+$name) $null $refs $seen $Clock }
        }
        $times = [System.Collections.Generic.List[object]]::new()
        $advisories = @($component['advisories'])
        if ($code -eq 'finding') { Assert-Normalize ($advisories.Count -gt 0) 'advisory_match_without_affected_evidence' }
        if ($code -eq 'no_finding') { Assert-Normalize ($advisories.Count -eq 0) 'no_match_conflicts_with_advisory_match' }
        foreach ($advisory in $advisories) {
            Assert-NormalizeDeadline $Clock
            Assert-Normalize ($advisory['evaluation']['status'] -ceq 'match' -and $advisory['evaluation']['affected_evidence'].Count -gt 0) 'advisory_affected_evidence_conflict'
            Add-NormalizeEvidence $D6 ('original/'+$advisory['record_ref']) $null $refs $seen $Clock
            Assert-Normalize ($advisory['source_refs'].Count -gt 0) 'advisory_source_times_missing'
            foreach ($ref in $advisory['source_refs']) {
                Assert-NormalizeDeadline $Clock
                Add-NormalizeEvidence $D6 ('original/'+$ref['path']) $ref['sha256'] $refs $seen $Clock
                $null = Get-NormalizeTime $ref['queried_at'] 'advisory_queried_at'
                $null = Get-NormalizeTime $ref['response_finished_at'] 'advisory_response_finished_at'
                $times.Add([ordered]@{advisory_id=$advisory['id'];queried_at=$ref['queried_at'];response_finished_at=$ref['response_finished_at'];published=$ref['published'];modified=$ref['modified'];withdrawn=$ref['withdrawn'];pointer=$ref['pointer']})
            }
        }
        $advisoryCount += $advisories.Count
        if ($component.Contains('matched_advisory_alias_groups')) { $aliasCount += $component['matched_advisory_alias_groups'].Count }
        $d6Counts[$code]++
        $resultRef = Get-NormalizeEvidence $D6 'original/result.json' $null
        $resultRef['json_pointer'] = "/components/$componentIndex"
        $items.Add([ordered]@{
            item_key=$key;source_kind='d6';target_ref=$d6Result['project_ref'];target_snapshot_id=$d6Result['snapshot_ref'];synthetic=$false
            source_batch_id=$d6Result['analysis_id'];source_item_id=$component['component_id'];subject=($component['name']+' '+$component['version']);name=$component['name'];version=$component['version'];sample_id=$null
            raw_verdict=$raw;normalized_code=$code;normalized_verdict=$labels[$code];decision_basis='advisory_affected_range';method_id='pypi-advisory-range';producer_version=$d6Result['tool_version']
            reasons=@($component['reasons']);candidate=$null;advisories=$advisories;source_times=[ordered]@{started_at=$d6Start;finished_at=$d6Finish;advisory_sources=$times.ToArray()}
            source_result_ref=$resultRef;evidence=$refs.ToArray();review=[ordered]@{independently_reviewed=$false;label='自测，未经独立复核'}
            unknowns=[ordered]@{deployment_applicability='not_assessed';runtime_exploitability='not_assessed'};retest=$null
        })
        $componentIndex++
    }
    foreach ($raw in $d6Map.Keys) {
        Assert-Normalize ($d6Result['coverage']['conclusion_counts'][$raw] -eq $d6Counts[$d6Map[$raw]]) 'source_d6_coverage_conflict'
    }
    Assert-Normalize ($d6Result['coverage']['N'] -eq 165 -and $d6Result['project_total_dependencies'] -eq $null) 'source_d6_total_or_unknown_conflict'
    Assert-Normalize ($advisoryCount -eq 6 -and $aliasCount -eq 5) 'source_d6_advisory_units_changed'

    $d7ById = @{}; $loaded = [System.Collections.Generic.List[object]]::new(); $formalTotal=0; $readinessTotal=0
    Assert-Normalize ($d7Summary['samples'].Count -eq 4) 'd7_sample_denominator_changed'
    foreach ($sample in $d7Summary['samples']) {
        Assert-NormalizeDeadline $Clock
        $sampleId = $sample['sample']
        Assert-Normalize ($sampleId -cmatch '^[VNFI]$') 'unknown_d7_sample'
        $base = "cases/$sampleId/"
        $resultPath = $base+'result.json'
        $result = Get-NormalizeJson $D7 $resultPath
        $scope = Get-NormalizeJson $D7 ($base+'original/scope.json')
        $collection = Get-NormalizeJson $D7 ($base+'original/http/collection.json')
        $binding = Get-NormalizeJson $D7 ($base+'original/inputs/binding.json')
        $cleanup = Get-NormalizeJson $D7 ($base+'original/cleanup.json')
        Assert-Normalize ($result['schema'] -ceq 'd7-sqli-result/v1' -and $scope['schema'] -ceq 'd7-lab-scope/v1') 'unsupported_d7_case_schema'
        $rawCode = $result['code']; Assert-Normalize ($d7Map.ContainsKey($rawCode)) 'unknown_d7_verdict'
        Assert-Normalize ($d7Map[$rawCode][0] -ceq $result['verdict']) 'd7_raw_code_label_conflict'
        Assert-Normalize ($sample['analysis_id'] -ceq $result['analysis_id'] -and $scope['analysis_id'] -ceq $result['analysis_id'] -and $binding['analysis_id'] -ceq $result['analysis_id']) 'd7_analysis_identity_conflict'
        Assert-Normalize ($sample['code'] -ceq $rawCode -and $sample['verdict'] -ceq $result['verdict']) 'd7_cover_result_conflict'
        Assert-Normalize ($scope['instance_nonce'] -ceq $result['instance_nonce'] -and $binding['instance_nonce'] -ceq $result['instance_nonce'] -and $collection['instance_nonce'] -ceq $result['instance_nonce']) 'd7_instance_identity_conflict'
        Assert-Normalize ($scope['method_id'] -ceq 'd7-sqli-boolean-sqlite-v1' -and $result['method_id'] -ceq $scope['method_id']) 'd7_method_identity_conflict'
        Assert-Normalize ($cleanup['cleanup']['confirmed'] -eq $true -and $cleanup['analysis_id'] -ceq $result['analysis_id']) 'd7_source_stop_not_confirmed'
        $formal = @($collection['requests'] | Where-Object { $_['phase'] -ceq 'formal' })
        $readiness = @($collection['requests'] | Where-Object { $_['phase'] -ceq 'readiness' })
        Assert-Normalize ($formal.Count -eq $result['request_count'] -and $formal.Count -eq 12 -and $collection['completed'] -eq $true) 'd7_formal_coverage_conflict'
        $formalTotal += $formal.Count; $readinessTotal += $readiness.Count
        $refs = [System.Collections.Generic.List[object]]::new();$seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($ref in $result['evidence']) { Add-NormalizeEvidence $D7 ($base+$ref['path']) $ref['sha256'] $refs $seen $Clock }
        foreach ($name in @('result.json','original/scope.json','original/inputs/binding.json','original/http/collection.json','original/cleanup.json')) { Add-NormalizeEvidence $D7 ($base+$name) $null $refs $seen $Clock }
        $sqlPath=$base+'original/sql/queries.jsonl';$hasSql=$D7.Entries.ContainsKey($sqlPath)
        if ($rawCode -in @('confirmed_in_lab','not_detected')) {
            Assert-Normalize $hasSql 'conclusive_sqli_without_sql_execution_evidence'
            $sqlLines = [Text.Encoding]::UTF8.GetString((Get-NormalizeBytes $D7 $sqlPath)).Split("`n",[StringSplitOptions]::RemoveEmptyEntries)
            Assert-Normalize ($sqlLines.Count -eq 12) 'sqli_execution_records_incomplete'
            for ($i=0;$i -lt 12;$i++) {
                Assert-NormalizeDeadline $Clock
                $query = ConvertFrom-StrictJsonBytes -Bytes ([Text.Encoding]::UTF8.GetBytes($sqlLines[$i]))
                Assert-Normalize ($query['request_id'] -ceq $formal[$i]['request_id'] -and $query['instance_nonce'] -ceq $result['instance_nonce'] -and $query['trace_complete'] -eq $true -and $query['error'] -eq $null) 'sqli_execution_record_identity_conflict'
            }
            if ($rawCode -ceq 'confirmed_in_lab') { Assert-Normalize ($result['candidate'] -eq $true) 'confirmed_sqli_without_boolean_observation' }
        }
        if (@($result['reasons']) -contains 'sql_execution_evidence_missing') {
            Assert-Normalize ($rawCode -ceq 'inconclusive' -and -not $hasSql) 'missing_trace_reason_conflicts_with_conclusion'
        }
        Assert-Normalize (-not $d7ById.ContainsKey($result['analysis_id'])) 'duplicate_d7_analysis_identity'
        $entry=[ordered]@{sample=$sampleId;base=$base;result=$result;scope=$scope;collection=$collection;binding=$binding;refs=$refs;resultPath=$resultPath}
        $d7ById[$result['analysis_id']]=$entry;$loaded.Add($entry)
    }
    foreach ($entry in $loaded) {
        Assert-NormalizeDeadline $Clock
        $result=$entry['result'];$scope=$entry['scope'];$base=$entry['base'];$code=$d7Map[$result['code']][1];$retest=$null
        $retestPath=$base+'original/retest.json'
        if ($D7.Entries.ContainsKey($retestPath)) {
            $retest=Get-NormalizeJson $D7 $retestPath
            Assert-Normalize ($d7ById.ContainsKey($retest['retest_of']) -and $retest['analysis_id'] -ceq $result['analysis_id']) 'bound_retest_unknown_original'
            $original=$d7ById[$retest['retest_of']]
            Assert-Normalize ($original['result']['code'] -ceq 'confirmed_in_lab') 'bound_retest_original_not_confirmed'
            foreach ($name in @('method_id','profile_sha256','source_baseline_sha256')) { Assert-Normalize ($scope[$name] -ceq $original['scope'][$name]) 'bound_retest_original_scope_mismatch' }
            foreach ($name in @('scope.json','http/collection.json','sql/queries.jsonl')) {
                Assert-NormalizeDeadline $Clock
                $expected=$retest['original_evidence_sha256'][$name]
                $null=Get-NormalizeEvidence $D7 ($original['base']+'original/'+$name) $expected
                $copy=$base+'original/inputs/retest-original-'+$name.Replace('/','-')
                $null=Get-NormalizeEvidence $D7 $copy $expected
            }
            $entry['refs'].Add((Get-NormalizeEvidence $D7 $retestPath $null))
        }
        $snapshot='fixture:source:'+ $scope['source_baseline_sha256'] + ':instance:' + $result['instance_nonce']
        $key="$snapshot|$($result['method_id'])|$($result['analysis_id'])|input:id"
        Assert-Normalize ($keys.Add($key)) 'duplicate_source_item_identity'
        $d7Counts[$code]++
        $resultRef=Get-NormalizeEvidence $D7 $entry['resultPath'] $null;$resultRef['json_pointer']=''
        $items.Add([ordered]@{
            item_key=$key;source_kind='d7';target_ref='d7_sqlite_items';target_snapshot_id=$snapshot;synthetic=$true
            source_batch_id=$result['analysis_id'];source_item_id='input:id';subject=('SQLi教学样例 '+$entry['sample']);name=$null;version=$null;sample_id=$entry['sample']
            raw_verdict=$result['verdict'];raw_code=$result['code'];normalized_code=$code;normalized_verdict=$labels[$code];decision_basis='controlled_boolean_sql_experiment';method_id=$result['method_id'];producer_version=$scope['tool_version']
            reasons=@($result['reasons']);candidate=$result['candidate'];advisories=@();source_times=[ordered]@{started_at=(Get-NormalizeTime $entry['collection']['started_at'] 'd7_collection_start');finished_at=(Get-NormalizeTime $entry['collection']['finished_at'] 'd7_collection_finish');scope_started_at=(Get-NormalizeTime $scope['started_at'] 'd7_scope_start')}
            source_result_ref=$resultRef;evidence=$entry['refs'].ToArray();review=[ordered]@{independently_reviewed=$false;label='受控自建靶场自测，未经独立复核'}
            unknowns=[ordered]@{version='source snapshot and instance bind this fixture; no independent package version';production_applicability='not_assessed'};retest=$retest
        })
    }
    Assert-Normalize ($formalTotal -eq 48 -and $readinessTotal -eq 4) 'd7_request_units_changed'
    Assert-Normalize ($d7Counts['finding'] -eq 1 -and $d7Counts['no_finding'] -eq 2 -and $d7Counts['inconclusive'] -eq 1 -and $d7Counts['not_run'] -eq 0) 'd7_frozen_source_distribution_changed'
    Assert-NormalizeDeadline $Clock
    return [ordered]@{
        schema='security-sidecar-summary/v1';mapping_version=$mapping['version'];generated_at=$GeneratedAt
        purpose='跨目标、跨方法的既有安全结果汇编；不是一次新检测';native_platform_run=$false;quality_results_included=$false;new_queries=0;new_probes=0
        sources=[ordered]@{d6=[ordered]@{archive_sha256=$D6.ArchiveSha256;producer_version=$d6Result['tool_version'];source_batch_id=$d6Result['analysis_id'];source_member_count=$D6.MemberCount};d7=[ordered]@{archive_sha256=$D7.ArchiveSha256;producer_version=$d7Summary['tool_version'];source_member_count=$D7.MemberCount;projection_version=$d7Summary['projection_version']}}
        groups=[ordered]@{
            d6=[ordered]@{target_ref=$d6Result['project_ref'];target_snapshot_id=$d6Result['snapshot_ref'];synthetic=$false;unit='component';denominator=165;counts=$d6Counts;advisory_record_count=$advisoryCount;advisory_alias_groups=$aliasCount;project_total_dependencies=$null;project_total_unknown_reason='原来源未盘点完整项目依赖';retest=$null;retest_gap='InvenTree原批次未登记修复复测';source_times=[ordered]@{started_at=$d6Start;finished_at=$d6Finish}}
            d7=[ordered]@{target_ref='d7_sqlite_items';synthetic=$true;unit='synthetic_sample';denominator=4;counts=$d7Counts;methods=1;input_points=1;formal_requests=$formalTotal;readiness_requests=$readinessTotal;source_times=[ordered]@{collection_started_at=$d7Summary['collection_started_at'];collection_finished_at=$d7Summary['collection_finished_at'];formal_started_at=$d7Summary['formal_started_at'];formal_finished_at=$d7Summary['formal_finished_at']}}
        }
        items=$items.ToArray();review=[ordered]@{independently_reviewed=$false;label='自测，未经独立复核'}
        gaps=@('质量结果未纳入本包','InvenTree的SQLi未测，不从自建靶场外推','自建靶场的依赖未盘点，不创建数量0','源为原保存公告/执行事实，不是今日新查询','B-014原生安全Run、共享占用与正式准入尚未接入')
    }
}

Export-ModuleMember -Function ConvertTo-SecuritySummary
