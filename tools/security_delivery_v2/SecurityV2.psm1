Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'

function Assert-V2([bool]$Condition,[string]$Reason) {if (-not $Condition) {throw "security-v2:$Reason"}}

function Assert-V2Files([string]$Directory,[string]$BaselinePath) {
    $baseline=Get-Content -LiteralPath $BaselinePath -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable
    $files=@(Get-ChildItem -LiteralPath $Directory -Recurse -File)
    Assert-V2 ($files.Count -eq $baseline.files.Count) 'file_set_changed'
    foreach ($file in $files) {
        Assert-V2 (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'linked_source'
        $name=[IO.Path]::GetRelativePath($Directory,$file.FullName).Replace('\','/')
        Assert-V2 ($baseline.files.Contains($name) -and (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $baseline.files[$name]) 'source_digest_changed'
    }
}

function Read-V2Mapping([string]$OldMappingPath) {
    $old=Get-Content -LiteralPath $OldMappingPath -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable
    $map=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'mapping.v2.json') -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable
    Assert-V2 ($map.version -ceq 'v2' -and $map.schema -ceq 'security-verdict-mapping/v2') 'mapping_version'
    Assert-V2 ($map.Count -eq 9 -and $map.d8.Count -eq 4) 'mapping_not_closed'
    foreach ($section in @('labels','d6','d7')) {
        Assert-V2 ($map[$section].Count -eq $old[$section].Count) 'old_mapping_edges_changed'
        foreach ($key in $old[$section].Keys) {Assert-V2 ($map[$section].Contains($key) -and $map[$section][$key] -ceq $old[$section][$key]) 'old_mapping_edges_changed'}
    }
    foreach ($edge in @{confirmed_in_lab='finding';not_detected='no_finding';inconclusive='inconclusive';not_run='not_run'}.GetEnumerator()) {
        Assert-V2 ($map.d8.Contains($edge.Key) -and $map.d8[$edge.Key] -ceq $edge.Value) 'd8_mapping_changed'
    }
    Assert-V2 ($map.keep_raw_verdict_and_decision_basis -eq $true -and $map.never_add_component_sample_advisory_or_request_counts -eq $true -and $map.native_evaluation -eq $false) 'mapping_guarantees_changed'
    return $map
}

function Read-V2D8 {
    param([string]$Archive,[string]$ExpectedSha,[string]$PythonExe,[string]$Kit,[bool]$AllowFixture,
          [string]$Workspace,[string]$ProducerRelease,[string]$ProducerBaseline,[Diagnostics.Stopwatch]$Clock)
    Assert-V2 ($Clock.IsRunning -and $Clock.Elapsed.TotalSeconds -lt 300) 'shared_deadline'
    Assert-V2 ($Archive -notmatch '^(\\\\|//)|^[a-zA-Z][a-zA-Z0-9+.-]*://') 'local_archive_required'
    Assert-V2 ((Get-Item -LiteralPath $Archive).Length -le 16777216) 'archive_limit'
    [byte[]]$snapshot=[IO.File]::ReadAllBytes($Archive)
    $hash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($snapshot)).ToLowerInvariant()
    Assert-V2 ($hash -ceq $ExpectedSha) 'd8_archive_sha_mismatch'
    $info=[Diagnostics.ProcessStartInfo]::new($PythonExe)
    $info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    $info.StandardOutputEncoding=[Text.UTF8Encoding]::new($false,$true);$info.StandardErrorEncoding=[Text.UTF8Encoding]::new($false,$true)
    foreach ($arg in @('-X','utf8','-B',(Join-Path $Kit 'audit_package.py'),'--archive',$Archive,'--sha256',$hash)) {$info.ArgumentList.Add($arg)}
    if ($AllowFixture) {$info.ArgumentList.Add('--allow-offline-fixture')}
    if ($ProducerRelease -or $ProducerBaseline) {
        Assert-V2 ($ProducerRelease -and $ProducerBaseline) 'producer_pair_required'
        foreach ($arg in @('--workspace',$Workspace,'--producer-release',$ProducerRelease,'--producer-baseline',$ProducerBaseline)) {$info.ArgumentList.Add($arg)}
    }
    $process=[Diagnostics.Process]::new();$process.StartInfo=$info
    try {
        [void]$process.Start();$stdout=$process.StandardOutput.ReadToEndAsync();$stderr=$process.StandardError.ReadToEndAsync()
        $remaining=[Math]::Max(1,[int]((300-$Clock.Elapsed.TotalSeconds)*1000))
        Assert-V2 ($process.WaitForExit($remaining)) 'local_audit_deadline'
        $text=$stdout.GetAwaiter().GetResult();$null=$stderr.GetAwaiter().GetResult()
        Assert-V2 ($process.ExitCode -eq 0) 'd8_originals_or_privacy_gate_refused'
        $verified=$text | ConvertFrom-Json -AsHashtable -Depth 100 -DateKind String
    } finally {$process.Dispose()}
    Assert-V2 ($verified.archive_sha256 -ceq $hash -and (Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $hash) 'd8_archive_changed'
    return [ordered]@{verified=$verified;bytes=$snapshot;hash=$hash}
}

function ConvertTo-D8PreviewItem($Result,[string]$ArchiveSha) {
    $fixture=$Result.evidence_origin -ceq 'offline_fixture'
    Assert-V2 (($fixture -and $Result.real_sample_executions -eq 0) -or ($Result.evidence_origin -ceq 'controlled_run' -and $Result.real_sample_executions -eq 1)) 'origin_execution_count_mismatch'
    $normalizedCode=$null;$normalizedVerdict=$null;$fixtureEvaluation=$null
    if ($fixture) {$fixtureEvaluation=[ordered]@{code=$Result.normalized_code;label=$Result.verdict}}
    else {$normalizedCode=$Result.normalized_code;$normalizedVerdict=$Result.verdict}
    return [ordered]@{target_ref='d8_session_lab';source_kind='d8';analysis_id=$Result.analysis_id;sample_id=$Result.sample_id;evidence_origin=$Result.evidence_origin;real_sample_executions=$Result.real_sample_executions;raw_code=$Result.raw_code;raw_verdict=$Result.raw_verdict;normalized_code=$normalizedCode;normalized_verdict=$normalizedVerdict;fixture_evaluation=$fixtureEvaluation;candidate=$Result.candidate;retest=$Result.retest;generated_at=$Result.generated_at;archive_sha256=$ArchiveSha;source_report=('original/sources/d8/'+$Result.analysis_id+'/report.md')}
}

function Get-D8PreviewGroup([object[]]$Items,[string[]]$DeclaredSamples) {
    $real=@();$fixtures=@()
    foreach ($item in $Items) {
        if ($item.evidence_origin -ceq 'offline_fixture') {
            Assert-V2 ($item.real_sample_executions -eq 0 -and $null -eq $item.normalized_code -and $null -eq $item.normalized_verdict -and $null -ne $item.fixture_evaluation) 'fixture_has_real_summary_value'
            $fixtures+=,$item
        } else {
            Assert-V2 ($item.evidence_origin -ceq 'controlled_run' -and $item.real_sample_executions -eq 1 -and $null -eq $item.fixture_evaluation -and $item.normalized_code -cin @('finding','no_finding','inconclusive','not_run')) 'invalid_real_summary_item'
            $real+=,$item
        }
    }
    $counts=[ordered]@{}
    foreach ($code in @('finding','no_finding','inconclusive','not_run')) {
        $counts[$code]=$null
        if ($real.Count -gt 0) {$counts[$code]=@($real | Where-Object normalized_code -CEQ $code).Count}
    }
    return [ordered]@{target_ref='d8_session_lab';unit='session_sample';denominator=$real.Count;counts=$counts;real_sample_executions=$real.Count;offline_fixture_count=$fixtures.Count;declared_samples=$DeclaredSamples;declared_sample_types=$DeclaredSamples.Count;fixture_sample_ids=@($fixtures|ForEach-Object sample_id|Sort-Object -Unique);summary_scope='controlled_run_only';method='d8-server-session-logout-v1'}
}

function New-SecurityV2Preview {
    [CmdletBinding()]
    param([string]$WorkspaceRoot,[string]$KitPath,[string]$KitBaselinePath,[string]$PythonExe,
          [string[]]$D8Archives,[string[]]$D8Sha256,[string]$OutputDirectory,[switch]$AllowOfflineFixture,
          [string]$ProducerRelease,[string]$ProducerBaseline)
    $clock=[Diagnostics.Stopwatch]::StartNew();$root=[IO.Path]::GetFullPath($WorkspaceRoot);$out=[IO.Path]::GetFullPath($OutputDirectory)
    Assert-V2 ($D8Archives.Count -gt 0 -and $D8Archives.Count -eq $D8Sha256.Count) 'archive_hash_pairing'
    Assert-V2 ($out.StartsWith(([IO.Path]::GetFullPath((Join-Path $root 'runtime/d8/offline-preview'))+[IO.Path]::DirectorySeparatorChar),[StringComparison]::OrdinalIgnoreCase)) 'preview_output_outside_offline_preview'
    Assert-V2 (-not (Test-Path -LiteralPath $out)) 'refuse_overwrite'
    for ($parent=[IO.DirectoryInfo]::new([IO.Path]::GetDirectoryName($out));$null -ne $parent;$parent=$parent.Parent) {
        if ($parent.Exists) {Assert-V2 (($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'output_ancestor_link'}
    }
    $old=Join-Path $root 'releases/security-delivery-0.1.0rc1';$oldBase=Join-Path $root 'runtime/security-delivery/baselines/security-delivery-0.1.0rc1.json'
    Assert-V2 ((Get-FileHash -LiteralPath $oldBase -Algorithm SHA256).Hash.ToLowerInvariant() -ceq 'c3ed5476e0b157f75808620e20b5e53b4de086944ceddc901d8a739b7e0e3182') 'legacy_baseline_changed'
    Assert-V2Files $old $oldBase;Assert-V2Files $KitPath $KitBaselinePath
    $dependencies=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'dependencies.lock.json') -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable
    Assert-V2 ((Get-FileHash -LiteralPath $KitBaselinePath -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $dependencies.offline_kit_baseline_sha256) 'offline_kit_baseline_not_pinned'
    Assert-V2 ((Get-FileHash -LiteralPath $PythonExe -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $dependencies.python_executable_sha256) 'offline_runtime_not_pinned'
    $mapping=Read-V2Mapping (Join-Path $old 'mapping.v1.json')
    Import-Module (Join-Path $old 'SourceImport.psm1') -Force -DisableNameChecking
    Import-Module (Join-Path $old 'Normalize.psm1') -Force -DisableNameChecking
    $exportModule=Import-Module (Join-Path $old 'Export.psm1') -Force -DisableNameChecking -PassThru
    $d6=Read-SecurityArchive -Path (Join-Path $root 'runtime/d6/delivery-v1/full-report-v1.zip') -Kind d6 -ExpectedSha256 '4a54f09c2e8319a30951ffe4b706b047f140ab319b7957e9a38ba39e07b7b71c' -Clock $clock
    $d7=Read-SecurityArchive -Path (Join-Path $root 'runtime/d7/D7_受控SQLi_证据包_v2.zip') -Kind d7 -ExpectedSha256 '6cd8bce5a66991f62668cccb647961cb4e87093e60114e37c926309d390c2361' -Clock $clock
    $legacy=ConvertTo-SecuritySummary -D6 $d6 -D7 $d7 -GeneratedAt ([DateTimeOffset]::UtcNow.ToString('o')) -Clock $clock
    $baseReport=& $exportModule {param($s,$a,$b) Get-SecurityReport $s $a $b '0.2.0rc3'} $legacy $d6 $d7
    $baseReport=$baseReport.Replace('和D8不在本次范围','仍不在本次范围')
    $oldNavigation='[统一结果与原始值/来源定位](./result.json) · [源包绑定](./original/source-bindings.json) · [本包证据摘要](./manifest.json) · [离线导出核对](./export_audit.json)'
    Assert-V2 ($baseReport.Contains($oldNavigation)) 'legacy_report_navigation_changed'
    $baseReport=$baseReport.Replace($oldNavigation,'[预览结果与原始值](./result.json)；各组原报告及原证据保持。本预览不生成正式交付manifest或export_audit。').Replace(' / 映射v1',' / 映射v2')
    $items=[Collections.Generic.List[object]]::new();$imports=[Collections.Generic.List[object]]::new();$seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $expanded=$d6.ExpandedBytes+$d7.ExpandedBytes;$members=$d6.MemberCount+$d7.MemberCount
    for ($i=0;$i -lt $D8Archives.Count;$i++) {
        $source=Read-V2D8 $D8Archives[$i] $D8Sha256[$i] $PythonExe $KitPath $AllowOfflineFixture.IsPresent $root $ProducerRelease $ProducerBaseline $clock
        $r=$source.verified.result;Assert-V2 ($seen.Add($r.analysis_id)) 'duplicate_d8_identity'
        Assert-V2 ($mapping.d8.Contains($r.raw_code) -and $mapping.d8[$r.raw_code] -ceq $r.normalized_code -and $mapping.labels[$r.normalized_code] -ceq $r.verdict) 'd8_verdict_binding'
        $expanded+=$source.verified.expanded_bytes;$members+=$source.verified.members
        Assert-V2 ($expanded -le 16777216 -and $members+8 -le 4096 -and $clock.Elapsed.TotalSeconds -lt 300) 'combined_budget'
        $items.Add((ConvertTo-D8PreviewItem $r $source.hash))
        $imports.Add($source)
    }
    $oracle=Get-Content -LiteralPath (Join-Path $KitPath 'oracle.v1.json') -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable
    $group=Get-D8PreviewGroup $items.ToArray() @($oracle.cases.Keys|Sort-Object)
    # Null means no real result exists; it is neither a zero finding count nor not_run.
    $summary=[ordered]@{schema='security-sidecar-summary/v3';mapping_version='v2';purpose='离线汇编预览，不是正式交付或新检测';legacy=$legacy;groups=[ordered]@{d6=$legacy.groups.d6;d7=$legacy.groups.d7;d8_session_lab=$group};d8_items=$items.ToArray();native_platform_run=$false;quality_results_included=$false;new_target_requests=0}
    $summaryCells=@('finding','no_finding','inconclusive','not_run') | ForEach-Object {if ($null -eq $group.counts[$_]) {'—'} else {[string]$group.counts[$_]}}
    $d8Summary='| d8_session_lab 自建靶场 / 认证会话 | '+$group.declared_sample_types+'类样例（'+$group.real_sample_executions+'真实/'+$group.offline_fixture_count+'夹具） | '+($summaryCells -join ' | ')+' | [实施进度](./d8-progress.md) |'
    $tableBoundary="`n`n两行是不同目标、方法和计量单位，"
    Assert-V2 ($baseReport.Contains($tableBoundary)) 'legacy_summary_table_changed'
    $baseReport=$baseReport.Replace($tableBoundary,"`n"+$d8Summary+"`n`nD6、D7、D8是不同目标、方法和计量单位，")
    $lines=[Collections.Generic.List[string]]::new();$lines.Add('# 离线安全汇编预览：含D8分组');$lines.Add('')
    $lines.Add('**D8真实样例执行数：'+$group.real_sample_executions+'；离线夹具：'+$group.offline_fixture_count+'。预览不是Stage1或最终D8验收，也未发布新的正式合并ZIP。**');$lines.Add('')
    $lines.Add($baseReport);$lines.Add('');$lines.Add('## d8_session_lab：认证与会话');$lines.Add('')
    $lines.Add('| 声明样例 | 原批次 | 来源 | 统一值 | 原判定 | 真实样例数 | 原报告 |');$lines.Add('| --- | --- | --- | --- | --- | --- | --- |')
    foreach ($item in $items) {
        $unified=if($null -eq $item.normalized_verdict){'—'}else{$item.normalized_verdict}
        $raw=if($item.evidence_origin -ceq 'offline_fixture'){'（夹具原判定）'+$item.raw_verdict}else{$item.raw_verdict}
        $lines.Add('| '+$item.sample_id+' | '+$item.analysis_id+' | '+$item.evidence_origin+' | '+$unified+' | '+$raw+' | '+$item.real_sample_executions+' | [打开](./'+$item.source_report+') |')
    }
    $lines.Add('');$lines.Add('当前交付的离线夹具：'+($group.fixture_sample_ids -join '、')+'；V=漏洞例，I=证据不足例。N（安全参考）与F（修复复测）的真实执行适配和样例证据尚未交付；四类oracle已声明，真实执行仍未完成，见[实施进度](./d8-progress.md)。')
    $lines.Add('');$lines.Add('D6组件、D7合成SQLi样例、D8会话样例分别计数；夹具不能增加真实样例分母。源包经原件重算，不信任缓存结论。')
    [IO.Directory]::CreateDirectory($out)|Out-Null
    $writtenState=@{bytes=0L;members=0}
    function Write-V2([string]$Name,[byte[]]$Raw) {
        Assert-V2 ($clock.IsRunning -and $clock.Elapsed.TotalSeconds -lt 300) 'shared_deadline'
        $writtenState.bytes+=$Raw.Length;$writtenState.members++
        Assert-V2 ($Raw.Length -le 4194304 -and $writtenState.bytes -le 16777216 -and $writtenState.members -le 4096) 'preview_output_budget'
        $path=Join-Path $out $Name;[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))|Out-Null
        $handle=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try {$handle.Write($Raw);$handle.Flush($true)} finally {$handle.Dispose()}
    }
    foreach ($source in @($d6,$d7)) {foreach ($name in $source.Entries.Keys) {Write-V2 ('original/sources/'+$source.Kind+'/'+$name) $source.Entries[$name]}}
    foreach ($source in $imports) {
        $memory=[IO.MemoryStream]::new($source.bytes,$false);$zip=[IO.Compression.ZipArchive]::new($memory,[IO.Compression.ZipArchiveMode]::Read)
        try {foreach ($entry in $zip.Entries) {$input=$entry.Open();$buffer=[IO.MemoryStream]::new();try {$input.CopyTo($buffer);Write-V2 ('original/sources/d8/'+$source.verified.result.analysis_id+'/'+$entry.FullName) $buffer.ToArray()} finally {$input.Dispose();$buffer.Dispose()}}} finally {$zip.Dispose();$memory.Dispose()}
    }
    Write-V2 'result.json' ([Text.UTF8Encoding]::new($false).GetBytes(($summary|ConvertTo-Json -Depth 100)+"`n"))
    $progress="# D8实施进度（本预览）`n`n真实样例执行数："+$group.real_sample_executions+'；离线夹具：'+$group.offline_fixture_count+"。`n`n已完成：离线导出三层门、schema/来源、四例oracle声明和合并接线。`n`n本次仅交付V/I离线夹具，未交付N/F的真实执行适配与样例证据；全部真实V/N/F/I仍未完成。本地profile已批准，但本地进程执行适配与现场证据生产未交付；本预览不证明现场秘密通道或隔离。`n`n正式交付还须真实生产接线、先秘密通道单验及V、最终同版四例/绑定复测、实际停止/三层门和正式统一ZIP整体核验；不是替换夹具即可发布。`n"
    Write-V2 'd8-progress.md' ([Text.UTF8Encoding]::new($false).GetBytes($progress))
    Write-V2 'report.md' ([Text.UTF8Encoding]::new($false).GetBytes(($lines -join "`n")))
    $linkCount=0
    foreach ($file in Get-ChildItem -LiteralPath $out -Filter '*.md' -File -Recurse) {
        foreach ($match in [regex]::Matches([IO.File]::ReadAllText($file.FullName),'\]\(([^)]+)\)')) {
            $link=$match.Groups[1].Value.Trim().Trim('<','>')
            if ($link -match '^(https?://|mailto:|#)') {continue}
            $relative=[Uri]::UnescapeDataString(($link -split '#')[0])
            Assert-V2 ($relative -notmatch '^[a-zA-Z]:|^/|^\\') 'absolute_preview_evidence_link'
            $target=[IO.Path]::GetFullPath((Join-Path $file.DirectoryName $relative))
            Assert-V2 ($target.StartsWith(($out+[IO.Path]::DirectorySeparatorChar),[StringComparison]::OrdinalIgnoreCase) -and (Test-Path -LiteralPath $target)) 'broken_or_escaped_preview_link'
            $linkCount++
        }
    }
    Assert-V2Files $old $oldBase;Assert-V2Files $KitPath $KitBaselinePath
    return [ordered]@{status='preview_ready';output=$out;report=(Join-Path $out 'report.md');d8_real_samples=$group.real_sample_executions;d8_fixtures=$group.offline_fixture_count;legacy_edges_preserved=8;new_mapping_edges=4;local_links=$linkCount;formal_zip_published=$false}
}

Export-ModuleMember -Function New-SecurityV2Preview, Read-V2Mapping
