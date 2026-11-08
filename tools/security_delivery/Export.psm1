Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'SourceImport.psm1') -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'Normalize.psm1') -DisableNameChecking

function Assert-LocalDeliveryPath([string]$Path) {
    if ($Path -match '^(\\\\|//)|^[A-Za-z][A-Za-z0-9+.-]*://') { throw 'local_delivery_path_required' }
    $current=[IO.Path]::GetFullPath($Path)
    while ($current) {
        if ([IO.File]::Exists($current) -or [IO.Directory]::Exists($current)) {
            if (([IO.File]::GetAttributes($current) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'output_ancestor_link_or_reparse_rejected' }
        }
        $current=[IO.Path]::GetDirectoryName($current)
    }
}

function ConvertTo-DeliveryJsonBytes($Value) {
    return ,([Text.UTF8Encoding]::new($false).GetBytes(($Value | ConvertTo-Json -Depth 100) + "`n"))
}

function Write-DeliveryBytes([string]$Path, [byte[]]$Bytes) {
    $parent = [IO.Path]::GetDirectoryName($Path)
    [IO.Directory]::CreateDirectory($parent) | Out-Null
    $handle = [IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $handle.Write($Bytes); $handle.Flush($true) } finally { $handle.Dispose() }
}

function ConvertTo-ReportCell($Value) {
    if ($null -eq $Value) { return '未知/未盘点' }
    $text = if ($Value -is [array]) { $Value -join '、' } else { [string]$Value }
    return [Net.WebUtility]::HtmlEncode($text).Replace('|','&#124;').Replace("`r",'').Replace("`n",'<br>')
}

function Get-SecurityReport([Collections.IDictionary]$Summary, $D6, $D7, [string]$Version) {
    $d6Original=ConvertFrom-StrictJsonBytes -Bytes $D6.Entries['original/result.json']
    $d7Original=ConvertFrom-StrictJsonBytes -Bytes $D7.Entries['result.json']
    $lines = [Collections.Generic.List[string]]::new()
    $lines.Add('# 安全检查结果汇编')
    $lines.Add('')
    $lines.Add('**既有结果离线汇编 · 自测，未经独立复核 · 包含自建靶场合成样例。**')
    $lines.Add('本次没有新增公告查询、目标检测或Kali访问。质量v4结果未纳入本包；本包不是原生安全Run或质量安全联合判定。')
    $lines.Add('')
    $lines.Add('## 查了什么、查出什么')
    $lines.Add('')
    $lines.Add('| 原目标 / 方法 | 分母与单位 | 发现 | 本方法未发现 | 无法判定 | 未执行 | 原报告 |')
    $lines.Add('| --- | --- | --- | --- | --- | --- | --- |')
    foreach ($kind in @('d6','d7')) {
        $items = @($Summary.items | Where-Object source_kind -eq $kind)
        $counts = @{}; foreach ($code in @('finding','no_finding','inconclusive','not_run')) { $counts[$code] = @($items | Where-Object normalized_code -eq $code).Count }
        if ($kind -eq 'd6') { $target='InvenTree真实后端清单 / 依赖公告匹配';$unit="$($items.Count)个组件";$report='original/sources/d6/report.md' }
        else { $target='d7_sqlite_items自建靶场 / SQLi布尔型';$unit="$($items.Count)类合成样例；1方法、1输入点";$report='original/sources/d7/report.md' }
        $lines.Add('| '+$target+' | '+$unit+' | '+$counts.finding+' | '+$counts.no_finding+' | '+$counts.inconclusive+' | '+$counts.not_run+' | [打开](./'+$report+') |')
    }
    $lines.Add('')
    $lines.Add('两行是不同目标、方法和计量单位，不能相加成“4个漏洞”或169项同类检查。依赖“发现”是精确版本命中公告范围；SQLi“发现”是可信自建靶场的实验确认，二者均不等于真实客户部署的可利用性确认。“本方法未发现”不能表示安全或无漏洞。')
    $lines.Add('')
    $lines.Add('## InvenTree：依赖公告范围命中')
    $lines.Add('')
    $lines.Add('目标快照：`'+(ConvertTo-ReportCell $d6Original.snapshot_ref)+'`。本次只沿用原后端清单及原保存公告，不是今天的新查询，也不是整个OSV库的原子快照。')
    $lines.Add('')
    $lines.Add('| 组件 | 精确版本 | 原结论与依据 | 公告ID | 原件 |')
    $lines.Add('| --- | --- | --- | --- | --- |')
    foreach ($item in @($Summary.items | Where-Object { $_.source_kind -eq 'd6' -and $_.normalized_code -eq 'finding' })) {
        $component = @($d6Original.components | Where-Object component_id -eq $item.source_item_id)[0]
        $advisories = @($component.advisories | ForEach-Object id)
        $links = @($component.advisories | ForEach-Object { '[公告原件](./original/sources/d6/original/'+$_.record_ref+')' })
        $lines.Add('| '+(ConvertTo-ReportCell $component.name)+' | '+(ConvertTo-ReportCell $component.version)+' | '+(ConvertTo-ReportCell $item.raw_verdict)+' / 公告受影响范围 | '+(ConvertTo-ReportCell $advisories)+' | '+($links -join ' · ')+' |')
    }
    $lines.Add('')
    $lines.Add('3个命中组件、6条公告记录按原别名关系合为5组，分别计数；不是6个独立漏洞。公告范围、来源时间及原响应可在[原报告](./original/sources/d6/report.md)逐条回读。未命中的147组件仍保留在[原始结果](./original/sources/d6/original/result.json)，没有被删除。')
    $lines.Add('')
    $lines.Add('无法判定的15项（保留原版本，不裁掉后缀）：')
    foreach ($item in @($Summary.items | Where-Object { $_.source_kind -eq 'd6' -and $_.normalized_code -eq 'inconclusive' })) {
        $component = @($d6Original.components | Where-Object component_id -eq $item.source_item_id)[0]
        $lines.Add('- '+(ConvertTo-ReportCell $component.name)+' `'+(ConvertTo-ReportCell $component.version)+'`：'+(ConvertTo-ReportCell $item.raw_verdict)+'；原原因见[结果](./original/sources/d6/original/result.json)。')
    }
    $lines.Add('')
    $lines.Add('## 自建SQLi靶场：四类样例与修复复测')
    $lines.Add('')
    $lines.Add('| 样例 / 原批次与实例 | 统一值 | 原始判定 / 依据 | 原报告 |')
    $lines.Add('| --- | --- | --- | --- |')
    foreach ($kind in @('V','N','F','I')) {
        $item = @($Summary.items | Where-Object { $_.source_kind -eq 'd7' -and $_.sample_id -eq $kind })[0]
        $basis = switch ($kind) { V {'三轮真条件保留id7、假条件排除，关联真实SQLite执行trace'} N {'完整表达式绑定为值，正常功能有效'} F {'绑定原V及原证据摘要；仅改参数绑定，正常功能仍有效'} I {'HTTP有真/假差异，外部故意不交付trace；仍有候选，不能升级确认'} }
        $nonce=($item.target_snapshot_id -split ':instance:')[-1]
        $lines.Add('| '+$kind+'（合成） / `'+(ConvertTo-ReportCell $item.source_batch_id)+'` / 实例前12位 `'+$nonce.Substring(0,[Math]::Min(12,$nonce.Length))+'` | '+(ConvertTo-ReportCell $item.normalized_verdict)+' | '+(ConvertTo-ReportCell $item.raw_verdict)+' / '+$basis+' | [打开](./original/sources/d7/cases/'+$kind+'/report.md) |')
    }
    $lines.Add('')
    $lines.Add('原48次正式请求、4次就绪请求是请求数，不是52项漏洞检查。SQL trace来自目标进程内插桩，不是独立数据库审计；candidate只记录HTTP差异，不能单靠true判为“发现”。')
    $lines.Add('')
    $lines.Add('修复关系：[F绑定原V的原件与源码diff](./original/sources/d7/cases/F/original/retest.json)。InvenTree的依赖命中没有登记修复复测，不能拿Django工具样例或这个SQLi修复替它补齐。')
    $lines.Add('')
    $lines.Add('## 没查什么、还有哪些缺口')
    $lines.Add('')
    $lines.Add('- InvenTree的SQLi未测；自建靶场的依赖未盘点。只描述缺口，不生成新的未执行Run或数量0。')
    $lines.Add('- 未选择的前端/开发依赖、项目完整依赖图/实际部署总量未知；其他生态、版本格式、私有来源、回移补丁等限制沿用D6原报告。')
    $lines.Add('- 其他SQL方言、输入点、注入方法、认证/会话/越权、真实第三方SQLi项目、影响等级、自动修复均未覆盖。I例保持无法判定。')
    $lines.Add('- 质量结果、原生安全Run、共享target占用、正式Evaluation/准入、独立复核和D8不在本次范围；B-014整体仍未完成。')
    $lines.Add('')
    $lines.Add('## 原时间与来源')
    $lines.Add('')
    $lines.Add('D6原分析：`'+(ConvertTo-ReportCell $d6Original.started_at)+'` 至 `'+(ConvertTo-ReportCell $d6Original.finished_at)+'`；公告抓取时间保留在原条目，本页生成时间不替代它。')
    $lines.Add('D7原正式请求：`'+(ConvertTo-ReportCell $d7Original.formal_started_at)+'` 至 `'+(ConvertTo-ReportCell $d7Original.formal_finished_at)+'`，原采集/就绪时间另保留。')
    $lines.Add('')
    $lines.Add('[统一结果与原始值/来源定位](./result.json) · [源包绑定](./original/source-bindings.json) · [本包证据摘要](./manifest.json) · [离线导出核对](./export_audit.json)')
    $lines.Add('')
    $lines.Add('---')
    $lines.Add('原平台 v0.4.0rc7 / 模板v4保留 · D6工具0.1.0rc4 / D7工具0.1.0rc1 · 合并工具 '+$Version+' / 映射v1 · 生成于 '+$Summary.generated_at)
    $lines.Add('')
    return $lines -join "`n"
}

function New-SecurityDelivery {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$D6,[Parameter(Mandatory)]$D7,[Parameter(Mandatory)][Collections.IDictionary]$Summary,
          [Parameter(Mandatory)][string]$OutputDirectory,[string]$ToolVersion='0.1.0rc1',[Diagnostics.Stopwatch]$Clock)
    if ($null -eq $Clock) { $Clock=[Diagnostics.Stopwatch]::StartNew() }
    Assert-LocalDeliveryPath $OutputDirectory
    $out=[IO.Path]::GetFullPath($OutputDirectory);$zipPath=$out+'.zip'
    if ([IO.Directory]::Exists($out) -or [IO.File]::Exists($out) -or [IO.File]::Exists($zipPath)) { throw 'output_already_exists_no_overwrite' }
    if (($D6.ExpandedBytes+$D7.ExpandedBytes) -gt 16777216 -or ($D6.MemberCount+$D7.MemberCount) -gt 4096) { throw 'combined_source_budget_exceeded' }
    $expectedSummary=ConvertTo-SecuritySummary -D6 $D6 -D7 $D7 -GeneratedAt $Summary.generated_at -Clock $Clock
    foreach ($key in $Summary.Keys) {
        if ($key -notin @($expectedSummary.Keys)+@('mapping_sha256','merger_version')) { throw 'unexpected_saved_summary_field' }
    }
    foreach ($key in $expectedSummary.Keys) {
        if (-not $Summary.Contains($key) -or (ConvertTo-Json $Summary[$key] -Depth 100 -Compress) -cne (ConvertTo-Json $expectedSummary[$key] -Depth 100 -Compress)) { throw 'saved_summary_cannot_override_original_facts' }
    }
    if ($Summary.Contains('mapping_sha256') -and $Summary.mapping_sha256 -cne (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'mapping.v1.json') -Algorithm SHA256).Hash.ToLowerInvariant()) { throw 'mapping_digest_mismatch' }
    $content=[Collections.Generic.Dictionary[string,byte[]]]::new([StringComparer]::Ordinal)
    foreach ($source in @($D6,$D7)) {
        foreach ($name in $source.Entries.Keys) { $content.Add('original/sources/'+$source.Kind+'/'+$name,$source.Entries[$name]) }
    }
    $bindings=[ordered]@{schema='security-source-bindings/v1';mapping_version='v1';sources=$Summary.sources;source_member_counts=@{d6=$D6.MemberCount;d7=$D7.MemberCount};original_bytes_preserved=$true}
    $content.Add('original/source-bindings.json',(ConvertTo-DeliveryJsonBytes $bindings))
    $content.Add('result.json',(ConvertTo-DeliveryJsonBytes $Summary))
    $content.Add('report.md',([Text.UTF8Encoding]::new($false).GetBytes((Get-SecurityReport $Summary $D6 $D7 $ToolVersion))))
    $audit=[ordered]@{schema='security-merge-export-audit/v1';tool_version=$ToolVersion;mapping_version='v1';generated_at=$Summary.generated_at;
        source_archives=@{d6=$D6.ArchiveSha256;d7=$D7.ArchiveSha256};source_members_copied=($D6.MemberCount+$D7.MemberCount);
        source_original_bytes_unchanged=$true;new_advisory_queries=0;new_target_requests=0;vm_accesses=0;native_platform_writes=0;
        operation_scope='only this offline importer/normalizer/exporter, not whole-machine traffic auditing';
        platform_rc7_changed=$false;template_v4_changed=$false;independent_review=$false;
        powershell=$PSVersionTable.PSVersion.ToString();dotnet=[Environment]::Version.ToString();source_counts_not_added=$true}
    $content.Add('export_audit.json',(ConvertTo-DeliveryJsonBytes $audit))
    $manifestFiles=[ordered]@{};$total=0L
    foreach ($name in @($content.Keys | Sort-Object -CaseSensitive)) {
        Assert-SafeArchivePath $name | Out-Null
        $raw=$content[$name];$total+=$raw.Length
        if ($raw.Length -gt 4194304) { throw 'generated_member_limit_exceeded' }
        $manifestFiles[$name]=[ordered]@{sha256=(Get-BytesSha256 $raw);size_bytes=$raw.Length}
    }
    $manifest=[ordered]@{schema='security-merge-manifest/v1';tool_version=$ToolVersion;files=$manifestFiles;manifest_self_hash='excluded_to_avoid_self_reference'}
    $content.Add('manifest.json',(ConvertTo-DeliveryJsonBytes $manifest));$total+=$content['manifest.json'].Length
    if ($content.Count -gt 4096 -or $total -gt 16777216) { throw 'delivery_member_or_byte_limit_exceeded' }
    [IO.Directory]::CreateDirectory($out) | Out-Null
    Assert-LocalDeliveryPath $out
    foreach ($name in $content.Keys) {
        if ($Clock.Elapsed.TotalSeconds -gt 300) { throw 'merge_deadline_exceeded' }
        Write-DeliveryBytes (Join-Path $out $name) $content[$name]
    }
    $links=0
    foreach ($name in @($content.Keys | Where-Object { $_.EndsWith('.md',[StringComparison]::OrdinalIgnoreCase) })) {
        $text=[Text.Encoding]::UTF8.GetString($content[$name])
        foreach ($m in [regex]::Matches($text,'(?<!!)\[[^\]]*\]\(([^)]+)\)')) {
            $href=$m.Groups[1].Value
            if ($href -match '^https?://') { continue }
            if ($href -match '^[a-zA-Z][a-zA-Z0-9+.-]*:|^[/\\]') { throw 'absolute_report_link_rejected' }
            $target=[IO.Path]::GetFullPath((Join-Path ([IO.Path]::GetDirectoryName((Join-Path $out $name))) ($href.Split('#')[0])))
            if (-not $target.StartsWith($out+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase) -or -not [IO.File]::Exists($target)) { throw 'report_relative_link_unresolved_or_escape' }
            $links++
        }
    }
    $stream=[IO.File]::Open($zipPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    try {
        $zip=[IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Create,$true)
        try {
            foreach ($name in @($content.Keys | Sort-Object -CaseSensitive)) {
                if ($Clock.Elapsed.TotalSeconds -gt 300) { throw 'merge_deadline_exceeded' }
                $entry=$zip.CreateEntry($name,[IO.Compression.CompressionLevel]::Optimal);$dest=$entry.Open()
                try { $dest.Write($content[$name]) } finally { $dest.Dispose() }
            }
        } finally { $zip.Dispose() }
        $stream.Flush($true)
    } finally { $stream.Dispose() }
    if ((Get-Item -LiteralPath $zipPath).Length -gt 16777216) { throw 'compressed_delivery_limit_exceeded' }
    $read=[IO.Compression.ZipFile]::OpenRead($zipPath)
    try {
        if ($read.Entries.Count -ne $content.Count) { throw 'zip_roundtrip_file_count_mismatch' }
        foreach ($entry in $read.Entries) {
            if ($Clock.Elapsed.TotalSeconds -gt 300) { throw 'merge_deadline_exceeded' }
            $entryInputStream=$entry.Open();$memory=[IO.MemoryStream]::new()
            try { $entryInputStream.CopyTo($memory);$raw=$memory.ToArray() } finally { $entryInputStream.Dispose();$memory.Dispose() }
            if ((Get-BytesSha256 $raw) -cne (Get-BytesSha256 $content[$entry.FullName])) { throw 'zip_member_roundtrip_mismatch' }
        }
    } finally { $read.Dispose() }
    return [pscustomobject]@{OutputDirectory=$out;ZipPath=$zipPath;ZipSha256=(Get-FileHash -Algorithm SHA256 -LiteralPath $zipPath).Hash.ToLowerInvariant();Members=$content.Count;RelativeLinks=$links;ExpandedBytes=$total;ElapsedSeconds=$Clock.Elapsed.TotalSeconds}
}

Export-ModuleMember -Function New-SecurityDelivery
