param(
    [string]$ModulePath = (Join-Path $PSScriptRoot '../../tools/security_delivery/SourceImport.psm1'),
    [string]$OutputPath
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module ([IO.Path]::GetFullPath($ModulePath)) -Force
$checks = [Collections.Generic.List[object]]::new()
$fixtureRoot = Join-Path ([IO.Path]::GetTempPath()) ('security-source-import-' + [Guid]::NewGuid().ToString('N'))
$null = [IO.Directory]::CreateDirectory($fixtureRoot)
$startedAt = [DateTimeOffset]::UtcNow.ToString('o')
$timer = [Diagnostics.Stopwatch]::StartNew()
$workspace = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$enc = [Text.UTF8Encoding]::new($false)

function Assert-True { param([bool]$Value, [string]$Reason) if (-not $Value) { throw $Reason } }
function Invoke-Check {
    param([string]$Name, [scriptblock]$Body)
    try { & $Body; $checks.Add([ordered]@{ name=$Name; status='passed' }) }
    catch { $checks.Add([ordered]@{ name=$Name; status='failed'; reason=$_.Exception.Message }) }
}
function Assert-Rejected {
    param([scriptblock]$Body, [string]$Pattern)
    $rejected = $false
    try { $null = & $Body }
    catch {
        if ($_.Exception.Message -notmatch $Pattern) { throw ('wrong_rejection:' + $_.Exception.Message) }
        $rejected = $true
    }
    Assert-True $rejected 'expected_rejection_but_operation_succeeded'
}
function New-Entry {
    param([string]$Name, [byte[]]$Bytes, [int]$ExternalAttributes=0)
    return [pscustomobject]@{ Name=$Name; Bytes=$Bytes; ExternalAttributes=$ExternalAttributes }
}
function New-Fixture {
    param([object[]]$ExtraEntries=@(), [string]$ResultText='{"schema":"d7-customer-summary/v2"}',
          [switch]$NoManifest, [switch]$ManifestMissingMember, [switch]$WrongSize, [switch]$WrongMemberHash,
          [switch]$UnknownManifestSchema, [switch]$DuplicateManifestJsonKey)
    $entries = [Collections.Generic.List[object]]::new()
    $entries.Add((New-Entry 'result.json' $enc.GetBytes($ResultText)))
    foreach ($extra in $ExtraEntries) { $entries.Add($extra) }
    $files = [ordered]@{}
    foreach ($entry in $entries) { $files[$entry.Name] = [ordered]@{sha256=(Get-BytesSha256 -Bytes $entry.Bytes);size_bytes=$entry.Bytes.Length} }
    if ($ManifestMissingMember) { $files['missing.txt'] = [ordered]@{sha256=('0'*64);size_bytes=1} }
    if ($WrongSize) { $files['result.json'].size_bytes += 1 }
    if ($WrongMemberHash) { $files['result.json'].sha256 = '0'*64 }
    $schema = if ($UnknownManifestSchema) { 'not-supported/v1' } else { 'd7-customer-manifest/v1' }
    $manifestText = [ordered]@{schema=$schema;files=$files} | ConvertTo-Json -Depth 16 -Compress
    if ($DuplicateManifestJsonKey) { $manifestText = '{"schema":"d7-customer-manifest/v1","schema":"d7-customer-manifest/v1","files":{}}' }
    if (-not $NoManifest) { $entries.Add((New-Entry 'manifest.json' $enc.GetBytes($manifestText))) }
    $path = Join-Path $fixtureRoot ([Guid]::NewGuid().ToString('N') + '.zip')
    $stream = [IO.File]::Open($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $archive = [IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Create,$true)
        try {
            foreach ($item in $entries) {
                $entry = $archive.CreateEntry($item.Name, [IO.Compression.CompressionLevel]::Fastest)
                $entry.ExternalAttributes = $item.ExternalAttributes
                $member = $entry.Open()
                try { $member.Write($item.Bytes,0,$item.Bytes.Length) } finally { $member.Dispose() }
            }
        } finally { $archive.Dispose() }
    } finally { $stream.Dispose() }
    return [pscustomobject]@{Path=$path;Sha256=(Get-BytesSha256 -Bytes ([IO.File]::ReadAllBytes($path)))}
}
function Read-Fixture { param($Fixture) Read-SecurityArchive -Path $Fixture.Path -Kind d7 -ExpectedSha256 $Fixture.Sha256 }

try {
    Invoke-Check 'test_actual_d6_and_d7_full_manifest_member_sets' {
        $d6 = Read-SecurityArchive -Path (Join-Path $workspace 'runtime/d6/delivery-v1/full-report-v1.zip') -Kind d6 -ExpectedSha256 '4a54f09c2e8319a30951ffe4b706b047f140ab319b7957e9a38ba39e07b7b71c'
        $d7 = Read-SecurityArchive -Path (Join-Path $workspace 'runtime/d7/D7_受控SQLi_证据包_v2.zip') -Kind d7 -ExpectedSha256 '6cd8bce5a66991f62668cccb647961cb4e87093e60114e37c926309d390c2361'
        Assert-True ($d6.MemberCount -eq 1074 -and $d7.MemberCount -eq 279) 'real_source_count_changed'
        Assert-True ($d6.Result.components.Count -eq 165 -and $d7.Result.samples.Count -eq 4) 'real_source_result_changed'
    }
    Invoke-Check 'test_strict_json_preserves_source_time_lexeme' {
        $text = '{"time":"2026-10-24T23:46:55.953441+08:00"}'
        $obj = ConvertFrom-StrictJsonBytes -Bytes $enc.GetBytes($text)
        Assert-True ($obj.time -is [string] -and $obj.time -ceq '2026-10-24T23:46:55.953441+08:00') 'source_time_coerced'
    }
    Invoke-Check 'test_duplicate_json_keys_are_rejected_recursively' {
        Assert-Rejected { ConvertFrom-StrictJsonBytes -Bytes $enc.GetBytes('{"a":[{"duplicate":1,"duplicate":2}]}') } 'duplicate_json_key'
    }
    Invoke-Check 'test_invalid_utf8_is_rejected' {
        Assert-Rejected { ConvertFrom-StrictJsonBytes -Bytes ([byte[]](123,34,97,34,58,34,255,34,125)) } 'UTF|translate|encoding|Unable'
    }
    Invoke-Check 'test_nonfinite_json_is_rejected' {
        Assert-Rejected { ConvertFrom-StrictJsonBytes -Bytes $enc.GetBytes('{"number":NaN}') } 'invalid|JSON|start|value'
    }
    Invoke-Check 'test_safe_member_bytes_are_not_reserialized' {
        $raw = $enc.GetBytes("{  `"original`" : true }`r`n")
        $fixture = New-Fixture -ExtraEntries @((New-Entry 'original/untouched.json' $raw))
        $source = Read-Fixture $fixture
        Assert-True ((Get-BytesSha256 -Bytes $source.Entries['original/untouched.json']) -ceq (Get-BytesSha256 -Bytes $raw)) 'source_bytes_changed'
    }
    Invoke-Check 'test_absolute_traversal_drive_and_backslash_zip_paths_are_rejected' {
        foreach ($name in @('/absolute.json','../outside.json','a/../outside.json','C:/absolute.json','a\b.json','a/%2e%2e/b.json','a//b.json')) {
            $fixture = New-Fixture -ExtraEntries @((New-Entry $name $enc.GetBytes('{}')))
            Assert-Rejected { Read-Fixture $fixture } 'unsafe_archive'
        }
    }
    Invoke-Check 'test_windows_reserved_or_trailing_alias_names_are_rejected' {
        foreach ($name in @('NUL.txt','a/COM1','a/x.','a/x ','a/CONIN$.txt')) {
            $fixture = New-Fixture -ExtraEntries @((New-Entry $name $enc.GetBytes('{}')))
            Assert-Rejected { Read-Fixture $fixture } 'unsafe_archive'
        }
    }
    Invoke-Check 'test_real_zip_casefold_collision_is_rejected_on_windows' {
        $fixture = New-Fixture -ExtraEntries @((New-Entry 'original/A.json' $enc.GetBytes('{}')),(New-Entry 'original/a.json' $enc.GetBytes('{}')))
        Assert-Rejected { Read-Fixture $fixture } 'casefold_archive_collision'
    }
    Invoke-Check 'test_real_zip_parent_case_alias_is_rejected' {
        $fixture = New-Fixture -ExtraEntries @((New-Entry 'original/A/one.json' $enc.GetBytes('{}')),(New-Entry 'original/a/two.json' $enc.GetBytes('{}')))
        Assert-Rejected { Read-Fixture $fixture } 'casefold_archive_parent_collision'
    }
    Invoke-Check 'test_real_zip_duplicate_member_is_rejected' {
        $fixture = New-Fixture -ExtraEntries @((New-Entry 'repeat.json' $enc.GetBytes('{}')),(New-Entry 'repeat.json' $enc.GetBytes('{}')))
        Assert-Rejected { Read-Fixture $fixture } 'duplicate_archive_member'
    }
    Invoke-Check 'test_regular_file_cannot_also_be_a_parent_directory' {
        $fixture = New-Fixture -ExtraEntries @((New-Entry 'parent' $enc.GetBytes('{}')),(New-Entry 'parent/child.json' $enc.GetBytes('{}')))
        Assert-Rejected { Read-Fixture $fixture } 'archive_file_parent_conflict'
    }
    Invoke-Check 'test_directory_and_unix_symlink_entries_are_rejected' {
        $directory = New-Fixture -ExtraEntries @((New-Entry 'dir/' ([byte[]]::new(0))))
        Assert-Rejected { Read-Fixture $directory } 'unsafe_archive_path'
        $mode = [BitConverter]::ToInt32([BitConverter]::GetBytes([uint32]::Parse('a1ff0000',[Globalization.NumberStyles]::HexNumber)),0)
        $link = New-Fixture -ExtraEntries @((New-Entry 'link.json' $enc.GetBytes('outside') $mode))
        Assert-Rejected { Read-Fixture $link } 'archive_link_or_nonregular_member'
        $reparse = New-Fixture -ExtraEntries @((New-Entry 'reparse.json' $enc.GetBytes('{}') 1024))
        Assert-Rejected { Read-Fixture $reparse } 'archive_link_or_nonregular_member'
    }
    Invoke-Check 'test_recursive_zip_member_is_rejected' {
        $fixture = New-Fixture -ExtraEntries @((New-Entry 'nested.zip' $enc.GetBytes('{}')))
        Assert-Rejected { Read-Fixture $fixture } 'recursive_zip_member_rejected'
    }
    Invoke-Check 'test_outer_source_hash_mismatch_blocks_import' {
        $fixture = New-Fixture
        Assert-Rejected { Read-SecurityArchive -Path $fixture.Path -Kind d7 -ExpectedSha256 ('0'*64) } 'source_archive_sha256_mismatch'
    }
    Invoke-Check 'test_caller_clock_is_shared_and_second_read_cannot_reset_deadline' {
        $fixture = New-Fixture
        $clock = [Diagnostics.Stopwatch]::StartNew()
        try {
            $null = Read-SecurityArchive -Path $fixture.Path -Kind d7 -ExpectedSha256 $fixture.Sha256 -Clock $clock
            Assert-True $clock.IsRunning 'reader_stopped_caller_clock'
            # Inject elapsed monotonic time into this test-only stopwatch; do not wait 300 seconds.
            $elapsedField = [Diagnostics.Stopwatch].GetField('_elapsed',[Reflection.BindingFlags]'NonPublic,Instance')
            $elapsedField.SetValue($clock,[long]([Diagnostics.Stopwatch]::Frequency * 301))
            Assert-Rejected { Read-SecurityArchive -Path $fixture.Path -Kind d7 -ExpectedSha256 $fixture.Sha256 -Clock $clock } 'source_archive_read_deadline'
        } finally { $clock.Stop() }
    }
    Invoke-Check 'test_paused_caller_clock_cannot_disable_global_deadline' {
        $fixture = New-Fixture
        Assert-Rejected { Read-SecurityArchive -Path $fixture.Path -Kind d7 -ExpectedSha256 $fixture.Sha256 -Clock ([Diagnostics.Stopwatch]::new()) } 'source_archive_shared_clock_not_running'
    }
    Invoke-Check 'test_network_and_device_source_paths_are_rejected_before_io' {
        foreach ($path in @('\\uncontacted.invalid\share\source.zip','//uncontacted.invalid/share/source.zip','\\?\C:\source.zip','https://uncontacted.invalid/source.zip')) {
            Assert-Rejected { Read-SecurityArchive -Path $path -Kind d7 -ExpectedSha256 ('0'*64) } 'network_or_device_source_path_rejected'
        }
    }
    Invoke-Check 'test_missing_manifest_or_referenced_member_blocks_import' {
        $fixture = New-Fixture -NoManifest
        Assert-Rejected { Read-Fixture $fixture } 'required_source_member_missing'
        $fixture = New-Fixture -ManifestMissingMember
        Assert-Rejected { Read-Fixture $fixture } 'source_manifest_member_set_mismatch|source_manifest_member_missing'
    }
    Invoke-Check 'test_member_hash_and_size_must_match_explicit_source_descriptor' {
        $fixture = New-Fixture -WrongMemberHash
        Assert-Rejected { Read-Fixture $fixture } 'source_manifest_member_digest_or_size_mismatch'
        $fixture = New-Fixture -WrongSize
        Assert-Rejected { Read-Fixture $fixture } 'source_manifest_member_digest_or_size_mismatch'
    }
    Invoke-Check 'test_unknown_manifest_and_result_schema_are_rejected' {
        $fixture = New-Fixture -UnknownManifestSchema
        Assert-Rejected { Read-Fixture $fixture } 'unsupported_source_manifest_schema'
        $fixture = New-Fixture -ResultText '{"schema":"not-supported/v1"}'
        Assert-Rejected { Read-Fixture $fixture } 'unsupported_source_result_schema'
    }
    Invoke-Check 'test_duplicate_manifest_json_keys_are_rejected' {
        $fixture = New-Fixture -DuplicateManifestJsonKey
        Assert-Rejected { Read-Fixture $fixture } 'duplicate_json_key'
    }
    Invoke-Check 'test_private_key_material_is_not_accepted_as_evidence' {
        $material = ('-----BEGIN ' + 'OPENSSH PRIVATE KEY-----' + "`nsynthetic test marker only`n")
        $fixture = New-Fixture -ExtraEntries @((New-Entry 'secret.txt' $enc.GetBytes($material)))
        Assert-Rejected { Read-Fixture $fixture } 'private_key_material_rejected'
    }
    Invoke-Check 'test_credential_reference_is_data_not_private_key_material' {
        $fixture = New-Fixture -ExtraEntries @((New-Entry 'identity.json' $enc.GetBytes('{"identity_file_ref":"env:D7_SSH_KEY"}')))
        $source = Read-Fixture $fixture
        Assert-True $source.Entries.ContainsKey('identity.json') 'credential_reference_was_removed'
    }
    Invoke-Check 'test_single_member_expansion_limit_is_enforced_before_parsing' {
        $fixture = New-Fixture -ExtraEntries @((New-Entry 'large.bin' ([byte[]]::new(4194305))))
        Assert-Rejected { Read-Fixture $fixture } 'source_archive_expansion_limit'
    }
    Invoke-Check 'test_total_expansion_limit_is_enforced' {
        $payload = [byte[]]::new(4194304)
        $extra = @();for ($i=0;$i -lt 5;$i++) { $extra += New-Entry ('large-'+$i+'.bin') $payload }
        $fixture = New-Fixture -ExtraEntries $extra
        Assert-Rejected { Read-Fixture $fixture } 'source_archive_expansion_limit'
    }
    Invoke-Check 'test_member_count_limit_is_enforced' {
        $extra = @();for ($i=0;$i -lt 4095;$i++) { $extra += New-Entry ('small-'+$i+'.bin') ([byte[]](1)) }
        $fixture = New-Fixture -ExtraEntries $extra
        Assert-Rejected { Read-Fixture $fixture } 'source_archive_member_count_limit'
    }
}
finally {
    $resolved = [IO.Path]::GetFullPath($fixtureRoot)
    $temp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    if (-not $resolved.StartsWith($temp,[StringComparison]::OrdinalIgnoreCase) -or
        -not [IO.Path]::GetFileName($resolved).StartsWith('security-source-import-',[StringComparison]::Ordinal)) {
        throw 'temporary_fixture_cleanup_target_not_verified'
    }
    Remove-Item -LiteralPath $resolved -Recurse -Force
}
$result = [ordered]@{
    schema='security-source-import-checks/v1';started_at=$startedAt;finished_at=[DateTimeOffset]::UtcNow.ToString('o')
    elapsed_seconds=$timer.Elapsed.TotalSeconds;checks=@($checks.ToArray());passed=@($checks | Where-Object status -eq 'passed').Count
    failed=@($checks | Where-Object status -eq 'failed').Count;skipped=0;temporary_fixture_cleanup_confirmed=(-not (Test-Path -LiteralPath $fixtureRoot))
    network_or_vm_or_target_access=0;scope='offline source import checks only; no new detection'
}
$json = $result | ConvertTo-Json -Depth 16
if ($OutputPath) {
    $outputFull = [IO.Path]::GetFullPath($OutputPath)
    $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($outputFull))
    $stream = [IO.File]::Open($outputFull,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $raw=$enc.GetBytes($json+"`n");$stream.Write($raw,0,$raw.Length);$stream.Flush($true) } finally { $stream.Dispose() }
}
Write-Output $json
if ($result.failed -ne 0) { exit 1 }
