Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-BytesSha256 {
    param([Parameter(Mandatory)][AllowEmptyCollection()][byte[]]$Bytes)
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}

function Test-StrictJsonElement {
    param([System.Text.Json.JsonElement]$Element)
    switch ($Element.ValueKind) {
        'Object' {
            $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            foreach ($property in $Element.EnumerateObject()) {
                if (-not $names.Add($property.Name)) { throw 'duplicate_json_key' }
                Test-StrictJsonElement -Element $property.Value
            }
        }
        'Array' { foreach ($item in $Element.EnumerateArray()) { Test-StrictJsonElement -Element $item } }
    }
}

function ConvertFrom-StrictJsonBytes {
    param([Parameter(Mandatory)][AllowEmptyCollection()][byte[]]$Bytes)
    if ($Bytes.Length -eq 0 -or $Bytes.Length -gt 4194304) { throw 'json_byte_limit' }
    $text = [Text.UTF8Encoding]::new($false, $true).GetString($Bytes)
    $options = [System.Text.Json.JsonDocumentOptions]::new()
    $options.MaxDepth = 64
    $options.AllowTrailingCommas = $false
    $options.CommentHandling = [System.Text.Json.JsonCommentHandling]::Disallow
    $document = [System.Text.Json.JsonDocument]::Parse($text, $options)
    try { Test-StrictJsonElement -Element $document.RootElement }
    finally { $document.Dispose() }
    return ConvertFrom-Json -InputObject $text -AsHashtable -NoEnumerate -Depth 64 -DateKind String
}

function Assert-SafeArchivePath {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Name)
    if ([string]::IsNullOrEmpty($Name) -or $Name.Length -gt 512 -or $Name.StartsWith('/') -or
        $Name.Contains('\') -or $Name.Contains(':') -or $Name.Contains('%') -or
        $Name -match '[\x00-\x1f\x7f<>"|?*]' -or $Name.EndsWith('/')) { throw 'unsafe_archive_path' }
    if ($Name -cne $Name.Normalize([Text.NormalizationForm]::FormC)) { throw 'noncanonical_archive_path' }
    foreach ($part in $Name.Split('/')) {
        if ([string]::IsNullOrEmpty($part) -or $part -in @('.', '..') -or
            $part.EndsWith('.') -or $part.EndsWith(' ') -or
            $part -match '^(?i:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])(?:\..*)?$') {
            throw 'unsafe_archive_component'
        }
    }
    return $Name
}

function Assert-NoPrivateKeyMaterial {
    param([byte[]]$Bytes)
    $text = [Text.Encoding]::ASCII.GetString($Bytes)
    if ($text -match '-----BEGIN (?:OPENSSH |RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY-----') {
        throw 'private_key_material_rejected'
    }
}

function Assert-SourceReadClock {
    param([Diagnostics.Stopwatch]$Clock)
    if (-not $Clock.IsRunning) { throw 'source_archive_shared_clock_not_running' }
    if ($Clock.Elapsed.TotalSeconds -ge 300) { throw 'source_archive_read_deadline' }
}

function Read-SecurityArchive {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][ValidateSet('d6','d7')][string]$Kind,
        [Parameter(Mandatory)][string]$ExpectedSha256,
        [Diagnostics.Stopwatch]$Clock
    )
    $readClock = if ($null -eq $Clock) { [Diagnostics.Stopwatch]::StartNew() } else { $Clock }
    Assert-SourceReadClock -Clock $readClock
    if ($ExpectedSha256 -cnotmatch '^[0-9a-f]{64}$') { throw 'invalid_expected_archive_sha256' }
    if ($Path.StartsWith('\\') -or $Path.StartsWith('//') -or $Path -match '^[A-Za-z][A-Za-z0-9+.-]*://') {
        throw 'network_or_device_source_path_rejected'
    }
    $full = [IO.Path]::GetFullPath($Path)
    if ($full.StartsWith('\\') -or $full.StartsWith('//')) { throw 'network_or_device_source_path_rejected' }
    $info = [IO.FileInfo]::new($full)
    if (-not $info.Exists -or $info.Length -gt 16777216) { throw 'source_archive_missing_or_byte_limit' }
    for ($node = $info; $null -ne $node; $node = if ($node -is [IO.FileInfo]) { $node.Directory } else { $node.Parent }) {
        if (($node.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'source_reparse_point_rejected' }
    }
    $fileStream = [IO.File]::Open($full, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        Assert-SourceReadClock -Clock $readClock
        $actualSha = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($fileStream)).ToLowerInvariant()
        Assert-SourceReadClock -Clock $readClock
        if ($actualSha -cne $ExpectedSha256) { throw 'source_archive_sha256_mismatch' }
        $fileStream.Position = 0
        $archive = [IO.Compression.ZipArchive]::new($fileStream, [IO.Compression.ZipArchiveMode]::Read, $true)
        try {
            if ($archive.Entries.Count -eq 0 -or $archive.Entries.Count -gt 4096) { throw 'source_archive_member_count_limit' }
            $entries = [Collections.Generic.Dictionary[string,byte[]]]::new([StringComparer]::Ordinal)
            $folded = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            $parents = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
            [long]$expanded = 0
            foreach ($entry in $archive.Entries) {
                Assert-SourceReadClock -Clock $readClock
                $name = Assert-SafeArchivePath -Name $entry.FullName
                if ($entries.ContainsKey($name)) { throw 'duplicate_archive_member' }
                if (-not $folded.Add($name)) { throw 'casefold_archive_collision' }
                $parts = $name.Split('/')
                for ($index = 1; $index -lt $parts.Count; $index++) {
                    $prefix = [string]::Join('/', $parts[0..($index - 1)])
                    if ($parents.ContainsKey($prefix) -and $parents[$prefix] -cne $prefix) { throw 'casefold_archive_parent_collision' }
                    $parents[$prefix] = $prefix
                }
                $attributes = [uint32]([int64]$entry.ExternalAttributes -band 0xffffffffL)
                $unixKind = ($attributes -shr 16) -band 0xf000
                if (($attributes -band 0x410) -ne 0 -or $unixKind -notin @(0,0x8000)) { throw 'archive_link_or_nonregular_member' }
                if ($name.EndsWith('.zip', [StringComparison]::OrdinalIgnoreCase)) { throw 'recursive_zip_member_rejected' }
                if ($entry.Length -lt 0 -or $entry.Length -gt 4194304 -or $expanded + $entry.Length -gt 16777216) {
                    throw 'source_archive_expansion_limit'
                }
                $readStream = $entry.Open()
                $buffer = [byte[]]::new(65536)
                $memory = [IO.MemoryStream]::new()
                try {
                    while (($count = $readStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                        if ($memory.Length + $count -gt 4194304 -or $expanded + $memory.Length + $count -gt 16777216) {
                            throw 'source_archive_stream_limit'
                        }
                        Assert-SourceReadClock -Clock $readClock
                        $memory.Write($buffer, 0, $count)
                    }
                    $raw = $memory.ToArray()
                }
                finally { $memory.Dispose(); $readStream.Dispose() }
                if ($raw.LongLength -ne $entry.Length) { throw 'source_archive_member_truncated' }
                Assert-NoPrivateKeyMaterial -Bytes $raw
                $entries.Add($name, $raw)
                $expanded += $raw.Length
            }
            foreach ($parent in $parents.Keys) {
                Assert-SourceReadClock -Clock $readClock
                if ($folded.Contains($parent)) { throw 'archive_file_parent_conflict' }
            }
        }
        finally { $archive.Dispose() }
    }
    finally { $fileStream.Dispose() }
    $manifestName = if ($Kind -eq 'd6') { 'delivery-manifest.json' } else { 'manifest.json' }
    $manifestSchema = if ($Kind -eq 'd6') { 'd6-delivery-scope-evidence/v1' } else { 'd7-customer-manifest/v1' }
    $resultName = if ($Kind -eq 'd6') { 'original/result.json' } else { 'result.json' }
    if (-not $entries.ContainsKey($manifestName) -or -not $entries.ContainsKey($resultName)) { throw 'required_source_member_missing' }
    $manifest = ConvertFrom-StrictJsonBytes -Bytes $entries[$manifestName]
    Assert-SourceReadClock -Clock $readClock
    if ($manifest -isnot [Collections.IDictionary] -or $manifest['schema'] -cne $manifestSchema -or
        $manifest['files'] -isnot [Collections.IDictionary]) { throw 'unsupported_source_manifest_schema' }
    if ($manifest['files'].Count + 1 -ne $entries.Count -or $manifest['files'].Contains($manifestName)) {
        throw 'source_manifest_member_set_mismatch'
    }
    foreach ($name in $manifest['files'].Keys) {
        Assert-SourceReadClock -Clock $readClock
        $null = Assert-SafeArchivePath -Name $name
        if (-not $entries.ContainsKey($name)) { throw 'source_manifest_member_missing' }
        $descriptor = $manifest['files'][$name]
        $sizeKey = if ($Kind -eq 'd6') { 'bytes' } else { 'size_bytes' }
        if ($descriptor -isnot [Collections.IDictionary] -or $descriptor['sha256'] -cnotmatch '^[0-9a-f]{64}$' -or
            ($descriptor[$sizeKey] -isnot [long] -and $descriptor[$sizeKey] -isnot [int]) -or
            $descriptor[$sizeKey] -ne $entries[$name].LongLength -or
            (Get-BytesSha256 -Bytes $entries[$name]) -cne $descriptor['sha256']) { throw 'source_manifest_member_digest_or_size_mismatch' }
    }
    foreach ($name in $entries.Keys) {
        Assert-SourceReadClock -Clock $readClock
        if ($name -cne $manifestName -and -not $manifest['files'].Contains($name)) { throw 'unmanifested_source_member' }
    }
    $result = ConvertFrom-StrictJsonBytes -Bytes $entries[$resultName]
    Assert-SourceReadClock -Clock $readClock
    $resultSchema = if ($Kind -eq 'd6') { 'd6-advisory-analysis/v1' } else { 'd7-customer-summary/v2' }
    if ($result -isnot [Collections.IDictionary] -or $result['schema'] -cne $resultSchema) { throw 'unsupported_source_result_schema' }
    return [pscustomobject]@{
        Kind = $Kind; ArchiveSha256 = $actualSha; Entries = $entries; Manifest = $manifest; Result = $result
        ExpandedBytes = $expanded; MemberCount = $entries.Count; ManifestName = $manifestName; ResultName = $resultName
    }
}

Export-ModuleMember -Function Get-BytesSha256, ConvertFrom-StrictJsonBytes, Assert-SafeArchivePath, Read-SecurityArchive
