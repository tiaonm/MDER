param(
    [string]$Destination = (Join-Path $env:USERPROFILE 'Documents/SecuritySamples')
)
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Add-Type -AssemblyName System.IO.Compression.FileSystem

# This helper only retrieves and extracts fixed public source archives.
# It does not import source, install dependencies, start an application or run checks.
$base = [IO.Path]::GetFullPath($Destination).TrimEnd('\','/')
$batch = Join-Path $base ('stage2-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N').Substring(0,8))
if (Test-Path -LiteralPath $batch) { throw 'SOURCE_BATCH_ALREADY_EXISTS' }
[IO.Directory]::CreateDirectory($batch) | Out-Null
$archives = Join-Path $batch 'archives'
$records = Join-Path $batch 'records'
[IO.Directory]::CreateDirectory($archives) | Out-Null
[IO.Directory]::CreateDirectory($records) | Out-Null
$headers = @{ 'User-Agent'='ProjectSourcePreparation/1'; 'Accept'='application/vnd.github+json' }
$utf8 = New-Object Text.UTF8Encoding($false)
$items = @(
    @{name='PyGoat'; repo='adeyosemanputra/pygoat'; tag='v2.0.1'; commit='c11e8429349cc05ff38564d3bf7ef09fb2411874'},
    @{name='NodeGoat'; repo='OWASP/NodeGoat'; tag='v1.4'; commit='9e35cae25f5c6226c30c7d9b03987005affb2888'}
)
$completed = @()
try {
    foreach ($item in $items) {
        $label = $item.name + '-' + $item.tag
        Write-Output ('Retrieving fixed source: ' + $label)
        $tagUrl = 'https://api.github.com/repos/' + $item.repo + '/git/ref/tags/' + $item.tag
        $ref = Invoke-RestMethod -Uri $tagUrl -Headers $headers -TimeoutSec 60
        $type = $ref.object.type
        $sha = $ref.object.sha
        for ($depth=0; $type -eq 'tag' -and $depth -lt 5; $depth++) {
            if ($sha -notmatch '^[0-9a-f]{40}$') { throw 'SOURCE_TAG_SHA_INVALID' }
            $tagObject = Invoke-RestMethod -Uri ('https://api.github.com/repos/' + $item.repo + '/git/tags/' + $sha) -Headers $headers -TimeoutSec 60
            $type = $tagObject.object.type
            $sha = $tagObject.object.sha
        }
        if ($type -ne 'commit' -or $sha -cne $item.commit) { throw ('SOURCE_TAG_BINDING_MISMATCH: ' + $label) }
        $url = 'https://codeload.github.com/' + $item.repo + '/zip/' + $item.commit
        $zipPath = Join-Path $archives ($label + '-' + $item.commit + '.zip')
        Invoke-WebRequest -UseBasicParsing -Uri $url -Headers $headers -OutFile $zipPath -TimeoutSec 180 | Out-Null
        $zipInfo = Get-Item -LiteralPath $zipPath
        if ($zipInfo.Length -lt 1 -or $zipInfo.Length -gt 250MB) { throw 'SOURCE_ARCHIVE_SIZE_LIMIT' }
        $zipHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $folder = Join-Path $batch $label
        if (Test-Path -LiteralPath $folder) { throw 'SOURCE_DIRECTORY_ALREADY_EXISTS' }
        $archive = [IO.Compression.ZipFile]::OpenRead($zipPath)
        try {
            $names = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            $entries = @()
            $top = $null
            [long]$total = 0
            foreach ($entry in $archive.Entries) {
                $full = $entry.FullName
                if ($full.Contains('\') -or $full.StartsWith('/') -or $full.IndexOf([char]0) -ge 0) { throw 'SOURCE_ARCHIVE_PATH_INVALID' }
                $parts = $full.TrimEnd('/').Split('/')
                if (-not $top) { $top = $parts[0] }
                if ($parts[0] -cne $top -or -not $top.EndsWith('-' + $item.commit)) { throw 'SOURCE_ARCHIVE_ROOT_MISMATCH' }
                $unixKind = ($entry.ExternalAttributes -shr 16) -band 0xF000
                if ($unixKind -eq 0xA000 -or ($entry.ExternalAttributes -band 0x400)) { throw 'SOURCE_ARCHIVE_LINK_DENIED' }
                if ($parts.Count -eq 1) {
                    if (-not $full.EndsWith('/')) { throw 'SOURCE_ARCHIVE_ROOT_FILE' }
                    continue
                }
                foreach ($part in $parts[1..($parts.Count-1)]) {
                    if (-not $part -or $part -in @('.','..') -or $part -match '[<>:"|?*\x00-\x1f]' -or $part.EndsWith('.') -or $part.EndsWith(' ') -or $part -match '^(?i:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)') { throw 'SOURCE_ARCHIVE_PATH_INVALID' }
                }
                $relative = $parts[1..($parts.Count-1)] -join '/'
                $target = [IO.Path]::GetFullPath((Join-Path $folder $relative))
                $prefix = [IO.Path]::GetFullPath($folder).TrimEnd('\') + '\'
                if (-not $target.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) -or -not $names.Add($relative)) { throw 'SOURCE_ARCHIVE_PATH_COLLISION' }
                $isDirectory = $full.EndsWith('/')
                if ($entry.Length -gt 100MB) { throw 'SOURCE_ARCHIVE_FILE_SIZE_LIMIT' }
                $total += $entry.Length
                if ($total -gt 500MB -or $entries.Count -ge 20000) { throw 'SOURCE_ARCHIVE_EXPANSION_LIMIT' }
                $entries += @{entry=$entry; path=$relative; target=$target; directory=$isDirectory}
            }
            [IO.Directory]::CreateDirectory($folder) | Out-Null
            $files = @()
            foreach ($row in $entries) {
                if ($row.directory) { [IO.Directory]::CreateDirectory($row.target) | Out-Null; continue }
                [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($row.target)) | Out-Null
                $inputStream = $row.entry.Open()
                try {
                    $outputStream = [IO.File]::Open($row.target, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
                    try { $inputStream.CopyTo($outputStream); $outputStream.Flush() } finally { $outputStream.Dispose() }
                } finally { $inputStream.Dispose() }
                $actual = Get-Item -LiteralPath $row.target
                if ($actual.Length -ne $row.entry.Length) { throw 'SOURCE_EXTRACTED_LENGTH_MISMATCH' }
                $files += [ordered]@{path=$row.path; bytes=$actual.Length; sha256=(Get-FileHash -LiteralPath $row.target -Algorithm SHA256).Hash.ToLowerInvariant()}
            }
        } finally { $archive.Dispose() }
        $inventoryPath = Join-Path $records ($label + '.files.json')
        [IO.File]::WriteAllText($inventoryPath, (ConvertTo-Json -InputObject @($files | Sort-Object -Property path) -Depth 6), $utf8)
        $record = [ordered]@{
            name=$item.name; version=$item.tag; commit=$item.commit; tag_observed_commit=$sha
            source_page=('https://github.com/' + $item.repo + '/tree/' + $item.commit)
            tag_reference=$tagUrl; download_url=$url; archive=$zipPath
            archive_bytes=$zipInfo.Length; archive_sha256=$zipHash; source_directory=$folder
            extracted_files=$files.Count; extracted_bytes=$total; files_manifest=$inventoryPath
            files_manifest_sha256=(Get-FileHash -LiteralPath $inventoryPath -Algorithm SHA256).Hash.ToLowerInvariant()
            source_executed=$false; dependencies_installed=$false; tests_run=$false
        }
        $completed += $record
        [IO.File]::WriteAllText((Join-Path $records ($label + '.source.json')), (ConvertTo-Json -InputObject $record -Depth 6), $utf8)
        Write-Output ($label + ': ' + $files.Count + ' files; ' + $folder)
    }
    $receipt = [ordered]@{schema='security-source-preparation/v1'; prepared_at=(Get-Date).ToString('o'); time_zone='Asia/Shanghai'; batch=$batch; projects=$completed; platform_imported=$false; tests_run=$false}
    [IO.File]::WriteAllText((Join-Path $batch 'preparation.json'), (ConvertTo-Json -InputObject $receipt -Depth 8), $utf8)
    Write-Output (ConvertTo-Json -InputObject $receipt -Depth 8)
} catch {
    $failure = [ordered]@{schema='security-source-preparation-failure/v1'; recorded_at=(Get-Date).ToString('o'); batch=$batch; completed_projects=$completed; error=$_.Exception.Message; partial_files_retained=$true; tests_run=$false}
    [IO.File]::WriteAllText((Join-Path $batch 'preparation-failure.json'), (ConvertTo-Json -InputObject $failure -Depth 8), $utf8)
    throw
}
