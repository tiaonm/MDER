[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('preflight','prepare','secret_channel','run_suite','collect','status')][string]$Phase,
      [Parameter(Mandatory)][string]$ProfilePath,[string]$BaselinePath,
      [string]$WorkspaceRoot=(Get-Location).Path,[ValidateSet('V','N','F','I')][string]$CaseId)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath($WorkspaceRoot)
# Negative local prerequisite only: this does not certify the implementation.
# Refuse the unfinished guest before credential-file access or any SSH work.
$guestFile=Join-Path $PSScriptRoot 'guest.py'
if (-not [IO.File]::Exists($guestFile)) {throw 'guest_implementation_not_delivered'}
$guestText=[IO.File]::ReadAllText($guestFile,[Text.Encoding]::UTF8)
if ($guestText -cnotmatch '(?m)^def[ \t]+main[ \t]*\([ \t]*payload[ \t]*\)[ \t]*(?:->[^\r\n:]+)?[ \t]*:') {
    throw 'blocked_guest_entrypoint_not_delivered'
}
$d8Profile=Get-Content -LiteralPath $ProfilePath -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable -DateKind String
if ($d8Profile.session -cnotmatch '^[0-9a-f]{12}$' -or $d8Profile.root -cne ('/srv/quality-platform-d8-'+$d8Profile.session)) { throw 'dedicated_d8_root_required' }
if ($d8Profile.ssh.host -cne '192.168.199.130' -or $d8Profile.ssh.user -cne 'root' -or $d8Profile.ssh.port -ne 22 -or
    $d8Profile.ssh.host_key_fingerprint -cne 'SHA256:ZXTHZrn4NmEEiDyvbuG02LZEJsAXh0XKMiD1EGYoy2w' -or
    $d8Profile.ssh.identity_file_ref -cne 'env:D8_SSH_KEY' -or $d8Profile.ssh.known_hosts_file_ref -cne 'env:D8_KNOWN_HOSTS') { throw 'pinned_ssh_profile_required' }
function Hash-Bytes([byte[]]$Bytes) { [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant() }
function Write-NewD8Json([string]$Path,$Value) {
    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Path)) | Out-Null
    $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($Value|ConvertTo-Json -Depth 80)+"`n")
    $handle=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {$handle.Write($bytes);$handle.Flush($true)} finally {$handle.Dispose()}
}
function New-ProcessInfo([string]$Executable,[string[]]$Arguments) {
    $info=[Diagnostics.ProcessStartInfo]::new($Executable)
    $info.UseShellExecute=$false;$info.CreateNoWindow=$true
    $info.RedirectStandardInput=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    $info.StandardInputEncoding=[Text.UTF8Encoding]::new($false)
    $info.StandardOutputEncoding=[Text.UTF8Encoding]::new($false)
    $info.StandardErrorEncoding=[Text.UTF8Encoding]::new($false)
    foreach ($arg in $Arguments) {$info.ArgumentList.Add($arg)}
    return $info
}
if (-not $env:D8_SSH_KEY -or -not $env:D8_KNOWN_HOSTS) {throw 'blocked_ssh_file_references_unavailable'}
try {
    $key=[IO.Path]::GetFullPath($env:D8_SSH_KEY);$hosts=[IO.Path]::GetFullPath($env:D8_KNOWN_HOSTS)
    if (-not [IO.File]::Exists($key) -or -not [IO.File]::Exists($hosts)) {throw 'missing'}
} catch {throw 'blocked_ssh_file_references_unavailable'}
$keyCheck=[Diagnostics.Process]::new()
$keyCheck.StartInfo=New-ProcessInfo 'C:\Windows\System32\OpenSSH\ssh-keygen.exe' @('-lf',$hosts)
try {
    [void]$keyCheck.Start();$publicFingerprint=$keyCheck.StandardOutput.ReadToEnd();$null=$keyCheck.StandardError.ReadToEnd()
    if (-not $keyCheck.WaitForExit(5000) -or $keyCheck.ExitCode -ne 0 -or $publicFingerprint.Trim().Split(' ',[StringSplitOptions]::RemoveEmptyEntries)[1] -cne $d8Profile.ssh.host_key_fingerprint) {throw 'blocked_host_key_mismatch'}
} finally {$keyCheck.Dispose()}
$payload=[ordered]@{phase=$Phase;root=$d8Profile.root;session=$d8Profile.session;stage=$d8Profile.stage;
    image=$d8Profile.image;method_id='d8-server-session-logout-v1';profile_sha256=(Get-FileHash -LiteralPath $ProfilePath -Algorithm SHA256).Hash.ToLowerInvariant();
    approval_sha256=$d8Profile.approval_sha256;cases=$d8Profile.cases;limits=$d8Profile.limits}
if ($CaseId) {$payload.case_id=$CaseId}
if ($Phase -ne 'preflight') {
    if (-not $BaselinePath) {throw 'mutations_require_complete_frozen_baseline'}
    $baseline=Get-Content -LiteralPath $BaselinePath -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable
    $actual=@(Get-ChildItem -LiteralPath $PSScriptRoot -Recurse -File | Where-Object {$_.FullName -notmatch '[\\/]__pycache__[\\/]'})
    if ($actual.Count -ne $baseline.files.Count) {throw 'release_full_file_set_changed'}
    $actualNames=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($item in $actual) {
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {throw 'release_link_not_allowed'}
        [void]$actualNames.Add([IO.Path]::GetRelativePath($PSScriptRoot,$item.FullName).Replace('\','/'))
    }
    foreach ($name in $baseline.files.Keys) {if (-not $actualNames.Contains($name) -or (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $name) -Algorithm SHA256).Hash.ToLowerInvariant() -cne $baseline.files[$name]) {throw 'release_member_changed'}}
    $payload.source_baseline_sha256=(Get-FileHash -LiteralPath $BaselinePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $payload.tool_version=$baseline.version
    $payload.inputs=[ordered]@{}
    foreach ($name in $d8Profile.project_inputs.Keys) {
        if ($name -notin @('startup.yaml','business_rules.yaml','identity_data.yaml')) {throw 'only_three_declarative_yaml_inputs'}
        $ref=$d8Profile.project_inputs[$name]
        if ($ref.path -cnotmatch '^project-configs/d8/[a-z0-9-]+/(startup|business_rules|identity_data)\.yaml$' -or [IO.Path]::GetFileName($ref.path) -cne $name) {throw 'project_input_path_not_a_declared_d8_yaml'}
        $inputBytes=[IO.File]::ReadAllBytes((Join-Path $root $ref.path))
        if ($inputBytes.Length -gt 65536) {throw 'project_input_limit'}
        if ((Hash-Bytes $inputBytes) -cne $ref.sha256) {throw 'project_input_snapshot_changed'}
        $payload.inputs[$name]=[ordered]@{base64=[Convert]::ToBase64String($inputBytes);sha256=$ref.sha256}
    }
    if ($payload.inputs.Count -ne 3) {throw 'all_three_project_inputs_required'}
    if ($Phase -eq 'prepare') {
        $payload.files=[ordered]@{}
        foreach ($name in $baseline.files.Keys) {$payload.files[$name]=[ordered]@{base64=[Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $PSScriptRoot $name)));sha256=$baseline.files[$name]}}
        $payload.baseline=[ordered]@{base64=[Convert]::ToBase64String([IO.File]::ReadAllBytes($BaselinePath));sha256=$payload.source_baseline_sha256}
        $payload.profile=[ordered]@{base64=[Convert]::ToBase64String([IO.File]::ReadAllBytes($ProfilePath));sha256=$payload.profile_sha256}
    }
}
$guestBytes=[IO.File]::ReadAllBytes($guestFile)
$payloadBytes=[Text.UTF8Encoding]::new($false).GetBytes(($payload|ConvertTo-Json -Depth 80 -Compress))
$script="import base64,json`nns={'__name__':'d8_remote_guest'}`nexec(compile(base64.b64decode('"+[Convert]::ToBase64String($guestBytes)+"'),'d8-frozen-guest.py','exec'),ns)`npayload=json.loads(base64.b64decode('"+[Convert]::ToBase64String($payloadBytes)+"'))`ntry:`n result=ns['main'](payload)`n print(json.dumps(result,ensure_ascii=False))`nexcept BaseException as exc:`n print(json.dumps({'guest_error_type':type(exc).__name__,'responsibility':'requires_status_check'}))`n raise SystemExit(2)`n"
$argsList=@('-T','-F','none','-i',$key,'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','KexAlgorithms=curve25519-sha256','-o','HostKeyAlgorithms=ssh-ed25519','-o','StrictHostKeyChecking=yes','-o','GlobalKnownHostsFile=none','-o','UpdateHostKeys=no','-o',('UserKnownHostsFile='+$hosts),'-o','ForwardAgent=no','-o','ClearAllForwardings=yes','-o','ConnectTimeout=5','root@192.168.199.130','/usr/bin/python3 -B -')
$folder=Join-Path $root ('runtime/d8/transport/'+[DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')+'-'+$Phase+'-'+[Guid]::NewGuid().ToString('N').Substring(0,8))
[IO.Directory]::CreateDirectory($folder)|Out-Null
$started=[DateTimeOffset]::UtcNow.ToString('o')
$process=[Diagnostics.Process]::new();$process.StartInfo=New-ProcessInfo 'C:\Windows\System32\OpenSSH\ssh.exe' $argsList
try {
    [void]$process.Start()
    $stdoutTask=$process.StandardOutput.ReadToEndAsync();$stderrTask=$process.StandardError.ReadToEndAsync()
    $process.StandardInput.Write($script);$process.StandardInput.Close()
    # This waits only on the local SSH transport. Expiry does not kill remote work.
    $timeout=if ($Phase -eq 'run_suite') {900000} elseif ($Phase -eq 'secret_channel') {180000} else {60000}
    $finished=$process.WaitForExit($timeout)
    if (-not $finished) {
        Write-NewD8Json (Join-Path $folder 'transport.json') ([ordered]@{schema='d8-ssh-transport/v1';phase=$Phase;stage=$d8Profile.stage;started_at=$started;finished_at=[DateTimeOffset]::UtcNow.ToString('o');host='192.168.199.130';identity_file_ref='env:D8_SSH_KEY';guest_sha256=(Hash-Bytes $guestBytes);status='execution_unknown';local_ssh_pid=$process.Id;remote_cleanup_confirmed=$false;stdin_not_logged=$true})
        throw 'ssh_transport_deadline_remote_state_unknown'
    }
    $stdout=$stdoutTask.GetAwaiter().GetResult();$stderr=$stderrTask.GetAwaiter().GetResult().Replace($key,'<credential-ref>').Replace($hosts,'<known-hosts-ref>')
    [IO.File]::WriteAllText((Join-Path $folder 'stdout.json'),$stdout,[Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText((Join-Path $folder 'stderr.txt'),$stderr,[Text.UTF8Encoding]::new($false))
    Write-NewD8Json (Join-Path $folder 'transport.json') ([ordered]@{schema='d8-ssh-transport/v1';phase=$Phase;stage=$d8Profile.stage;started_at=$started;finished_at=[DateTimeOffset]::UtcNow.ToString('o');host='192.168.199.130';user='root';host_key_fingerprint=$d8Profile.ssh.host_key_fingerprint;identity_file_ref='env:D8_SSH_KEY';known_hosts_file_ref='env:D8_KNOWN_HOSTS';guest_sha256=(Hash-Bytes $guestBytes);payload_sha256=(Hash-Bytes $payloadBytes);exit_code=$process.ExitCode;stdin_not_logged=$true})
    if ($process.ExitCode -ne 0) {throw ('ssh_operation_failed_preserved_transport_'+[IO.Path]::GetFileName($folder))}
    $stdout
} finally {$process.Dispose()}
