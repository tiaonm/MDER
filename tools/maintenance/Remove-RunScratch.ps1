# 仅移除准确单轮 D 盘临时lease；原件和回执在C工作区保留，禁止接管其他run或盘根。
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$WorkspaceRoot,
    [Parameter(Mandatory=$true)][string]$RunId,
    [Parameter(Mandatory=$true)][string]$OwnerSha256,
    [Parameter(Mandatory=$true)][string]$IntentSha256,
    [Parameter(Mandatory=$true)][string]$ReceiptDirectory
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
function Require([bool]$Okay,[string]$Code) { if(-not $Okay){ throw ('RUN_SCRATCH_'+$Code) } }
function HashBytes([byte[]]$Raw) {
    $Hasher=[Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($Hasher.ComputeHash($Raw))).Replace('-','').ToLowerInvariant() }
    finally { $Hasher.Dispose() }
}
function Ordinary([string]$Path) {
    $Full=[IO.Path]::GetFullPath($Path)
    $Current=$Full
    while($Current) {
        if(Test-Path -LiteralPath $Current) {
            $Item=Get-Item -LiteralPath $Current -Force
            Require (($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'REPARSE_PATH'
        }
        $Parent=[IO.Directory]::GetParent($Current)
        if($null -eq $Parent){ break }; $Current=$Parent.FullName
    }
    return $Full
}
function SafeName([string]$Name) {
    Require ($Name -and $Name -notin @('.','..') -and $Name -notmatch '[:\\/\x00-\x1f]' -and $Name.TrimEnd(' ','.') -ceq $Name) 'UNSAFE_NAME'
    Require ($Name -notmatch '^(?i:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?$') 'UNSAFE_NAME'
}
function NoNamedStreams([string]$Path) {
    # Windows PowerShell5.1对目录-Stream支持不完整；直接Win32枚举目录和文件流。
    if(-not ('D132NativeStreams' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class D132NativeStreams {
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    private struct StreamData {
        public long Size;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst=296)] public string Name;
    }
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern IntPtr FindFirstStreamW(string path, int level, out StreamData data, int flags);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool FindNextStreamW(IntPtr handle, out StreamData data);
    [DllImport("kernel32.dll", SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)] private static extern bool FindClose(IntPtr handle);
    public static void AssertNoNamedStreams(string path) {
        StreamData data;
        IntPtr handle=FindFirstStreamW(path,0,out data,0);
        if(handle==new IntPtr(-1)) {
            int error=Marshal.GetLastWin32Error();
            if(error==38) return;
            throw new Win32Exception(error,"RUN_SCRATCH_STREAM_CHECK_UNKNOWN");
        }
        try {
            while(true) {
                if(data.Name!="::$DATA") throw new InvalidOperationException("RUN_SCRATCH_NAMED_STREAM");
                if(!FindNextStreamW(handle,out data)) {
                    int error=Marshal.GetLastWin32Error();
                    if(error!=38) throw new Win32Exception(error,"RUN_SCRATCH_STREAM_CHECK_UNKNOWN");
                    break;
                }
            }
        } finally { FindClose(handle); }
    }
}
'@
    }
    [D132NativeStreams]::AssertNoNamedStreams($Path)
}
$Lock=$null
try {
    Require ($RunId -cmatch '^run-[0-9a-f]{32}$') 'RUN_ID'
    Require ($OwnerSha256 -cmatch '^[0-9a-f]{64}$' -and $IntentSha256 -cmatch '^[0-9a-f]{64}$') 'SHA_FORMAT'
    Require ([IO.Path]::IsPathRooted($WorkspaceRoot) -and [IO.Path]::IsPathRooted($ReceiptDirectory)) 'ABSOLUTE_REQUIRED'
    $Root=(Ordinary $WorkspaceRoot).TrimEnd('\')
    $Utf8=[Text.UTF8Encoding]::new($false,$true)
    $WorkspaceSha=HashBytes ($Utf8.GetBytes($Root.Replace('\','/').ToLowerInvariant()))
    $Base=Ordinary ('D:\SecurityRuns\'+$WorkspaceSha.Substring(0,16))
    $Lease=Ordinary (Join-Path $Base $RunId)
    Require ([string]::Equals([IO.Directory]::GetParent($Lease).FullName,$Base,[StringComparison]::OrdinalIgnoreCase)) 'LEASE_BOUNDARY'
    Require ($Lease -ne $Base -and $Lease -ne 'D:\SecurityRuns') 'LEASE_IS_ROOT'
    $Receipt=Ordinary $ReceiptDirectory
    $Allowed=Ordinary (Join-Path $Root 'runtime\d132')
    Require ($Receipt.StartsWith($Allowed+'\',[StringComparison]::OrdinalIgnoreCase) -and [IO.Path]::GetFileName($Receipt) -ceq $RunId) 'RECEIPT_BOUNDARY'
    # 与Python同一锁文件；仍有环境上下文/其他清理者打开时Share.None拒绝，不强杀。
    $Lock=[IO.File]::Open((Join-Path $Receipt 'lease.lock'),[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $OwnerPath=Ordinary (Join-Path $Lease '.scratch-owner.json')
    $OwnerRaw=[IO.File]::ReadAllBytes($OwnerPath)
    $MirrorRaw=[IO.File]::ReadAllBytes((Ordinary (Join-Path $Receipt 'owner.json')))
    Require ((HashBytes $OwnerRaw) -ceq $OwnerSha256 -and (HashBytes $MirrorRaw) -ceq $OwnerSha256) 'OWNER_CHANGED'
    $Owner=$Utf8.GetString($OwnerRaw) | ConvertFrom-Json
    Require ($Owner.schema -ceq 'security-run-scratch-owner/1' -and $Owner.run_id -ceq $RunId -and $Owner.nonce -cmatch '^[0-9a-f]{32}$') 'OWNER_BINDING'
    Require ($Owner.temporary_only -is [bool] -and $Owner.temporary_only -eq $true -and $Owner.workspace_sha256 -ceq $WorkspaceSha) 'OWNER_BINDING'
    Require ([string]::Equals($Owner.workspace,$Root,[StringComparison]::OrdinalIgnoreCase) -and [string]::Equals($Owner.lease_path,$Lease,[StringComparison]::OrdinalIgnoreCase)) 'OWNER_BINDING'
    $IntentRaw=[IO.File]::ReadAllBytes((Ordinary (Join-Path $Receipt 'cleanup-intent.json')))
    Require ((HashBytes $IntentRaw) -ceq $IntentSha256) 'INTENT_CHANGED'
    $Intent=$Utf8.GetString($IntentRaw) | ConvertFrom-Json
    Require ($Intent.run_id -ceq $RunId -and $Intent.nonce -ceq $Owner.nonce -and $Intent.owner_sha256 -ceq $OwnerSha256) 'INTENT_BINDING'
    Require ($Intent.resources_released -is [bool] -and $Intent.resources_released -eq $true -and $Intent.evidence_saved -is [bool] -and $Intent.evidence_saved -eq $true) 'RELEASE_NOT_PROVEN'
    $Observation=$Intent.process_observation
    Require ($Observation.released -is [bool] -and $Observation.released -eq $true -and $Observation.unknown -is [bool] -and $Observation.unknown -eq $false -and @($Observation.owned_live).Count -eq 0) 'PROCESS_UNKNOWN_OR_ACTIVE'
    # Add-Type在5.1可能使用编译临时文件；也只放本轮D盘tmp，不改系统环境。
    $CompileTemp=Ordinary (Join-Path $Lease 'tmp')
    Require ([IO.Directory]::Exists($CompileTemp)) 'TMP_DIRECTORY_MISSING'
    $env:TEMP=$CompileTemp; $env:TMP=$CompileTemp
    # 先逐层列举再下降，不让-Recurse先穿过junction；整树数量有界。
    $Pending=[Collections.Generic.Stack[string]]::new(); $Pending.Push($Lease); $Count=0
    while($Pending.Count -gt 0) {
        $Directory=$Pending.Pop()
        NoNamedStreams $Directory
        foreach($Item in Get-ChildItem -LiteralPath $Directory -Force) {
            $Count++; Require ($Count -le 100000) 'TREE_LIMIT'; SafeName $Item.Name
            $Child=Ordinary $Item.FullName
            NoNamedStreams $Child
            Require ($Child.StartsWith($Lease+'\',[StringComparison]::OrdinalIgnoreCase)) 'TREE_ESCAPE'
            if($Item.PSIsContainer){$Pending.Push($Child)}
        }
    }
    # 删除前再次核本轮owner原字节；不删除D盘父根、其他run或C侧任何证据。
    Require ((HashBytes ([IO.File]::ReadAllBytes($OwnerPath))) -ceq $OwnerSha256) 'OWNER_CHANGED'
    Remove-Item -LiteralPath $Lease -Recurse -Force -ErrorAction Stop
    Require (-not(Test-Path -LiteralPath $Lease)) 'REMOVE_ABSENCE_NOT_CONFIRMED'
    @{schema='security-run-scratch-removal/1';run_id=$RunId;lease_path=$Lease;deleted=$true} | ConvertTo-Json -Compress
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
} finally {
    if($null -ne $Lock){$Lock.Dispose()}
}
