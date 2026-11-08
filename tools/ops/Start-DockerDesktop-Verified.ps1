[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$OutputDirectory,
    [Parameter(Mandatory=$true)][string]$InstallationDirectory,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$DesktopSHA256,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$BackendSHA256,
    [switch]$ObserveOnly
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
# docker-desktop-host-entry/2. No S2, installer, registry writes, ACL changes,
# data relocation, container execution or fallback to a default C: path.
$Root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
if([IO.Path]::GetFullPath((Get-Location).ProviderPath) -ne $Root){throw 'Use the actual project root.'}
$Out=[IO.Path]::GetFullPath($OutputDirectory)
$Allowed=[IO.Path]::GetFullPath((Join-Path $Root 'runtime/d64'))+[IO.Path]::DirectorySeparatorChar
if(-not $Out.StartsWith($Allowed,[StringComparison]::OrdinalIgnoreCase)){throw 'Output must be a new D64 owned directory.'}
if(Test-Path -LiteralPath $Out){throw 'One-shot output already exists; no retry or replacement.'}
# An AppContainer's HKCU is not the interactive host user's HKCU.
# Do not manufacture an installation location when the host registration is hidden.
if($env:LOCALAPPDATA -match '(?i)\\Packages\\sandbox\.'){throw 'Restricted execution context: use the approved real-host launcher; do not start Docker here.'}
$Expected=[IO.Path]::GetFullPath($InstallationDirectory).TrimEnd('\')
$Base=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::CurrentUser,[Microsoft.Win32.RegistryView]::Registry64)
try {
    $Reg=$Base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Docker Desktop',$false)
    if($null -eq $Reg){throw 'Real per-user installation registration unavailable; no default-path fallback.'}
    try {
        $Registered=[string]$Reg.GetValue('InstallLocation')
        if([string]::IsNullOrWhiteSpace($Registered) -or [IO.Path]::GetFullPath($Registered).TrimEnd('\') -ne $Expected){throw 'Selected installation differs from host registration.'}
        $RegisteredVersion=[string]$Reg.GetValue('DisplayVersion')
    } finally {$Reg.Dispose()}
} finally {$Base.Dispose()}
$Desktop=Join-Path $Expected 'Docker Desktop.exe'
$Backend=Join-Path $Expected 'resources/com.docker.backend.exe'
$CLI=Join-Path $Expected 'resources/bin/docker.exe'
function Read-FileSHA256([string]$Path) {
    $Stream=[IO.File]::OpenRead($Path)
    $Digest=[Security.Cryptography.SHA256]::Create()
    try {return [BitConverter]::ToString($Digest.ComputeHash($Stream)).Replace('-','').ToLowerInvariant()}
    finally {$Digest.Dispose();$Stream.Dispose()}
}
foreach($Path in @($Desktop,$Backend,$CLI)){if(-not [IO.File]::Exists($Path)){throw ('Required installed file missing: '+$Path)}}
if((Read-FileSHA256 $Desktop) -ne $DesktopSHA256 -or
   (Read-FileSHA256 $Backend) -ne $BackendSHA256){throw 'Selected installed program bytes changed; rebind rather than silently upgrade.'}
$Python=Join-Path $Root 'env/d2/Scripts/python.exe'
if(-not [IO.File]::Exists($Python)){throw 'Existing standard-library observer missing; do not install.'}
$Mode=if($ObserveOnly){'observe'}else{'start'}
$PythonSource=@'
from pathlib import Path
import ctypes
from datetime import datetime, timezone
import hashlib
import json
import os
import subprocess
import sys
import time
import traceback

root, out, install = (Path(v).resolve() for v in sys.argv[1:4])
mode, expected_desktop, expected_backend, reg_version = sys.argv[4:8]
out.mkdir(parents=True, exist_ok=False)
started = time.monotonic()
deadline = started + 210
records = []
launcher = None
app_out = app_err = None
def utc():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00","Z")
def save(name, value, raw=False):
    path = out/name
    path.parent.mkdir(parents=True, exist_ok=True)
    data = value if raw else (json.dumps(value,ensure_ascii=False,sort_keys=True,indent=2,allow_nan=False)+"\n").encode("utf-8")
    with path.open("xb") as f:
        f.write(data); f.flush(); os.fsync(f.fileno())
    return reference(path)
def reference(path):
    h = hashlib.sha256()
    n = 0
    with path.open("rb") as f:
        while chunk := f.read(1048576):
            h.update(chunk); n += len(chunk)
    return {"path":path.relative_to(out).as_posix(),"bytes":n,"sha256":h.hexdigest()}
def file_hash(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1048576):
            h.update(chunk)
    return h.hexdigest()
def pipe_present():
    return "dockerDesktopLinuxEngine" in os.listdir("\\\\.\\pipe\\")
def native(args):
    if len(records) >= 8:
        raise RuntimeError("native health/inventory command budget exhausted")
    n = len(records)+1
    row={"argv":[str(a) for a in args],"started_utc":utc(),"exit_seen":False,"exit_code":None,"timed_out":False}
    p=subprocess.Popen(row["argv"],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                       cwd=str(root),shell=False,creationflags=subprocess.CREATE_NO_WINDOW)
    row["pid"]=p.pid
    try:
        stdout,stderr=p.communicate(timeout=min(20,max(0.1,deadline-time.monotonic())))
        row.update(exit_seen=True,exit_code=p.returncode)
    except subprocess.TimeoutExpired:
        row["timed_out"]=True
        p.kill()
        stdout,stderr=p.communicate(timeout=5)
        row.update(exit_seen=True,exit_code=p.returncode)
    row["stdout"]=save("commands/%02d.stdout.log"%n,stdout,True)
    row["stderr"]=save("commands/%02d.stderr.log"%n,stderr,True)
    row["ended_utc"]=utc()
    save("commands/%02d.process.json"%n,row)
    records.append(row)
    if row["timed_out"] or row["exit_code"]!=0:
        raise RuntimeError("health/inventory command failed; originals retained, no restart loop")
    if len(stdout)>8388608 or len(stderr)>1048576:
        raise RuntimeError("health/inventory output bound exceeded")
    return stdout
cli=install/"resources/bin/docker.exe"
desktop=install/"Docker Desktop.exe"
backend=install/"resources/com.docker.backend.exe"
log=Path(os.environ["USERPROFILE"])/"AppData/Local/Docker/log/host/Docker Desktop.exe.log"
log_start=log.stat().st_size if log.is_file() else 0
result={"schema":"docker-desktop-host-entry-result/1","mode":mode,"started_utc":utc(),"accepted":False,
        "Desktop_start_invocations":0,"S2_invocations":0,"project_tests":0,"containers_created":0,
        "models_called":0,"registry_settings_shortcuts_or_permissions_changed":False,"no_automatic_restarts":True}
save("started.once.json",{"tool":"docker-desktop-host-entry/2","mode":mode,"started_utc":utc()})
try:
    facts={"tool":"docker-desktop-host-entry/2","mode":mode,"user_profile":os.environ.get("USERPROFILE"),
           "local_app_data":os.environ.get("LOCALAPPDATA"),"registered_installation":str(install),
           "registered_version":reg_version,"desktop_sha256":file_hash(desktop),
           "backend_sha256":file_hash(backend),"backend":str(backend),
           "same_name_process_is_not_readiness":True,"launcher_log_initial_bytes":log_start}
    save("host-and-file-binding.json",facts)
    context=json.loads(native([cli,"context","inspect","desktop-linux","--format","{{json .Endpoints.docker.Host}}"]))
    if context!="npipe:////./pipe/dockerDesktopLinuxEngine":
        raise RuntimeError("Only the existing named local Desktop Linux context is allowed")
    result["context"]=context
    if mode=="start":
        app_out=(out/"launcher.stdout.log").open("xb")
        app_err=(out/"launcher.stderr.log").open("xb")
        si=subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow=0
        launcher=subprocess.Popen([str(desktop)],stdin=subprocess.DEVNULL,stdout=app_out,stderr=app_err,
                         cwd=str(install),shell=False,creationflags=subprocess.CREATE_NO_WINDOW,startupinfo=si)
        result["Desktop_start_invocations"]=1
        result["launcher_pid"]=launcher.pid
        save("launcher-start.json",{"argv":[str(desktop)],"pid":launcher.pid,"started_utc":utc(),
                                   "window_style":"Hidden","working_directory":str(install)})
    checks=0
    ready_deadline=time.monotonic()+180
    while True:
        checks+=1
        if pipe_present():
            time.sleep(2)
            if pipe_present():
                break
        if launcher is not None and launcher.poll() not in (None,0):
            raise RuntimeError("Exact owned Desktop launcher exited unsuccessfully")
        if time.monotonic()>=ready_deadline:
            raise RuntimeError("Desktop Linux pipe startup window exceeded; no automatic restart")
        time.sleep(1)
    result["passive_pipe_observations"]=checks
    versions=json.loads(native([cli,"--context","desktop-linux","version","--format","{{json .}}"]))
    server=versions.get("Server")
    if not server or server.get("Os")!="linux":
        raise RuntimeError("Actual local Linux server version not observed")
    save("version-projection.json",{"Client":versions.get("Client"),"Server":server})
    fmt="{{json .ID}}{{println}}{{json .OSType}}{{println}}{{json .ServerVersion}}{{println}}{{json .Images}}{{println}}{{json .Containers}}{{println}}{{json .DockerRootDir}}{{println}}{{json .MemTotal}}"
    fields=[json.loads(line) for line in native([cli,"--context","desktop-linux","info","--format",fmt]).splitlines() if line.strip()]
    if len(fields)!=7 or fields[1]!="linux":
        raise RuntimeError("Actual engine identity projection differs")
    info=dict(zip(("id","os","version","images","containers","data_root","memory"),fields))
    save("engine-projection.json",info)
    inventory={}
    for kind,op in (("images",["image","ls","--no-trunc"]),("containers",["container","ls","--all","--no-trunc"]),("volumes",["volume","ls"])):
        data=native([cli,"--context","desktop-linux",*op,"--format","{{json .}}"])
        rows=[json.loads(line) for line in data.splitlines() if line.strip()]
        inventory[kind]={"count":len(rows),"records":rows}
    save("existing-inventory.json",inventory)
    result.update(accepted=True,linux_engine="running_observed",server_version=server["Version"],
                  engine=info,inventory_counts={k:v["count"] for k,v in inventory.items()})
except BaseException as error:
    result.update(failure=str(error),linux_engine="not_accepted_or_unknown")
    save("failure-original.txt",traceback.format_exc().encode("utf-8"),True)
finally:
    if launcher is not None:
        result["launcher_exit_observed"]=launcher.poll() is not None
        result["launcher_exit_code"]=launcher.poll()
        # Never kill the global backend merely because a UI process remains.
    for f in (app_out,app_err):
        if f is not None:
            f.flush(); os.fsync(f.fileno()); f.close()
    if log.is_file():
        with log.open("rb") as f:
            if f.seek(0,2)>=log_start:
                f.seek(log_start)
            data=f.read(1048576)
        save("launcher-host-log-appended.log",data,True)
    result["native_Docker_health_inventory_calls"]=len(records)
    result["elapsed_ms"]=int((time.monotonic()-started)*1000)
    result["ended_utc"]=utc()
    save("result.json",result)
print(json.dumps(result,ensure_ascii=False))
sys.exit(0 if result["accepted"] else 1)
'@
$PythonSource | & $Python -I -S -B -X utf8 - $Root $Out $Expected $Mode $DesktopSHA256 $BackendSHA256 $RegisteredVersion
exit $LASTEXITCODE

