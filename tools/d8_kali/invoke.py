"""Pinned finite SSH deployment. Takes key filenames only through approved references."""
from __future__ import annotations
import argparse,base64,hashlib,json,os,re,subprocess,sys,uuid
from pathlib import Path
from common import utc_now,write_new
HERE=Path(__file__).resolve().parent
FP='SHA256:ZXTHZrn4NmEEiDyvbuG02LZEJsAXh0XKMiD1EGYoy2w'
VERSION='d8-kali-0.1.0rc1'

BOOT=r'''
import base64,hashlib,json,os,re,sys
from pathlib import Path
p=json.load(sys.stdin)
if set(p)!={'session','files','baseline'} or not re.fullmatch('[0-9a-f]{12}',p['session']):raise RuntimeError('invalid_payload')
root=Path('/srv')/('quality-platform-d8-'+p['session'])
if root.exists() or Path('/srv/.quality-platform-d8-active.lock').exists():raise RuntimeError('existing_root_or_unresolved_execution')
files={}
for n,b in p['files'].items():
 if not re.fullmatch(r'[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*',n) or '..' in n.split('/'):raise RuntimeError('unsafe_source_name')
 files[n]=base64.b64decode(b,validate=True)
baseline=base64.b64decode(p['baseline'],validate=True)
if {n:hashlib.sha256(b).hexdigest() for n,b in files.items()}!=json.loads(baseline)['files']:raise RuntimeError('source_binding')
root.mkdir(mode=0o755)
release=root/'releases/d8-kali-0.1.0rc1';release.mkdir(parents=True)
for n,b in files.items():
 t=release/n;t.parent.mkdir(parents=True,exist_ok=True);t.write_bytes(b);t.chmod(0o444)
for t in sorted(release.rglob('*'),reverse=True):
 if t.is_dir():t.chmod(0o555)
release.chmod(0o555)
relative='runtime/d8/baselines/d8-kali-0.1.0rc1.json'
base=root/relative;base.parent.mkdir(parents=True);base.write_bytes(baseline);base.chmod(0o444)
sys.dont_write_bytecode=True;sys.path.insert(0,str(release))
try:
 from guest import main
 value=main({'schema':'d8-kali-execute/v1','session':p['session'],'baseline_relative':relative})
 print(json.dumps({'status':'complete',**value},ensure_ascii=False,sort_keys=True))
except BaseException as exc:
 print(json.dumps({'status':'blocked_or_failed','error_type':type(exc).__name__,'reason':str(exc) if type(exc) is RuntimeError and re.fullmatch('[a-zA-Z0-9_]+',str(exc)) else 'details_retained_in_owned_root','root_ref':root.name},sort_keys=True));sys.exit(2)
'''

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--workspace',required=True);parser.add_argument('--baseline',required=True);parser.add_argument('--session',required=True);args=parser.parse_args()
    workspace=Path(args.workspace).resolve();baseline=Path(args.baseline).resolve()
    if not re.fullmatch('[0-9a-f]{12}',args.session):raise ValueError('fixed_session')
    if HERE!=workspace/'releases'/VERSION or baseline!=workspace/'runtime/d8/baselines'/(VERSION+'.json'):raise ValueError('release_location')
    files={p.relative_to(HERE).as_posix():p.read_bytes() for p in HERE.rglob('*') if p.is_file()}
    if {n:hashlib.sha256(b).hexdigest() for n,b in files.items()}!=json.loads(baseline.read_bytes())['files']:raise ValueError('frozen_files_changed')
    key=Path(os.environ['D8_SSH_KEY']);hosts=Path(os.environ['D8_KNOWN_HOSTS'])
    for line in hosts.read_text().splitlines():
        if not line or line.startswith('#'):continue
        parts=line.split();expected='SHA256:'+base64.b64encode(hashlib.sha256(base64.b64decode(parts[2],validate=True)).digest()).decode().rstrip('=')
        if len(parts)!=3 or parts[1]!='ssh-ed25519' or expected!=FP or parts[0] not in ('192.168.199.130','[192.168.199.130]:22'):raise ValueError('pinned_host_key_required')
    run=workspace/'runtime/d8/kali-v1'/('execute-'+args.session);run.mkdir()
    lock=workspace/'runtime/d8/kali-active.lock'
    write_new(lock,{'schema':'d8-kali-local-lock/v1','session':args.session,'baseline_sha256':hashlib.sha256(baseline.read_bytes()).hexdigest(),'at':utc_now()})
    write_new(run/'intent.json',{'host':'192.168.199.130','fingerprint':FP,'identity_file_ref':'env:D8_SSH_KEY','known_hosts_ref':'env:D8_KNOWN_HOSTS','session':args.session,'at':utc_now()})
    payload={'session':args.session,'files':{n:base64.b64encode(b).decode() for n,b in files.items()},'baseline':base64.b64encode(baseline.read_bytes()).decode()}
    import shlex
    remote='/usr/bin/python3 -B -c '+shlex.quote(BOOT)
    argv=['C:/Windows/System32/OpenSSH/ssh.exe','-T','-F','none','-i',str(key),'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','KexAlgorithms=curve25519-sha256','-o','HostKeyAlgorithms=ssh-ed25519','-o','StrictHostKeyChecking=yes','-o','GlobalKnownHostsFile=none','-o','UpdateHostKeys=no','-o','UserKnownHostsFile='+str(hosts),'-o','ForwardAgent=no','-o','ClearAllForwardings=yes','-o','ConnectTimeout=5','root@192.168.199.130',remote]
    started=utc_now()
    result=subprocess.run(argv,input=json.dumps(payload).encode(),capture_output=True,timeout=810)
    # Bytes and UTF-8 are explicit; raw response is private until finite parser admits it.
    if result.returncode==0:
        response=json.loads(result.stdout.decode('utf-8'));raw=base64.b64decode(response.pop('archive_base64'),validate=True)
        if hashlib.sha256(raw).hexdigest()!=response['outcome']['archive_sha256']:raise ValueError('transport_archive_digest')
        with (run/'V.zip').open('xb') as f:f.write(raw)
        write_new(run/'outcome.json',response)
        from audit_package import inspect_package
        audit=inspect_package(run/'V.zip',hashlib.sha256(raw).hexdigest(),producer_metadata={'workspace_root':str(workspace),'producer_release':str(HERE),'producer_baseline':str(baseline)})
        write_new(run/'import-audit.json',audit);lock.rename(run/'closed-local.lock')
        print(json.dumps({'status':'V_confirmed','directory':str(run),'archive_sha256':hashlib.sha256(raw).hexdigest(),'members':audit['members'],'started_at':started,'finished_at':utc_now()},ensure_ascii=False))
    else:
        # No echo of arbitrary stderr, command output or credentials.
        try:failure=json.loads(result.stdout.decode('utf-8'))
        except (ValueError,UnicodeError):failure={'status':'transport_failed','stdout_sha256':hashlib.sha256(result.stdout).hexdigest()}
        write_new(run/'failure.json',{'returncode':result.returncode,'response':failure,'stderr_sha256':hashlib.sha256(result.stderr).hexdigest(),'started_at':started,'finished_at':utc_now(),'lock_retained':True})
        print(json.dumps({'status':'blocked_or_failed','directory':str(run),'reason':failure.get('reason','transport_failed')},ensure_ascii=False));return 2
    return 0

if __name__=='__main__':raise SystemExit(main())
