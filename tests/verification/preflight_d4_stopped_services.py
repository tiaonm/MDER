"""Native operator cold construction of the fixed RC5 management pair.

Inert without --execute. Each unique short-lived trusted container reuses its
role's exact prepared mounts and isolation, plus one new private gate directory.
Only create_app(settings) runs: no listener, route, resolution or DB call. The
audited constructors load bound files and construct repositories/providers; they
do not connect to PostgreSQL. This is not a DB, TLS or recovery acceptance test.

The native host captures the original PID/cgroup before construction, releases
the worker's natural exit gate, proves it ended, then uses Operator.retire. No
signal, stop, force removal, retry or live-service role is available here. On
uncertainty the unique handle and original facts remain for operator review.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import sys
import time
from types import SimpleNamespace

from prepare_d4_stopped_profile import ROOT, require
from setup_d4_linux import (Operator, process_identity, require_stopped, save,
                           validate_service_identity)
from setup_d4_stopped_services import IMAGE, plans

FINAL_BASELINE = '693d28f0584d76791b518d0632a72aadf33074328d8ae955a560140703054b1e'

# This constant is retained in the operator event together with its SHA/argv.
# The received settings file is already byte-bound by plans(). No routes or
# serve_mtls are called, and constructor exceptions are recorded without values
# that might contain private configuration.
WORKER = r'''
import hashlib, importlib, json, os, pathlib, sys, time
out, module, settings_path, nonce = sys.argv[1:]
out = pathlib.Path(out)
def write(name, value):
    target=out/name
    if target.exists():raise FileExistsError(name)
    temporary=out/(name+'.writing')
    with temporary.open('x', encoding='utf-8') as stream:
        json.dump(value, stream, ensure_ascii=False, sort_keys=True, allow_nan=False)
        stream.write('\n'); stream.flush(); os.fsync(stream.fileno())
    # One trusted writer owns this new runtime; never expose a partial fact.
    os.rename(temporary,target)
def gate(name):
    end=time.monotonic()+45
    while time.monotonic()<end:
        path=out/name
        if path.exists():
            value=json.loads(path.read_bytes())
            if value!={'nonce':nonce}:raise ValueError('gate binding differs')
            return
        time.sleep(.05)
    raise TimeoutError('operator gate unavailable')
raw=pathlib.Path(settings_path).read_bytes()
write('ready.json', {'schema':'d4-stopped-cold-ready/v1', 'pid':os.getpid(),
    'module':module,'nonce_sha256':hashlib.sha256(nonce.encode()).hexdigest(),
    'settings_sha256':hashlib.sha256(raw).hexdigest()})
result={'schema':'d4-stopped-cold-construction/v1','constructed':False,
    'module':module,'settings_sha256':hashlib.sha256(raw).hexdigest(),
    'nonce_sha256':hashlib.sha256(nonce.encode()).hexdigest(),
    'server_started':False,'routes_called':0,'error_type':None,'error_code':None}
try:
    gate('construct-gate.json')
    imported=importlib.import_module(module)
    imported.create_app(json.loads(raw))
    result['constructed']=True
except Exception as exc:
    result['error_type']=type(exc).__name__
    code=getattr(exc,'code',None)
    if isinstance(code,str) and len(code)<=128 and all(c.isupper() or c.isdigit() or c=='_' for c in code):
        result['error_code']=code
write('construction-result.json',result)
try:gate('exit-gate.json')
except Exception:sys.exit(2)
sys.exit(0 if result['constructed'] else 1)
'''


def now():
    return datetime.now(timezone.utc).isoformat()


def read_fact(path, *, maximum=65536):
    path = Path(path)
    require(path.is_file() and not path.is_symlink() and path.stat().st_nlink == 1
            and path.stat().st_size <= maximum, 'bounded ordinary cold fact required')
    return json.loads(path.read_bytes())


def remaining(deadline):
    value = deadline - time.monotonic()
    require(value > 0, 'cold preflight deadline exhausted; no signal or forced cleanup')
    return value


def wait_fact(path, deadline):
    while remaining(deadline):
        if Path(path).exists():
            return read_fact(path)
        time.sleep(min(.05, remaining(deadline)))


def write_gate(path, nonce):
    # The worker must never observe an empty/partial newly-created gate.
    path=Path(path);require(not path.exists(), 'cold gate already exists')
    temporary=path.with_name(path.name+'.writing')
    with temporary.open('xb') as stream:
        stream.write((json.dumps({'nonce':nonce},sort_keys=True)+'\n').encode())
        stream.flush();os.fsync(stream.fileno())
    os.rename(temporary,path)


def cgroup_processes(path):
    result = {}
    if not path.exists():
        return []
    paths = [path]
    for item in path.rglob('*'):
        require(len(paths) < 4096, 'cold cgroup directory limit')
        require(not item.is_symlink(), 'cold cgroup link denied')
        if item.is_dir(): paths.append(item)
    for directory in paths:
        raw = (directory / 'cgroup.procs').read_bytes()
        require(len(raw) <= 32768, 'cold cgroup process file limit')
        for token in raw.decode('ascii').split():
            require(token.isdecimal(), 'cold cgroup process invalid')
            identity = process_identity(int(token))
            if identity is not None:
                result[(identity['pid'], identity['starttime'])] = identity
        require(len(result) <= 1024, 'cold cgroup process limit')
    return list(result.values())


def capture_original(pid, identifier):
    identity = process_identity(pid)
    require(identity is not None and identity['state'] not in {'Z','X','x'}, 'original cold PID unavailable')
    raw = Path('/proc', str(pid), 'cgroup').read_bytes()
    require(len(raw) <= 8192, 'cold cgroup membership limit')
    paths = [row[3:] for row in raw.decode('ascii').splitlines() if row.startswith('0::')]
    require(len(paths) == 1 and PurePosixPath(paths[0]).is_absolute()
            and '..' not in PurePosixPath(paths[0]).parts and identifier in PurePosixPath(paths[0]).name,
            'original cold cgroup binding unavailable')
    group = Path('/sys/fs/cgroup') / paths[0].lstrip('/')
    require(not any(part.is_symlink() for part in (group,*group.parents)), 'cold cgroup link denied')
    processes = cgroup_processes(group)
    require(any(item['pid'] == pid and item['starttime'] == identity['starttime'] for item in processes),
            'original cold PID not in own cgroup')
    return {'original_process':identity,'processes':processes,'cgroup':str(group)}


def confirm_ended(original):
    ended=[]
    for prior in original['processes']:
        current=process_identity(prior['pid'])
        end='gone' if current is None else 'reused' if current['starttime']!=prior['starttime'] else 'zombie' if current['state']=='Z' else 'dead' if current['state'] in {'X','x'} else None
        require(end is not None, 'original cold process is still active; retain handle')
        ended.append({**prior,'end':end,'active':False})
    path=Path(original['cgroup'])
    require(path.parent.is_dir(), 'host cgroup view unavailable')
    facts={'path':str(path),'exists':path.exists(),'populated':None,'active_processes':[]}
    if path.exists():
        require(not path.is_symlink(), 'cold cgroup link denied')
        raw=(path/'cgroup.events').read_bytes()
        require(len(raw)<=4096, 'cold cgroup events limit')
        pairs={}
        for row in raw.decode('ascii').splitlines():
            key,value=row.split();require(key not in pairs and value.isdecimal(), 'cold cgroup events invalid')
            pairs[key]=int(value)
        require(pairs.get('populated')==0, 'cold cgroup is still populated; retain handle')
        active=[item for item in cgroup_processes(path) if item['state'] not in {'Z','X','x'}]
        require(not active, 'cold cgroup has active descendants; retain handle')
        facts['populated']=0
    return {'original_processes':ended,'cgroup':facts,'confirmed':True,'observed_at':now()}


def validate_actual(handle, actual, options, command, mounts, is_proof, runtime):
    validate_service_identity(handle, actual, expected_role=handle['role'])
    cfg,host=actual['Config'],actual['HostConfig']
    security_options=[['no-new-privileges'],['no-new-privileges=true']]
    # Docker adds this precise label option to its host-PID container. It is
    # not a requested extra capability and is not accepted for Control.
    if is_proof:security_options += [['no-new-privileges','label=disable'],['no-new-privileges=true','label=disable']]
    require(cfg['Cmd']==command and cfg['Entrypoint']==['/usr/local/bin/python3.12'] and cfg['User']=='0:0'
            and host['ReadonlyRootfs'] is True and host['CapDrop']==['ALL'] and not host.get('CapAdd')
            and host['Privileged'] is False and host['NetworkMode']=='host' and host['IpcMode']=='none'
            and host['PidsLimit']==128 and host['Memory']==512*1024*1024 and host['NanoCpus']==1000000000
            and host['RestartPolicy']['Name']=='no' and not host.get('AutoRemove')
            and host.get('SecurityOpt') in security_options,
            'actual cold isolation differs; retain handle')
    require((host['PidMode']=='host' and host['CgroupnsMode']=='host') if is_proof
            else host['PidMode'] in ('',None), 'actual cold PID/cgroup view differs')
    expected={str(path):(str(path),rw) for path,rw in mounts.items()}
    if is_proof:
        expected['/usr/bin/docker']=('/usr/bin/docker',False)
        expected['/var/run/docker.sock']=('/var/run/docker.sock',True)
    expected[str(runtime)]=(str(runtime),True)
    actual_mounts={item['Destination']:(item['Source'],item['RW']) for item in actual['Mounts']}
    require(len(actual_mounts)==len(actual['Mounts'])==len(expected)
            and actual_mounts==expected and all(item.get('Type')=='bind' and item.get('Propagation')=='rprivate'
                for item in actual['Mounts']), 'actual cold mounts differ; retain handle')
    require(actual['State']['Running'] is True and actual['State']['Pid']>0, 'cold worker not waiting for gate')


def wait_exited(op, handle, deadline):
    while remaining(deadline):
        actual=op.inspect(handle['id'],timeout=min(5,remaining(deadline)))
        validate_service_identity(handle,actual,expected_role=handle['role'])
        if actual['State']['Running'] is False:
            require_stopped(actual)
            return actual
        time.sleep(min(.1,remaining(deadline)))


def one_role(value):
    service_role,settings,options,_old_command,mounts,is_proof=value
    nonce=secrets.token_hex(16)
    role='cold-'+service_role+'-'+nonce[:8]
    op=Operator(SimpleNamespace(root=str(ROOT),role=role))
    runtime=op.events/'gate-runtime';runtime.mkdir(mode=0o700)
    settings_path=Path(settings['case_path']).parent/('supervisor-settings.json' if is_proof else 'control-settings.json')
    module='quality_platform.d4_recovery_proof' if is_proof else 'quality_platform.d4_recovery_control'
    command=['-B','-c',WORKER,str(runtime),module,str(settings_path),nonce]
    options=[*options,'--mount','type=bind,src='+str(runtime)+',dst='+str(runtime)]
    require(not op.handle_path(role).exists() and not op.retirement_path(role).exists(), 'unique cold role already exists')
    save(op.events/'cold-plan.json',{'schema':'d4-stopped-cold-plan/v1','role':role,'service_role':service_role,
        'worker_sha256':hashlib.sha256(WORKER.encode()).hexdigest(),'settings_sha256':hashlib.sha256(settings_path.read_bytes()).hexdigest(),
        'is_proof':is_proof,'source_options':value[2],'argv':command,'business_actions':0,'routes_called':0})
    deadline=time.monotonic()+180
    handle=original=construction=worker_exit_code=None
    cleanup={'attempts':[],'confirmed':False};error=None
    try:
        handle,actual=op.create_service(role,IMAGE,options,command)
        save(op.events/'cold-inspect-running.json',actual)
        validate_actual(handle,actual,options,command,mounts,is_proof,runtime)
        original=capture_original(actual['State']['Pid'],handle['id'])
        save(op.events/'cold-original-process.json',original)
        ready=wait_fact(runtime/'ready.json',deadline)
        require(ready=={'schema':'d4-stopped-cold-ready/v1','pid':original['original_process']['pid'] if is_proof else 1,
            'module':module,'nonce_sha256':hashlib.sha256(nonce.encode()).hexdigest(),
            'settings_sha256':hashlib.sha256(settings_path.read_bytes()).hexdigest()},'cold ready binding differs')
        write_gate(runtime/'construct-gate.json',nonce)
        construction=wait_fact(runtime/'construction-result.json',deadline)
        require(construction.get('module')==module and construction.get('nonce_sha256')==ready['nonce_sha256']
            and construction.get('settings_sha256')==ready['settings_sha256'] and construction.get('server_started') is False
            and construction.get('routes_called')==0 and type(construction.get('constructed')) is bool,
            'cold result binding differs')
    except Exception as exc:
        error=type(exc).__name__
    finally:
        if handle is not None and original is not None:
            try:
                # A failure result must also release only this worker's natural
                # exit gate. This is never a stop or signal to the application.
                if not (runtime/'exit-gate.json').exists():write_gate(runtime/'exit-gate.json',nonce)
                exited=wait_exited(op,handle,deadline)
                worker_exit_code=exited['State']['ExitCode']
                save(op.events/'cold-inspect-exited.json',exited)
                remaining(deadline)
                proof=confirm_ended(original)
                save(op.events/'cold-ended-proof.json',proof)
                op.docker(['logs',handle['id']],allowed_failure=True)
                remaining(deadline)
                op.retire()  # Native same-mount no-force original helper.
                cleanup={'attempts':[{'at':now(),'action':'natural exit then exact owned native retirement',
                    'confirmed':True,'exit_code':exited['State']['ExitCode'],'proof':proof}], 'confirmed':True}
            except Exception as exc:
                cleanup['attempts'].append({'at':now(),'confirmed':False,'error_type':type(exc).__name__,
                    'signal_sent':False,'force_fallback':False})
    successful=error is None and construction is not None and construction['constructed'] is True and worker_exit_code==0 and cleanup['confirmed']
    result={'schema':'d4-stopped-cold-preflight-role/v1','role':role,'service_role':service_role,'events':str(op.events),
        'successful':successful,'construction':construction,'error_type':error,'worker_exit_code':worker_exit_code,'cleanup':cleanup,
        'business_actions':0,'routes_called':0,'signal_sent':False,'platform_constructor_only':True}
    save(op.events/'cold-preflight-result.json',result)
    return result


def preflight(final_baseline):
    require(type(final_baseline) is str and re.fullmatch('[0-9a-f]{64}',final_baseline) is not None,
            'explicit final frozen RC5 baseline SHA required')
    require(final_baseline==FINAL_BASELINE, 'this fixed cold preflight requires the final RC5 baseline')
    require(sys.platform=='linux' and not Path('/.dockerenv').exists(), 'native designated Linux host required')
    values,manifest=plans(final_baseline)
    results=[]
    for value in values:
        result=one_role(value);results.append(result)
        if not result['successful']:break
    result={'schema':'d4-stopped-cold-preflight/v1','baseline_sha256':final_baseline,
        'case_sha256':manifest['case_sha256'],'roles':results,
        'successful':len(results)==2 and all(row['successful'] for row in results),
        'business_actions':0,'routes_called':0,'signal_sent':False,
        'limitation':'Cold construction only; no real DB connection, TLS listener or management resolution is exercised.'}
    if results:save(Path(results[0]['events'])/'cold-preflight-summary.json',result)
    return result


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline-sha256');parser.add_argument('--execute',action='store_true')
    args=parser.parse_args(argv)
    if not args.execute:
        print(json.dumps({'prepared_only':True,'task_io':0}));return 0
    result=preflight(args.baseline_sha256)
    print(json.dumps(result,ensure_ascii=False));return 0 if result['successful'] else 1


if __name__=='__main__':raise SystemExit(main())
