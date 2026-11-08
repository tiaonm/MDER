"""Finish only the fixed first-Supervisor metadata archive; inert by default.

The original shutdown/physical retirement succeeded; its final DB gate failed.
This continuation cannot stop, remove, signal, start, or execute a container.
The original cgroup path was not persisted. Its historical final observation
is retained, with a separately labelled current sibling-path observation.
"""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import time
from uuid import uuid4

ROOT = Path('/srv/quality-platform-d4-6a76cca0b89a')
EVENTS = ROOT/'operator-events/20261024T115951Z-adfdddaa'
ORIGINAL = ROOT/'operator/gpg-operations-v1/retire_first_v2.py'
ORIGINAL_SHA = '8ae51809a07b890127ea920a00226e0c220fe35c198ba88a4ced4869b25c3c6e'
AUDIT_SHA = '3ef55ceb8fa65cf7e2fef26ed7b8b9f28a5a3369aae1154b8bbcef0c328f6a04'
GLOBAL = ROOT/'service-handles/ready-rc7-gpg-v1-first-supervisor-mtls-shutdown.pending.json'
MARKER_SHA = '36b17f74a56eadf5a06b726c93c6878894a2a01a26f43d6bbc475f5dd530132d'
ARCHIVE = EVENTS/'completed-shutdown-intent.json'
RESULT = EVENTS/'finalized-first-retirement.json'
INPUTS = {
    'unconfirmed.json':'62099b8e0746295b72fd7c5c34a1d949effe1e6bab9cc71d307e89b7af542939',
    'quiescence-preflight.json':'4f3089da46e79afed3f2fe750dac70345e71c14f2f82e7f209870857c5ed86df',
    'quiescence-supervisor-inventree-retired.json':'4f3089da46e79afed3f2fe750dac70345e71c14f2f82e7f209870857c5ed86df',
    'supervisor-inventree-physical-stop.json':'4c09a153deea968b38300ac94232427a0047178f3980d14558329e79ed33e4f4',
    'supervisor-inventree-shutdown-dispatch.json':'7d72ca51fc5666c0641681f055aa35d755f07bf95627cd623c88cd083e28bc22',
    'supervisor-inventree-shutdown-ack.json':'7be6825142a4f5760ce5e8f15ac98caf90d2e3a0b04c5edb02d8d29c4186f1b1',
    'current-resource-observation.json':'fff31e76c56e73d1d90faf9dce98c56d6a27f0d39dca2bff4ccf15254c5c3474',
}

def require(value, message):
    if not value: raise ValueError(message)

def sha(raw): return hashlib.sha256(raw).hexdigest()

def ordinary(path, *, directory=False):
    path=Path(path)
    require(path.is_absolute() and '..' not in path.parts,'absolute ordinary path required')
    for part in (*reversed(path.parents),path):
        info=part.lstat()
        require(not stat.S_ISLNK(info.st_mode) and not getattr(info,'st_file_attributes',0)&0x400,'link/reparse path denied')
    info=path.stat()
    require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink==1,'ordinary single-link path required')
    return path

def raw(path, expected=None):
    path=ordinary(path);require(path.stat().st_size<=4*1024*1024,'bounded public original required')
    value=path.read_bytes()
    require(expected is None or sha(value)==expected,'fixed original bytes changed: '+path.name)
    return value

def reference(path): return {'path':str(path),'sha256':sha(raw(path))}

def load_dependencies():
    raw(ORIGINAL,ORIGINAL_SHA)
    spec=importlib.util.spec_from_file_location('d4_first_retirement_original',ORIGINAL)
    original=importlib.util.module_from_spec(spec);spec.loader.exec_module(original)
    original.select_phase('first-supervisor')
    require(original.GLOBAL==GLOBAL and original.AUDIT_SHA==AUDIT_SHA,'original fixed phase differs')
    for path,digest in original.PINS.items():raw(path,digest)
    sys.path[:0]=[str(path) for path in original.HELPER_DIRECTORIES]
    import d4_management_quiescence as q
    import followup_d4_temporary_sigint as previous
    import setup_d4_linux as lifecycle
    for path in original.PINS:
        if path.stem in sys.modules:require(Path(sys.modules[path.stem].__file__)==path,'authenticated helper import escaped original directory')
    return original,q,previous,lifecycle

def validate_history(original,q):
    records={name:q.strict_json(raw(EVENTS/name,digest)) for name,digest in INPUTS.items()}
    failure=records['unconfirmed.json']
    require(failure['cleanup_confirmed'] is False and failure['shutdown_dispatch_intents']==failure['completed_roles']==['supervisor-inventree']
        and failure['pending_marker_retains_responsibility'] is True and failure['no_repeat_or_signal_fallback'] is True,'original remaining-metadata phase differs')
    require(not (EVENTS/'result.json').exists() and not (EVENTS/'result.json').is_symlink(),'original failed helper must not gain a success result')
    before,after=(records[name] for name in ('quiescence-preflight.json','quiescence-supervisor-inventree-retired.json'))
    require(before['schema']==after['schema']=='d4-normal-rc7-quiescence/v1' and before['passed'] is after['passed'] is True
        and before['facts']==after['facts'],'original successful boundary snapshots differ')
    physical=records['supervisor-inventree-physical-stop.json']
    require(physical['confirmed'] is True and physical['signals_sent']==0 and bool(physical['attempts'])
        and physical['attempts'][-1]['confirmed'] is True and physical['attempts'][-1]['cgroup']=={'exists':False},'original captured physical-stop/cgroup fact incomplete')
    observation=records['current-resource-observation.json']
    require(observation['schema']=='d4-first-retirement-current-resource-observation/v1'
        and observation['original_operator_sha256']==ORIGINAL_SHA and observation['original_stop_confirmed'] is True
        and observation['original_last_cgroup_fact']==physical['attempts'][-1]['cgroup']
        and all(observation[key] is True for key in ('current_container_id_name_absent','current_original_pid_inactive','current_registered_listener_absent','current_control_original_live'))
        and observation['cgroup']['original_path_persisted'] is False
        and observation['cgroup']['independent_reobservation_of_original_cgroup_path'] is False
        and observation['cgroup']['current_auxiliary_path_absent'] is True,'current supplement must not invent original cgroup path')
    require(all(observation[key]==0 for key in ('additional_shutdown_requests','additional_remove_requests','signals_sent','business_actions','database_connections')),'observation unexpectedly performed actions')
    for name,digest in INPUTS.items():
        if name=='current-resource-observation.json':continue
        require(observation['original_inputs'][name]=={'path':str(EVENTS/name),'sha256':digest},'supplement original references differ')
    require(observation['original_inputs']['global_marker']=={'path':str(GLOBAL),'sha256':MARKER_SHA},'original marker reference differs')
    raw(original.AUDITOR,original.AUDITOR_SHA)
    audit=original.validate_audit(q.strict_json(raw(original.AUDIT,AUDIT_SHA)))
    release=ROOT/'releases/platform-0.4.0rc7';baseline=ROOT/'baselines/platform-0.4.0rc7.json'
    expected=q.strict_json(raw(baseline,original.SOURCE))['files']
    actual={p.relative_to(release).as_posix():sha(raw(p)) for p in ordinary(release,directory=True).rglob('*') if p.is_file()}
    require(len(expected)==46 and actual==expected,'full frozen RC7 release differs')
    sys.path.insert(0,str(release/'src'))
    environment=q.strict_json(raw(original.ENVIRONMENT,original.ENVIRONMENT_SHA))
    require(environment['platform_binding']=={'execution_platform_version':'0.4.0rc7','execution_baseline_sha256':original.SOURCE},'original environment differs')
    for row in (original.CONTROL,original.FIRST_SUPERVISOR):
        raw(row['settings'],row['settings_sha256'])
        started=q.strict_json(raw(row['events']/(row['role']+'-started.json'),row['started_sha256']))
        require(started['handle']==row['handle'] and all(started['initial_process'][k]==v for k,v in row['process'].items()),'original startup identity changed')
    return records,audit,before['facts']

def inspect_argv(ref, original):
    allowed={row['handle'][key] for row in (original.CONTROL,original.FIRST_SUPERVISOR) for key in ('id','name')}
    require(ref in allowed,'only four fixed resource inspect references allowed')
    return ['/usr/bin/docker','--host','unix:///var/run/docker.sock','inspect',ref]

def inspect_resources(original,q,previous,lifecycle,events):
    config=ordinary(ROOT/'docker-config/operator',directory=True)
    env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','HOME':str(config),'LANG':'C.UTF-8','DOCKER_HOST':'unix:///var/run/docker.sock','DOCKER_CONFIG':str(config)}
    inspected={}
    for number,row in enumerate((original.FIRST_SUPERVISOR,original.CONTROL)):
        for key in ('id','name'):
            ref=row['handle'][key];argv=inspect_argv(ref,original)
            result=subprocess.run(argv,capture_output=True,timeout=4,env=env)
            require(len(result.stdout)<=2*1024*1024 and len(result.stderr)<=64*1024,'bounded fixed inspect required')
            q.save(events/(str(number)+'-'+key+'-inspect.json'),{'argv':argv,'exit_code':result.returncode,'stdout_hex':result.stdout.hex(),'stderr_hex':result.stderr.hex()})
            if row['role']=='supervisor-inventree':lifecycle.absent_owned_inspect(result,ref)
            else:
                require(result.returncode==0,'original Control inspect failed')
                values=q.strict_json(result.stdout);require(type(values) is list and len(values)==1,'single actual Control required')
                original_inspect,_=previous.recorded_inspect(row['events'],row)
                inspected[key]=previous.previous.validate_manager(row,original_inspect,values[0],live=True)
    require(previous.previous.static_spec(inspected['id'])==previous.previous.static_spec(inspected['name'])
        and inspected['id']['State']==inspected['name']['State'],'Control ID/name full specs differ')
    control=original.CONTROL;supervisor=original.FIRST_SUPERVISOR
    current=lifecycle.process_identity(control['process']['pid'])
    require(current and current['starttime']==control['process']['starttime'] and current['state'] not in {'Z','X'},'original live Control PID changed')
    old=lifecycle.process_identity(supervisor['process']['pid'])
    require(old is None or old['starttime']!=supervisor['process']['starttime'] or old['state'] in {'Z','X'},'original Supervisor PID is still active')
    require(q.strict_json(raw(ROOT/'service-handles/control.json'))==control['handle'],'live original Control handle differs')
    for suffix in ('.json','.retiring.json'):
        p=ROOT/'service-handles'/('supervisor-inventree'+suffix)
        require(not p.exists() and not p.is_symlink(),'original Supervisor role handle remains')
    retired=EVENTS/'supervisor-inventree/supervisor-inventree-retired-handle.json'
    require(q.strict_json(raw(retired))==supervisor['handle'],'original retired handle differs')
    listeners={}
    for port in (18553,18554):
        rows=[]
        for table in ('tcp','tcp6'):
            with Path('/proc/1/net',table).open(encoding='ascii') as stream:text=stream.read(2*1024*1024+1)
            require(len(text)<=2*1024*1024,'bounded host listener table required');rows.extend(previous.listener_rows(text,port))
        listeners[str(port)]=rows
    require(listeners['18553'] and not listeners['18554'],'original Control listener or retired Supervisor absence differs')
    # This fresh auxiliary path is derived from the still-live sibling. It is
    # explicitly not the unrecorded original stopped-service cgroup path.
    old_control,_=previous.recorded_inspect(control['events'],control)
    old_supervisor,_=previous.recorded_inspect(supervisor['events'],supervisor)
    cgroup_raw=Path('/proc',str(control['process']['pid']),'cgroup').read_text();lines=cgroup_raw.splitlines()
    require(len(lines)==1 and lines[0].startswith('0::/'),'current host unified Control cgroup required')
    relative=PurePosixPath(lines[0][3:])
    require(relative.name=='docker-'+control['handle']['id']+'.scope' and '..' not in relative.parts,'current Control cgroup identity differs')
    require(old_control['HostConfig']['CgroupParent']==old_supervisor['HostConfig']['CgroupParent']==inspected['id']['HostConfig']['CgroupParent'],'recorded CgroupParent differs')
    auxiliary=Path('/sys/fs/cgroup').joinpath(*relative.parent.parts[1:])/('docker-'+supervisor['handle']['id']+'.scope')
    require(not auxiliary.exists() and not auxiliary.is_symlink(),'current auxiliary sibling cgroup is present')
    value={'current_container_id_name_absent':True,'current_original_pid_inactive':True,'current_registered_listener_absent':True,'current_control_original_live':True,
        'control_process':current,'supervisor_process_now':old,'listeners':listeners,
        'cgroup':{'original_path_persisted':False,'independent_reobservation_of_original_cgroup_path':False,
            'auxiliary_not_original_path':str(auxiliary),'current_auxiliary_path_absent':True,'current_control_cgroup_raw':cgroup_raw}}
    q.save(events/'current-resources.json',value);return value

def marker_state(source=GLOBAL, destination=ARCHIVE, expected=MARKER_SHA):
    source,destination=Path(source),Path(destination)
    ordinary(source.parent,directory=True);ordinary(destination.parent,directory=True)
    require(not source.is_symlink() and not destination.is_symlink(),'archive link denied')
    present=[p for p in (source,destination) if p.exists()]
    require(len(present)==1,'exactly one original marker or completed archive required')
    raw(present[0],expected)
    return 'pending' if present[0]==source else 'archived'

def archive_marker(original,lifecycle,source=GLOBAL,destination=ARCHIVE,expected=MARKER_SHA):
    state=marker_state(source,destination,expected)
    if state=='pending':
        original.native_mount(Path(source).parent,Path(destination).parent)
        lifecycle.atomic_archive_noreplace(Path(source),Path(destination))
    require(marker_state(source,destination,expected)=='archived','fixed marker archive remains pending')

def validate_result(record, finalizer_sha):
    require(record['schema']=='d4-first-supervisor-metadata-finalization/v1' and record['phase']=='first-supervisor'
        and record['cleanup_confirmed'] is True and record['original_operator_successful'] is False
        and record['original_failure_retained'] is True and record['original_operator_sha256']==ORIGINAL_SHA
        and record['finalizer_source_sha256']==finalizer_sha and record['audit_sha256']==AUDIT_SHA
        and record['original_inputs']=={name:{'path':str(EVENTS/name),'sha256':digest} for name,digest in INPUTS.items()}
        and record['completed_marker']=={'path':str(ARCHIVE),'sha256':MARKER_SHA}
        and all(type(record[key]) is int and record[key]==0 for key in ('additional_shutdown_requests','additional_remove_requests','signals_sent','business_actions')),
        'metadata continuation result/source/phase differs')
    require(record['original_cgroup_path_persisted'] is False and record['fresh_original_cgroup_path_reobserved'] is False,'unrecorded historical cgroup path must remain absent')
    require(record['original_physical_stop_record_retained'] is True and record['current_auxiliary_cgroup_is_not_original_path'] is True,'historical/current cgroup provenance differs')
    files=record['followup_originals']
    names={'0-id-inspect.json','0-name-inspect.json','1-id-inspect.json','1-name-inspect.json',
        'current-resources.json','quiescence-final-followup.json','archive-ready.json'}
    require(type(files) is list and len(files)==len(names) and {Path(r['path']).name for r in files}==names,'exact continuation original set required')
    parents={str(Path(item['path']).parent) for item in files}
    require(len(parents)==1 and Path(next(iter(parents))).parent==EVENTS
        and re.fullmatch('metadata-followup-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}',Path(next(iter(parents))).name)
        and all(set(r)=={'path','sha256'} and re.fullmatch('[0-9a-f]{64}',r['sha256']) for r in files),'continuation paths/digests differ')
    return record

def execute():
    require(sys.platform=='linux' and sys.dont_write_bytecode,'native Linux -B required')
    import fcntl
    ordinary(EVENTS,directory=True)
    lock=EVENTS/'first-metadata-finalization.lock'
    descriptor=os.open(lock,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        require(os.fstat(descriptor).st_nlink==1,'single ordinary continuation lock required')
        fcntl.flock(descriptor,fcntl.LOCK_EX|fcntl.LOCK_NB)
        original,q,previous,lifecycle=load_dependencies();records,audit,baseline=validate_history(original,q)
        own_sha=sha(raw(Path(__file__)))
        state=marker_state()
        if RESULT.exists():
            require(state=='archived','final result cannot precede original marker archive')
            record=validate_result(q.strict_json(raw(RESULT)),own_sha)
            for item in record['followup_originals']:raw(Path(item['path']),item['sha256'])
            print(json.dumps({'replayed':True,'result':reference(RESULT),'resource_mutations':0}));return 0
        followup=EVENTS/('metadata-followup-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-')+uuid4().hex[:8])
        followup.mkdir(mode=0o700)
        resources=inspect_resources(original,q,previous,lifecycle,followup)
        gate=original.NormalGate(followup,q);gate.audit=audit;gate.control=q.strict_json(raw(original.CONTROL['settings'],original.CONTROL['settings_sha256']))
        require(gate.observe('final-followup',baseline)==baseline,'unchanged final DBFS facts required')
        # Revalidate public originals after observing the fresh boundary, before
        # the only mutation: moving the exact outstanding metadata marker.
        validate_history(original,q)
        marker_state()
        q.save(followup/'archive-ready.json',{'original_operator_sha256':ORIGINAL_SHA,'finalizer_source_sha256':own_sha,
            'audit_sha256':AUDIT_SHA,'original_marker_sha256':MARKER_SHA,'resources':resources,'additional_resource_mutations':0})
        archive_marker(original,lifecycle)
        q.save(RESULT,{'schema':'d4-first-supervisor-metadata-finalization/v1','phase':'first-supervisor','cleanup_confirmed':True,
            'original_operator_successful':False,'original_failure_retained':True,'original_operator_sha256':ORIGINAL_SHA,
            'finalizer_source_sha256':own_sha,'audit_sha256':AUDIT_SHA,
            'original_inputs':{name:{'path':str(EVENTS/name),'sha256':digest} for name,digest in INPUTS.items()},
            'completed_marker':{'path':str(ARCHIVE),'sha256':MARKER_SHA},
            'followup_originals':[reference(p) for p in sorted(followup.iterdir())],
            'original_cgroup_path_persisted':False,'fresh_original_cgroup_path_reobserved':False,
            'original_physical_stop_record_retained':True,'current_auxiliary_cgroup_is_not_original_path':True,
            'control_handle':original.CONTROL['handle'],'retired_supervisor_handle':original.FIRST_SUPERVISOR['handle'],
            'additional_shutdown_requests':0,'additional_remove_requests':0,'signals_sent':0,'business_actions':0})
        print(json.dumps({'result':reference(RESULT),'cleanup_confirmed':True,'resource_mutations':0,'original_failure_retained':True}));return 0
    finally:os.close(descriptor)

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--execute',action='store_true');args=parser.parse_args(argv)
    if not args.execute:
        print(json.dumps({'prepared_only':True,'task_reads':0,'task_writes':0,'shutdown_requests':0,'remove_requests':0,'signals_sent':0,'business_actions':0}));return 0
    return execute()

if __name__=='__main__':raise SystemExit(main())
