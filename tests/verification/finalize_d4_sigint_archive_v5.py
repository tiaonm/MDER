"""Host-native, fixed-case metadata archive only. Default is zero task I/O.

No signal, remove, database connection, arbitrary source/destination selection,
copy/unlink fallback or project execution exists. A stopped producer's immutable
job provenance and physical/quiescence proofs are required before renameat2.
"""
from __future__ import annotations

import argparse
import ctypes
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys

ROOT = Path('/srv/quality-platform-d4-6a76cca0b89a')
APPROVAL = '6dc22db81651f6843073eba35b1ce03c3ae7cba200d2f75278113f05e1961386'
RUN = '031c6914-9cf8-48ed-8b1b-de1d427d4156'
OPERATION = '0108da8f-7908-45fb-b21a-4b1845ab1124'
OLD = {
    'recovery-control': ('4c489d66fe876f562e1c378f702f6efc5bef964759d9a14a285575c1a9125e07',183997,1383010,18555),
    'recovery-supervisor': ('c8cc75c664217bce44994f56daec0d577c3eb2888d2e357f356b2f1da4957747',183907,1382974,18556),
}
IMAGE = 'sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea'
UNISSUED_MANIFEST_SHA = 'a2c549a3c05d62b9d5875bce34981ac088b8e08eb3afa44278f8e29cba4b44a8'
UNISSUED_MANIFEST = ROOT / 'operator/sigint-archive-v5/unissued-v4-inputs.json'
UNISSUED_MARKER_SHA = '3efede30cc1d823a6b1d97e2bfcea9559fc9decd67d42ab11aabed502d4f439f'
FIXED_RC4 = ('c9cbda39834935aada314ba44da695ab15a13eadde1c2229579001f903620fe3', 283606, 2021104)
TOOLS = [ROOT / 'operator/sigint-followup-v3' / name for name in ('followup_d4_temporary_sigint.py','d4_management_quiescence.py')]
TOOLS += [ROOT / 'operator/sigint-archive-v5' / name for name in ('continue_d4_sigint_archive_v5.py','finalize_d4_sigint_archive_v5.py')]
HEX = re.compile(r'[0-9a-f]{64}\Z')


def require(value, code):
    if not value: raise ValueError(code)


def digest(value): return hashlib.sha256(value).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode()


def decode(value):
    def pairs(items):
        result = {}
        for key,val in items:
            require(key not in result, 'DUPLICATE_JSON_KEY'); result[key] = val
        return result
    return json.loads(value, object_pairs_hook=pairs,
        parse_constant=lambda x: (_ for _ in ()).throw(ValueError('NONFINITE_JSON')))


def child(path, *, directory=False):
    path = Path(path)
    require(path.is_absolute() and path.is_relative_to(ROOT) and '..' not in path.parts and str(path) == str(PurePosixPath(path)), 'FIXED_OWN_PATH_REQUIRED')
    for part in (*reversed(path.parents),path): require(not part.is_symlink(), 'SYMLINK_FORBIDDEN')
    info = path.stat()
    require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= 2*1024*1024, 'BOUNDED_ORDINARY_PATH_REQUIRED')
    return path


def raw(path, expected=None):
    value = child(path).read_bytes()
    require(expected is None or digest(value) == expected, 'ORIGINAL_BYTES_CHANGED')
    return value


def write_once(path, value):
    child(path.parent, directory=True)
    payload = json.dumps(value,ensure_ascii=False,allow_nan=False,sort_keys=True,indent=2).encode()+b'\n'
    with path.open('xb') as stream:
        os.chmod(path,0o600);stream.write(payload);stream.flush();os.fsync(stream.fileno())
    fsync_dir(path.parent)


def fsync_dir(path):
    descriptor=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(descriptor)
    finally:os.close(descriptor)


def archive_once(source,destination,expected,*,rename=None):
    """Resume is metadata-only: exact existing destination is accepted once."""
    source,destination=Path(source),Path(destination)
    require(not source.is_symlink() and not destination.is_symlink(),'SYMLINK_ARCHIVE_FORBIDDEN')
    exists_source,exists_destination=source.exists(),destination.exists()
    require(exists_source != exists_destination,'ARCHIVE_REQUIRES_EXACTLY_ONE_COPY')
    if exists_destination:
        raw(destination,expected);return 'already-archived'
    raw(source,expected);child(destination.parent,directory=True)
    if rename is None:
        library=ctypes.CDLL(None,use_errno=True)
        call=library.renameat2
        call.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
        call.restype=ctypes.c_int
        result=call(-100,os.fsencode(source),-100,os.fsencode(destination),1)
        if result != 0:raise OSError(ctypes.get_errno(),'host-native renameat2 failed')
    else:rename(source,destination)
    raw(destination,expected);require(not source.exists(),'SOURCE_REMAINS_AFTER_ARCHIVE')
    fsync_dir(source.parent);fsync_dir(destination.parent)
    return 'archived'


def expected_moves(phase,events):
    roles=list(OLD) if phase=='old-managers' else ['recovery-rc4-supervisor']
    values=[]
    for role in roles:
        values += [('handle',role,ROOT/'service-handles'/(role+'.json'),events/(role+'-retired-handle.json')),
                   ('int-marker',role,ROOT/'service-handles'/(role+'.sigint-followup.retiring.json'),events/(role+'-sigint-marker.json'))]
    if phase=='old-managers':
        for name in ('recovery-control.retiring.json','rc3-temporary-managers.retiring.json'):
            values.append(('deferred',None,ROOT/'service-handles'/name,events/('original-sigterm-'+name)))
        values.append(('deferred',None,ROOT/'service-handles/sigint-old-managers.retiring.json',events/'original-sigint-followup-marker.json'))
    values.append(('deferred',None,ROOT/'service-handles/sigint-archive-rc4-supervisor.retiring.json',events/'original-unissued-v4-marker.json'))
    values.append(('deferred',None,ROOT/'service-handles'/('sigint-archive-v5-'+phase+'.retiring.json'),events/'completed-continuation-marker.json'))
    return values


def validate_plan(plan,path,job,nonce):
    keys={'schema','phase','root','operator_job','operator_nonce','approval_sha256','run_id','operation_id','created_at',
          'subjects','moves','references','quiescence','tool_sha256'}
    require(type(plan) is dict and set(plan)==keys and plan['schema']=='d4-sigint-fixed-archive-plan/v1','EXACT_ARCHIVE_PLAN_REQUIRED')
    require(plan['root']==str(ROOT) and plan['operator_job']==str(job) and plan['operator_nonce']==nonce
            and plan['approval_sha256']==APPROVAL and plan['run_id']==RUN and plan['operation_id']==OPERATION,'PLAN_BINDING_CHANGED')
    require(plan['phase'] == 'rc4-supervisor','ONLY_THIS_UNISSUED_RC4_PHASE_ALLOWED')
    require(path.name=='archive-plan.json' and path.parent.parent==ROOT/'operator-events'
            and re.fullmatch(r'[0-9]{8}T[0-9]{6}Z-sigint-archive-[0-9a-f]{8}',path.parent.name),'FIXED_PLAN_LOCATION_REQUIRED')
    expected=expected_moves(plan['phase'],path.parent)
    require(type(plan['moves']) is list and len(plan['moves'])==len(expected),'EXACT_MOVE_SET_REQUIRED')
    for move,(kind,role,source,destination) in zip(plan['moves'],expected):
        require(type(move) is dict and set(move)=={'kind','role','source','destination','sha256'}
            and (move['kind'],move['role'],move['source'],move['destination'])==(kind,role,str(source),str(destination))
            and type(move['sha256']) is str and HEX.fullmatch(move['sha256']),'FREE_ARCHIVE_PATH_OR_REORDER_FORBIDDEN')
        if source == ROOT/'service-handles/sigint-archive-rc4-supervisor.retiring.json':
            require(move['sha256'] == UNISSUED_MARKER_SHA, 'ORIGINAL_UNISSUED_MARKER_CHANGED')
    require(type(plan['tool_sha256']) is dict and set(plan['tool_sha256'])=={str(p) for p in TOOLS}
            and all(type(x) is str and HEX.fullmatch(x) for x in plan['tool_sha256'].values()),'EXACT_TOOL_MAP_REQUIRED')
    return expected


def proc(pid):
    require(type(pid) is int and pid>1,'EXACT_REGISTERED_PID_REQUIRED')
    try:value=Path('/proc',str(pid),'stat').read_text(encoding='ascii')
    except FileNotFoundError:return None
    require(len(value)<=32768 and ')' in value,'BOUNDED_PROC_STAT_REQUIRED')
    tail=value[value.rfind(')')+2:].split()
    require(len(tail)>=20,'COMPLETE_PROC_STAT_REQUIRED')
    return {'pid':pid,'state':tail[0],'starttime':int(tail[19])}


def inactive(now,original):return now is None or now['starttime']!=original['starttime'] or now['state'] in {'Z','X'}


def readonly_absent(identifier):
    require(type(identifier) is str and (HEX.fullmatch(identifier) or re.fullmatch(r'quality-d4-6a76cca0b89a-recovery(?:-rc4)?-(?:control|supervisor)',identifier)), 'FIXED_DAEMON_IDENTIFIER_REQUIRED')
    result=subprocess.run(['/usr/bin/docker','--host','unix:///var/run/docker.sock','inspect',identifier],
        shell=False,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10,
        env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C.UTF-8','HOME':'/nonexistent','DOCKER_HOST':'unix:///var/run/docker.sock','DOCKER_CONFIG':'/nonexistent'})
    require(len(result.stdout)<=2*1024*1024 and len(result.stderr)<=2*1024*1024,'DAEMON_OUTPUT_LIMIT')
    known={'Error response from daemon: No such container: '+identifier,'Error: No such object: '+identifier}
    require(result.returncode==1 and result.stdout.strip()==b'[]' and result.stderr.decode('utf-8').strip() in known,'ACTUAL_ID_NAME_ABSENCE_REQUIRED')
    return {'identifier':identifier,'absent':True,'stdout_sha256':digest(result.stdout),'stderr_sha256':digest(result.stderr)}


def listener_absent(port):
    require(port in {18555,18556},'FIXED_MANAGEMENT_PORT_REQUIRED')
    for name in ('tcp','tcp6'):
        with Path('/proc/1/net',name).open('r',encoding='ascii') as stream:text=stream.read(2*1024*1024+1)
        require(len(text)<=2*1024*1024 and 'local_address' in text.splitlines()[0],'HOST_LISTENER_READ_REQUIRED')
        for row in text.splitlines()[1:]:
            parts=row.split();require(len(parts)>=4 and ':' in parts[1],'MALFORMED_HOST_TCP_ROW')
            require(not (int(parts[1].split(':')[1],16)==port and parts[3]=='0A'),'PROTECTED_LISTENER_REBOUND')
    return True


def cgroup_ended(path,cid):
    require(path==Path('/sys/fs/cgroup/system.slice')/('docker-'+cid+'.scope'),'EXACT_ORIGINAL_CGROUP_REQUIRED')
    if not path.exists():return {'exists':False}
    require(not path.is_symlink(),'CGROUP_LINK_FORBIDDEN')
    pairs=dict(line.split() for line in (path/'cgroup.events').read_text().splitlines())
    pids=(path/'cgroup.procs').read_text().split()
    require(pairs.get('populated')=='0' and all(item.isdecimal() and (proc(int(item)) is None or proc(int(item))['state'] in {'Z','X'}) for item in pids),'ORIGINAL_CGROUP_STILL_ACTIVE')
    return {'exists':True,'populated':0,'procs':pids}


def physical(subject):
    require(set(subject)=={'role','handle','original_process','cgroup','port','physical_proof'},'EXACT_SUBJECT_REQUIRED')
    role=subject['role'];handle=subject['handle'];original=subject['original_process']
    require(set(handle)=={'id','name','created','image','role'} and handle['role']==role and handle['image']==IMAGE,'EXACT_MANAGEMENT_HANDLE_REQUIRED')
    require(handle['name']=='quality-d4-6a76cca0b89a-'+role and HEX.fullmatch(handle['id']),'MANAGEMENT_IDENTITY_CHANGED')
    if role in OLD:
        cid,pid,start,port=OLD[role]
        require(handle['id']==cid and original['pid']==pid and original['starttime']==start and subject['port']==port,'REGISTERED_ORIGINAL_SUBJECT_CHANGED')
    else:
        cid,pid,start=FIXED_RC4
        require(role=='recovery-rc4-supervisor' and subject['port']==18556 and handle['id']==cid
                and original['pid']==pid and original['starttime']==start,'ONLY_REGISTERED_RC4_SUPERVISOR_ALLOWED')
    inspections=[readonly_absent(handle['id']),readonly_absent(handle['name'])]
    current=proc(original['pid']);require(inactive(current,original),'ORIGINAL_MANAGER_PID_ACTIVE')
    group=cgroup_ended(Path(subject['cgroup']),handle['id']);listener_absent(subject['port'])
    return {'role':role,'inspect':inspections,'original_process_now':current,'cgroup':group,'listener_absent':True}


def filesystem(facts):
    expected=facts['files'];require(type(expected) is dict and len(expected)<=512,'BOUNDED_PROTECTED_FILES_REQUIRED')
    prefixes=['management-recovery/rc3-v1','supervisor/rc2/inventree/'+OPERATION,
        'intake/rc2/43d313cd-19e3-4e62-92c2-2bba88bb284a/'+RUN+'/'+OPERATION,'store/rc2/staging','store/rc2/evidence']
    if any(name.startswith('management-recovery/rc4-v1/') for name in expected):prefixes.append('management-recovery/rc4-v1')
    found={};total=0
    for prefix in prefixes:
        root=child(ROOT/prefix,directory=True)
        if prefix=='store/rc2/staging':require(not any(root.iterdir()),'PARTIAL_EVIDENCE_STAGING')
        for path in sorted(root.rglob('*')):
            child(path,directory=path.is_dir())
            require(not re.search(r'(^\.|\.)(?:tmp|pending|partial)(?:\.|$)',path.name,re.I),'PARTIAL_FILE_PRESENT')
            if path.is_dir():continue
            value=raw(path);total+=len(value)
            require(len(found)<512 and total<=64*1024*1024,'PROTECTED_FILES_LIMIT')
            if path.suffix.lower()=='.json':decode(value)
            found[path.relative_to(ROOT).as_posix()]={'size_bytes':len(value),'sha256':digest(value)}
    require(found==expected,'FILES_CHANGED_AFTER_PRODUCER_QUIESCENCE')


def quiescence(value):
    require(value.get('schema')=='d4-management-quiescence/v1' and value.get('passed') is True,'ACTUAL_PRODUCER_QUIESCENCE_REQUIRED')
    facts=value['facts'];database=facts['database']
    require(database['business_table_count']==22 and database['actual_catalog_table_count']==23
            and database['checked_database']=='quality_d4_rc2' and set(database['checked_roles'])=={'d2_control','d4_admin'}
            and database['own_backend_excluded'] is True,'EXACT_DATABASE_QUIESCENCE_IDENTITY_REQUIRED')
    for when in ('before','after'):
        require(database[when]=={'active':0,'active_other_roles':0,'idle_in_transaction':0,'open_transactions':0,'prepared':0},'DATABASE_NOT_QUIESCENT')
    require(set(database['business_tables']) and len(database['business_tables'])==22 and type(database['actual_migration_history']) is dict,'ACTUAL_MIGRATION_HISTORY_REQUIRED')
    filesystem(facts)
    return facts


def provenance(plan,path,job,nonce,expected_hash):
    completed=decode(raw(job/'producer-completed.json'))
    required={'schema','operator_job','operator_nonce','producer_exit_code','archive_reference','tool_sha256','operator_handle',
              'operator_original_process','operator_cleanup','producer_stdout_sha256'}
    reference={'archive_plan':str(path),'archive_plan_sha256':expected_hash}
    require(set(completed)==required and completed['schema']=='d4-sigint-producer-completed/v1'
        and completed['operator_job']==str(job) and completed['operator_nonce']==nonce and completed['producer_exit_code']==0
        and completed['archive_reference']==reference and completed['tool_sha256']==plan['tool_sha256'],'HOST_PRODUCER_COMPLETION_BINDING_REQUIRED')
    require(decode(raw(job/'archive-reference.json'))==reference,'ORIGINAL_ARCHIVE_REFERENCE_REQUIRED')
    jobplan=decode(raw(job/'plan.json'));result=decode(raw(job/'producer-result.json'))
    require(jobplan['nonce']==nonce and jobplan['tool_sha256']==plan['tool_sha256']
            and jobplan['phase']==plan['phase'] and result['successful'] is True and result['worker']['exit_code']==0
            and result['cleanup']['confirmed'] is True and completed['operator_cleanup']==result['cleanup'],'ACTUAL_PRODUCER_EXIT_AND_CLEANUP_REQUIRED')
    require(completed['operator_handle']==decode(raw(job/'handle.json'))
            and completed['operator_original_process']==decode(raw(job/'original-process.json')),'ORIGINAL_OPERATOR_IDENTITY_REQUIRED')
    require(inactive(proc(completed['operator_original_process']['pid']),completed['operator_original_process']),'PRODUCER_CONTAINER_PROCESS_STILL_ACTIVE')
    readonly_absent_operator(completed['operator_handle'],job)
    stdout=raw(job/'runtime/stdout',completed['producer_stdout_sha256'])
    require(decode(stdout)==reference,'ACTUAL_PRODUCER_STDOUT_BINDING_REQUIRED')
    command=jobplan['command']
    require(type(command) is list and str(ROOT/'operator/sigint-archive-v5/continue_d4_sigint_archive_v5.py') in command
            and '--operator-job' in command and command[command.index('--operator-job')+1]==str(job)
            and '--operator-nonce' in command and command[command.index('--operator-nonce')+1]==nonce,'FIXED_PRODUCER_COMMAND_REQUIRED')
    for tool,expected in plan['tool_sha256'].items():raw(Path(tool),expected)


def readonly_absent_operator(handle,job):
    require(type(handle) is dict and HEX.fullmatch(handle.get('id',''))
        and handle.get('name')=='d4-'+job.name,'FIXED_OPERATOR_IDENTITY_REQUIRED')
    # Operator names are not accepted by the management-role helper.
    identifier=handle['id'];readonly_absent(identifier)
    result=subprocess.run(['/usr/bin/docker','--host','unix:///var/run/docker.sock','inspect',handle['name']],
        shell=False,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
    require(result.returncode==1 and result.stdout.strip()==b'[]' and result.stderr.decode().strip() in {
        'Error response from daemon: No such container: '+handle['name'],'Error: No such object: '+handle['name']},'OPERATOR_NAME_STILL_PRESENT')


def finalise(args):
    require(sys.platform=='linux','NATIVE_LINUX_HOST_REQUIRED')
    job=Path(args.operator_job);nonce=args.operator_nonce;path=Path(args.plan)
    require(job.parent==ROOT/'operator-jobs' and re.fullmatch(r'sigint-archive-v5-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}',job.name)
        and re.fullmatch(r'[0-9a-f]{32}',nonce) and HEX.fullmatch(args.plan_sha256),'FIXED_JOB_NONCE_HASH_REQUIRED')
    value=decode(raw(path,args.plan_sha256));validate_plan(value,path,job,nonce)
    provenance(value,path,job,nonce,args.plan_sha256)
    move_map={move['source']:move for move in value['moves']}
    def reference(ref):
        require(type(ref) is dict and set(ref)=={'path','sha256'} and HEX.fullmatch(ref['sha256']),'EXACT_PROOF_REFERENCE_REQUIRED')
        source=Path(ref['path'])
        if not source.exists() and ref['path'] in move_map:source=Path(move_map[ref['path']]['destination'])
        return raw(source,ref['sha256'])
    require(type(value['references']) is list and 1<=len(value['references'])<=40,'BOUNDED_FIXED_PROOF_BUNDLE_REQUIRED')
    for ref in value['references']:reference(ref)
    unissued=decode(raw(UNISSUED_MANIFEST,UNISSUED_MANIFEST_SHA))
    require(unissued.get('schema')=='d4-exact-public-original-acquisition/v1' and len(unissued['files'])==26,'EXACT_ORIGINAL_UNISSUED_INVENTORY_REQUIRED')
    for old in unissued['files']:
        reference({'path':str(ROOT/old['path']),'sha256':old['sha256']})
    approval=decode(raw(ROOT/'approvals/temporary-pid1-sigint-v1/confirmation.json',APPROVAL))
    require(approval['run_id']==RUN and approval['operation_id']==OPERATION,'APPROVAL_CASE_CHANGED')
    roles=list(OLD) if value['phase']=='old-managers' else ['recovery-rc4-supervisor']
    require(type(value['subjects']) is list and [item['role'] for item in value['subjects']]==roles,'EXACT_APPROVED_SUBJECT_ORDER_REQUIRED')
    physical_facts=[]
    for subject in value['subjects']:
        proof=decode(reference(subject['physical_proof']))
        require(proof['confirmed'] is True and proof['handle']==subject['handle'] and proof['original_process']==subject['original_process']
                and proof['id_absent'] is True and proof['name_absent'] is True,'PRODUCER_PHYSICAL_PROOF_REQUIRED')
        if value['phase']=='rc4-supervisor':
            # The source is the protected actual registration, never caller CID.
            candidates=[ref for ref in value['references'] if ref['path'].endswith('/management-start-result.json')]
            require(len(candidates)==1,'ACTUAL_RC4_START_REGISTRATION_REQUIRED')
            start=decode(reference(candidates[0]));row=next(row for row in start['services'] if row['role']=='recovery-rc4-supervisor')
            require(start['revision']=='rc4-v1' and row['handle']==subject['handle'] and row['process']==subject['original_process'],'RC4_REGISTERED_IDENTITY_CHANGED')
        physical_facts.append(physical(subject))
    q=value['quiescence'];require(set(q)=={'path','sha256','facts_sha256'},'EXACT_QUIESCENCE_REFERENCE_REQUIRED')
    facts=quiescence(decode(reference({'path':q['path'],'sha256':q['sha256']})))
    require(digest(canonical(facts))==q['facts_sha256'],'QUIESCENCE_FACT_DIGEST_CHANGED')
    event=path.parent;outcome=event/'host-finalization.json'
    if outcome.exists():
        previous=decode(raw(outcome));require(previous['archive_plan_sha256']==args.plan_sha256 and previous['cleanup_confirmed'] is True,'FINALIZATION_CONFLICT')
        for move in value['moves']:require(not Path(move['source']).exists() and digest(raw(Path(move['destination'])))==move['sha256'],'FINAL_ARCHIVE_CHANGED')
        return previous
    moves=[]
    for move in value['moves']:
        # Deferred global/TERM intent files are last in the fixed move list.
        moves.append({**move,'result':archive_once(move['source'],move['destination'],move['sha256'])})
    result={'schema':'d4-sigint-fixed-host-finalization/v1','phase':value['phase'],'archive_plan_sha256':args.plan_sha256,
        'operator_job':str(job),'operator_nonce':nonce,'approval_sha256':APPROVAL,'run_id':RUN,'operation_id':OPERATION,
        'completed_at':datetime.now(timezone.utc).isoformat(),'physical_rechecks':physical_facts,'moves':moves,
        'cleanup_confirmed':True,'signals_sent':0,'remove_calls':0,'graceful_application_exit_proven':False,
        'database_gate_source':'Same-job trusted producer read-only snapshots; host rehashes protected files and rechecks physical absence, not a new PG transaction.'}
    write_once(outcome,result)
    return result


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan',type=Path);parser.add_argument('--plan-sha256');parser.add_argument('--operator-job',type=Path)
    parser.add_argument('--operator-nonce');parser.add_argument('--execute',action='store_true')
    args=parser.parse_args(argv)
    if not args.execute:
        print(json.dumps({'prepared_only':True,'task_reads':0,'task_writes':0,'signals_sent':0,'remove_calls':0}));return 0
    result=finalise(args);print(json.dumps({'cleanup_confirmed':True,'host_finalization':str(args.plan.parent/'host-finalization.json'),
        'archive_plan_sha256':result['archive_plan_sha256']}));return 0


if __name__=='__main__':
    try:raise SystemExit(main())
    except Exception as error:
        print(json.dumps({'error_type':type(error).__name__,'file_archive_pending':True,'same_plan_resume_only':True,
                          'signals_sent':0,'remove_calls':0}),file=sys.stderr)
        raise SystemExit(1) from None
