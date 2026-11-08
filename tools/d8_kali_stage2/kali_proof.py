"""Closed source-bound public OCI/kernel facts, not independent attestation."""
import hashlib,json,re
from pathlib import Path
from datetime import datetime
from docker_actor import ENV_KEYS,IMAGE
from artifact_contract import validate_named
HERE=Path(__file__).resolve().parent

def need(v,r):
    if not v:raise ValueError(r)

def closed(v,fields):need(type(v) is dict and set(v)==set(fields.split()),'unknown_or_missing_kali_fact')
def hash64(v):need(type(v) is str and re.fullmatch('[0-9a-f]{64}',v) is not None,'invalid_public_digest')
def utc(v):need(type(v) is str and datetime.fromisoformat(v).utcoffset().total_seconds()==0,'invalid_fact_utc')

def process(v,role,worker=False):
    closed(v,'pid start_token executable_sha256 cgroup namespace uids gids no_new_privileges seccomp capabilities command')
    need(type(v['pid']) is int and v['pid']>1 and re.fullmatch('[0-9]+',v['start_token']),'kali_pid_identity')
    hash64(v['executable_sha256']);closed(v['namespace'],'net pid mnt cgroup');closed(v['capabilities'],'CapEff CapPrm CapBnd')
    need(all(re.fullmatch(k+r':\[[0-9]+\]',x) for k,x in v['namespace'].items()),'kali_namespace')
    need(v['uids']==v['gids']==[65534]*4 and v['no_new_privileges']==1 and v['seccomp']==2 and all(int(x,16)==0 for x in v['capabilities'].values()),'kali_kernel_security')
    need(type(v['cgroup']) is str and v['cgroup'].startswith('/sys/fs/cgroup/') and '..' not in v['cgroup'].split('/'),'kali_cgroup_path')
    if worker:need(v['command']==['python','-X','utf8','-B','/app/container_worker.py','--role',role],'worker_command_binding')
    else:need(type(v['command']) is list and '/sbin/docker-init' in v['command'][0],'init_command_binding')

def initial(v,role,nonce,variant,delivery):
    closed(v,'docker init worker cgroup_members limits observed_at');utc(v['observed_at'])
    d=v['docker'];closed(d,'Id Name Created Image Config HostConfig Mounts Networks');hash64(d['Id']);utc(d['Created'])
    need(d['Image']==IMAGE and re.fullmatch('/d8-[a-z0-9-]+',d['Name']),'oci_identity')
    c=d['Config'];closed(c,'User Cmd Entrypoint Env Labels Tty OpenStdin');closed(c['Labels'],'d8.nonce d8.role d8.name')
    need(c['Labels']=={'d8.nonce':nonce,'d8.role':role,'d8.name':d['Name'][1:]} and c['User']=='65534:65534' and c['Cmd']==['python','-X','utf8','-B','/app/container_worker.py','--role',role] and c['Entrypoint'] in (None,[]) and c['Tty'] is False and c['OpenStdin'] is True,'oci_worker_security')
    env=dict(x.split('=',1) for x in c['Env']);need(len(env)==len(c['Env']) and set(env)<=ENV_KEYS,'closed_environment')
    need(env['D8_INSTANCE_NONCE']==nonce and env['D8_VARIANT']==variant and env['session_evidence_delivery']==delivery and env['PYTHON_VERSION']=='3.12.15' and env['PYTHONDONTWRITEBYTECODE']==env['PYTHONUNBUFFERED']=='1','oci_environment_binding')
    for key in ('PYTHON_SHA256',):hash64(env[key])
    h=d['HostConfig'];closed(h,'ReadonlyRootfs Init Privileged CapDrop CapAdd Memory MemorySwap PidsLimit NanoCpus CgroupnsMode PidMode IpcMode NetworkMode PortBindings SecurityOpt Ulimits Tmpfs LogConfig')
    need(h['ReadonlyRootfs'] is True and h['Init'] is True and h['Privileged'] is False and h['CapDrop']==['ALL'] and not h['CapAdd'],'oci_security')
    need(h['Memory']==h['MemorySwap']==268435456 and h['PidsLimit']==32 and h['NanoCpus']==1000000000 and h['CgroupnsMode']=='private' and h['PidMode'] in ('','private') and h['IpcMode']=='private' and not h['PortBindings'] and h['SecurityOpt']==['no-new-privileges'],'oci_resources_or_domains')
    need(h['Ulimits']==[{'Name':'core','Hard':0,'Soft':0}] and h['Tmpfs']=={'/tmp':'rw,noexec,nosuid,nodev,size=16m,uid=65534,gid=65534'} and h['LogConfig']=={'Type':'json-file','Config':{'max-size':'256k','max-file':'1'}},'oci_limits')
    private_only=role=='target' and delivery=='withheld'
    mounts=d['Mounts'];need(type(mounts) is list and len(mounts)==(2 if role=='probe' or private_only else 3),'closed_mount_count')
    destinations={}
    for m in mounts:
        closed(m,'Type Source Destination Mode RW Propagation');need(m['Type']=='bind' and m['Propagation']=='rprivate' and m['Mode'] in ('','ro','rw') and type(m['RW']) is bool,'mount_contract')
        need(m['Destination'] not in destinations and m['Source'].startswith('/srv/quality-platform-d8-') and '..' not in m['Source'].split('/'),'mount_origin');destinations[m['Destination']]=m
    expected={'/app','/runfacts'}|({'/session'} if role=='target' and not private_only else {'/http'} if role=='collector' else set())
    need(set(destinations)==expected and destinations['/app']['RW'] is False and all(m['RW'] is True for k,m in destinations.items() if k!='/app'),'mount_rw_binding')
    need(destinations['/app']['Source'].endswith('/releases/d8-kali-0.2.0rc1') and destinations['/runfacts']['Source'].endswith('/runfacts/'+role),'mount_source_binding')
    need(set(d['Networks'])=={h['NetworkMode']},'network_set')
    for net in d['Networks'].values():closed(net,'NetworkID EndpointID IPAddress Gateway MacAddress')
    process(v['init'],role);process(v['worker'],role,True)
    need(v['init']['cgroup']==v['worker']['cgroup'] and v['init']['namespace']==v['worker']['namespace'] and sorted(v['cgroup_members'])==sorted([v['init']['pid'],v['worker']['pid']]),'kernel_member_binding')
    closed(v['limits'],'memory.max memory.swap.max pids.max cpu.max');quota,period=map(int,v['limits']['cpu.max'].split())
    need(v['limits']['memory.max']=='268435456' and v['limits']['memory.swap.max']=='0' and v['limits']['pids.max']=='32' and quota==period,'actual_cgroup_limits')
    return d

def isolation(v):
    closed(v,'event uid gid source_write_denied source_unchanged source_sha256 host_sentinel_reachable docker_socket_path_absent credential_environment_refs_absent core_dump_limit_zero python_version sqlite_version')
    need(v['event']=='isolation_observed' and v['uid']==v['gid']==65534 and v['python_version']=='3.12.15' and v['sqlite_version']=='3.40.1','runtime_isolation_version')
    need(all(v[k] is True for k in ('source_write_denied','source_unchanged','docker_socket_path_absent','credential_environment_refs_absent','core_dump_limit_zero')) and v['host_sentinel_reachable'] is False,'actual_isolation_gate')
    need(v['source_sha256']==hashlib.sha256((HERE/'container_worker.py').read_bytes()).hexdigest(),'runtime_source_hash')

def stopped(v,obs,role):
    closed(v,'stop detail');s=v['stop'];closed(s,'role resource_ref pid start_token exited exit_code original_process_gone endpoint_absent domain_released resource_removed')
    need(s['role']==role and s['resource_ref']=='docker:'+obs['docker']['Id'] and s['pid']==obs['worker']['pid'] and s['start_token']==obs['worker']['start_token'],'stop_identity')
    need(s['exit_code']==0 and all(s[k] is True for k in ('exited','original_process_gone','endpoint_absent','domain_released','resource_removed')),'actual_stop_failed')
    d=v['detail'];closed(d,'initial_observation stopped_state kernel_after endpoint_absent removed_id_and_name finished_at');utc(d['finished_at'])
    need(d['initial_observation']==obs and d['endpoint_absent'] is True and d['removed_id_and_name']==[obs['docker']['Id'],obs['docker']['Name'][1:]],'stop_detail_binding')
    state=d['stopped_state'];closed(state,'Running Pid ExitCode StartedAt FinishedAt OOMKilled Dead')
    need(state['Running'] is False and state['Pid']==0 and state['ExitCode']==0 and state['OOMKilled'] is False and state['Dead'] is False,'stopped_docker_state')
    utc(state['StartedAt']);utc(state['FinishedAt']);need(len(d['kernel_after'])==2,'stopped_member_count')
    for after,before in zip(d['kernel_after'],(obs['init'],obs['worker'])):
        closed(after,'pid start_token current_start_token original_process_gone cgroup_absent cgroup_populated no_active_cgroup')
        need(after['pid']==before['pid'] and after['start_token']==before['start_token'] and after['current_start_token']!=before['start_token'] and after['original_process_gone'] is True and after['no_active_cgroup'] is True and ((after['cgroup_absent'] is True and after['cgroup_populated'] is None) or (after['cgroup_absent'] is False and after['cgroup_populated']==0)),'stopped_kernel_binding')

def validate_proof(data,scope,identity,closure):
    p=json.loads(data['original/management/kali-proof.json']);closed(p,'schema analysis_id instance_nonce source_baseline_sha256 image channel network target collector host_sentinel_positive audit_delivery delivery_control')
    sample=scope['sample_id'];need(sample in {'V','N','F','I'},'proof_sample')
    delivery='withheld' if sample=='I' else 'enabled'
    need(p['schema']=='d8-kali-proof/v1' and p['analysis_id']==scope['analysis_id'] and p['instance_nonce']==scope['instance_nonce'] and p['source_baseline_sha256']==scope['source_baseline_sha256'] and p['image']==IMAGE and p['host_sentinel_positive'] is True and p['audit_delivery']==scope['audit_delivery']==delivery,'proof_scope_binding')
    nonce=scope['instance_nonce'];closed(p['channel'],'initial isolation scan stop');closed(p['target'],'initial isolation ready listener stop exit');closed(p['collector'],'initial isolation')
    for role,key in (('probe','channel'),('target','target'),('collector','collector')):initial(p[key]['initial'],role,nonce,sample,delivery);isolation(p[key]['isolation'])
    stopped(p['channel']['stop'],p['channel']['initial'],'probe');stopped(p['target']['stop'],p['target']['initial'],'target')
    validate_named(p['channel']['scan'],'literal');need(p['channel']['scan']['passed'] is True and p['channel']['scan']['secret_slots_checked']==2 and p['channel']['scan']['finding_indexes']==[],'canary_channel_scan')
    ready=p['target']['ready'];closed(ready,'event instance_nonce account_seed_sha256 target_source_sha256');need(ready['event']=='ready' and ready['instance_nonce']==nonce and ready['account_seed_sha256']==scope['account_seed_sha256'],'target_seed_binding')
    listen=p['target']['listener'];closed(listen,'pid start_token address port socket_inode observed_at');utc(listen['observed_at'])
    need(listen['pid']==p['target']['initial']['worker']['pid'] and listen['start_token']==p['target']['initial']['worker']['start_token'] and listen['address']=='0.0.0.0' and listen['port']==8080 and re.fullmatch('[0-9]+',listen['socket_inode']),'listener_identity_binding')
    lineage=json.loads(data['original/inputs/source-lineage.json'])
    expected_lineage={'schema':'d8-kali-lineage/v1','sources':{name:hashlib.sha256((HERE/'targets'/name).read_bytes()).hexdigest() for name in ('v.py','n.py','f.py')},'repair':hashlib.sha256((HERE/'repair.diff').read_bytes()).hexdigest()}
    snapshot={'V':'v.py','N':'n.py','F':'f.py','I':'v.py'}[sample]
    need(lineage==expected_lineage and ready['target_source_sha256']==lineage['sources'][snapshot],'target_lineage')
    if sample=='F':
        for name,source in {'before.py':'targets/v.py','after.py':'targets/f.py','change.diff':'repair.diff'}.items():
            need(data['original/repair/'+name]==(HERE/source).read_bytes(),'frozen_repair_source_changed')
    control=p['delivery_control'];closed(control,'audit_delivery scope_sha256 inspect_environment_verified private_audit_present public_session_members')
    session_members=[{'path':name,'sha256':hashlib.sha256(raw).hexdigest(),'size_bytes':len(raw)} for name,raw in sorted(data.items()) if name.startswith('original/session/')]
    expected_members=[] if delivery=='withheld' else [{'path':'original/session/audit.jsonl','sha256':hashlib.sha256(data['original/session/audit.jsonl']).hexdigest(),'size_bytes':len(data['original/session/audit.jsonl'])}]
    need(control['inspect_environment_verified'] is True and control['private_audit_present'] is True and session_members==expected_members and control=={'audit_delivery':delivery,'scope_sha256':hashlib.sha256(data['original/scope.json']).hexdigest(),'inspect_environment_verified':True,'private_audit_present':True,'public_session_members':expected_members},'actual_evidence_delivery_binding')
    for n in ('startup.yaml','business_rules.yaml','identity_data.yaml'):need(data['original/inputs/'+n]==(HERE/n).read_bytes(),'declared_inputs_changed')
    e=p['target']['exit'];closed(e,'journal_sequence event at instance_nonce database_closed pending_transaction_before_close account_seed_unchanged private_material_scan_passed')
    need(e['event']=='exit_intent' and e['instance_nonce']==nonce and e['database_closed'] is True and e['pending_transaction_before_close'] is False and e['account_seed_unchanged'] is True and e['private_material_scan_passed'] is True,'target_exit_fact')
    cleanup=json.loads(data['runtime-cleanup.json']);closed(cleanup,'collector collector_exit network finished_at');stopped(cleanup['collector'],p['collector']['initial'],'collector')
    ce=cleanup['collector_exit'];closed(ce,'journal_sequence event at collection_completed public_candidate_scan_passed memory_secret_slots_released')
    need(ce['event']=='exit_intent' and ce['collection_completed'] is True and ce['public_candidate_scan_passed'] is True and ce['memory_secret_slots_released'] is True,'collector_drain_fact')
    network=p['network'];closed(network,'id name internal driver nonce');hash64(network['id'])
    need(network['internal'] is True and network['driver']=='bridge' and network['nonce']==nonce,'internal_network_fact')
    need(cleanup['network']=={**network,'removed':True,'observed_at':cleanup['network']['observed_at']},'network_cleanup_closed')
    utc(cleanup['network']['observed_at']);utc(cleanup['finished_at'])
    for role in ('target','collector'):
        obs=p[role]['initial'];need(obs['docker']['HostConfig']['NetworkMode']==network['name'] and obs['docker']['Networks'][network['name']]['NetworkID']==network['id'],'actual_network_binding')
        expected={'role':role,'resource_ref':'docker:'+obs['docker']['Id'],'pid':obs['worker']['pid'],'start_token':obs['worker']['start_token'],'executable_sha256':obs['worker']['executable_sha256']}
        need(next(x for x in identity['processes'] if x['role']==role)==expected,'public_identity_binding')
        stop=p['target']['stop']['stop'] if role=='target' else cleanup['collector']['stop']
        need(next(x for x in closure['processes'] if x['role']==role)==stop,'public_closure_binding')
    return p

def public_shape_facts(p):
    # Called only after validate_proof. Enumerate closed, typed public facts.
    result={p['image'],p['image'].removeprefix('sha256:'),p['source_baseline_sha256'],p['network']['id']}
    for key in ('channel','target','collector'):
        obj=p[key];obs=obj['initial'];d=obs['docker'];result.add(d['Id'])
        for proc in (obs['init'],obs['worker']):result.update((proc['executable_sha256'],proc['cgroup']))
        for mount in d['Mounts']:result.add(mount['Source'])
        for net in d['Networks'].values():result.update(v for v in net.values() if type(v) is str)
        result.update(x.split('=',1)[1] for x in d['Config']['Env'])
    result.update(p['channel']['scan'][k] for k in ('content_set_sha256',))
    result.update(p['target']['ready'][k] for k in ('account_seed_sha256','target_source_sha256'))
    result.add(p['delivery_control']['scope_sha256'])
    result.update(item['sha256'] for item in p['delivery_control']['public_session_members'])
    result.update(hashlib.sha256((HERE/'targets'/name).read_bytes()).hexdigest() for name in ('v.py','n.py','f.py'))
    result.add(hashlib.sha256((HERE/'repair.diff').read_bytes()).hexdigest())
    # Review only exact substrings of the already typed, source-bound public facts.
    from shape_scan import PATTERNS
    result.update(match.group().decode('ascii') for value in list(result) for kind,pattern in PATTERNS if kind in {'lowercase_hex_64','long_base64'} for match in pattern.finditer(value.encode()))
    return result
