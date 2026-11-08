"""Finite approved Kali Stage1. Secrets stay in private pipes and process memory."""
from __future__ import annotations
import base64,hashlib,json,os,secrets,signal,socket,sqlite3,subprocess,sys,time
from pathlib import Path
from common import write_new,utc_now,disable_core_dumps
import artifact_contract as contract
import export_core as export
from docker_actor import Actor

HERE=Path(__file__).resolve().parent
IMAGE='sha256:3c4d812a6efe003770aafbdba65f9c1960ba8234ab23a133934205a70bdcda77'
STOP=None
COMMAND_DEADLINE=None

def need(condition,reason):
    if not condition:raise RuntimeError(reason)

def raw_new(path,raw):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())

def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()

def verify(base):
    value=json.loads(base.read_bytes());need({p.relative_to(HERE).as_posix():sha(p) for p in HERE.rglob('*') if p.is_file()}==value['files'],'frozen_source_mismatch')

def cmd(args,timeout=10,check=True):
    if COMMAND_DEADLINE is not None:
        timeout=min(timeout,COMMAND_DEADLINE-time.monotonic());need(timeout>0,'management_deadline')
    value=subprocess.run(args,capture_output=True,timeout=timeout)
    need(len(value.stdout)+len(value.stderr)<=2*1024*1024,'command_output_limit')
    if check:need(value.returncode==0,'management_command_failed')
    return value

def records(root):
    rows=[]
    for p in sorted(root.rglob('*')):
        need(not p.is_symlink(),'runtime_link_refused')
        if p.is_file():rows.append({'path':p.relative_to(root).as_posix(),'base64':base64.b64encode(p.read_bytes()).decode()})
    return rows

def memory_record(name,raw):return {'path':name,'base64':base64.b64encode(raw).decode()}

def seed_bytes(password):
    db=sqlite3.connect(':memory:')
    try:
        db.execute('CREATE TABLE accounts (user_ref TEXT PRIMARY KEY,salt BLOB NOT NULL,verifier BLOB NOT NULL)')
        salt=secrets.token_bytes(16);verifier=hashlib.pbkdf2_hmac('sha256',password.encode(),salt,600000)
        db.execute('INSERT INTO accounts VALUES (?,?,?)',('u-alice',salt,verifier));db.commit();return db.serialize()
    finally:db.close()

def exit_event(actor):
    path=actor.runfacts/'journal.jsonl'
    events=[json.loads(x) for x in path.read_text().splitlines()]
    need(events and events[-1]['event']=='exit_intent','worker_exit_intent_missing')
    return events[-1]

def listener(actor):
    worker=actor.observation['worker'];proc=Path('/proc')/str(worker['pid'])
    inodes=[]
    for line in (proc/'net/tcp').read_text().splitlines()[1:]:
        fields=line.split()
        if fields[3]=='0A' and fields[1]=='00000000:1F90':inodes.append(fields[9])
    owned={os.readlink(p) for p in (proc/'fd').iterdir()}
    need(len(inodes)==1 and 'socket:['+inodes[0]+']' in owned,'actual_listener_not_owned')
    return {'pid':worker['pid'],'start_token':worker['start_token'],'address':'0.0.0.0','port':8080,'socket_inode':inodes[0],'observed_at':utc_now()}

class Sentinel:
    def __enter__(self):
        self.sock=socket.socket();self.sock.bind(('192.168.199.130',0));self.sock.listen(8);self.port=self.sock.getsockname()[1]
        check=socket.create_connection(('192.168.199.130',self.port),timeout=1);check.close();connection,_=self.sock.accept();connection.close()
        return self
    def __exit__(self,*_):self.sock.close()
    def gate(self,actor):
        actor.send({'operation':'isolation_probe','sentinel_host':'192.168.199.130','sentinel_port':self.port})
        fact=actor.event('isolation_observed',5)
        need(fact['uid']==fact['gid']==65534 and fact['python_version']=='3.12.15' and fact['sqlite_version']=='3.40.1','worker_runtime_profile_conflict')
        need(all(fact[k] for k in ('source_write_denied','source_unchanged','docker_socket_path_absent','credential_environment_refs_absent','core_dump_limit_zero')) and not fact['host_sentinel_reachable'],'isolation_probe_failed')
        need(fact['source_sha256']==sha(HERE/'container_worker.py'),'isolation_source_binding')
        return fact

def make_network(name,nonce,root):
    write_new(root/'network-intent.json',{'name':name,'nonce':nonce,'at':utc_now()})
    value=cmd(['docker','network','create','--internal','--driver','bridge','--label','d8.instance='+nonce,name])
    nid=value.stdout.decode().strip();need(len(nid)==64,'complete_network_id_required')
    info=json.loads(cmd(['docker','network','inspect',nid]).stdout)[0]
    need(info['Id']==nid and info['Name']==name and info['Internal'] is True and info['Driver']=='bridge' and info['Labels']=={'d8.instance':nonce} and not info['Containers'],'network_identity_mismatch')
    return {'id':nid,'name':name,'internal':True,'driver':'bridge','nonce':nonce}

def remove_network(info):
    now=json.loads(cmd(['docker','network','inspect',info['id']]).stdout)[0]
    need(now['Id']==info['id'] and now['Name']==info['name'] and now['Labels']=={'d8.instance':info['nonce']} and not now['Containers'],'network_not_empty_or_identity_conflict')
    cmd(['docker','network','rm',info['id']])
    for ref in (info['id'],info['name']):
        result=cmd(['docker','network','inspect',ref],check=False)
        need(result.returncode==1 and json.loads(result.stdout)==[] and result.stderr.decode().strip()=='Error response from daemon: network '+ref+' not found','network_removal_not_confirmed')
    return {**info,'removed':True,'observed_at':utc_now()}

def main(payload):
    global STOP,COMMAND_DEADLINE
    need(set(payload)=={'schema','session','baseline_relative'} and payload['schema']=='d8-kali-execute/v1','closed_execute_payload')
    import re
    need(re.fullmatch('[0-9a-f]{12}',payload['session']) is not None,'session_id')
    root=Path('/srv')/('quality-platform-d8-'+payload['session']);need(HERE==root/'releases/d8-kali-0.1.0rc1','fixed_release_root')
    base=root/'runtime/d8/baselines/d8-kali-0.1.0rc1.json';need(payload['baseline_relative']=='runtime/d8/baselines/d8-kali-0.1.0rc1.json','fixed_baseline')
    verify(base);need(os.geteuid()==0 and disable_core_dumps(),'approved_management_runtime_required')
    def latch(number,frame):
        global STOP
        if STOP is None:STOP={'signal':signal.Signals(number).name,'at':utc_now()}
    for s in (signal.SIGTERM,signal.SIGINT):signal.signal(s,latch)
    active=Path('/srv/.quality-platform-d8-active.lock')
    lock={'schema':'d8-kali-active/v1','root':str(root),'baseline_sha256':sha(base),'at':utc_now()}
    raw_new(active,contract.encoded(lock));raw_new(root/'execution-intent.json',contract.encoded(lock))
    batch_start=time.monotonic();case_start=batch_start;deadline=case_start+120;startup_deadline=case_start+30;cleanup_deadline=None;actors=[];net=None;physical=False;completed=False
    COMMAND_DEADLINE=deadline
    run=root/'runtime/d8/kali-runs'/('d8-v-'+secrets.token_hex(6));run.mkdir(parents=True);aid=run.name;nonce=secrets.token_hex(16)
    public=run/'public';public.mkdir();(run/'facts').mkdir();case=run/'case';original=case/'original';(original/'inputs').mkdir(parents=True);(original/'management').mkdir()
    password=secrets.token_hex(24);bad=secrets.token_hex(24);seed=seed_bytes(password);salt=secrets.token_hex(32)
    target=None;collector=None;probe=None
    try:
        with Sentinel() as sentinel:
            # A separate, network-none canary process verifies stdin before any login.
            canaries=[secrets.token_hex(32),secrets.token_hex(32)]
            probe=Actor(run,HERE,'probe','d8-'+payload['session']+'-probe','none',nonce,deadline=deadline);actors.append(probe)
            probe_isolation=sentinel.gate(probe);probe.send({'password_canary':canaries[0],'session_canary':canaries[1]});probe.event('ready',10)
            check_records=records(root)+probe.private_records()+[memory_record('manager/argv.json',json.dumps(sys.argv).encode()),memory_record('manager/environment.json',json.dumps(dict(os.environ)).encode())]
            probe.send({'operation':'scan','files':check_records});scanned=probe.event('scanned',20);need(scanned['passed'],'secret_channel_probe_failed')
            probe.send({'operation':'finish'});probe_stop=probe.stop(False);canaries.clear()
            channel={'initial':probe.observation,'isolation':probe_isolation,'scan':json.loads((probe.runfacts/'scan.json').read_bytes()),'stop':probe_stop}
            profile={'schema':'d8-delivery-profile/v1','profile_id':'d8-kali-v1','evidence_origin':'controlled_run','execution_domain':'docker','method_id':contract.METHOD,'stage':'v-only','ttl_seconds':1800,'formal_requests_planned':20}
            write_new(original/'inputs/profile.json',profile)
            scope={'analysis_id':aid,'instance_nonce':nonce,'profile_id':'d8-kali-v1','method_id':contract.METHOD,'ttl_seconds':1800,'source_baseline_sha256':sha(base),'profile_sha256':sha(original/'inputs/profile.json'),'account_seed_sha256':hashlib.sha256(seed).hexdigest(),'fingerprint_salt_hex':salt,'audit_delivery':'enabled','sample_id':'V','retest_of':None}
            write_new(original/'scope.json',scope)
            for name in ('startup.yaml','business_rules.yaml','identity_data.yaml'):raw_new(original/'inputs'/name,(HERE/name).read_bytes())
            raw_new(original/'inputs/source-baseline.json',base.read_bytes())
            lineage={'schema':'d8-kali-lineage/v1','sources':{'v.py':sha(HERE/'targets/v.py')},'repair':None};write_new(original/'inputs/source-lineage.json',lineage)
            net=make_network('d8-'+payload['session']+'-v',nonce,run)
            target=Actor(run,HERE,'target','d8-'+payload['session']+'-target',net['name'],nonce,deadline=deadline);actors.append(target);target_iso=sentinel.gate(target)
            target.send({'schema':'d8-server-bootstrap/v1','analysis_id':aid,'instance_nonce':nonce,'fp_salt_hex':salt,'account':{'seed_b64':base64.b64encode(seed).decode()},'state_dir':'/tmp/d8-private','public_dir':'/session','runfacts_dir':'/runfacts','audit_delivery':'enabled','target_snapshot':'v'})
            ready=target.event('ready',max(.1,min(30,deadline-time.monotonic())))
            need(ready['instance_nonce']==nonce and ready['account_seed_sha256']==scope['account_seed_sha256'] and ready['target_source_sha256']==lineage['sources']['v.py'],'target_nonce_seed_source_binding')
            actual_listener=listener(target)
            need(STOP is None and time.monotonic()<startup_deadline,'startup_deadline_or_cancel')
            collector=Actor(run,HERE,'collector','d8-'+payload['session']+'-collector',net['name'],nonce,deadline=deadline);actors.append(collector);collector_iso=sentinel.gate(collector)
            binding={'host':target.binding['host'],'port':8080};write_new(original/'inputs/binding.json',{'analysis_id':aid,'instance_nonce':nonce,**binding})
            collector.send({'schema':'d8-collector-bootstrap/v1','analysis_id':aid,'instance_nonce':nonce,'fp_salt_hex':salt,'password':password,'bad_password':bad,'binding':binding,'public_dir':'/http','runfacts_dir':'/runfacts'})
            need(collector.event('ready',max(.1,min(30,deadline-time.monotonic())))['instance_nonce']==nonce,'collector_nonce_conflict')
            identity={'schema':'d8-runtime-identities/v1','analysis_id':aid,'instance_nonce':nonce,'evidence_origin':'controlled_run','profile_id':'d8-kali-v1','execution_domain':'docker','processes':[target.identity,collector.identity]};write_new(original/'management/identities.json',identity)
            need(STOP is None and time.monotonic()<startup_deadline,'formal_gate_expired')
            collector.send({'operation':'run'});collected=collector.event('collected',max(.1,deadline-time.monotonic()));need(collected['completed'] and collected['formal_requests_started']==20,'incomplete_formal_collection')
            cleanup_start=time.monotonic();cleanup_deadline=cleanup_start+180
            COMMAND_DEADLINE=cleanup_deadline
            target.deadline=collector.deadline=cleanup_deadline
            target_stop=target.stop(True);target_exit=exit_event(target)
            need(target_exit['database_closed'] and not target_exit['pending_transaction_before_close'] and target_exit['account_seed_unchanged'] and target_exit['private_material_scan_passed'],'target_close_not_confirmed')
            for folder in ('http','session'):
                for p in sorted((public/folder).rglob('*')):
                    need(not p.is_symlink(),'public_evidence_link')
                    if p.is_file():raw_new(original/folder/p.relative_to(public/folder),p.read_bytes())
            need(not any(p.name.endswith(('.tmp','-wal','-shm','-journal')) for p in public.rglob('*') if p.is_file()),'public_temporary_file_left')
            proof={'schema':'d8-kali-proof/v1','analysis_id':aid,'instance_nonce':nonce,'source_baseline_sha256':sha(base),'image':IMAGE,'channel':channel,'network':net,'target':{'initial':target.observation,'isolation':target_iso,'ready':ready,'listener':actual_listener,'stop':target_stop,'exit':target_exit},'collector':{'initial':collector.observation,'isolation':collector_iso},'host_sentinel_positive':True,'audit_delivery':'enabled'}
            write_new(original/'management/kali-proof.json',proof)
            source={p.relative_to(case).as_posix():p.read_bytes() for p in sorted(original.rglob('*')) if p.is_file()}
            write_new(case/'capture-index.json',{'schema':'d8-sealed-index/v1','analysis_id':aid,'instance_nonce':nonce,'files':[export.descriptor(n,r) for n,r in sorted(source.items())]});source['capture-index.json']=(case/'capture-index.json').read_bytes()
            collector.send({'operation':'scan','files':[memory_record(n,r) for n,r in sorted(source.items())],'private_files':records(root)+[r for actor in actors for r in actor.private_records()]})
            scan=collector.event('scan_complete',max(.1,cleanup_deadline-time.monotonic()));need(scan['passed'],'sealed_secret_scan_failed')
            raw_new(case/'literal-scan.json',(collector.runfacts/'publicscanreceipt.json').read_bytes())
            collector.send({'operation':'finish'});collector_stop=collector.stop(False);collector_exit=exit_event(collector)
            need(collector_exit['collection_completed'] and collector_exit['public_candidate_scan_passed'] and collector_exit['memory_secret_slots_released'],'collector_exit_not_clean')
            removed=remove_network(net);net=None;physical=True
            closure={'schema':'d8-final-closure/v1','analysis_id':aid,'instance_nonce':nonce,'evidence_origin':'controlled_run','profile_id':'d8-kali-v1','processes':[target_stop['stop'],collector_stop['stop']],'target_database_closed':True,'pending_transaction':False,'temporary_files_absent':True,'private_material_domain_released':True,'network_removed':True,'attempts':target.attempts+collector.attempts+[{'role':'network','action':'remove','resource_ref':'docker-network:'+removed['id'],'at':utc_now(),'outcome':'confirmed'}],'confirmed':True,'finished_at':utc_now()}
            write_new(case/'closure.json',closure)
            # Postscan facts are closed and source-checked, never called literal-scanned.
            write_new(case/'runtime-cleanup.json',{'collector':collector_stop,'collector_exit':collector_exit,'network':removed,'finished_at':utc_now()})
            need(time.monotonic()<=cleanup_deadline and time.monotonic()-batch_start<=600,'total_time_limit')
            verify(base);evaluation=__import__('evaluate').evaluate_case(case);need(evaluation['normalized_code']=='finding','V_oracle_not_met')
            metadata={'workspace_root':str(root),'producer_release':str(HERE),'producer_baseline':str(base)}
            delivered=export.deliver_case(case,run/'delivery',metadata)
            from audit_package import inspect_package
            audited=inspect_package(Path(delivered['zip']),delivered['archive_sha256'],producer_metadata=metadata)
            need(audited['result']['normalized_code']=='finding','roundtrip_verdict_mismatch')
            outcome={'schema':'d8-kali-stage1-outcome/v1','status':'V_confirmed','analysis_id':aid,'profile_id':'d8-kali-v1','formal_requests':20,'readiness_requests':evaluation['readiness_requests'],'cleanup_confirmed':True,'elapsed_seconds':time.monotonic()-batch_start,'archive_sha256':delivered['archive_sha256'],'relative_archive':str(Path(delivered['zip']).relative_to(root)),'real_sample_executions':1,'normalized_code':'finding','finished_at':utc_now()}
            write_new(root/'outcome.json',outcome);verify(base);need(json.loads(active.read_bytes())==lock,'lock_identity_conflict');active.rename(root/'active-closed.lock');completed=True
            return {'outcome':outcome,'archive_base64':base64.b64encode(Path(delivered['zip']).read_bytes()).decode(),'postscan_cleanup':json.loads((case/'runtime-cleanup.json').read_bytes())}
    finally:
        password=bad=None;seed=b''
        if not completed:
            if cleanup_deadline is None:cleanup_deadline=time.monotonic()+180
            COMMAND_DEADLINE=cleanup_deadline
            cleanup=[]
            for actor in reversed(actors):
                try:
                    actor.deadline=cleanup_deadline
                    if not getattr(actor,'removed',False):cleanup.append(actor.stop(True))
                except BaseException as exc:cleanup.append({'role':actor.role,'status':'unknown','error_type':type(exc).__name__})
            if net is not None:
                try:cleanup.append(remove_network(net));physical=True
                except BaseException as exc:cleanup.append({'role':'network','status':'unknown','error_type':type(exc).__name__})
            write_new(root/'failed-exit.json',{'at':utc_now(),'completed':False,'physical_clean_flag':physical,'cleanup':cleanup,'stop_reason':STOP,'lock_retained':True})
