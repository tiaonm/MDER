"""Finite Windows Stage1 controller. No SSH, public targets or forced termination."""
import argparse
import base64
from datetime import datetime,timezone
import hashlib
import json
import os
from pathlib import Path
import queue
import secrets
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from common import JsonJournal,scan_records,strict_object,utc_now,write_new
import artifact_contract as contract
import export_core as export
import windows_facts as win

HERE=Path(__file__).resolve().parent
STOP=threading.Event()
STOP_REASON=[]

def need(value,reason):
    if not value:raise RuntimeError(reason)

def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def write_bytes_new(path,raw):
    with Path(path).open('xb') as handle:handle.write(raw);handle.flush();os.fsync(handle.fileno())

def full_map(folder):
    result={}
    for p in folder.rglob('*'):
        need(not p.is_symlink() and not (getattr(p.stat(),'st_file_attributes',0)&1024),'linked_source')
        if p.is_file():result[p.relative_to(folder).as_posix()]=sha(p)
    return result

def verify(baseline):
    frozen=strict_object(baseline.read_bytes())
    need(full_map(HERE)==frozen['files'],'full_source_set_changed')
    runtime=frozen['runtime']
    need(sys.version.split()[0]==runtime['python_version'] and sha(sys.executable)==runtime['executable_sha256'] and sqlite3.sqlite_version==runtime['sqlite_version'],'runtime_changed')
    contract.verify_frozen_contract_files(HERE)
    return frozen

def declarations():
    # These files are JSON documents, the closed JSON subset of YAML1.2.
    values={n:strict_object((HERE/n).read_bytes()) for n in ('startup.yaml','business_rules.yaml','identity_data.yaml')}
    need(values['startup.yaml']=={'schema':'d8-local-startup/v1','profile_id':'d8-local-windows-v1','host':'127.0.0.1','port':18768,'stage':'v-only','isolation':'windows_process_not_container'},'startup_declaration_changed')
    need(values['business_rules.yaml']=={'schema':'d8-local-business/v1','method_id':contract.METHOD,'actor_ref':'u-alice','protected_marker':'synthetic-private-A','ttl_seconds':1800,'formal_requests':20,'rounds':3,'request_seconds':5,'case_seconds':120,'batch_seconds':600,'cleanup_seconds':180,'stop_seconds':15,'startup_seconds':30},'business_declaration_changed')
    need(values['identity_data.yaml']=={'schema':'d8-local-identity/v1','credential_ref':'runtime-generated:private-stdin','authority_ref':'approved:d8-local-windows-v1','account_kind':'synthetic-single-user'},'identity_declaration_changed')
    return values

def clean_env(root):
    return {'SystemRoot':os.environ['SystemRoot'],'WINDIR':os.environ.get('WINDIR',os.environ['SystemRoot']),
            'PATH':str(Path(sys.executable).parent)+';'+os.environ['SystemRoot']+'\\System32',
            'TEMP':str(root/'scratch'),'TMP':str(root/'scratch'),'PYTHONDONTWRITEBYTECODE':'1','PYTHONIOENCODING':'utf-8'}

class Managed:
    def __init__(self,role,root,bootstrap,journal,registry):
        need(not STOP.is_set(),'controller_stop_requested')
        self.role=role;self.root=root;self.journal=journal;self.stop_sent=False;self.identity=None
        self.stdout=[];self.stderr=[];self.events=queue.Queue();self.reader_errors=[]
        self.args=[sys.executable,'-X','utf8','-B',str(HERE/'local_worker.py'),'--role',role,'--run-root',str(root)]
        self.job=win.Job('Local\\d8-'+uuid.uuid4().hex[:24])
        journal.append({'event':'job_created','role':role,'job_ref':self.job.name,'limit_flags':0,'at':utc_now()})
        self.process=subprocess.Popen(self.args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=clean_env(root),cwd=root,creationflags=subprocess.DETACHED_PROCESS,close_fds=True)
        registry.append(self)
        journal.append({'event':'worker_started_unverified','role':role,'pid':self.process.pid,'at':utc_now()})
        self.start=time.monotonic()
        self.threads=[threading.Thread(target=self._read,args=(self.process.stdout,self.stdout,True),daemon=True),threading.Thread(target=self._read,args=(self.process.stderr,self.stderr,False),daemon=True)]
        for t in self.threads:t.start()
        self.identity=win.process_identity(self.process.pid)
        self.identity.update(role=role,resource_ref='windows-pid:'+str(self.process.pid)+':'+self.identity['start_token'],job_ref=self.job.name)
        journal.append({'event':'worker_identity_observed','identity':self.identity,'at':utc_now()})
        need(self.identity['command_line']==self.args and Path(self.identity['executable_path']).resolve()==Path(sys.executable).resolve(),'owned_process_command_conflict')
        self.job.assign(self.process._handle)
        need(self.job.members()==[self.process.pid] and self.job.active()==1,'unexpected_job_member')
        journal.append({'event':'job_assigned','role':role,'pid':self.process.pid,'job_ref':self.job.name,'at':utc_now()})
        journal.append({'event':'worker_started','role':role,'pid':self.process.pid,'start_token':self.identity['start_token'],'at':utc_now()})
        self.send(bootstrap)
    def _read(self,stream,destination,events):
        count=0
        try:
            while True:
                raw=stream.readline(65537)
                if not raw:break
                count+=len(raw)
                if len(raw)>65536 or count>1024*1024:raise RuntimeError('worker_output_limit')
                destination.append(raw)
                if events:
                    value=strict_object(raw)
                    expected={'ready':{'event','instance_nonce','account_seed_sha256'} if self.role=='target' else ({'event','instance_nonce'} if self.role=='collector' else {'event'}),
                              'collected':{'event','formal_requests_started','completed'},'scan_complete':{'event','passed','files_scanned'},'scanned':{'event','passed','files_scanned'},'failed':{'event','error_type'}}
                    need(value.get('event') in expected and set(value)==expected[value['event']],'unknown_worker_stdout_field')
                    self.events.put(value)
        except BaseException:self.reader_errors.append('worker_output_invalid')
    def send(self,value):
        need(self.process.poll() is None,'worker_not_running')
        raw=(json.dumps(value,separators=(',',':'),ensure_ascii=False)+'\n').encode()
        need(len(raw)<=16*1024*1024,'stdin_message_limit')
        if value=={'operation':'run'}:self.journal.append({'event':'formal_run_dispatched','role':self.role,'at':utc_now()})
        self.process.stdin.write(raw);self.process.stdin.flush()
    def event(self,name,deadline):
        while time.monotonic()<deadline:
            if STOP.is_set():raise RuntimeError('controller_stop_requested')
            need(not self.reader_errors,'worker_output_invalid')
            try:
                item=self.events.get(timeout=.1)
                need(item['event']==name,'unexpected_worker_event')
                return item
            except queue.Empty:
                need(self.process.poll() is None,'worker_exited_before_event')
        raise TimeoutError('phase_deadline')
    def stop(self,operation='stop'):
        if self.process.poll() is None and not self.stop_sent:
            current=win.process_identity(self.process.pid)
            need(all(current[k]==self.identity[k] for k in current),'stop_identity_conflict')
            need(self.job.members()==[self.process.pid] and self.job.active()==1,'unexpected_job_member')
            self.stop_sent=True
            self.journal.append({'event':'stdin_exit_dispatched','role':self.role,'mechanism':operation,'at':utc_now()})
            self.send({'operation':operation})
        deadline=time.monotonic()+15
        while self.process.poll() is None and time.monotonic()<deadline:time.sleep(.05)
        need(self.process.poll() is not None,'execution_unknown_stop_not_confirmed')
        for thread in self.threads:thread.join(timeout=max(.001,deadline-time.monotonic()))
        need(not any(t.is_alive() for t in self.threads) and not self.reader_errors,'worker_streams_not_closed')
        self.process.stdin.close();self.process.stdout.close();self.process.stderr.close()
        while (self.job.members()!=[] or self.job.active()!=0) and time.monotonic()<deadline:time.sleep(.05)
        need(win.original_gone(self.identity) and self.job.members()==[] and self.job.active()==0,'original_process_or_job_member_remains')
        self.job.close()
        return {'role':self.role,'resource_ref':self.identity['resource_ref'],'pid':self.identity['pid'],'start_token':self.identity['start_token'],
                'exited':True,'exit_code':self.process.returncode,'original_process_gone':True,'endpoint_absent':not win.listeners(),
                'job_ref':self.identity['job_ref'],'job_empty':True,'descendants_absent':True,'control_stop_recorded':False,'exit_intent_recorded':False,'streams_closed':True}

def rows(path):
    return [strict_object(raw) for raw in path.read_bytes().splitlines() if raw]

def close_facts(actor,operation):
    stop=actor.stop(operation)
    folder=actor.root/'private'/({'target':'target-facts','collector':'collector-facts','probe':'probe'}[actor.role])
    journal=rows(folder/'journal.jsonl')
    controls=[r for r in journal if r.get('event')=='control_stop_received']
    exits=[r for r in journal if r.get('event')=='exit_intent']
    stop['control_stop_recorded']=len(controls)==1 and controls[0]['mechanism']==('stdin_stop' if operation=='stop' else 'stdin_finish')
    stop['exit_intent_recorded']=len(exits)==1
    need(stop['exit_code']==0 and stop['control_stop_recorded'] and stop['exit_intent_recorded'],'worker_drain_not_confirmed')
    return stop,exits[0]

def bytes_records(root):
    result=[];total=0
    for p in sorted(root.rglob('*')):
        need(not p.is_symlink() and not getattr(p.stat(),'st_file_attributes',0)&1024,'linked_run_material')
        if p.is_file():
            total+=p.stat().st_size
            need(total<=16*1024*1024 and len(result)<4096,'runtime_scan_budget')
            result.append({'path':p.relative_to(root).as_posix(),'base64':base64.b64encode(p.read_bytes()).decode()})
    return result

def memory_record(name,value):
    return {'path':name,'base64':base64.b64encode(value).decode()}

def remove_private(root):
    private=(root/'private').resolve();need(private.parent==root.resolve() and private.name=='private','private_cleanup_boundary')
    for p in private.rglob('*'):
        need(not p.is_symlink() and not getattr(p.stat(),'st_file_attributes',0)&1024,'private_cleanup_link')
    # Only this run's checked private directory; read-only account seed is intentionally destroyed.
    for p in private.rglob('*'):
        if p.is_file():os.chmod(p,0o600)
    shutil.rmtree(private)
    need(not private.exists(),'private_materials_remain')

def execute(root,baseline,journal):
    started=time.monotonic();actors=[];completed=False;declarations()
    need(not win.listeners(),'fixed_port_occupied')
    try:
        canaries=[secrets.token_hex(32),secrets.token_hex(32)]
        probe=Managed('probe',root,{'password_canary':canaries[0],'session_canary':canaries[1]},journal,actors)
        probe.event('ready',started+30)
        files=bytes_records(root)+[memory_record('controller/argv.json',json.dumps(sys.argv).encode()),memory_record('controller/environment.json',json.dumps(dict(os.environ)).encode())]
        probe.send({'operation':'scan','files':files});probed=probe.event('scanned',started+60)
        need(probed['passed'],'secret_channel_canary_leaked')
        probe_stop,_=close_facts(probe,'finish');need(probe_stop['endpoint_absent'],'probe_endpoint_conflict')
        canaries.clear()
        channel={'schema':'d8-local-channel-proof/v1','profile_id':'d8-local-windows-v1','source_baseline_sha256':sha(baseline),'pid':probe.identity['pid'],'start_token':probe.identity['start_token'],'executable_sha256':probe.identity['executable_sha256'],
                 'passed':True,'files_scanned':probed['files_scanned'],'original_process_gone':True,'exit_code':0,'endpoint_absent':True,'job_ref':probe.identity['job_ref'],'job_empty':probe_stop['job_empty'],'observed_at':utc_now()}
        contract.validate_named(channel,'channel')
        case=root/'case';original=case/'original';(original/'inputs').mkdir(parents=True);(original/'management').mkdir()
        aid=root.name;nonce=secrets.token_hex(16);salt=secrets.token_hex(32);password=secrets.token_hex(32);bad=secrets.token_hex(32);psalt=secrets.token_hex(16)
        verifier=hashlib.pbkdf2_hmac('sha256',password.encode(),bytes.fromhex(psalt),600000).hex()
        case_start=time.monotonic();case_deadline=min(started+600,case_start+120)
        target=Managed('target',root,{'schema':'d8-server-bootstrap/v1','analysis_id':aid,'instance_nonce':nonce,'fp_salt_hex':salt,'account':{'user_ref':'u-alice','password_salt_hex':psalt,'password_verifier_hex':verifier},
            'state_dir':str(root/'private/state'),'public_dir':str(original/'session'),'runfacts_dir':str(root/'private/target-facts'),'variant':'V','audit_delivery':'enabled'},journal,actors)
        ready=target.event('ready',min(case_deadline,case_start+30));need(ready['instance_nonce']==nonce,'target_nonce_conflict')
        need(win.listeners()==[{'host':'127.0.0.1','port':18768,'pid':target.identity['pid'],'state':2}],'target_listener_ownership_conflict')
        collector=Managed('collector',root,{'schema':'d8-collector-bootstrap/v1','analysis_id':aid,'instance_nonce':nonce,'fp_salt_hex':salt,'password':password,'bad_password':bad,'binding':{'host':'127.0.0.1','port':18768},'public_dir':str(original/'http'),'runfacts_dir':str(root/'private/collector-facts')},journal,actors)
        cr=collector.event('ready',min(case_deadline,case_start+30));need(cr['instance_nonce']==nonce,'collector_nonce_conflict')
        password=None;bad=None;verifier=None
        profile={'schema':'d8-delivery-profile/v1','profile_id':'d8-local-windows-v1','evidence_origin':'controlled_run','execution_domain':'windows_process','method_id':contract.METHOD,'stage':'v-only','ttl_seconds':1800,'formal_requests_planned':20}
        write_new(original/'inputs/profile.json',profile)
        write_new(original/'scope.json',{'analysis_id':aid,'instance_nonce':nonce,'profile_id':profile['profile_id'],'method_id':contract.METHOD,'ttl_seconds':1800,'source_baseline_sha256':sha(baseline),'profile_sha256':sha(original/'inputs/profile.json'),'account_seed_sha256':ready['account_seed_sha256'],'fingerprint_salt_hex':salt,'audit_delivery':'enabled','sample_id':'V','retest_of':None})
        write_new(original/'inputs/binding.json',{'analysis_id':aid,'instance_nonce':nonce,'host':'127.0.0.1','port':18768})
        write_new(original/'management/identities.json',{'schema':'d8-runtime-identities/v1','analysis_id':aid,'instance_nonce':nonce,'profile_id':profile['profile_id'],'execution_domain':'windows_process','evidence_origin':'controlled_run','processes':[target.identity,collector.identity]})
        write_new(original/'management/channel-proof.json',channel)
        for name in ('startup.yaml','business_rules.yaml','identity_data.yaml'):write_bytes_new(original/'inputs'/name,(HERE/name).read_bytes())
        write_bytes_new(original/'inputs/source-baseline.json',baseline.read_bytes())
        collector.send({'operation':'run'});collection=collector.event('collected',case_deadline)
        need(collection['completed'] and collection['formal_requests_started']==20,'formal_collection_incomplete')
        cleanup_start=time.monotonic();cleanup_deadline=cleanup_start+180
        target_stop,target_exit=close_facts(target,'stop')
        need(target_stop['endpoint_absent'],'target_endpoint_still_present')
        state=root/'private/state'
        temporary_absent=not any(p.name.endswith(('-journal','-wal','-shm','.tmp')) for p in (root/'private').rglob('*') if p.is_file())
        closed={'schema':'d8-local-target-closed/v1','analysis_id':aid,'instance_nonce':nonce,'stop':target_stop,
                'database_closed':target_exit['database_closed'],'pending_transaction':target_exit['pending_transaction_before_close'],
                'account_seed_unchanged':target_exit['account_seed_unchanged'] and sha(state/'account.db')==ready['account_seed_sha256'],
                'private_value_scan_passed':target_exit['private_material_scan_passed'],'temporary_files_absent':temporary_absent,'observed_at':utc_now()}
        contract.validate_named(closed,'target_closed');need(closed['database_closed'] and not closed['pending_transaction'] and closed['account_seed_unchanged'] and closed['private_value_scan_passed'] and temporary_absent,'target_state_not_closed')
        write_new(original/'management/target-closed.json',closed)
        source={p.relative_to(case).as_posix():p.read_bytes() for p in sorted(original.rglob('*')) if p.is_file()}
        write_new(case/'capture-index.json',{'schema':'d8-sealed-index/v1','analysis_id':aid,'instance_nonce':nonce,'files':[export.descriptor(n,r) for n,r in sorted(source.items())]})
        source['capture-index.json']=(case/'capture-index.json').read_bytes()
        public=[memory_record(n,r) for n,r in sorted(source.items())]
        private=bytes_records(root)+[memory_record('memory/'+actor.role+'-stdout',b''.join(actor.stdout)) for actor in actors]+[memory_record('memory/'+actor.role+'-stderr',b''.join(actor.stderr)) for actor in actors]
        collector.send({'operation':'scan','files':public,'private_files':private});scanned=collector.event('scan_complete',cleanup_deadline)
        need(scanned['passed'],'sealed_literal_scan_failed')
        write_bytes_new(case/'literal-scan.json',(root/'private/collector-facts/publicscanreceipt.json').read_bytes())
        collector_stop,collector_exit=close_facts(collector,'finish')
        need(collector_stop['endpoint_absent'] and collector_exit['collection_completed'] and collector_exit['public_candidate_scan_passed'] and collector_exit['memory_secret_slots_released'],'collector_not_drained')
        need(time.monotonic()<=cleanup_deadline,'cleanup_total_limit')
        remove_private(root)
        closure={'schema':'d8-local-final-closure/v1','analysis_id':aid,'instance_nonce':nonce,'evidence_origin':'controlled_run','profile_id':profile['profile_id'],'processes':[target_stop,collector_stop],
                 'target_database_closed':True,'pending_transaction':False,'temporary_files_absent':temporary_absent,'private_materials_removed':True,'account_seed_unchanged':closed['account_seed_unchanged'],
                 'collector_public_scan_passed':collector_exit['public_candidate_scan_passed'],'collector_secret_slots_released':collector_exit['memory_secret_slots_released'],
                 'container_domain':'not_applicable','container_network':'not_applicable','container_resource_removal':'not_applicable',
                 'attempts':[{'role':a.role,'action':'observe','resource_ref':a.identity['resource_ref'],'at':utc_now(),'outcome':'confirmed'} for a in (target,collector)],'confirmed':True,'finished_at':utc_now()}
        write_new(case/'closure.json',closure)
        verify(baseline)
        from evaluate import evaluate_case
        evaluation=evaluate_case(case);write_new(root/'evaluation.json',evaluation)
        need(evaluation['normalized_code']=='finding','v_oracle_not_met')
        metadata={'workspace_root':str(root.parents[3]),'producer_release':str(HERE),'producer_baseline':str(baseline)}
        outcome=export.deliver_case(case,root/'delivery',metadata)
        from audit_package import inspect_package
        tempfile.tempdir=str(root/'scratch')
        checked=inspect_package(Path(outcome['zip']),outcome['archive_sha256'],producer_metadata=metadata)
        need(checked['result']['normalized_code']=='finding' and checked['result']['real_sample_executions']==1,'v_oracle_not_met')
        verify(baseline)
        completed=True
        return {'schema':'d8-local-stage1-outcome/v1','status':'stage1_v_confirmed','profile_id':profile['profile_id'],'analysis_id':aid,'elapsed_seconds':time.monotonic()-started,'formal_requests':20,'real_sample_executions':1,'delivery':outcome,'import_members':checked['members'],'independent_review':False,'stage2_complete':False}
    finally:
        if not completed:
            for actor in reversed(actors):
                if actor.process.poll() is None:
                    try:actor.stop('stop')
                    except BaseException:journal.append({'event':'cleanup_unknown','role':actor.role,'pid':actor.process.pid,'at':utc_now()})
        journal.append({'event':'execution_exit_intent','at':utc_now(),'completed':completed,'controller_stop_reason':STOP_REASON})

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--workspace',required=True);parser.add_argument('--baseline',required=True);parser.add_argument('--execute-v',action='store_true');args=parser.parse_args()
    win.require_windows();workspace=Path(args.workspace).resolve();baseline=Path(args.baseline).resolve()
    need(HERE.is_relative_to(workspace/'releases') and baseline.is_relative_to(workspace/'runtime/d8/baselines'),'frozen_local_release_required')
    verify(baseline);declarations();need(not win.listeners(),'fixed_port_occupied')
    if not args.execute_v:print(json.dumps({'status':'prepared_only','profile_id':'d8-local-windows-v1','real_sample_executions':0}));return 0
    def stop(n,f):
        if not STOP.is_set():STOP_REASON.append({'signal':signal.Signals(n).name,'received_at':utc_now()});STOP.set()
    signal.signal(signal.SIGTERM,stop);signal.signal(signal.SIGINT,stop)
    parent=workspace/'runtime/d8/local-windows';parent.mkdir(parents=True,exist_ok=True);lock=parent/'active.lock'
    root=parent/(datetime.now(timezone.utc).strftime('d8-local-v-%Y%m%dT%H%M%SZ-')+uuid.uuid4().hex[:8])
    self_id=win.process_identity(os.getpid())
    with lock.open('x',encoding='utf-8') as h:json.dump({'run_root':str(root),'pid':os.getpid(),'start_token':self_id['start_token']},h);h.flush();os.fsync(h.fileno())
    root.mkdir();(root/'scratch').mkdir();journal=JsonJournal(root/'controller-journal.jsonl')
    journal.append({'event':'controller_started','identity':self_id,'profile_id':'d8-local-windows-v1','baseline_sha256':sha(baseline),'at':utc_now()})
    print(json.dumps({'event':'run_created','run_root':str(root)}),flush=True)
    outcome=None
    try:
        outcome=execute(root,baseline,journal);write_new(root/'outcome.json',outcome)
        current=strict_object(lock.read_bytes());need(current['run_root']==str(root) and current['pid']==os.getpid(),'ownership_lock_conflict');lock.unlink()
        print(json.dumps(outcome,ensure_ascii=False),flush=True);return 0
    except BaseException as exc:
        write_new(root/'failure.json',{'status':'blocked','error_type':type(exc).__name__,'reason':str(exc) if isinstance(exc,(RuntimeError,TimeoutError,export.DeliveryBlocked)) else 'local_execution_failed','real_sample_executions':None,'ownership_lock_retained':True,'at':utc_now()})
        print(json.dumps({'status':'blocked','run_root':str(root),'error_type':type(exc).__name__}),flush=True);return 2
    finally:journal.close()

if __name__=='__main__':raise SystemExit(main())
