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
    need(values['startup.yaml']=={'schema':'d8-local-startup/v1','profile_id':'d8-local-windows-v2','host':'127.0.0.1','port':18768,'stage':'four-case','isolation':'windows_process_not_container'},'startup_declaration_changed')
    need(values['business_rules.yaml']=={'schema':'d8-local-business/v1','method_id':contract.METHOD,'actor_ref':'u-alice','protected_marker':'synthetic-private-A','ttl_seconds':1800,'formal_requests':20,'rounds':3,'request_seconds':5,'case_seconds':120,'batch_seconds':600,'cleanup_seconds':180,'stop_seconds':15,'startup_seconds':30},'business_declaration_changed')
    need(values['identity_data.yaml']=={'schema':'d8-local-identity/v1','credential_ref':'runtime-generated:private-stdin','authority_ref':'approved:d8-local-windows-v2','account_kind':'synthetic-single-user'},'identity_declaration_changed')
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
                    expected={'ready':{'event','instance_nonce','account_seed_sha256','target_source_sha256'} if self.role=='target' else ({'event','instance_nonce'} if self.role=='collector' else {'event'}),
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

