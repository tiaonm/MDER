"""One approved historical post-closure lock archive. No target/process control."""
from pathlib import Path
from ctypes import wintypes as wt
import argparse
import ctypes as ct
import hashlib
import json
import sys
from datetime import datetime,timezone
import local_runtime as rt
import windows_facts as win
from common import write_new

REL='runtime/d8/local-windows-stage2/batch-20261025T134602Z-5b0ba31e'
CHILD='d8-v-d5feb515f4ee'

def need(value,reason):
    if not value:raise RuntimeError(reason)

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def read(p):return json.loads(p.read_bytes())

def verify_original_files(workspace,record):
    for name,digest in record['files'].items():
        need(name.startswith(REL+'/'),'foreign_resolution_path')
        path=(workspace/name).resolve();need(path.is_relative_to(workspace/REL),'resolution_path_escape')
        need(path.is_file() and not path.is_symlink() and sha(path)==digest,'original_bytes_changed')

def inspect(workspace):
    fixed=read(Path(__file__).parent/'closed-export-resolution.json')
    approval=workspace/'runtime/d8/approvals/closed-export-20261025/approval.json'
    need(sha(approval)==fixed['approval_sha256'],'approval_changed')
    record=fixed['observation'];verify_original_files(workspace,record)
    batch=workspace/REL;case=batch/CHILD;lock=workspace/'runtime/d8/local-windows/active.lock'
    need(not (batch/'resolution.json').exists() and not (batch/'active-lock.retired.json').exists(),'already_resolved_or_partial')
    oldbase=workspace/'runtime/d8/baselines/d8-local-0.2.0rc1.json';oldkit=workspace/'releases/d8-local-0.2.0rc1'
    need(sha(oldbase)=='73d8dbed1834ef1f95e2831fa1ad0c911aff3f34d7a14a1476875fbd78cc4df3','original_baseline_changed')
    need(rt.full_map(oldkit)==read(oldbase)['files'],'original_release_changed')
    need(lock.is_file() and not lock.is_symlink() and sha(lock)==record['lock_sha256'],'lock_bytes_changed')
    owner=read(lock);need(owner['run_root']==str(batch),'lock_owner_changed')
    need(read(batch/'failure.json')['completed_cases']==[] and read(case/'failure.json')['reason']=='missing_or_invalid_export_fact:KeyError','different_original_failure')
    need(read(case/'case/closure.json')==record['closure'] and record['closure']['confirmed'],'original_closure_changed')
    need(not (case/'private').exists() and not (batch/'private').exists() and not (case/'delivery').exists(),'private_or_delivery_state_changed')
    need(all(not p.is_file() for p in (case/'scratch').rglob('*')),'temporary_file_remains')
    need(len(list(batch.glob('d8-*')))==1,'unexpected_case_or_resource')
    current=[]
    for p in record['processes']:
        gone=win.original_gone(p);need(gone,'original_process_not_gone');current.append({'pid':p['pid'],'start_token':p['start_token'],'original_gone':gone})
    need(not win.listeners(),'fixed_listener_remains')
    k=win.kernel();k.OpenJobObjectW.argtypes=[wt.DWORD,wt.BOOL,wt.LPCWSTR];k.OpenJobObjectW.restype=wt.HANDLE
    jobs=[]
    for p in record['jobs']:
        ct.set_last_error(0);h=k.OpenJobObjectW(4,False,p['job_ref']);error=ct.get_last_error()
        if h:k.CloseHandle(h)
        need(not h and error==2,'owned_job_absence_not_proven');jobs.append({'job_ref':p['job_ref'],'absent':True,'error':2})
    collection=read(case/'case/original/http/collection.json');need(collection['completed'] and collection['formal_requests_started']==20,'original_collection_incomplete')
    return fixed,record,current,jobs,lock

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--workspace',required=True);parser.add_argument('--baseline',required=True);parser.add_argument('--apply',action='store_true');args=parser.parse_args()
    workspace=Path(args.workspace).resolve();baseline=Path(args.baseline).resolve();rt.verify(baseline)
    need(Path(__file__).resolve().parent.is_relative_to(workspace/'releases') and baseline.is_relative_to(workspace/'runtime/d8/baselines'),'frozen_resolution_required')
    fixed,record,current,jobs,lock=inspect(workspace)
    if not args.apply:print(json.dumps({'status':'ready_to_archive_only','new_business_actions':0}));return
    batch=workspace/REL;raw=lock.read_bytes()
    resolution={'schema':'d8-postclosed-export-resolution/v1','status':'physical_clean_export_failed','at':datetime.now(timezone.utc).isoformat(),'original_baseline_sha256':'73d8dbed1834ef1f95e2831fa1ad0c911aff3f34d7a14a1476875fbd78cc4df3','resolver_baseline_sha256':sha(baseline),'original_files':record['files'],'original_lock_sha256':record['lock_sha256'],'current_processes':current,'current_jobs':jobs,'listener_absent':True,'private_directories_absent':True,'historical_failure_unchanged':True,'published_original_delivery':False,'new_business_actions':0,'scope':'only named RC1 post-closure export failure; not a generic unknown resolver'}
    write_new(batch/'resolution.json',resolution)
    need(lock.read_bytes()==raw and sha(lock)==record['lock_sha256'],'lock_changed_before_archive')
    destination=batch/'active-lock.retired.json';need(not destination.exists(),'archive_exists');lock.rename(destination)
    need(destination.read_bytes()==raw and not lock.exists(),'archive_not_confirmed')
    write_new(batch/'resolution-archive.json',{'schema':'d8-lock-archive/v1','at':datetime.now(timezone.utc).isoformat(),'lock_archived':True,'archive_sha256':sha(destination),'new_business_actions':0})
    print(json.dumps({'status':'physical_clean_export_failed','lock_archived':True,'new_business_actions':0}))

if __name__=='__main__':main()
