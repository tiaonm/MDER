"""One approved pre-bootstrap local probe disposition; no signals or business calls."""
import argparse
import ctypes
import json
from pathlib import Path
import sys
from common import strict_object,utc_now,write_new
import local_runner as runner
import windows_facts as win

def verify_originals(workspace,config,archived_lock=None):
    runner.need(config['schema']=='d8-local-prebootstrap-resolution/v1','resolution_profile_changed')
    for name,digest in config['files'].items():
        source=archived_lock if archived_lock is not None and name=='runtime/d8/local-windows/active.lock' else workspace/name
        runner.need(runner.sha(source)==digest,'original_fact_changed')
    oldbase=workspace/config['original_baseline'];declared=strict_object(oldbase.read_bytes())
    runner.need(runner.sha(oldbase)==config['original_baseline_sha256'],'original_baseline_changed')
    runner.need(runner.full_map(workspace/config['original_release'])==declared['files'],'original_release_changed')

def require_pid_absent(pid):
    k=win.kernel();h=k.OpenProcess(0x1000,False,pid)
    if h:k.CloseHandle(h);raise RuntimeError('original_pid_currently_assigned')
    runner.need(ctypes.get_last_error()==87,'pid_query_not_authoritative_absence')

def validate_journal(journal,failure):
    runner.need(failure['reason']=='unexpected_worker_child' and failure['status']=='blocked' and failure['ownership_lock_retained'] is True,'unexpected_original_failure')
    runner.need([x['event'] for x in journal]==['worker_started_unverified','cleanup_unknown','execution_exit_intent'],'bootstrap_or_other_action_may_have_run')
    runner.need(journal[0]['role']==journal[1]['role']=='probe' and journal[0]['pid']==journal[1]['pid']==20780,'unexpected_original_resource')
    runner.need(journal[2]['completed'] is False,'original_business_completion_conflict')

def inspect(workspace,config):
    verify_originals(workspace,config);old=(workspace/config['original_run']).resolve()
    runner.need(old.is_relative_to(workspace/'runtime/d8/local-windows'),'fixed_original_root_required')
    failure=strict_object((old/'failure.json').read_bytes());journal=runner.rows(old/'controller-journal.jsonl');validate_journal(journal,failure)
    runner.need({p.name for p in old.iterdir()}=={'failure.json','controller-journal.jsonl','scratch'} and (old/'scratch').is_dir() and not any((old/'scratch').iterdir()),'unexpected_run_material')
    require_pid_absent(config['probe_pid']);require_pid_absent(config['controller_pid'])
    runner.need(not win.descendants(config['probe_pid']) and not win.listeners(),'remaining_child_or_listener')
    return {'probe_pid_currently_unassigned':True,'controller_pid_currently_unassigned':True,'current_descendant_records_empty':True,'fixed_port_listener_absent':True,'private_or_business_material_absent':True,'bootstrap_dispatch_not_reached_under_original_frozen_code':True,
            'original_probe_creation_time':'not_recorded_not_reconstructed','original_console_child_identity':'not_recorded_not_reconstructed','observation_limit':'finite trusted pre-bootstrap source and current Win32 facts, not a generic process-tree proof','observed_at':utc_now()}

def main():
    p=argparse.ArgumentParser();p.add_argument('--workspace',required=True);p.add_argument('--baseline',required=True);p.add_argument('--execute-resolution',action='store_true');args=p.parse_args()
    workspace=Path(args.workspace).resolve();baseline=Path(args.baseline).resolve()
    runner.need(runner.HERE.is_relative_to(workspace/'releases') and baseline.is_relative_to(workspace/'runtime/d8/baselines'),'frozen_resolution_release_required')
    runner.verify(baseline);config=strict_object((runner.HERE/'prebootstrap-resolution.json').read_bytes());old=workspace/config['original_run'];lock=workspace/'runtime/d8/local-windows/active.lock';retired=old/'active-lock.retired.json';resolution=old/'resolution.json';archive=old/'resolution-archive.json'
    if resolution.exists():
        runner.need(retired.exists() and archive.exists() and not lock.exists() and runner.sha(retired)==config['files']['runtime/d8/local-windows/active.lock'],'resolution_archive_pending_or_changed')
        verify_originals(workspace,config,retired)
        print(json.dumps({'status':'existing_resolution_only','resolution':str(resolution),'new_business_actions':0}));return
    facts=inspect(workspace,config)
    if not args.execute_resolution:print(json.dumps({'status':'resolution_prepared_only','facts':facts,'new_business_actions':0}));return
    value={'schema':'d8-local-resolution/v1','original_run':config['original_run'],'original_baseline_sha256':config['original_baseline_sha256'],'resolution_baseline_sha256':runner.sha(baseline),'original_facts':config['files'],'observed_facts':facts,'disposition':'limited_prebootstrap_current_absence_confirmed','old_failure_preserved':True,'business_success':False,'new_business_actions':0,'independent_signature':False,'lock_archive':'separate durable observation follows','at':utc_now()}
    write_new(resolution,value)
    runner.need(lock.resolve().parent==workspace/'runtime/d8/local-windows' and retired.resolve().parent==old.resolve(),'archive_path_conflict')
    runner.need(runner.sha(lock)==config['files']['runtime/d8/local-windows/active.lock'] and not retired.exists(),'lock_changed_before_archive')
    lock.rename(retired)
    runner.need(not lock.exists() and runner.sha(retired)==config['files']['runtime/d8/local-windows/active.lock'],'lock_archive_not_confirmed')
    write_new(archive,{'schema':'d8-local-resolution-archive/v1','resolution_sha256':runner.sha(resolution),'retired_lock_sha256':runner.sha(retired),'lock_archived':True,'old_failure_status':'blocked','at':utc_now()})
    print(json.dumps({'status':'limited_resolution_archived','resolution':str(resolution),'new_business_actions':0}));return

if __name__=='__main__':
    try:main()
    except BaseException as exc:
        print(json.dumps({'status':'blocked','error_type':type(exc).__name__,'reason':str(exc) if isinstance(exc,RuntimeError) else 'resolution_input_failure'}));raise SystemExit(2)
