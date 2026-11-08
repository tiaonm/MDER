"""Approved RC2 pre-bootstrap target case; never acts on PPID-only processes."""
import argparse
import json
from pathlib import Path
import sqlite3
import local_runner as runner
from common import strict_object,utc_now,write_new
from narrow_resolution import verify_originals,require_pid_absent
import windows_facts as win

def validate_rc2_journal(journal):
    expected=['worker_started_unverified','worker_identity_observed','worker_started','stdin_exit_dispatched','worker_started_unverified','worker_identity_observed','cleanup_unknown','execution_exit_intent']
    runner.need([x['event'] for x in journal]==expected,'rc2_original_workflow_changed')
    probe,target=journal[1]['identity'],journal[5]['identity']
    runner.need(probe['role']=='probe' and probe['pid']==8656 and probe['start_token']=='134374047469809570' and target['role']=='target' and target['pid']==27660 and target['start_token']=='134374047473251891','rc2_original_identity_changed')
    runner.need(journal[3]['mechanism']=='finish' and journal[6]['role']=='target' and journal[7]['completed'] is False,'rc2_not_prebootstrap_failure')
    return probe,target

def main():
    p=argparse.ArgumentParser();p.add_argument('--workspace',required=True);p.add_argument('--baseline',required=True);p.add_argument('--execute-resolution',action='store_true');args=p.parse_args()
    workspace=Path(args.workspace).resolve();baseline=Path(args.baseline).resolve();runner.need(runner.HERE.is_relative_to(workspace/'releases') and baseline.is_relative_to(workspace/'runtime/d8/baselines'),'frozen_resolution_required');runner.verify(baseline)
    config=strict_object((runner.HERE/'prebootstrap-rc2-resolution.json').read_bytes());old=(workspace/config['original_run']).resolve();lock=workspace/'runtime/d8/local-windows/active.lock';retired=old/'active-lock.retired.json';resolution=old/'resolution.json';archive=old/'resolution-archive.json'
    runner.need(old.is_relative_to(workspace/'runtime/d8/local-windows'),'fixed_original_root_required')
    if resolution.exists():
        runner.need(retired.exists() and archive.exists() and not lock.exists(),'rc2_archive_pending')
        verify_originals(workspace,config,retired);runner.need(not (old/'private/probe/probe.db').exists(),'private_verifier_remains')
        print(json.dumps({'status':'existing_resolution_only','new_business_actions':0,'resolution':str(resolution)}));return
    verify_originals(workspace,config)
    failure=strict_object((old/'failure.json').read_bytes());runner.need(failure['reason']=='unexpected_worker_child' and failure['ownership_lock_retained'],'unexpected_failure')
    probe,target=validate_rc2_journal(runner.rows(old/'controller-journal.jsonl'))
    for pid in (probe['pid'],target['pid'],config['controller_pid']):require_pid_absent(pid)
    runner.need(not win.listeners(),'fixed_listener_remains')
    private=old/'private/probe';runner.need(private.resolve().parent==old/'private','private_path_conflict')
    runner.need({p.relative_to(old/'private').as_posix() for p in (old/'private').rglob('*') if p.is_file()}=={'probe/probe.db','probe/scan.json','probe/journal.jsonl'},'unexpected_private_material')
    runner.need(not any(p.is_file() for p in (old/'case').rglob('*')),'business_or_target_material_exists')
    scan=strict_object((private/'scan.json').read_bytes());events=runner.rows(private/'journal.jsonl')
    runner.need(scan['passed'] and not scan['finding_indexes'] and scan['secret_slots_checked']==2 and [e['event'] for e in events]==['control_stop_received','exit_intent'] and events[0]['mechanism']=='stdin_finish' and events[1]['secret_reference_slots_released'],'probe_not_drained')
    db=private/'probe.db';runner.need(runner.sha(db)==config['private_verifier_sha256'],'private_verifier_changed')
    con=sqlite3.connect(db.as_uri()+'?mode=ro',uri=True)
    try:runner.need(con.execute('SELECT length(value),typeof(value) FROM verifier').fetchall()==[(64,'text')],'unexpected_verifier_database')
    finally:con.close()
    facts={'original_target_currently_unassigned':True,'original_probe_currently_unassigned':True,'original_controller_currently_unassigned':True,'fixed_listener_absent':True,'target_bootstrap_not_reached_under_original_frozen_code':True,'probe_scan_and_exit_closed':True,'ppid_only_records_unclassified':win.descendants(target['pid']),'ppid_records_are_not_claimed_owned_or_stopped':True,'target_and_collector_http_requests':0,'observed_at':utc_now()}
    if not args.execute_resolution:print(json.dumps({'status':'prepared_only','facts':facts}));return
    copied=old/'resolution-source';copied.mkdir(exist_ok=False)
    for name in ('scan.json','journal.jsonl'):
        raw=(private/name).read_bytes();runner.write_bytes_new(copied/name,raw);runner.need(runner.sha(copied/name)==runner.sha(private/name),'metadata_copy_changed')
    write_new(resolution,{'schema':'d8-local-rc2-resolution/v1','original_run':config['original_run'],'original_baseline_sha256':config['original_baseline_sha256'],'resolution_baseline_sha256':runner.sha(baseline),'original_facts':config['files'],'observed_facts':facts,'limitation':'limited trusted pre-bootstrap source and current OS absence; original PPID record ownership cannot be reconstructed; not a generic process-tree stop proof','old_failure_preserved':True,'business_success':False,'new_business_actions':0,'private_verifier_sha256_before_destruction':config['private_verifier_sha256'],'independent_signature':False,'at':utc_now()})
    runner.need(db.resolve().parent==private.resolve() and runner.sha(db)==config['private_verifier_sha256'],'private_destruction_boundary');db.unlink()
    # Keep both original metadata files and byte-for-byte copies; only the private DB is destroyed.
    runner.need(lock.resolve().parent==workspace/'runtime/d8/local-windows' and retired.resolve().parent==old and runner.sha(lock)==config['files']['runtime/d8/local-windows/active.lock'] and not retired.exists(),'lock_archive_conflict')
    lock.rename(retired)
    write_new(archive,{'schema':'d8-local-rc2-resolution-archive/v1','resolution_sha256':runner.sha(resolution),'retired_lock_sha256':runner.sha(retired),'lock_archived':not lock.exists(),'private_verifier_removed':not db.exists(),'private_scan_and_journal_preserved':True,'at':utc_now()})
    print(json.dumps({'status':'limited_rc2_resolution_archived','resolution':str(resolution),'new_business_actions':0}));return

if __name__=='__main__':
    try:main()
    except BaseException as exc:
        print(json.dumps({'status':'blocked','error_type':type(exc).__name__,'reason':str(exc) if isinstance(exc,RuntimeError) else 'rc2_resolution_input_failure'}));raise SystemExit(2)
