"""Closed RC7-gpg-v1 audit gate, not a service executor or shutdown ACK.

Actual lifecycle identities have not been produced. --execute therefore fails
before task I/O until the two protected phase records are explicitly bound.
Even a validated audit does not prove a live PID/cgroup/listener has stopped.
"""
from __future__ import annotations
import argparse
import json

VERSION='0.4.0rc7'
BASELINE='8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53'
PHASE_BINDINGS={'first-supervisor':None,'final-pair':None}
PER_RUN={
 'run_manifest_profile_scope_and_original_release_bound','one_task_one_attempt_and_active_parent_operation_chain',
 'closed_run_task_attempt_operation_states_and_deadline_mirror','event_cas_versions_contiguous_and_match_entity_projection',
 'registered_revisions_and_plans_bind_original_complete_release','stable_operation_claim_and_unique_frozen_action_order',
 'signed_resolved_receipt_binds_original_pid_starttime_listener_and_real_cleanup',
 'unknown_liability_is_not_hidden_and_closed_target_lock_is_released','final_outcome_uses_committed_service_event_order_g12',
 'five_levels_two_units_use_exact_action_ledger_and_settle_once','observation_index_resolves_committed_same_scope_attempt_target_source',
 'original_signed_intake_and_committed_manifest_all_file_bytes_match','completion_artifact_set_versions_uploads_have_same_scope_original_bytes',
 'normal_rc7_unique_original_receipt_intake_observation_and_no_management_resolution',
 'normal_rc7_original_private_intake_and_raw_supervisor_receipt_journal_match_committed_facts',
 'normal_rc7_flow_retest_uses_single_same_scope_source_and_original_observation',
 'normal_rc7_gpg_original_pytest_node_really_passes_without_junit_errors_or_skips'}
GLOBAL={
 'frozen_platform_complete_files_match_original_baseline','audit_transaction_is_repeatable_read_and_read_only',
 'control_role_has_no_superuser_or_ddl_privilege','d4_immutable_tables_deny_mutating_privileges',
 'requested_runs_exist_in_explicit_scopes_and_d4_profile','no_unresolved_run_is_hidden_in_selected_scopes',
 'all_scoped_budget_accounts_match_action_ledgers_and_remaining_reservations',
 'both_original_third_party_sources_and_three_yaml_unchanged_before_after','full46_frozen_platform_map_unchanged_after_audit',
 'selection_settings_and_auditor_original_bytes_unchanged',
 'approved_gpg_environment_official_debs_and_original_python_files_bound',
 'prior_paperless_failures_retained_without_counting_them_in_new_exit'}

def require(value,message):
 if not value:raise ValueError(message)
def validate_audit(value):
 require(value.get('schema')=='d4-rc7-gpg-final-database-audit/v1' and value.get('platform_version')==VERSION
  and value.get('baseline_sha256')==BASELINE and value.get('platform_files')==46 and value.get('environment_revision')=='rc7-gpg-v1'
  and value.get('phase') in {'first-project','both-projects'} and value.get('exit_satisfied') is True and not value.get('fatal_error'),
  'complete new-environment RC7 audit required')
 count=4 if value['phase']=='first-project' else 7;scopes=1 if count==4 else 2
 runs=value.get('run_ids',[]);rows=value.get('runs',[]);checks=value.get('checks',[])
 require(len(runs)==len(set(runs))==len(rows)==count and len(value.get('scope_ids',[]))==len(set(value['scope_ids']))==scopes,
  'exact new four/seven Runs and one/two Scopes required')
 require({row['run_id'] for row in rows}==set(runs) and all(row.get('execution_state')=='completed' and row.get('cleanup_state')=='cleaned' for row in rows),
  'error/cancelled/unresolved Run cannot satisfy the normal project exit')
 require(value.get('summary')=={'passed':count*len(PER_RUN)+len(GLOBAL),'failed':0}
  and len(checks)==count*len(PER_RUN)+len(GLOBAL) and all(c.get('status')=='passed' for c in checks),'all named exit checks must pass')
 shared=[c for c in checks if c.get('run_id') is None]
 require(len(shared)==len(GLOBAL) and {c['name'] for c in shared}==GLOBAL,'global original-source/environment/ledger checks missing')
 for run in runs:
  selected=[c for c in checks if c.get('run_id')==run]
  require(len(selected)==len(PER_RUN) and {c['name'] for c in selected}==PER_RUN,'per-Run signature/bytes/CAS/oracle checks missing')
 return value

def main(argv=None):
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--phase',choices=tuple(PHASE_BINDINGS),default='first-supervisor');parser.add_argument('--execute',action='store_true');args=parser.parse_args(argv)
 if not args.execute:print(json.dumps({'prepared_only':True,'task_reads':0,'task_writes':0,'network_requests':0,'service_actions':0,'actual_identities_bound':False}));return 0
 require(PHASE_BINDINGS[args.phase] is not None,'actual service identities and completed audit are not yet bound; no task I/O')
 # No generic service executor is exposed by this gate. The trusted lifecycle
 # operator must verify its exact handles and fresh OS/transaction facts.
 raise ValueError('only audit validation is implemented; no service shutdown or retirement dispatched')
if __name__=='__main__':raise SystemExit(main())
