"""Fixed two-phase RC7 ready-service lifecycle; normal mTLS shutdown only.

Native host only, inert by default. This does not call Operator.stop, send a
signal, restart a service, repeat a shutdown, force remove, or mutate the DB.
The old stopped temporary Control is outside this exact two-handle profile.
"""
from __future__ import annotations
import argparse
import ctypes
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import sys
import time
from types import SimpleNamespace
from uuid import UUID

ROOT = Path('/srv/quality-platform-d4-6a76cca0b89a')
SOURCE = '8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53'
MANAGEMENT = '8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53'
AUDIT = None
AUDIT_SHA = None
ENVIRONMENT = ROOT/'environment-preparations/rc7-gpg-v1/20261024T113451Z-6ed7b66c/manifest.json'
ENVIRONMENT_SHA = 'c9ea6276df3a7fc0f72061be4020950efa273f9fd031daf0a81564dbe6769203'
AUDITOR = ROOT/'operator/gpg-audit-v1/audit_d4_rc7_gpg.py'
AUDITOR_SHA = '8c63885105da352d8ef3058a9537b1785d01c63897b84eaa57e19d230b566a05'
IMAGE = 'sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea'
GLOBAL = None
PINS = {
    ROOT/'operator/runtime-rc4/setup_d4_linux.py':'b746dd8789ce9a4b8787889d71d82d6bb58799c704b8417dd9213034a66b083c',
    ROOT/'operator/runtime-rc4/prepare_d4_profile.py':'ea4d757a000b76eccd2c092e63767dd335fe120fa238049052bb8e077dfa188b',
    ROOT/'operator/runtime-rc4/retire_d4_approved_supervisor.py':'3d654e362f25cd996a197394af3e65abfa938ddbf3a8903492b0d3b2f8465d07',
    ROOT/'operator/runtime-rc4/retire_d4_temporary_managers.py':'afbb51e46cd7403801b04965f4e6e2405296edf07c7f9cba6943f8e1f525faa3',
    ROOT/'operator/sigint-followup-v3/followup_d4_temporary_sigint.py':'dc32bbb32632816ea617a2a996eb3e1abcd7300c0f3aea5b0d029c7f667db247',
    ROOT/'operator/sigint-followup-v3/d4_management_quiescence.py':'5aaf2e52becb52e1bd59e089d6458255b5564e3be2c03888cc24d1018f6c6c0f',
}
HELPER_DIRECTORIES = (ROOT/'operator/sigint-followup-v3',ROOT/'operator/runtime-rc4')
SERVICES = ()
CONTROL = {**{'role': 'control', 'port': 18553, 'process': {'pid': 728701, 'starttime': 5060295}, 'handle': {'created': '2026-10-24T11:42:34.116758875Z', 'id': '116743603f2c0f90e424b85d22a04bbc3c3f11f66e15f0743c12566188cec99b', 'image': 'sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea', 'name': 'quality-d4-6a76cca0b89a-control', 'role': 'control'}, 'settings': '/srv/quality-platform-d4-6a76cca0b89a/control-secrets/rc7-gpg-v1/settings.ready-v1.json', 'settings_sha256': '484598a63c229b21fd19da98bb2d6871b16b2e7386e0359b06458173f69c82e0', 'started_sha256': '9a4f12957b74cc82e60c64eb5566615cc4d885aa593dbbb151fdd5d412812307', 'events': '/srv/quality-platform-d4-6a76cca0b89a/operator-events/20261024T114234Z-8bf36d05'},'settings':Path('/srv/quality-platform-d4-6a76cca0b89a/control-secrets/rc7-gpg-v1/settings.ready-v1.json'),'events':Path('/srv/quality-platform-d4-6a76cca0b89a/operator-events/20261024T114234Z-8bf36d05')}
FIRST_SUPERVISOR = {**{'role': 'supervisor-inventree', 'port': 18554, 'process': {'pid': 728794, 'starttime': 5060341}, 'handle': {'created': '2026-10-24T11:42:34.446669676Z', 'id': 'f65da059fb0e6288e99544f859dfcff69a8a5cc21589a2aa2059e33b7c81d92e', 'image': 'sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea', 'name': 'quality-d4-6a76cca0b89a-supervisor-inventree', 'role': 'supervisor-inventree'}, 'settings': '/srv/quality-platform-d4-6a76cca0b89a/supervisor-secrets/rc7-gpg-v1/inventree/settings.ready-v1.json', 'settings_sha256': 'ad5ff81e38ec9a404ce52b841b94df25b55e8cdd5d41d16556b5208b0086758a', 'started_sha256': '856e32b6cd4dfbce61cf0e459b4f93e22bee9bbb286285e877b273bf03679af6', 'events': '/srv/quality-platform-d4-6a76cca0b89a/operator-events/20261024T114234Z-2908731b'},'settings':Path('/srv/quality-platform-d4-6a76cca0b89a/supervisor-secrets/rc7-gpg-v1/inventree/settings.ready-v1.json'),'events':Path('/srv/quality-platform-d4-6a76cca0b89a/operator-events/20261024T114234Z-2908731b')}
FINAL_SUPERVISOR = {**{'role': 'supervisor-paperless', 'port': 18554, 'process': {'pid': 775860, 'starttime': 5238432}, 'handle': {'created': '2026-10-24T12:12:15.520340073Z', 'id': '6c25129db7788f58154bf566272e6d55454b8ff8ee5e135136cbfd8a4b4b2f68', 'image': 'sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea', 'name': 'quality-d4-6a76cca0b89a-supervisor-paperless', 'role': 'supervisor-paperless'}, 'settings': '/srv/quality-platform-d4-6a76cca0b89a/supervisor-secrets/rc7-gpg-v1/paperless/settings.ready-v1.json', 'settings_sha256': 'ff012c22f3229bd2deb55b12beae8397dd1a137f40abdb1b19a0a589406d81ee', 'started_sha256': '668b07604d3060171fd6cc76091a427ce44cd57aef9de90ff7fc850c1df386dc', 'events': '/srv/quality-platform-d4-6a76cca0b89a/operator-events/20261024T121215Z-09101dc8'},'settings':ROOT/'supervisor-secrets/rc7-gpg-v1/paperless/settings.ready-v1.json','events':ROOT/'operator-events/20261024T121215Z-09101dc8'}

def require(value, message):
    if not value:raise ValueError(message)

def hex_sha(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None

def canonical_uuid(value):
    try:return type(value) is str and str(UUID(value))==value
    except (ValueError,AttributeError):return False

def bound_service(row, role):
    require(type(row) is dict and set(row)=={'role','port','process','handle','settings','settings_sha256','started_sha256','events'},
        'actual fixed ready service identity not bound; no task IO')
    require(row['role']==role and row['port']==(18553 if role=='control' else 18554)
        and type(row['process']) is dict and set(row['process'])=={'pid','starttime'}
        and all(type(v) is int and v>0 for v in row['process'].values()),'actual original PID identity invalid')
    handle=row['handle']
    require(type(handle) is dict and set(handle)=={'id','created','image','name','role'} and hex_sha(handle['id'])
        and not handle['id'].startswith('742144') and handle['image']==IMAGE and handle['role']==role
        and handle['name']=='quality-d4-6a76cca0b89a-'+role and type(handle['created']) is str,
        'only new exact RC7 ready service handles allowed')
    require(datetime.fromisoformat(handle['created'].replace('Z','+00:00')).utcoffset() is not None,
        'original Docker Created timestamp required')
    settings=ROOT/('control-secrets/rc7-gpg-v1/settings.ready-v1.json' if role=='control'
        else 'supervisor-secrets/rc7-gpg-v1/'+role.removeprefix('supervisor-')+'/settings.ready-v1.json')
    require(row['settings']==settings and hex_sha(row['settings_sha256']) and hex_sha(row['started_sha256'])
        and type(row['events']) is type(ROOT) and row['events'].parent==ROOT/'operator-events'
        and re.fullmatch('[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}',row['events'].name),
        'actual ready startup/settings originals not bound; no task IO')
    return row

PHASE_PROOFS = {'first-supervisor': {'audit':None,'audit_sha256':None,'run_ids':None,'scope_ids':None}, 'final-pair': {'audit':ROOT/'database-audits/rc7-gpg-v1/both-projects/20261024T121559Z-54d9e17c/result.json','audit_sha256':'9e5eb41b0f3868b01dd0a4666fb84e837cdaf1931e377b3f0b7cebbabd757761','run_ids':['45a4c575-6d08-42e3-a309-ba6e9e173fe5', '8c7f4708-e34a-46d0-9331-dc74774c7a30', '5ebb6c36-8e65-49c1-b053-8710f0758425', '51e98ff3-b393-4782-8442-7a551dbd065b', '66a376a4-a034-4577-a4af-8c974013a96f', '7b9bc2ba-d87b-4ecb-bec7-2990f1a38e86', '3d68a363-097e-476a-9fd5-37c86e5e2428'],'scope_ids':['54a046a3-fa37-4113-a55b-cbbdbd5605f5', 'd1ed04e4-af2c-463c-816e-ac6dd751350d']}}
PER_RUN_CHECKS={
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
 'normal_rc7_gpg_original_pytest_node_really_passes_without_junit_errors_or_skips',
}
GLOBAL_CHECKS={
 'frozen_platform_complete_files_match_original_baseline','audit_transaction_is_repeatable_read_and_read_only',
 'control_role_has_no_superuser_or_ddl_privilege','d4_immutable_tables_deny_mutating_privileges',
 'requested_runs_exist_in_explicit_scopes_and_d4_profile','no_unresolved_run_is_hidden_in_selected_scopes',
 'all_scoped_budget_accounts_match_action_ledgers_and_remaining_reservations',
 'both_original_third_party_sources_and_three_yaml_unchanged_before_after','full46_frozen_platform_map_unchanged_after_audit',
 'selection_settings_and_auditor_original_bytes_unchanged',
 'approved_gpg_environment_official_debs_and_original_python_files_bound',
 'prior_paperless_failures_retained_without_counting_them_in_new_exit',
}

def select_phase(phase):
    global SERVICES,AUDIT,AUDIT_SHA,GLOBAL,REFERENCE,SUP_ROLE,EXPECTED_RUNS,EXPECTED_SCOPES,ACTIVE_PHASE
    require(phase in PHASE_PROOFS,'only the two fixed ready lifecycle phases allowed')
    proof=PHASE_PROOFS[phase]
    require(proof['audit'] is not None and hex_sha(proof['audit_sha256']) and proof['run_ids'] is not None
        and proof['scope_ids'] is not None,'actual completed Run/audit originals not bound; no task IO')
    require(type(proof['run_ids']) is list and len(proof['run_ids'])==(4 if phase=='first-supervisor' else 7)
        and len(set(proof['run_ids']))==len(proof['run_ids']) and all(canonical_uuid(v) for v in proof['run_ids']),
        'exact four/seven real Runs required')
    require(type(proof['scope_ids']) is list and len(proof['scope_ids'])==(1 if phase=='first-supervisor' else 2)
        and len(set(proof['scope_ids']))==len(proof['scope_ids']) and all(canonical_uuid(v) for v in proof['scope_ids']),
        'exact one/two real Scopes required')
    audit_phase='first-project' if phase=='first-supervisor' else 'both-projects'
    require(type(proof['audit']) is type(ROOT) and proof['audit'].name=='result.json'
        and proof['audit'].parent.parent==ROOT/'database-audits/rc7-gpg-v1'/audit_phase
        and re.fullmatch('[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}',proof['audit'].parent.name),
        'only fixed actual RC7 audit result allowed')
    require(type(ENVIRONMENT) is type(ROOT) and hex_sha(ENVIRONMENT_SHA)
        and ENVIRONMENT.name=='manifest.json' and ENVIRONMENT.parent.parent==ROOT/'environment-preparations/rc7-gpg-v1',
        'actual fixed ready environment not bound; no task IO')
    bound_service(CONTROL,'control')
    SERVICES=(bound_service(FIRST_SUPERVISOR,'supervisor-inventree'),) if phase=='first-supervisor' else (
        CONTROL,bound_service(FINAL_SUPERVISOR,'supervisor-paperless'))
    AUDIT,AUDIT_SHA=proof['audit'],proof['audit_sha256'];EXPECTED_RUNS=list(proof['run_ids'])
    EXPECTED_SCOPES=list(proof['scope_ids'])
    GLOBAL=ROOT/('service-handles/ready-rc7-gpg-v1-'+phase+'-mtls-shutdown.pending.json')
    REFERENCE='inventree' if phase=='first-supervisor' else 'paperless';SUP_ROLE='supervisor-'+REFERENCE;ACTIVE_PHASE=phase

def validate_audit(value):
    require(value.get('schema')=='d4-rc7-gpg-final-database-audit/v1' and value.get('platform_version')=='0.4.0rc7'
        and value.get('baseline_sha256')==SOURCE and value.get('platform_files')==46
        and value.get('phase')==('first-project' if ACTIVE_PHASE=='first-supervisor' else 'both-projects')
        and value.get('exit_satisfied') is True and not value.get('fatal_error') and value.get('summary',{}).get('failed')==0
        and value.get('auditor_sha256')==AUDITOR_SHA
        and set(value.get('scope_ids',[]))==set(EXPECTED_SCOPES)
        and len(value.get('scope_ids',[]))==len(EXPECTED_SCOPES) and set(value.get('run_ids',[]))==set(EXPECTED_RUNS)
        and len(value.get('run_ids',[]))==len(EXPECTED_RUNS) and len(value.get('runs',[]))==len(EXPECTED_RUNS),
        'actual complete frozen-platform database/evidence audit required')
    checks=value.get('checks',[])
    require(bool(checks) and all(row.get('status')=='passed' for row in checks),'incomplete or failed audit')
    require(value['summary']=={'passed':len(checks),'failed':0},'audit summary differs from real named records')
    shared=[row for row in checks if row.get('run_id') is None]
    require(len(shared)==len(GLOBAL_CHECKS) and {row['name'] for row in shared}==GLOBAL_CHECKS,'shared source/release/transaction/account audit incomplete')
    require({row['run_id'] for row in value['runs']}==set(EXPECTED_RUNS) and all(row['execution_state']=='completed'
        and row['cleanup_state']=='cleaned' and row['scope_id'] in EXPECTED_SCOPES for row in value['runs']), 'audit has unclosed Run')
    for run in EXPECTED_RUNS:
        selected=[row for row in checks if row.get('run_id')==run]
        require(len(selected)==len(PER_RUN_CHECKS) and {row['name'] for row in selected}==PER_RUN_CHECKS,'per-Run signature/evidence/CAS/ledger audit incomplete')
        binding=next(row['detail'] for row in selected if row['name']=='run_manifest_profile_scope_and_original_release_bound')
        require(binding['execution_platform_version']=='0.4.0rc7' and binding['execution_baseline_sha256']==SOURCE,'audit Run uses another platform')
    release=next(row['detail'] for row in checks if row['name']=='frozen_platform_complete_files_match_original_baseline')
    require(release['baseline_sha256']==SOURCE,'audit frozen baseline differs')
    return value

def native_mount(first, second):
    # Same native mount-ID + renameat2 preflight used by the final temporary
    # Control retirement. st_dev alone does not detect two bind mounts.
    def identity(path):
        matches=[]
        for line in Path('/proc/self/mountinfo').read_text().splitlines():
            cells=line.split();require(len(cells)>=10,'actual mount table required')
            point=cells[4]
            for old,new in [('\\040',' '),('\\011','\t'),('\\012','\n'),('\\134','\\')]:point=point.replace(old,new)
            if path==Path(point) or path.is_relative_to(Path(point)):matches.append((len(Path(point).parts),cells[0],point))
        require(matches,'native mount missing');return max(matches)
    left,right=identity(first),identity(second)
    require(left[1]==right[1] and first.stat().st_dev==second.stat().st_dev and hasattr(ctypes.CDLL(None),'renameat2'),
        'native no-replace archive crosses mounts or is unavailable')
    return {'source_mount_id':left[1],'destination_mount_id':right[1],'native_host':True}

def shutdown_once(client, port, deadline):
    require(type(port) is int and port in {18553,18554} and client['url']=='https://127.0.0.1:'+str(port),'only the two fixed RC7 listeners allowed')
    remaining=deadline-time.monotonic();require(remaining>0,'shutdown deadline expired before request')
    context=ssl.create_default_context(cafile=client['ca']);context.load_cert_chain(client['cert'],client['key'])
    connection=http.client.HTTPSConnection('127.0.0.1',port,context=context,timeout=min(5,remaining))
    try:
        connection.request('POST','/shutdown',body=b'{}',headers={'Content-Type':'application/json'})
        response=connection.getresponse();raw=response.read(256*1024+1)
        require(len(raw)<=256*1024 and response.status==200 and json.loads(raw)=={'ok':True},'shutdown not acknowledged; never repeat')
        return {'http_status':200,'response_sha256':hashlib.sha256(raw).hexdigest(),'ack_only':True}
    finally:connection.close()

def physical_stop_confirmed(state,current,original,*,cgroup_ended,listener_absent,deadline):
    require(time.monotonic()<=deadline,'normal mTLS shutdown exceeded 15s; no fallback')
    original_ended=current is None or current.get('starttime')!=original['starttime'] or current.get('state') in {'Z','X'}
    return (state.get('Running') is False and type(state.get('Pid')) is int and state['Pid']==0
        and state.get('Status')=='exited' and original_ended and cgroup_ended is True and listener_absent is True)


class NormalGate:
    """Existing quiescence primitives, fixed to the original normal RC7 DB."""
    def __init__(self, events, q):self.events,self.q=events,q
    def tick(self):require(time.monotonic()<self.deadline,'bounded quiescence observation expired')
    def database(self):
        import psycopg
        from psycopg.rows import dict_row
        credential=self.q.strict_json(self.q.checked(ROOT/'preparation-secrets/rc7-gpg-v1/db-admin.json').read_bytes())
        require(set(credential)=={'host','port','dbname','user','password'} and {k:credential[k] for k in ('host','port','dbname','user')}=={
            'host':'127.0.0.1','port':15442,'dbname':'quality_d4_rc7_gpg_v1','user':'d4_admin'},'exact old RC7 admin reference required')
        def activity(db):
            db.execute('SELECT pg_stat_clear_snapshot()')
            row=db.execute("""SELECT count(*) FILTER (WHERE state='active') AS active,
                count(*) FILTER (WHERE state IN ('idle in transaction','idle in transaction (aborted)')) AS idle_in_transaction,
                count(*) FILTER (WHERE xact_start IS NOT NULL) AS open_transactions FROM pg_stat_activity
                WHERE datname='quality_d4_rc7_gpg_v1' AND pid<>pg_backend_pid()""").fetchone()
            row|=db.execute("SELECT count(*) AS prepared FROM pg_prepared_xacts WHERE database='quality_d4_rc7_gpg_v1'").fetchone()
            require(all(type(v) is int and v==0 for v in row.values()),'old RC7 DB has active/open/prepared transactions');return row
        try:
            with psycopg.connect(**credential,connect_timeout=3,row_factory=dict_row) as db:
                db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
                db.execute("SET LOCAL statement_timeout='3000ms'");db.execute("SET LOCAL lock_timeout='1000ms'")
                identity=db.execute("SELECT current_database() AS db,current_user AS role,current_setting('transaction_read_only') AS read_only,current_setting('transaction_isolation') AS isolation,inet_server_port() AS port").fetchone()
                require(identity=={'db':'quality_d4_rc7_gpg_v1','role':'d4_admin','read_only':'on','isolation':'repeatable read','port':15442},'actual read-only DB identity differs')
                roles=db.execute("SELECT rolname FROM pg_roles WHERE rolname IN ('d2_control','d4_admin') ORDER BY rolname").fetchall()
                require({r['rolname'] for r in roles}=={'d2_control','d4_admin'},'actual old runtime roles missing')
                first=activity(db)
                names=db.execute("SELECT tablename FROM pg_tables WHERE schemaname='d2'").fetchall()
                require({r['tablename'] for r in names}==set(self.q.TABLES)|{'schema_migrations'},'exact old DB table set differs')
                facts={}
                for name in (*self.q.TABLES,'schema_migrations'):
                    self.tick();facts[name]=self.q.multiset_digest(row['row_json'] for row in db.execute('SELECT to_jsonb(t)::text AS row_json FROM d2.'+name+' AS t'))
                history=self.q.multiset_digest(row['row_json'] for row in db.execute('SELECT to_jsonb(t)::text AS row_json FROM public.d4_migration_history AS t'))
                unsettled=db.execute("""SELECT
                    (SELECT count(*) FROM d2.entities WHERE kind='Run' AND body->>'execution_state' NOT IN ('completed','error','cancelled')) AS nonterminal_runs,
                    (SELECT count(*) FROM d2.target_locks) AS target_locks,
                    (SELECT count(*) FROM d2.reservations WHERE NOT settled) AS unsettled_reservations,
                    (SELECT count(*) FROM d2.d4_unknowns u LEFT JOIN d2.d4_resolutions r USING(operation_id) WHERE r.operation_id IS NULL) AS unresolved_unknowns""").fetchone()
                require(all(type(v) is int and v==0 for v in unsettled.values()),'old RC7 unresolved responsibility remains')
                closed=self.verify_closed(db,facts)
                last=activity(db);self.tick()
                return {'identity':identity,'actual_roles':['d2_control','d4_admin'],'own_backend_excluded':True,
                    'first_activity':first,'last_activity':last,'tables':facts,'public_migration_history':history,'liability':unsettled,'closed_runs':closed}
        finally:credential.clear()
    def verify_closed(self,db,facts):
        # Use only the frozen low-level signature/store modules. Constructing
        # a normal repository is unnecessary and would widen this host tool's
        # dependency/configuration boundary.
        from quality_platform.d2_common import verify,canonical
        from quality_platform.d4_evidence import D4EvidenceStore,SUBJECT_FIELDS
        run_rows=db.execute('SELECT run_id,workspace_id,scope_id,manifest FROM d2.runs ORDER BY run_id').fetchall()
        require({str(r['run_id']) for r in run_rows}==set(EXPECTED_RUNS) and len(run_rows)==len(EXPECTED_RUNS),'actual Run set differs from finite audit phase')
        require(facts['receipts']['count']==facts['observation_index']['count']==facts['intakes']['count']==len(EXPECTED_RUNS)
            and facts['d4_unknowns']['count']==facts['d4_resolutions']['count']==0,'normal receipts/index/intake not complete or unknown exists')
        public=Path(self.control['receipt_public_key']);require(public==ROOT/'control-secrets/rc7-gpg-v1/receipt-public.pem','fixed RC7 receipt public key required');self.q.checked(public)
        store=D4EvidenceStore(ROOT/'store/rc7-gpg-v1');audited={r['run_id']:r for r in self.audit['runs']}
        def detail(run,name):return next(r['detail'] for r in self.audit['checks'] if r.get('run_id')==run and r['name']==name)
        result={}
        for row in run_rows:
            self.tick();run=str(row['run_id']);m=row['manifest'];ws=str(row['workspace_id']);scope=str(row['scope_id'])
            require(m['run_id']==run and m['workspace_id']==ws and m['scope_id']==scope==audited[run]['scope_id']
                and m['execution_platform_version']=='0.4.0rc7' and m['execution_baseline_sha256']==SOURCE,'actual manifest scope/release differs')
            def entity(kind,identifier):
                found=db.execute('SELECT body FROM d2.entities WHERE kind=%s AND id=%s AND workspace_id=%s AND scope_id=%s',(kind,identifier,ws,scope)).fetchone()
                require(found is not None,'same-Scope committed entity missing');return found['body']
            core=[entity(kind,m[key]) for kind,key in (('Run','run_id'),('Task','task_id'),('Attempt','attempt_id'),('ExecutionOperation','operation_id'))]
            require({b['execution_state'] for b in core}=={audited[run]['execution_state']} and core[0]['execution_state'] in {'completed','error','cancelled'}
                and all(b['cleanup_state']=='cleaned' for b in core[:3]),'actual closed core mirror changed')
            require(core[1]['run_id']==run and core[1]['active_attempt_id']==m['attempt_id']
                and core[2]['task_id']==m['task_id'] and core[2]['operation_id']==m['operation_id']
                and core[3]['attempt_id']==m['attempt_id'],'actual core parent chain changed')
            receipt=db.execute('SELECT envelope,digest FROM d2.receipts WHERE operation_id=%s',(m['operation_id'],)).fetchone()
            require(receipt and receipt['digest']==hashlib.sha256(canonical(receipt['envelope'])).hexdigest()
                ==detail(run,'signed_resolved_receipt_binds_original_pid_starttime_listener_and_real_cleanup')['receipt_sha256'],'original audited receipt changed')
            body=verify(receipt['envelope'],public)
            require(body['status'] in {'finished','failed','cancelled'} and body['cleanup']['confirmed'] is True
                and all(body[k]==m[k] for k in ('workspace_id','scope_id','run_id','task_id','attempt_id','operation_id','target_snapshot_id','instance_id','target_ref','driver_revision','provenance_ref','source_assurance_ref','identity_ref','generation')),
                'signed original receipt cleanup/subject differs')
            index=db.execute('SELECT observation_id,reference FROM d2.observation_index WHERE run_id=%s',(run,)).fetchone()
            require(index is not None and str(index['observation_id'])==detail(run,'observation_index_resolves_committed_same_scope_attempt_target_source')['observation_id'], 'original audited Observation index changed')
            checked=store.verify(index['reference'],expected_subject={k:body[k] for k in SUBJECT_FIELDS})
            require(checked['available'] is True and checked['files']==body['intake']['files']
                and index['reference']['manifest_sha256']==detail(run,'original_signed_intake_and_committed_manifest_all_file_bytes_match')['manifest_sha256'],'committed original evidence changed')
            observation=entity('Observation',str(index['observation_id']))
            raw=self.q.checked(ROOT/'store/rc7-gpg-v1/evidence'/run/m['task_id']/'observation.json').read_bytes()
            require(observation['attempt_id']==m['attempt_id'] and observation['related_task_id']==m['task_id']
                and observation['target_snapshot_id']==m['target_snapshot_id'] and observation['committed_at'] is not None
                and observation['payload']['report']==self.q.strict_json(raw) and observation['provenance_ref']==m['provenance_ref']
                and observation['source_assurance_ref']==m['source_assurance_ref'],'original Observation payload/subject changed')
            aset=entity('ArtifactSetKey',observation['artifact_set_ref']);completion=entity('CompletionManifestKey',core[2]['completion_manifest_ref'])
            require(aset['reference']==completion['reference']==index['reference'] and completion['receipt_digest']==receipt['digest']
                and completion['attempt_id']==m['attempt_id'] and completion['operation_id']==m['operation_id']
                and completion['cleanup']==body['cleanup'] and completion['required_artifact_ids']==aset['artifact_ids'],'completion manifest differs')
            committed={}
            for identifier in aset['artifact_ids']:
                artifact=entity('Artifact',identifier);version=entity('ObjectVersionKey',artifact['object_version_ref']);upload=entity('UploadSessionKey',artifact['upload_session_ref'])
                require(artifact['artifact_state']=='committed' and artifact['committed_at'] is not None and version['relative_path'] not in committed
                    and artifact['sha256']==version['sha256'] and artifact['size_bytes']==version['size_bytes'] and artifact['provenance_ref']==m['provenance_ref']
                    and upload['run_id']==run and upload['receipt_digest']==receipt['digest'],'same-Scope Artifact/version/upload changed')
                committed[version['relative_path']]=(artifact['sha256'],artifact['size_bytes'])
            require(committed=={'evidence/'+run+'/'+f['path']:(f['sha256'],f['size_bytes']) for f in checked['files']},'Artifact bytes differ from original signed intake')
            reservations=db.execute('SELECT level,unit,settled FROM d2.reservations WHERE run_id=%s',(run,)).fetchall()
            require(len(reservations)==10 and all(r['settled'] is True for r in reservations)
                and {(r['level'],r['unit']) for r in reservations}=={(l,u) for l in ('Task','Run','Assessment','Scope','Workspace') for u in ('start_unit','http_request_unit')},'five-level settlement incomplete')
            result[run]={'receipt_digest':receipt['digest'],'observation_id':str(index['observation_id']),'manifest_sha256':index['reference']['manifest_sha256'],
                'committed_artifacts':len(committed),'execution_state':core[0]['execution_state'],'cleanup_state':'cleaned','reservations_settled':10}
        return result
    def filesystem(self):
        roots=[ROOT/'store/rc7-gpg-v1/staging',ROOT/'store/rc7-gpg-v1/evidence',ROOT/'supervisor/rc7-gpg-v1',
            ROOT/'intake/rc7-gpg-v1',ROOT/'runs/rc7-gpg-v1',ROOT/'docker-config/rc7-gpg-v1']
        files={};total=0
        for root in roots:
            self.q.checked(root,directory=True)
            if root==ROOT/'store/rc7-gpg-v1/staging':require(not any(root.iterdir()),'uncommitted evidence staging remains')
            workspace=root==ROOT/'runs/rc7-gpg-v1'
            for path in sorted(root.rglob('*')):
                self.tick();self.q.checked(path,directory=path.is_dir());require(len(files)<4096,'write-tree entry limit')
                # Declared per-Run scratch is historical untrusted workspace,
                # not a partial platform JSON commit; retain its exact hash.
                require(workspace or not self.q.TEMP_NAME.search(path.name),'trusted partial/pending write remains')
                relative=path.relative_to(ROOT).as_posix()
                if path.is_dir():files[relative]={'kind':'directory'};continue
                info=path.stat();require(info.st_size<=32*1024*1024,'bounded write-tree file required')
                raw=path.read_bytes();total+=len(raw);require(total<=128*1024*1024 and len(raw)==info.st_size,'write-tree changed or exceeded bound')
                if not workspace and path.suffix.lower()=='.json':self.q.strict_json(raw)
                files[relative]={'kind':'file','size_bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
        return files
    def observe(self, name, expected=None):
        self.deadline=time.monotonic()+15
        first={'database':self.database(),'files':self.filesystem()};last={'database':self.database(),'files':self.filesystem()}
        require(first==last and (expected is None or expected==last),'DB/files changed across retirement boundary')
        self.q.save(self.events/('quiescence-'+name+'.json'),{'schema':'d4-normal-rc7-quiescence/v1','passed':True,'facts':last,
            'original_workspace_scratch_hashed_without_reinterpreting_as_platform_json':True,'graceful_application_exit_proven':False})
        return last


def execute(phase):
    select_phase(phase)
    require(AUDIT is not None and AUDIT_SHA is not None and all(row['settings_sha256'] is not None for row in SERVICES),'final fixed publication/settings bindings not yet supplied; no task I/O')
    require(sys.platform=='linux' and sys.dont_write_bytecode,'native Linux -B required')
    require(not GLOBAL.exists() and not GLOBAL.is_symlink(),'prior normal shutdown intent exists; no automatic repeat')
    for path,expected in PINS.items():
        require(path.is_file() and not any(p.is_symlink() for p in (path,*path.parents)) and hashlib.sha256(path.read_bytes()).hexdigest()==expected,'reused helper bytes changed')
    require(AUDITOR.is_file() and not any(p.is_symlink() for p in (AUDITOR,*AUDITOR.parents))
        and hashlib.sha256(AUDITOR.read_bytes()).hexdigest()==AUDITOR_SHA,'original RC7 auditor bytes changed')
    # PINS above authenticate these original helper bytes. The ordinary retire
    # method has no profile-version branch; do not mix a newer setup module
    # with its older transitive imports from another operator directory.
    sys.path[:0]=[str(path) for path in HELPER_DIRECTORIES]
    import d4_management_quiescence as q
    import followup_d4_temporary_sigint as previous
    for path in PINS:
        if path.stem in sys.modules:
            require(Path(sys.modules[path.stem].__file__)==path,'reused helper import resolved to different bytes')
    from retire_d4_approved_supervisor import service_cgroup
    from setup_d4_linux import Operator,save,read,process_identity,require_stopped,absent_owned_inspect,atomic_archive_noreplace
    audit_raw=q.checked(AUDIT).read_bytes();require(hashlib.sha256(audit_raw).hexdigest()==AUDIT_SHA,'after audit original bytes changed')
    audit=validate_audit(q.strict_json(audit_raw))
    release=ROOT/'releases/platform-0.4.0rc7';baseline=ROOT/'baselines/platform-0.4.0rc7.json'
    baseline_raw=q.checked(baseline).read_bytes();require(hashlib.sha256(baseline_raw).hexdigest()==SOURCE,'final RC7 baseline bytes changed')
    entries=q.strict_json(baseline_raw)['files']
    actual={p.relative_to(release).as_posix():hashlib.sha256(q.checked(p).read_bytes()).hexdigest() for p in q.checked(release,directory=True).rglob('*') if p.is_file()}
    require(len(entries)==46 and actual==entries,'full frozen RC7 map changed')
    sys.path.insert(0,str(release/'src'))
    environment_raw=q.checked(ENVIRONMENT).read_bytes();require(hashlib.sha256(environment_raw).hexdigest()==ENVIRONMENT_SHA,'ready environment manifest changed')
    environment=q.strict_json(environment_raw)
    require(environment['platform_binding']=={'execution_platform_version':'0.4.0rc7','execution_baseline_sha256':SOURCE},'ready platform binding differs')
    settings={row['role']:read(q.checked(row['settings'])) for row in (CONTROL,*SERVICES)}
    for row in SERVICES:require(hashlib.sha256(row['settings'].read_bytes()).hexdigest()==row['settings_sha256'],'original ready settings changed')
    require(hashlib.sha256(CONTROL['settings'].read_bytes()).hexdigest()==CONTROL['settings_sha256'],'original ready Control settings changed')
    control=settings['control'];client=read(q.checked(ROOT/'client-secrets/rc7-gpg-v1'/REFERENCE/'verifier.json'))
    require(client['url']=='https://127.0.0.1:18553' and client['project_ref']==REFERENCE and client['scope_id']==settings[SUP_ROLE]['scope_id'],'original operator profile changed')
    clients={'control':client,SUP_ROLE:{'url':'https://127.0.0.1:18554',**{k:control[k] for k in ('cert','key','ca')}}}
    for role,caller in clients.items():
        expected=ROOT/'client-secrets/rc7-gpg-v1'/REFERENCE if role=='control' else ROOT/'control-secrets/rc7-gpg-v1'
        for key,name in {'cert':'service.pem','key':'service.key.pem','ca':'ca.pem'}.items():require(Path(caller[key])==expected/name and q.checked(caller[key]).is_file(),'exact old mTLS identity path required')
    args=SimpleNamespace(root=str(ROOT),role='control')
    class BoundOperator(Operator):
        def docker(self,arguments,timeout=10,*,allowed_failure=False):
            row=next(x for x in SERVICES if x['role']==self.args.role)
            require(arguments in (['inspect',row['handle']['id']],['inspect',row['handle']['name']],['rm',row['handle']['id']]),'only exact own inspect/nonforce remove permitted')
            save(self.events/('daemon-intent-'+str(self.sequence+1)+'.json'),{'argv':['/usr/bin/docker','--host','unix:///var/run/docker.sock',*arguments],'dispatches':1})
            result=super().docker(arguments,timeout=min(timeout,10),allowed_failure=allowed_failure)
            if arguments==['rm',row['handle']['id']]:self.removed=True
            if getattr(self,'removed',False) and arguments==['inspect',row['handle']['id']] and allowed_failure:
                absent_owned_inspect(result,row['handle']['id'])
                named=super().docker(['inspect',row['handle']['name']],timeout=10,allowed_failure=True);absent_owned_inspect(named,row['handle']['name'])
                save(self.events/'id-name-absence-before-archive.json',{'id_absent':True,'name_absent':True,'handle':row['handle']})
            return result
    operator=BoundOperator(args);gate=NormalGate(operator.events,q);gate.audit=audit;gate.control=control;rows={};baseline=None
    attempts=[];dispatched=[];completed=[]
    def listener(port):
        matches=[]
        for name in ('tcp','tcp6'):
            with Path('/proc/1/net',name).open(encoding='ascii') as stream:text=stream.read(2*1024*1024+1)
            require(len(text)<=2*1024*1024,'listener table exceeds bound');matches.extend(previous.listener_rows(text,port))
        return {'port':port,'listener_absent':not matches,'matching_listeners':matches}
    try:
        for row in SERVICES:
            args.role=row['role'];handle=operator.handle_path(row['role'])
            q.checked(handle)
            require(read(handle)==row['handle'] and not operator.retirement_path(row['role']).exists() and not operator.retirement_path(row['role']).is_symlink(),'original service handle differs or retirement unresolved')
            started_raw=q.checked(row['events']/(row['role']+'-started.json')).read_bytes()
            require(hashlib.sha256(started_raw).hexdigest()==row['started_sha256'],'original pending started fact changed')
            started=q.strict_json(started_raw);require(started['handle']==row['handle'] and all(started['initial_process'][k]==v for k,v in row['process'].items()),'original pending process identity changed')
            original,source=previous.recorded_inspect(row['events'],row)
            live=previous.previous.validate_manager(row,original,operator.inspect(row['handle']['id']),live=True)
            named=previous.previous.validate_manager(row,original,operator.inspect(row['handle']['name']),live=True)
            require(previous.previous.static_spec(live)==previous.previous.static_spec(named) and live['State']==named['State'],'ID/name full original specs differ')
            current=process_identity(row['process']['pid']);require(current and current['starttime']==row['process']['starttime'] and current['state'] not in {'Z','X'},'original service PID differs')
            cgroup_raw=Path('/proc',str(current['pid']),'cgroup').read_text()
            relative=service_cgroup(cgroup_raw,row['handle']['id']);group=Path('/sys/fs/cgroup')/Path(relative).relative_to('/')
            ended,fact=previous.previous.cgroup_observation(group);require(not ended and not listener(row['port'])['listener_absent'],'original live cgroup/listener missing')
            native_mount(handle.parent,operator.events)
            cgroup_path=operator.events/(row['role']+'-cgroup-binding.json')
            save(cgroup_path,{'schema':'d4-normal-service-original-cgroup-binding/v1','observed_at':datetime.now(timezone.utc).isoformat(),
                'handle':row['handle'],'process':row['process'],'proc_cgroup_raw':cgroup_raw,
                'proc_cgroup_sha256':hashlib.sha256(cgroup_raw.encode('utf-8')).hexdigest(),
                'relative_path':relative,'absolute_path':str(group),'original_startup_inspect':source,
                'original_live_cgroup_observation':fact,'captured_before_shutdown_dispatch':True})
            cgroup_reference={'path':str(cgroup_path),'sha256':hashlib.sha256(cgroup_path.read_bytes()).hexdigest()}
            rows[row['role']]={'original':original,'source':source,'group':group,'handle_raw':handle.read_bytes(),'cgroup_reference':cgroup_reference}
        baseline=gate.observe('preflight')
        save(GLOBAL,{'schema':'d4-normal-rc7-gpg-v1-shutdown-intent/v1','events':str(operator.events),'audit_sha256':AUDIT_SHA,
            'handles':[row['handle'] for row in SERVICES],'method':'mtls_shutdown_only','signals_allowed':False})
        for row in SERVICES:
            args.role=row['role'];operator.removed=False;record=rows[row['role']]
            gate.observe(row['role']+'-before-shutdown',baseline)
            previous.previous.validate_manager(row,record['original'],operator.inspect(row['handle']['id']),live=True)
            save(operator.events/(row['role']+'-shutdown-dispatch.json'),{'url':clients[row['role']]['url'],'path':'/shutdown','body':{},'requests_allowed':1,'signals_sent':0})
            dispatched.append(row['role'])
            deadline=time.monotonic()+15;ack=shutdown_once(clients[row['role']],row['port'],deadline);save(operator.events/(row['role']+'-shutdown-ack.json'),ack);attempts=[]
            while True:
                left=deadline-time.monotonic();require(left>0,'normal mTLS shutdown exceeded 15s; no fallback')
                live=previous.previous.validate_manager(row,record['original'],operator.inspect(row['handle']['id'],timeout=min(2,left)),live=False)
                current=process_identity(row['process']['pid']);ended,cgroup=previous.previous.cgroup_observation(record['group']);port=listener(row['port'])
                state=live['State'];confirmed=physical_stop_confirmed(state,current,row['process'],
                    cgroup_ended=ended,listener_absent=port['listener_absent'],deadline=deadline)
                attempts.append({'state':state,'original_process_now':current,'cgroup':cgroup,'listener':port,'confirmed':confirmed})
                if confirmed:break
                time.sleep(.1)
            require(hashlib.sha256(q.checked(record['cgroup_reference']['path']).read_bytes()).hexdigest()==record['cgroup_reference']['sha256'],'original captured cgroup binding changed')
            save(operator.events/(row['role']+'-physical-stop.json'),{'attempts':attempts,'confirmed':True,'signals_sent':0,
                'original_cgroup_binding':record['cgroup_reference'],'graceful_application_exit_proven':False})
            gate.observe(row['role']+'-post-shutdown',baseline)
            require_stopped(previous.previous.validate_manager(row,record['original'],operator.inspect(row['handle']['name']),live=False))
            require(operator.handle_path(row['role']).read_bytes()==record['handle_raw'],'original handle changed before retirement')
            native_mount(operator.handle_path(row['role']).parent,operator.events)
            # Existing ordinary retirement performs exact noforce rm, ID/name
            # absence (BoundOperator), then native no-replace handle archive.
            # Its fixed generic filenames are isolated by each role directory.
            base=operator.events;role_events=base/row['role'];role_events.mkdir(mode=0o700);operator.events=role_events
            try:Operator.retire(operator)
            finally:operator.events=base
            require(not operator.handle_path(row['role']).exists() and not operator.retirement_path(row['role']).exists(),'native retirement remains unresolved')
            gate.observe(row['role']+'-retired',baseline);completed.append(row['role'])
        gate.observe('final',baseline)
        save(operator.events/'result.json',{'schema':'d4-ready-rc7-gpg-v1-services-retirement/v1','phase':ACTIVE_PHASE,'cleanup_confirmed':True,'completed':completed,
            'shutdown_requests':len(SERVICES),'signals_sent':0,'force':False,'audit_sha256':AUDIT_SHA,
            'operator_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'graceful_application_exit_proven':False})
        atomic_archive_noreplace(GLOBAL,operator.events/'completed-shutdown-intent.json')
        print(json.dumps({'events':str(operator.events),'cleanup_confirmed':True,'shutdown_requests':len(SERVICES),'signals_sent':0}));return 0
    except Exception as error:
        save(operator.events/'unconfirmed.json',{'error_type':type(error).__name__,'cleanup_confirmed':False,
            'shutdown_dispatch_intents':dispatched,'completed_roles':completed,'last_role_stop_attempts':attempts,
            'pending_marker_retains_responsibility':GLOBAL.exists(),'no_repeat_or_signal_fallback':True})
        print(json.dumps({'events':str(operator.events),'cleanup_confirmed':False,'error_type':type(error).__name__}));raise

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--phase',choices=('final-pair',),default='final-pair');parser.add_argument('--execute',action='store_true');args=parser.parse_args(argv)
    if not args.execute:
        print(json.dumps({'prepared_only':True,'task_reads':0,'task_writes':0,'shutdown_requests':0,'signals_sent':0}));return 0
    return execute(args.phase)

if __name__=='__main__':raise SystemExit(main())
