# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D3 resolver counterexamples with in-memory records; no live DB or services.

Signed receipts use real temporary Ed25519 keys. SQL result doubles supply fixed
prior facts; tests assert authority/causality outcomes rather than SQL spelling.
Actual PostgreSQL atomicity and process observations remain live-matrix duties.
"""
from __future__ import annotations
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

import base64
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(working_path(ROOT, 'platform/src')))
from quality_platform.d2_common import D2Error, sign
from quality_platform.d2_control import Repository, digest
from quality_platform.d2_evidence import EvidenceError
from quality_platform import d3_control as control
from test_d3_supervisor import manifest


class Result:
    def __init__(self, rows=(), *, rowcount=1):
        self.rows, self.rowcount = list(rows), rowcount
    def fetchone(self):
        return self.rows[0] if self.rows else None
    def fetchall(self):
        return list(self.rows)


class Records:
    def __init__(self, actions=(), *, cancellation=None, ended=None, claimed=True, receipt=None):
        self.actions, self.cancellation, self.ended = list(actions), cancellation, ended
        self.receipt = receipt
        self.running = getattr(actions,'running',None)
        self.claimed, self.statements = claimed, []
        self.reservations = []
    def __enter__(self):
        return self
    def __exit__(self, *_args):
        return False
    def execute(self, sql, params=()):
        self.statements.append((sql, params))
        text = ' '.join(sql.split()).lower()
        if text.startswith('select'):
            if 'from d2.actions' in text:
                if 'and kind=%s and ordinal=%s' in text:
                    return Result([a for a in self.actions if a['kind']==params[1] and a['ordinal']==params[2]])
                return Result([a for a in self.actions if a['kind']=='start'] if "kind='start'" in text else self.actions)
            if 'from d2.reservations' in text:
                return Result(self.reservations)
            if 'from d2.d3_cancellations' in text:
                return Result([self.cancellation] if self.cancellation else [])
            if 'from d2.d3_progress' in text:
                if "kind='running'" in text:
                    return Result([self.running] if self.running else [])
                return Result([self.ended] if self.ended and "kind='ended'" in text else [])
            if 'from d2.receipts' in text:
                return Result([self.receipt] if self.receipt else [])
            if 'from d2.operations' in text:
                return Result([{'claimed': self.claimed}])
            return Result()
        if text.startswith('insert into d2.d3_progress'):
            return Result([{'seq': 12}])
        if text.startswith('insert into d2.d3_cancellations'):
            return Result([{'seq': 11, 'completion_first': bool(self.ended), 'cancel_id': params[2]}])
        return Result()


class ActionFacts(list):
    pass


def facts():
    m = manifest()
    now = datetime.now(timezone.utc)
    started, ready, finished = (now - timedelta(seconds=n) for n in (3, 2, 1))
    owned = {**m['recipe'], 'pid': 12345, 'create_time': 1792666800.0, 'instance_id': m['instance_id']}
    raw = json.dumps({'status': 'ready', 'instance_id': m['instance_id'], 'target_ref': m['target_ref'],
        'pid': owned['pid'], 'initialized': True}, sort_keys=True).encode('utf-8')
    body = {name: m[name] for name in control.BINDINGS}
    body.update({name: m[name] for name in ('profile','scenario','deadline_at','check',
        'execution_platform_version','execution_baseline_sha256')})
    actions = ActionFacts([{'operation_id': m['operation_id'], 'kind': kind, 'ordinal': 1,
        'action_id': str(uuid4()), 'created_at': started - timedelta(seconds=1)}
        for kind in ('start','probe','check')])
    body.update(manifest_digest=digest(m), started_at=started.isoformat(), ready_at=ready.isoformat(),
        check_started_at=(ready+timedelta(milliseconds=100)).isoformat(),
        finished_at=finished.isoformat(), received_at=finished.isoformat(), status='finished', error=None,
        request={'method':'GET','url':'http://127.0.0.1:18761/health','headers':{},'body':None,'actually_sent':True},
        response={'received':True,'status':200,'headers':{},'body_sha256':hashlib.sha256(raw).hexdigest(),
            'captured_bytes':len(raw),'body_complete':True,'body_available':True,'missing_reason':None},
        response_body_b64=base64.b64encode(raw).decode('ascii'), probe_count=1, check_count=1,
        actions=[{k:a[k] for k in ('kind','ordinal','action_id')} | {'allowed':True,'execute':True} for a in actions],
        process={'ownership':owned,'started_observation':{'pid':owned['pid'],'create_time':owned['create_time'],
            'argv':[m['recipe']['interpreter'],'-B',m['recipe']['script_path']],
            'exe':m['recipe']['interpreter'],'cwd':m['recipe']['cwd'],'parent_pid':999},
            'listener_observation':[{'pid':owned['pid'],'host':'127.0.0.1','port':18761}], 'exit_code':0},
        cleanup={'confirmed':True,'attempts':[{'source':'supervisor_os_observation','confirmed':True,
            'observation':{'pid':owned['pid'],'create_time':owned['create_time'],
                'original_process_absent':True,'original_listener_absent':True}}]})
    actions.running = {'envelope':{'body':deepcopy(body)}}
    return m, body, actions


class D3ControlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = tempfile.TemporaryDirectory()
        private = Ed25519PrivateKey.generate()
        cls.private_path, cls.public_path = Path(cls.keys.name)/'private.pem', Path(cls.keys.name)/'public.pem'
        cls.private_path.write_bytes(private.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        cls.public_path.write_bytes(private.public_key().public_bytes(serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo))
    @classmethod
    def tearDownClass(cls):
        cls.keys.cleanup()
    def repo(self):
        repo = control.D3Repository.__new__(control.D3Repository)
        repo.settings = {'receipt_public_key':self.public_path}
        return repo
    def progress_repo(self, m, records, state='preparing'):
        repo = self.repo()
        repo.connect = Mock(return_value=records)
        repo.principal = Mock(return_value=(m['workspace_id'],m['scope_id']))
        repo.locked_run = Mock(return_value=({'manifest':m},m))
        repo.get = Mock(return_value={'execution_state':state})
        repo.subjects = Mock(return_value=[])
        repo.mirror = Mock()
        repo.move = Mock()
        return repo

    def test_complete_bound_receipt_with_real_capture_and_stop_proof_resolves(self):
        m, body, actions = facts()
        self.assertTrue(self.repo().validate_final(Records(actions),body,m))

    def test_cross_parent_scope_instance_generation_or_frozen_check_is_rejected(self):
        m, body, actions = facts()
        for field in control.BINDINGS + ('profile','deadline_at','check','execution_platform_version','execution_baseline_sha256'):
            with self.subTest(field=field):
                changed = deepcopy(body)
                changed[field] = 'foreign' if field != 'check' else {**body['check'],'path':'/other'}
                with self.assertRaises((D2Error,EvidenceError)):
                    self.repo().validate_final(Records(actions),changed,m)

    def test_signed_envelope_tampering_is_rejected_before_database_access(self):
        _m, body, _actions = facts()
        envelope = sign(body,self.private_path)
        envelope['body']['status'] = 'failed'
        repo = self.repo()
        repo.connect = Mock(side_effect=AssertionError('Unverified facts reached DB'))
        with self.assertRaises(D2Error):
            repo.receipt('supervisor',envelope)
        repo.connect.assert_not_called()

    def test_final_capture_cannot_claim_success_with_missing_or_wrong_body_bytes(self):
        m, body, actions = facts()
        for mutation in ({'response_body_b64':None}, {'response_body_b64':'invalid!'},
                {'response':{**body['response'],'body_sha256':'0'*64}}):
            with self.subTest(mutation=mutation), self.assertRaises((D2Error,EvidenceError)):
                self.repo().validate_final(Records(actions),{**body,**mutation},m)

    def test_check_count_and_action_identity_cannot_be_forged(self):
        m, body, actions = facts()
        for mutation in ({'check_count':0}, {'probe_count':5}, {'actions':[]},
                {'actions':[{**a,'action_id':str(uuid4())} for a in body['actions']]},
                {'actions':[{**a,'allowed':True,'execute':False} for a in body['actions']]}):
            with self.subTest(mutation=mutation), self.assertRaises(D2Error):
                self.repo().validate_final(Records(actions),{**body,**mutation},m)

    def test_cleanup_ack_without_original_process_and_listener_absence_is_insufficient(self):
        m, body, actions = facts()
        for field in ('original_process_absent','original_listener_absent'):
            with self.subTest(field=field):
                changed = deepcopy(body)
                changed['cleanup']['attempts'][-1]['observation'][field] = False
                with self.assertRaises(D2Error):
                    self.repo().validate_final(Records(actions),changed,m)
        changed = deepcopy(body)
        changed['process']['exit_code'] = True
        with self.assertRaises(D2Error):
            self.repo().validate_final(Records(actions),changed,m)

    def test_owned_instance_identity_cannot_disagree_with_bound_target_instance(self):
        m,body,actions = facts()
        body['process']['ownership']['instance_id'] = str(uuid4())
        # Matching the same wrong value in an earlier receipt cannot fix the
        # mismatch with the immutable execution manifest's instance identity.
        actions.running = {'envelope':{'body':deepcopy(body)}}
        with self.assertRaisesRegex(D2Error,'SUPERVISOR_PROCESS_BINDING_INVALID'):
            self.repo().validate_final(Records(actions),body,m)

    def test_unknown_receipt_retains_responsibility_even_with_a_cleanup_boolean(self):
        m, body, actions = facts()
        body.update(status='unknown',error='SUPERVISOR_MONITOR_END_UNCONFIRMED')
        self.assertFalse(self.repo().validate_final(Records(actions),body,m))
        body['cleanup']['confirmed'] = False
        self.assertFalse(self.repo().validate_final(Records(actions),body,m))

    def test_owned_process_without_persisted_start_action_cannot_resolve(self):
        m, body, actions = facts()
        actions = [a for a in actions if a['kind']!='start']
        body['actions'] = [a for a in body['actions'] if a['kind']!='start']
        with self.assertRaises(D2Error):
            self.repo().validate_final(Records(actions),body,m)

    def test_failed_without_cause_and_finished_with_failure_cause_are_rejected(self):
        m, body, actions = facts()
        for status,error in (('failed',None),('failed',''),('finished','SUPERVISOR_HTTP_TIMEOUT')):
            with self.subTest(status=status,error=error), self.assertRaises(D2Error):
                self.repo().validate_final(Records(actions),{**body,'status':status,'error':error},m)

    def test_actual_started_and_ready_times_are_required_and_ordered_for_a_check(self):
        m, body, actions = facts()
        for mutation in ({'started_at':None}, {'ready_at':None},
                {'ready_at':(datetime.now(timezone.utc)+timedelta(seconds=10)).isoformat()},
                {'check_started_at':None}, {'check_started_at':body['started_at']},
                {'started_at':'2026-10-22T12:00:00'},
                {'received_at':(datetime.now(timezone.utc)+timedelta(seconds=10)).isoformat()}):
            with self.subTest(mutation=mutation), self.assertRaises(D2Error):
                self.repo().validate_final(Records(actions),{**body,**mutation},m)

    def test_running_progress_requires_claim_and_actual_start_consumption(self):
        for claimed,has_start in ((False,False),(True,False)):
            with self.subTest(claimed=claimed,has_start=has_start):
                m,body,actions = facts()
                body['kind'] = 'running'
                records = Records([a for a in actions if has_start or a['kind']!='start'],claimed=claimed)
                repo = self.progress_repo(m,records)
                with self.assertRaises(D2Error):
                    repo.progress('supervisor',sign(body,self.private_path))

    def test_running_progress_cannot_precede_persisted_start_authorization(self):
        m,body,actions = facts()
        body['kind'] = 'running'
        actions[0]['created_at'] = datetime.now(timezone.utc)
        repo = self.progress_repo(m,Records(actions))
        with self.assertRaisesRegex(D2Error,'TRUSTED_START_ACTION_REQUIRED'):
            repo.progress('supervisor',sign(body,self.private_path))

    def test_final_process_and_start_time_must_match_immutable_running_fact(self):
        m,body,actions = facts()
        for field in ('started_at','ownership','started_observation','listener_observation'):
            with self.subTest(field=field):
                records = Records(actions)
                records.running = deepcopy(actions.running)
                running = records.running['envelope']['body']
                if field=='started_at':
                    running[field] = (datetime.fromisoformat(body[field])-timedelta(seconds=1)).isoformat()
                else:
                    running['process'][field] = None
                with self.assertRaisesRegex(D2Error,'RUNNING_RECEIPT_BINDING_MISMATCH'):
                    self.repo().validate_final(records,body,m)

    def test_g12_completion_first_requires_prior_successful_ended_fact_order(self):
        m,body,actions = facts()
        records = Records(actions,ended={'seq':10,'envelope':sign(body,self.private_path)})
        repo = self.repo()
        repo.get = Mock(return_value={'row_version':9,'execution_state':'collecting'})
        repo.move = Mock()
        result = repo.latch(records,m,'operator',9,'user_cancel')
        self.assertTrue(result['completion_first'])
        self.assertEqual([(call.args[2],call.args[3]) for call in repo.move.call_args_list],
            [('EX_cancel_request','cancel_requested'),('EX_cancel_completed','collecting')])
        self.assertEqual(repo.move.call_args.args[4]['ended_seq'],10)
        bad_order = Records(actions,ended={'seq':12,'envelope':sign(body,self.private_path)})
        repo.move.reset_mock()
        with self.assertRaisesRegex(D2Error,'CANCEL_RACE_ORDER_INVALID'):
            repo.latch(bad_order,m,'operator',9,'user_cancel')
        self.assertFalse(any(call.args[2]=='EX_cancel_completed' for call in repo.move.call_args_list))

    def test_no_ended_fact_cannot_be_invented_as_completion_first_or_terminal_cancel(self):
        m,_body,actions = facts()
        records = Records(actions)
        repo = self.repo()
        repo.get = Mock(return_value={'row_version':9,'execution_state':'running'})
        repo.move = Mock()
        result = repo.latch(records,m,'operator',9,'user_cancel')
        self.assertFalse(result['completion_first'])
        self.assertEqual([(call.args[2],call.args[3]) for call in repo.move.call_args_list],
            [('EX_cancel_request','cancel_requested')])
        repo.move.reset_mock()
        with self.assertRaisesRegex(D2Error,'CAS_MISMATCH'):
            repo.latch(Records(actions),m,'operator',8,'user_cancel')
        repo.move.assert_not_called()

    def test_an_already_ended_failure_cannot_use_g12_to_become_completed(self):
        m,body,actions = facts()
        body.update(status='failed',error='SUPERVISOR_HTTP_TIMEOUT')
        records = Records(actions,ended={'seq':10,'envelope':sign(body,self.private_path)})
        repo = self.repo()
        repo.get = Mock(return_value={'row_version':9,'execution_state':'running'})
        repo.move = Mock()
        with self.assertRaisesRegex(D2Error,'CANCEL_AFTER_EXECUTION_ENDED'):
            repo.latch(records,m,'operator',9,'user_cancel')
        repo.move.assert_not_called()

    def test_unclaimed_operation_cannot_consume_start_budget_or_create_action(self):
        m,_body,actions = facts()
        records = Records(actions,claimed=False)
        repo = self.repo()
        repo.connect = Mock(return_value=records)
        repo.authorized_operation = Mock(return_value=({},m,{},{}))
        with self.assertRaisesRegex(D2Error,'OPERATION_NOT_CLAIMED'):
            repo.action('supervisor',{'operation_id':m['operation_id'],'token':{},'kind':'start',
                'action_key':m['operation_id']+':start:1'})
        sql = '\n'.join(statement.lower() for statement,_params in records.statements)
        self.assertNotIn('update d2.accounts',sql)
        self.assertNotIn('insert into d2.actions',sql)

    def test_stop_acceptance_only_moves_to_pending_and_does_not_release_resource(self):
        m,body,actions = facts()
        cancel_id = str(uuid4())
        body.update(kind='stop_accepted',cancel_id=cancel_id)
        records = Records(actions,cancellation={'cancel_id':cancel_id,'completion_first':False,'seq':10})
        repo = self.progress_repo(m,records,state='cancel_requested')
        result = repo.progress('supervisor',sign(body,self.private_path))
        self.assertTrue(result['accepted'])
        self.assertEqual(repo.move.call_args.args[2:4],('EX_cancel_sent','cancel_pending'))
        self.assertFalse(any('delete from d2.target_locks' in sql.lower() or 'settled=true' in sql.lower()
            for sql,_params in records.statements))

    def test_unknown_final_fact_never_enters_resolved_receipt_table_or_settlement(self):
        m,body,actions = facts()
        body.update(status='unknown',error='SUPERVISOR_MONITOR_END_UNCONFIRMED')
        records = Records(actions)
        repo = self.progress_repo(m,records,state='running')
        result = repo.receipt('supervisor',sign(body,self.private_path))
        self.assertFalse(result['resolved'])
        self.assertTrue(result['responsibility_retained'])
        self.assertEqual(repo.move.call_args.args[2:4],('EX_unknown','execution_unknown'))
        sql = '\n'.join(statement.lower() for statement,_params in records.statements)
        self.assertIn('quarantined=true',sql)
        self.assertNotIn('insert into d2.receipts',sql)
        self.assertNotIn('settled=true',sql)
        self.assertNotIn('delete from d2.target_locks',sql)
        self.assertIn('envelope',repo.mirror.call_args.kwargs['provider_state_raw'])

    def test_identical_unknown_receipt_replay_does_not_append_event_or_touch_query_time(self):
        m,body,actions = facts()
        body.update(status='unknown',error='SUPERVISOR_MONITOR_END_UNCONFIRMED')
        envelope = sign(body,self.private_path)
        records = Records(actions)
        repo = self.progress_repo(m,records,state='execution_unknown')
        repo.get = Mock(side_effect=lambda _c,kind,*_args,**_kwargs:
            {'execution_state':'execution_unknown','provider_state_raw':{
                'status':'unknown','receipt_digest':digest(envelope),'envelope':envelope}}
            if kind=='ExecutionOperation' else {'execution_state':'execution_unknown'})
        repo.validate_final = Mock(side_effect=AssertionError('Immutable replay was reprocessed'))
        result = repo.receipt('supervisor',deepcopy(envelope))
        self.assertTrue(result['replayed'])
        self.assertFalse(result['resolved'])
        self.assertTrue(result['responsibility_retained'])
        repo.validate_final.assert_not_called()
        repo.mirror.assert_not_called()
        repo.move.assert_not_called()
        self.assertTrue(all(sql.lstrip().lower().startswith('select') for sql,_params in records.statements))

    def test_changed_unknown_envelope_requires_fresh_fact_validation_and_keeps_old_history(self):
        m,body,actions = facts()
        body.update(status='unknown',error='SUPERVISOR_MONITOR_END_UNCONFIRMED')
        original = sign(body,self.private_path)
        changed = deepcopy(body)
        changed['error'] = 'SUPERVISOR_CONTROL_MONITOR_UNAVAILABLE'
        envelope = sign(changed,self.private_path)
        records = Records(actions)
        repo = self.progress_repo(m,records,state='execution_unknown')
        repo.get = Mock(side_effect=lambda _c,kind,*_args,**_kwargs:
            {'execution_state':'execution_unknown','provider_state_raw':{
                'status':'unknown','receipt_digest':digest(original),'envelope':original}}
            if kind=='ExecutionOperation' else {'execution_state':'execution_unknown'})
        repo.validate_final = Mock(wraps=lambda *args: control.D3Repository.validate_final(repo,*args))
        result = repo.receipt('supervisor',envelope)
        self.assertFalse(result['replayed'])
        repo.validate_final.assert_called_once()
        self.assertEqual(repo.mirror.call_args.kwargs['provider_state_raw']['envelope'],envelope)
        sql = '\n'.join(statement.lower() for statement,_params in records.statements)
        self.assertNotIn('delete from d2.events',sql)
        self.assertNotIn('update d2.events',sql)
        self.assertNotIn('insert into d2.receipts',sql)

    def test_resolved_failure_is_recorded_but_cannot_become_terminal_before_commit(self):
        m,body,actions = facts()
        body.update(status='failed',error='SUPERVISOR_HTTP_TIMEOUT')
        records = Records(actions)
        repo = self.progress_repo(m,records,state='running')
        result = repo.receipt('supervisor',sign(body,self.private_path))
        self.assertTrue(result['resolved'])
        repo.move.assert_not_called()
        self.assertFalse(any('delete from d2.target_locks' in sql.lower() or 'settled=true' in sql.lower()
            for sql,_params in records.statements))
        self.assertTrue(any('insert into d2.receipts' in sql.lower() for sql,_params in records.statements))

    def test_active_authority_rejects_cancel_latch_deadline_or_generation_change(self):
        m,body,_actions = facts()
        now = datetime.now(timezone.utc)
        attempt = {'execution_state':'running','job_lease_ref':str(uuid4())}
        grant = {'grant_state':'active','not_before':(now-timedelta(seconds=20)).isoformat(),
            'expires_at':(now+timedelta(seconds=20)).isoformat(),'quota_ref':str(uuid4())}
        lease = {'state':'active','expires_at':(now+timedelta(seconds=30)).isoformat()}
        identity = {'identity':'anonymous','target_snapshot_id':m['target_snapshot_id'],
            'auth_context':{'state':'active','expires_at':(now+timedelta(seconds=30)).isoformat()}}
        quota = {'attempt_id':m['attempt_id'],'start':1,'probe':5,'check':1}
        for problem in ('cancel','deadline','generation','lease','grant','auth','quota'):
            with self.subTest(problem=problem):
                repo = self.repo()
                local_m, local_grant, local_lease, local_identity, local_quota = map(deepcopy,(m,grant,lease,identity,quota))
                repo.meta = Mock(return_value=2 if problem=='generation' else m['generation'])
                if problem=='deadline':local_m['deadline_at']=(now-timedelta(seconds=1)).isoformat()
                if problem=='lease':local_lease['state']='expired'
                if problem=='grant':local_grant['grant_state']='revoked'
                if problem=='auth':local_identity['auth_context']['state']='expired'
                if problem=='quota':local_quota['check']=99
                repo.get = Mock(side_effect=lambda _c,kind,*_args: {'JobLeaseKey':local_lease,
                    'IdentityBindingKey':local_identity,'QuotaKey':local_quota}[kind])
                records = Records(cancellation={'seq':1} if problem=='cancel' else None)
                with patch.object(Repository,'authorized_operation',return_value=({},local_m,attempt,local_grant)):
                    with self.assertRaises(D2Error):
                        repo.authorized_operation(records,'supervisor',{},m['operation_id'])

    def test_known_ended_failure_blocks_unused_probe_before_commit_but_allows_read_only_history(self):
        m,body,actions = facts()
        m['scenario'] = 'manual_cancel'
        now = datetime.now(timezone.utc)
        attempt = {'execution_state':'running','job_lease_ref':str(uuid4())}
        grant = {'grant_state':'active','not_before':(now-timedelta(seconds=20)).isoformat(),
            'expires_at':(now+timedelta(seconds=20)).isoformat(),'quota_ref':str(uuid4())}
        lease = {'state':'active','expires_at':(now+timedelta(seconds=30)).isoformat()}
        identity = {'identity':'anonymous','target_snapshot_id':m['target_snapshot_id'],
            'auth_context':{'state':'active','expires_at':(now+timedelta(seconds=30)).isoformat()}}
        quota = {'attempt_id':m['attempt_id'],'start':1,'probe':5,'check':1}
        # A failed readiness stage can have unused probe/check budget while the
        # trusted execution has ended. The projection stays running for closeout.
        prior_actions = [a for a in actions if a['kind'] in {'start','probe'}]
        for ended_source in ('receipt','ended_fact'):
            with self.subTest(ended_source=ended_source):
                records = Records(prior_actions,
                    receipt={'operation_id':m['operation_id']} if ended_source=='receipt' else None,
                    ended={'seq':12,'envelope':{'body':{'status':'failed'}}} if ended_source=='ended_fact' else None)
                records.reservations = [{'level':level,'account_id':str(uuid4()),'workspace_id':m['workspace_id'],
                    'scope_id':m['scope_id'],'unit':'http_request_unit','amount':6,'used':1,'settled':False}
                    for level in ('Task','Run','Assessment','Scope','Workspace')]
                repo = self.repo()
                repo.connect = Mock(return_value=records)
                repo.meta = Mock(return_value=m['generation'])
                repo.get = Mock(side_effect=lambda _c,kind,*_args: {'JobLeaseKey':lease,
                    'IdentityBindingKey':identity,'QuotaKey':quota}[kind])
                original = ({'manifest':m},m,attempt,grant)
                with patch.object(Repository,'authorized_operation',return_value=original):
                    with self.assertRaisesRegex(D2Error,'OPERATION_ALREADY_ENDED'):
                        repo.action('supervisor',{'operation_id':m['operation_id'],'token':{},
                            'kind':'probe','action_key':m['operation_id']+':probe:2'})
                    self.assertEqual(repo.authorized_operation(records,'supervisor',{},m['operation_id'],active=False),original)
                sql = '\n'.join(statement.lower() for statement,_params in records.statements)
                self.assertNotIn('update d2.accounts',sql)
                self.assertNotIn('insert into d2.actions',sql)

    def test_unauthorized_principal_cannot_read_or_cancel_foreign_scope(self):
        repo = self.repo()
        with self.assertRaisesRegex(D2Error,'IDENTITY_OR_SCOPE_DENIED'):
            Repository.principal(repo,Records(),'unknown-certificate','operator')
        m,_body,_actions = facts()
        repo.get = Mock(side_effect=D2Error('REFERENCE_SCOPE_OR_TYPE_MISMATCH'))
        records = Records()
        with self.assertRaises(D2Error):
            repo.locked_run(records,m['run_id'],str(uuid4()),str(uuid4()))
        self.assertEqual(records.statements,[])

    def resolution_facts(self):
        m,original,actions = facts()
        original.update(status='unknown',error='SUPERVISOR_CONTROL_MONITOR_UNAVAILABLE')
        envelope=sign(original,self.private_path)
        observed=datetime.now(timezone.utc).isoformat()
        cancel={'cancel_id':str(uuid4()),'seq':10,'completion_first':False,
            'recorded_at':datetime.fromisoformat(original['finished_at'])+timedelta(milliseconds=100)}
        fresh={'resource':'target','action':'reinspect_owned_process','source':'supervisor_os_observation',
            'at':observed,'confirmed':True,'observation':deepcopy(original['cleanup']['attempts'][-1]['observation'])}
        resolved=deepcopy(original)
        resolved.update(status='failed',kind='stop_resolution',resolution={
            'schema':'d3-stop-resolution/v1','original_unknown_digest':digest(envelope),
            'original_finished_at':original['finished_at'],'observed_at':observed,
            'cancel_id':cancel['cancel_id'],'cancellation_seq':cancel['seq'],'original_status':'unknown',
            'source':'supervisor_original_operation_reinspection','producer_version':'0.3.0rc3','new_business_actions':0})
        resolved['cleanup']['attempts'].append(fresh)
        prior={'status':'unknown','receipt_digest':digest(envelope),'envelope':envelope}
        return m,original,resolved,actions,cancel,prior

    def test_stop_resolution_accepts_fresh_bound_inspection_without_rewriting_unknown_or_finalizing(self):
        m,original,resolved,actions,cancel,prior=self.resolution_facts()
        records=Records(actions,cancellation=cancel)
        repo=self.progress_repo(m,records,state='execution_unknown')
        repo.get=Mock(side_effect=lambda _c,kind,*_args,**_kwargs:
            {'execution_state':'execution_unknown','provider_state_raw':prior} if kind=='ExecutionOperation'
            else {'execution_state':'execution_unknown'})
        before=digest(prior['envelope'])
        result=repo.receipt('supervisor',sign(resolved,self.private_path))
        self.assertTrue(result['resolved'])
        self.assertEqual(digest(prior['envelope']),before)
        self.assertEqual(prior['envelope']['body']['status'],'unknown')
        self.assertEqual(prior['envelope']['body']['finished_at'],resolved['finished_at'])
        self.assertGreater(datetime.fromisoformat(resolved['resolution']['observed_at']),datetime.fromisoformat(original['finished_at']))
        repo.move.assert_not_called()
        self.assertEqual(repo.mirror.call_args.kwargs['provider_state_raw']['stop_resolution'],resolved['resolution'])
        sql='\n'.join(s.lower() for s,_p in records.statements)
        self.assertIn('insert into d2.receipts',sql)
        self.assertNotIn('delete from d2.events',sql)
        self.assertNotIn('update d2.events',sql)
        self.assertNotIn('update d2.accounts',sql)
        self.assertNotIn('delete from d2.target_locks',sql)

    def test_stop_resolution_requires_original_unknown_signature_digest_and_confirmed_stop(self):
        m,_original,resolved,actions,cancel,prior=self.resolution_facts()
        for mutation in ('absent','digest','signature','cleanup'):
            with self.subTest(mutation=mutation):
                changed=deepcopy(prior)
                if mutation=='absent':changed={}
                if mutation=='digest':changed['receipt_digest']='0'*64
                if mutation=='signature':
                    changed['envelope']['body']['error']='ALTERED'
                    changed['receipt_digest']=digest(changed['envelope'])
                if mutation=='cleanup':
                    changed['envelope']['body']['cleanup']['confirmed']=False
                    changed['envelope']=sign(changed['envelope']['body'],self.private_path)
                    changed['receipt_digest']=digest(changed['envelope'])
                with self.assertRaises((D2Error,EvidenceError)):
                    self.repo().validate_stop_resolution(Records(actions,cancellation=cancel),resolved,m,changed)

    def test_stop_resolution_cannot_rewrite_original_execution_capture_action_or_error(self):
        m,_original,resolved,actions,cancel,prior=self.resolution_facts()
        mutations=[lambda b:b.update(error='NEW_ERROR'),lambda b:b.update(finished_at=b['resolution']['observed_at']),
            lambda b:b['process'].update(exit_code=15),lambda b:b['request'].update(actually_sent=False),
            lambda b:b['response'].update(status=503),lambda b:b['actions'][0].update(action_id=str(uuid4())),
            lambda b:b.update(check_count=0),lambda b:b.update(generation=True)]
        for mutation in mutations:
            changed=deepcopy(resolved);mutation(changed)
            with self.subTest(changed_keys=[k for k in changed if changed[k]!=resolved[k]]),self.assertRaises(D2Error):
                self.repo().validate_stop_resolution(Records(actions,cancellation=cancel),changed,m,prior)

    def test_stop_resolution_rejects_wrong_cancel_sequence_source_version_or_new_business_action(self):
        m,_original,resolved,actions,cancel,prior=self.resolution_facts()
        for key,value in [('cancel_id',str(uuid4())),('cancellation_seq',9),('cancellation_seq',True),
            ('original_unknown_digest','0'*64),('original_finished_at',resolved['resolution']['observed_at']),
            ('original_status','failed'),('source','operator_boolean'),('producer_version','0.3.0rc2'),
            ('new_business_actions',1),('new_business_actions',False),('schema','unknown')]:
            with self.subTest(key=key,value=value):
                changed=deepcopy(resolved);changed['resolution'][key]=value
                with self.assertRaises(D2Error):
                    self.repo().validate_stop_resolution(Records(actions,cancellation=cancel),changed,m,prior)

    def test_stop_resolution_requires_new_matching_os_proof_and_append_only_cleanup(self):
        m,_original,resolved,actions,cancel,prior=self.resolution_facts()
        for mutation in ('old_history','missing_fresh','source','pid','listener','at'):
            with self.subTest(mutation=mutation):
                changed=deepcopy(resolved)
                fresh=changed['cleanup']['attempts'][-1]
                if mutation=='old_history':changed['cleanup']['attempts'][0]['confirmed']=False
                if mutation=='missing_fresh':changed['cleanup']['attempts'].pop()
                if mutation=='source':fresh['source']='operator'
                if mutation=='pid':fresh['observation']['pid']+=1
                if mutation=='listener':fresh['observation']['original_listener_absent']=False
                if mutation=='at':fresh['at']=changed['finished_at']
                with self.assertRaises(D2Error):
                    self.repo().validate_stop_resolution(Records(actions,cancellation=cancel),changed,m,prior)

    def test_stop_resolution_observation_time_must_follow_original_end_and_cancel_not_future(self):
        m,_original,resolved,actions,cancel,prior=self.resolution_facts()
        for value in [resolved['started_at'],(datetime.now(timezone.utc)+timedelta(seconds=10)).isoformat(),
                '2026-10-22T12:00:00',resolved['finished_at']]:
            with self.subTest(value=value):
                changed=deepcopy(resolved)
                changed['resolution']['observed_at']=value;changed['cleanup']['attempts'][-1]['at']=value
                with self.assertRaises(D2Error):
                    self.repo().validate_stop_resolution(Records(actions,cancellation=cancel),changed,m,prior)

    def test_general_failed_receipt_cannot_bypass_existing_unknown_resolution(self):
        m,_original,resolved,actions,cancel,prior=self.resolution_facts()
        changed=deepcopy(resolved);changed.pop('kind');changed.pop('resolution')
        repo=self.progress_repo(m,Records(actions,cancellation=cancel),state='execution_unknown')
        repo.get=Mock(return_value={'execution_state':'execution_unknown','provider_state_raw':prior})
        with self.assertRaisesRegex(D2Error,'STOP_RESOLUTION_REQUIRED'):
            repo.receipt('supervisor',sign(changed,self.private_path))
        repo.mirror.assert_not_called()

    def test_accepted_stop_resolution_replays_read_only_and_cannot_replace_resolved_receipt(self):
        m,_original,resolved,actions,cancel,_prior=self.resolution_facts()
        envelope=sign(resolved,self.private_path)
        old={'envelope':envelope,'digest':digest(envelope)}
        records=Records(actions,receipt=old,cancellation=cancel)
        repo=self.progress_repo(m,records,state='execution_unknown')
        result=repo.receipt('supervisor',deepcopy(envelope))
        self.assertTrue(result['replayed']);repo.mirror.assert_not_called()
        changed=deepcopy(resolved)
        changed['resolution']['observed_at']=(datetime.fromisoformat(resolved['resolution']['observed_at'])+timedelta(microseconds=1)).isoformat()
        with self.assertRaisesRegex(D2Error,'RECEIPT_REPLAY_PAYLOAD_MISMATCH'):
            repo.receipt('supervisor',sign(changed,self.private_path))
        self.assertTrue(all(sql.lstrip().lower().startswith('select') for sql,_p in records.statements))

    def test_reconcile_requires_operator_scope_and_never_dispatches_regular_resolved_run(self):
        m,body,actions=facts();envelope=sign(body,self.private_path)
        records=Records(actions,receipt={'envelope':envelope,'digest':digest(envelope)})
        repo=self.progress_repo(m,records,state='completed')
        with patch.object(control,'mtls_post',side_effect=AssertionError('Unexpected external call')):
            with self.assertRaisesRegex(D2Error,'ORIGINAL_UNKNOWN_REQUIRED'):
                repo.reconcile('operator',m['run_id'])
        repo.principal=Mock(side_effect=D2Error('IDENTITY_OR_SCOPE_DENIED'))
        with self.assertRaisesRegex(D2Error,'IDENTITY_OR_SCOPE_DENIED'):
            repo.reconcile('supervisor',m['run_id'])

    def test_reconcile_already_accepted_resolution_is_idempotent_without_network_or_business_grant(self):
        m,_original,resolved,actions,_cancel,_prior=self.resolution_facts();envelope=sign(resolved,self.private_path)
        records=Records(actions,receipt={'envelope':envelope,'digest':digest(envelope)})
        repo=self.progress_repo(m,records,state='cancelled')
        repo.authorized_operation=Mock(side_effect=AssertionError('Recovery requested a business grant'))
        with patch.object(control,'mtls_post',side_effect=AssertionError('Replay caused network work')):
            result=repo.reconcile('operator',m['run_id'])
        self.assertTrue(result['resolved']);self.assertTrue(result['replayed'])
        self.assertTrue(all(sql.lstrip().lower().startswith('select') for sql,_p in records.statements))

    def test_poll_exposes_only_persisted_cancel_sequence_without_active_business_authority(self):
        m,_body,actions=facts();cancel={'cancel_id':str(uuid4()),'seq':24,'reason':'deadline_exceeded','completion_first':False}
        records=Records(actions,cancellation=cancel);repo=self.progress_repo(m,records,state='execution_unknown')
        repo.expire_due=Mock();repo.authorized_operation=Mock(return_value=({},m,{},{}))
        repo.get=Mock(return_value={'deadline_exceeded_at':'2026-10-22T12:00:00Z'})
        result=repo.poll('supervisor',{'operation_id':m['operation_id'],'token':{}})
        self.assertEqual(result['cancellation_seq'],24);self.assertTrue(result['stop'])
        self.assertFalse(repo.authorized_operation.call_args.kwargs['active'])

    def test_reconcile_forwards_only_original_manifest_token_using_control_service_identity(self):
        m,_original,resolved,actions,cancel,prior=self.resolution_facts()
        envelope=sign(resolved,self.private_path)
        records=Records(actions,cancellation=cancel)
        repo=self.progress_repo(m,records,state='execution_unknown')
        token={'immutable_original_token':'expired_business_authority_is_not_renewed'}
        repo.locked_run=Mock(return_value=({'manifest':m,'token':token},m))
        repo.get=Mock(return_value={'execution_state':'execution_unknown','provider_state_raw':prior})
        repo.settings.update(supervisor_url='https://127.0.0.1:18544',cert='control.pem',key='control.key',ca='ca.pem')
        def remote(_url,_path,_payload,*_credentials):
            records.receipt={'envelope':envelope,'digest':digest(envelope)}
            return {'status':'failed'}
        with patch.object(control,'mtls_post',side_effect=remote) as remote_call:
            result=repo.reconcile('operator',m['run_id'])
        self.assertTrue(result['resolved']);self.assertFalse(result['replayed'])
        self.assertEqual(remote_call.call_args.args,('https://127.0.0.1:18544','/reconcile',
            {'manifest':m,'token':token},'control.pem','control.key','ca.pem'))
        self.assertTrue(all(sql.lstrip().lower().startswith('select') for sql,_p in records.statements))

    def test_deadline_scanner_rechecks_terminal_cancel_and_ended_after_candidate_lock(self):
        m,_body,actions=facts()
        class CandidateRecords(Records):
            def execute(self,sql,params=()):
                self.statements.append((sql,params))
                return Result([{'run_id':m['run_id']}])
        class LockedRecords(Records):
            def execute(self,sql,params=()):
                if 'SELECT * FROM d2.runs' in sql:
                    self.statements.append((sql,params))
                    return Result([{'manifest':m}])
                return super().execute(sql,params)
        for concurrent_fact in ('terminal','cancel','ended'):
            with self.subTest(concurrent_fact=concurrent_fact):
                candidates=CandidateRecords()
                locked=LockedRecords(actions,cancellation={'seq':1} if concurrent_fact=='cancel' else None,
                    ended={'seq':2} if concurrent_fact=='ended' else None)
                repo=self.repo();repo.connect=Mock(side_effect=[candidates,locked]);repo.latch=Mock()
                repo.get=Mock(return_value={'execution_state':'error' if concurrent_fact=='terminal' else 'running','row_version':5})
                repo.expire_due()
                repo.latch.assert_not_called()
                self.assertEqual(repo.connect.call_count,2)
                self.assertTrue(any('FOR UPDATE' in sql for sql,_p in locked.statements))

    def test_poll_without_persisted_cancel_has_no_invented_sequence_or_stop(self):
        m,_body,actions=facts();records=Records(actions);repo=self.progress_repo(m,records)
        repo.expire_due=Mock();repo.authorized_operation=Mock(return_value=({},m,{},{}))
        repo.get=Mock(return_value={'deadline_exceeded_at':None})
        result=repo.poll('supervisor',{'operation_id':m['operation_id'],'token':{}})
        self.assertIsNone(result['cancellation_seq']);self.assertIsNone(result['cancel_id']);self.assertFalse(result['stop'])


if __name__ == '__main__':
    unittest.main()
