# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""No sockets or target processes: local profile and evidence boundary tests."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
import ast
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[3]
KIT=Path(os.environ.get('D8_LOCAL_KIT',ROOT/'tools/d8_local'))
sys.path.insert(0,str(KIT))
import artifact_contract as c
import collector,common,delivery,evaluate,export_core,lab_server,local_runner,local_worker,secret_probe_contract,windows_facts
import narrow_resolution as resolver
import narrow_rc2_resolution as rc2_resolver

class LocalComponents(unittest.TestCase):
    def bootstrap(self):
        return {'schema':'d8-collector-bootstrap/v1','analysis_id':'component-fixture','instance_nonce':'a'*32,'fp_salt_hex':'b'*64,'password':'c'*64,'bad_password':'d'*64,'binding':{'host':'127.0.0.1','port':18768},'public_dir':'not-opened','runfacts_dir':'not-opened'}
    def test_only_fixed_loopback_endpoint_is_accepted(self):collector.validate_bootstrap(self.bootstrap(),local_profile=True)
    def test_other_hosts_and_ports_are_rejected(self):
        for host,port in [('192.168.199.130',18768),('127.0.0.1',8080),('0.0.0.0',18768),('::1',18768)]:
            value=self.bootstrap();value['binding']={'host':host,'port':port}
            with self.assertRaises(ValueError):collector.validate_bootstrap(value,local_profile=True)
    def test_old_default_does_not_implicitly_allow_local_profile(self):
        with self.assertRaises(ValueError):collector.validate_bootstrap(self.bootstrap())
    def test_runtime_declarations_are_closed_and_cannot_add_command(self):
        with tempfile.TemporaryDirectory(prefix='d8-local-declarations-') as tmp:
            folder=Path(tmp)
            for n in ('startup.yaml','business_rules.yaml','identity_data.yaml'):shutil.copyfile(KIT/n,folder/n)
            p=folder/'startup.yaml';value=json.loads(p.read_bytes());value['command']='arbitrary';p.write_text(json.dumps(value))
            with patch.object(local_runner,'HERE',folder):
                with self.assertRaises(RuntimeError):local_runner.declarations()
    def test_canaries_must_be_distinct_canonical_sessions(self):
        with self.assertRaises(ValueError):secret_probe_contract.validate_canaries({'password_canary':'a'*64,'session_canary':'a'*64})
        with self.assertRaises(ValueError):secret_probe_contract.validate_canaries({'password_canary':'A'*64,'session_canary':'b'*64})
    def test_literal_scanner_detects_secret_before_persistence(self):
        import base64
        receipt=common.scan_records([{'path':'forbidden.txt','base64':base64.b64encode(('secret='+('a'*64)).encode()).decode()}],['a'*64,'b'*64])
        self.assertFalse(receipt['passed']);self.assertEqual(receipt['finding_indexes'],[0])
    def test_windows_creation_and_command_are_observed_for_current_process(self):
        identity=windows_facts.process_identity(os.getpid());self.assertTrue(identity['command_line']);self.assertTrue(identity['start_token'].isdigit());self.assertFalse(windows_facts.original_gone(identity))
    def test_tcp_observer_only_returns_the_fixed_port(self):
        self.assertTrue(all(x['port']==18768 for x in windows_facts.listeners()))
    def test_no_forced_termination_api_is_called(self):
        tree=ast.parse((KIT/'local_runner.py').read_bytes())
        self.assertFalse([n for n in ast.walk(tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr in {'kill','terminate','send_signal'}])
    def test_stop_latches_once_and_does_not_reset_time(self):
        control=local_worker.Control.__new__(local_worker.Control);control.stop=threading.Event();control.reason=None;control.received=None
        control.latch('stdin_stop');first=control.received;control.latch('SIGTERM')
        self.assertEqual(control.reason,'stdin_stop');self.assertEqual(control.received,first)
    def test_private_pipe_finish_is_queued_without_eof_overriding_it(self):
        with patch.object(local_worker.os,'read',side_effect=[b'{"operation":"finish"}\n']),patch.object(local_worker.signal,'signal'):
            control=local_worker.Control();control.reader.join(timeout=1)
            self.assertFalse(control.reader.is_alive());self.assertEqual(control.next(1),{'operation':'finish'});self.assertFalse(control.stop.is_set())
    def test_private_pipe_eof_latches_stop(self):
        with patch.object(local_worker.os,'read',return_value=b''),patch.object(local_worker.signal,'signal'):
            control=local_worker.Control();control.reader.join(timeout=1)
            self.assertTrue(control.stop.is_set());self.assertEqual(control.reason,'controller_eof')
    def test_container_boolean_cannot_masquerade_as_not_applicable(self):
        spec=c.schemas()['closure']['properties']['container_domain']
        with self.assertRaises(ValueError):c.validate(True,spec)
        c.validate('not_applicable',spec)
    def test_unknown_nested_process_fact_is_rejected(self):
        value={'role':'target','resource_ref':'windows-pid:1:1','pid':1,'start_token':'1','executable_sha256':'a'*64,'executable_path':'fixture','command_line':['fixture'],'unknown':True}
        with self.assertRaises(ValueError):c.validate(value,c.PROC)
    def test_frozen_contract_files_match_code(self):c.verify_frozen_contract_files(KIT)
    def narrow_inputs(self):
        return ([{'event':'worker_started_unverified','role':'probe','pid':20780},{'event':'cleanup_unknown','role':'probe','pid':20780},{'event':'execution_exit_intent','completed':False}],{'reason':'unexpected_worker_child','status':'blocked','ownership_lock_retained':True})
    def test_narrow_resolver_accepts_only_known_prebootstrap_journal(self):resolver.validate_journal(*self.narrow_inputs())
    def test_narrow_resolver_rejects_business_dispatch(self):
        journal,failure=self.narrow_inputs();journal.insert(1,{'event':'formal_run_dispatched'})
        with self.assertRaises(RuntimeError):resolver.validate_journal(journal,failure)
    def test_narrow_resolver_rejects_other_original_failure(self):
        journal,failure=self.narrow_inputs();failure['reason']='timeout'
        with self.assertRaises(RuntimeError):resolver.validate_journal(journal,failure)
    def test_assigned_pid_is_not_claimed_absent(self):
        from unittest.mock import Mock
        api=Mock();api.OpenProcess.return_value=123
        with patch.object(windows_facts,'kernel',return_value=api):
            with self.assertRaises(RuntimeError):resolver.require_pid_absent(20780)
    def test_permission_denied_is_not_pid_absence(self):
        from unittest.mock import Mock
        api=Mock();api.OpenProcess.return_value=0
        with patch.object(windows_facts,'kernel',return_value=api),patch.object(resolver.ctypes,'get_last_error',return_value=5):
            with self.assertRaises(RuntimeError):resolver.require_pid_absent(20780)
    def test_changed_original_bytes_refuse_resolution(self):
        config={'schema':'d8-local-prebootstrap-resolution/v1','files':{'original.json':'a'*64}}
        with patch.object(local_runner,'sha',return_value='b'*64):
            with self.assertRaises(RuntimeError):resolver.verify_originals(ROOT,config)
    def test_resolver_never_dispatches_target_or_stop_action(self):
        tree=ast.parse((KIT/'narrow_resolution.py').read_bytes())
        self.assertFalse([n for n in ast.walk(tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr in {'execute','send','stop','kill','terminate','send_signal'}])
    def test_new_job_starts_empty_and_closes_without_killing(self):
        import uuid
        job=windows_facts.Job('Local\\d8-'+uuid.uuid4().hex[:24])
        try:self.assertEqual(job.members(),[]);self.assertEqual(job.active(),0)
        finally:job.close()
        self.assertIsNone(job.handle)
    def test_job_assignment_failure_has_no_fallback(self):
        from unittest.mock import Mock
        job=windows_facts.Job.__new__(windows_facts.Job);job.k=Mock();job.handle=1;job.k.AssignProcessToJobObject.return_value=0
        with self.assertRaises(RuntimeError):job.assign(123)
    def test_job_query_failure_is_not_empty_membership(self):
        from unittest.mock import Mock
        job=windows_facts.Job.__new__(windows_facts.Job);job.k=Mock();job.handle=1;job.k.QueryInformationJobObject.return_value=0
        with self.assertRaises(RuntimeError):job.members()
    def test_rc2_resolution_rejects_later_business_event(self):
        with self.assertRaises(RuntimeError):rc2_resolver.validate_rc2_journal([{'event':'formal_run_dispatched'}])
    def test_no_terminate_job_or_job_limit_set_api_is_called(self):
        tree=ast.parse((KIT/'windows_facts.py').read_bytes())
        self.assertFalse([n for n in ast.walk(tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr in {'TerminateJobObject','SetInformationJobObject'}])
    def test_controlled_report_never_calls_real_receipt_a_fixture(self):
        value={'analysis_id':'component-fixture','profile_id':'d8-local-windows-v1','sample_id':'V','evidence_origin':'controlled_run','real_sample_executions':1,'verdict':'发现','raw_verdict':'实验确认','formal_requests_executed':20,'replay_observations':[],
               'secret_verification':{'sealed_literal_scanned':55,'derived_closed_and_bound':8,'package_members_shape_scanned':63,'whole_package_literal_scanned':False},'evidence':[],'not_covered':['not a real execution fixture'],'generated_at':'2026-10-25T00:00:00Z',
               'retest':{'status':'not_bound','baseline_analysis_id':None,'baseline_scope_sha256':None,'baseline_collection_sha256':None,'baseline_audit_sha256':None}}
        text=export_core.report(value).decode();self.assertNotIn('夹具',text);self.assertIn('实际秘密持有者',text);self.assertIn('非容器隔离',text)
    def test_oracle_declares_expectations_without_claiming_run_counts(self):
        self.assertNotIn('real_samples_executed',c.oracle_contract());self.assertEqual(c.oracle_contract()['artifact_kind'],'declarative_oracle_not_execution_record')

class LocalEvidence(unittest.TestCase):
    def setUp(self):
        spec=importlib.util.spec_from_file_location('old_d8_fixture',working_path(ROOT, 'verification/d8_lab/Test-Evaluate.py'))
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        self.fixture=module.EvaluateContract('test_complete_offline_evidence_fixture_confirms_without_running_http')
        # No unittest method is invoked by this fixture setup; perform() runs SQLite in-process.
        self.fixture.setUp();self.case=self.fixture.case
        p=self.case/'original/scope.json';v=json.loads(p.read_bytes());v['profile_id']='d8-local-windows-v1';p.write_text(json.dumps(v),encoding='utf-8')
        p=self.case/'original/inputs/binding.json';v=json.loads(p.read_bytes());v.update(host='127.0.0.1',port=18768);p.write_text(json.dumps(v),encoding='utf-8')
        for p in (self.case/'original/http').glob('*/observation.json'):
            v=json.loads(p.read_bytes());v['request'].update(host='127.0.0.1',port=18768);p.write_text(json.dumps(v),encoding='utf-8')
    def tearDown(self):self.fixture.tearDown()
    def test_local_endpoint_preserves_original_decision_evidence_gate(self):self.assertEqual(evaluate.evaluate_case(self.case)['normalized_code'],'finding')
    def test_local_label_cannot_authorize_foreign_endpoint(self):
        p=self.case/'original/inputs/binding.json';v=json.loads(p.read_bytes());v['host']='192.168.199.130';p.write_text(json.dumps(v),encoding='utf-8')
        self.assertEqual(evaluate.evaluate_case(self.case)['normalized_code'],'inconclusive')
    def test_missing_server_audit_never_upgrades_local_observation(self):
        (self.case/'original/session/audit.jsonl').unlink()
        result=evaluate.evaluate_case(self.case);self.assertEqual(result['normalized_code'],'inconclusive');self.assertTrue(result['candidate'])

if __name__=='__main__':
    unittest.main(verbosity=2)
