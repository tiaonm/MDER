# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Offline D18 engineering contracts; no project or container is executed."""
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import base64
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from product_console import imported_tests as it
from product_console import imported_test_runtime as rt
from product_console import local_projects as lp
from product_console import project_tests as old
from product_console.project_environments import save_record
from product_console.store import StoreError


XML = b'<testsuites><testsuite tests="2" failures="0" errors="0" skipped="0"><testcase name="engineering_one"/><testcase name="engineering_two"/></testsuite></testsuites>'
SUMMARY = {'passed': 2, 'failed': 0, 'errors': 0, 'skipped': 0, 'total': 2}
CID = 'd' * 64


def inventory(folder):
    return {path.relative_to(folder).as_posix(): sha256(path.read_bytes()).hexdigest()
            for path in folder.rglob('*') if path.is_file()}


def encoded(raw):
    return base64.b64encode(raw).decode('ascii')


class ImportedChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = ROOT / 'runtime/d15/imports' / it.IMPORT_ID
        cls.record = lp.read_json(source / 'record.json')
        cls.source_bytes = {entry['path']: (source / 'source' / entry['path']).read_bytes() for entry in cls.record['files']}
        cls.observer = old.load_runner(ROOT)[0].junit_observer(ROOT)
        spec = importlib.util.spec_from_file_location('d18_worker_definitions_only', ROOT / rt.WORKER)
        cls.worker_definitions = importlib.util.module_from_spec(spec)
        # __name__ is not __main__; loading declarations does not call main,
        # Worker(), prepare(), pytest, or any project module.
        spec.loader.exec_module(cls.worker_definitions)

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='d18-offline-checks-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.store = SimpleNamespace(workspace=sha256(str(self.root.resolve()).casefold().encode()).hexdigest())
        self.manager = it.ImportedTestManager(self.root, self.store)
        self.files = [{**entry, 'content_base64': encoded(self.source_bytes[entry['path']])} for entry in self.record['files']]
        self.binding = {'import_id': it.IMPORT_ID, 'project_id': self.record['project_id'], 'project_version': 1,
            'source_sha256': it.SOURCE_SHA, 'plan_revision': 2, 'plan_sha256': 'a' * 64,
            'environment_revision': 2, 'environment_sha256': 'b' * 64, 'test_path': 'tests',
            'timeout_seconds': 180, 'image_id': old.IMAGE,
            'worker_sha256': sha256((ROOT / rt.WORKER).read_bytes()).hexdigest()}
        self.subject = {'id': self.record['project_id'], 'row_version': 1}
        self.plan = {'revision': 2, 'source_sha256': it.SOURCE_SHA, 'analysis': {'plan': {'scenarios': []}}}
        for name, raw in self.source_bytes.items():
            target = self.root / 'runtime/d15/imports' / it.IMPORT_ID / 'source' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
        worker = self.root / rt.WORKER
        worker.parent.mkdir(parents=True, exist_ok=True)
        worker.write_bytes((ROOT / rt.WORKER).read_bytes())
        self.patches = [patch.object(subprocess, 'Popen', side_effect=AssertionError('EXTERNAL_PROCESS_FORBIDDEN')),
            patch.object(subprocess, 'run', side_effect=AssertionError('EXTERNAL_PROCESS_FORBIDDEN')),
            patch.object(it, 'old_responsibility', return_value=False)]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)

    def request(self, **changes):
        value = {'import_id': it.IMPORT_ID, 'expected_project_version': 1,
            'expected_source_sha256': it.SOURCE_SHA, 'expected_plan_revision': 2, 'expected_environment_revision': 2}
        value.update(changes)
        return value

    def admit(self, **changes):
        with patch.object(self.manager, 'inputs', return_value=(deepcopy(self.record), deepcopy(self.subject), deepcopy(self.plan), deepcopy(self.binding))), patch.object(threading.Thread, 'start', return_value=None):
            return self.manager.admit(self.request(**changes), 'offline-imported-test-1')[0]

    def reject(self, code, operation):
        before = inventory(self.root)
        with self.assertRaises(StoreError) as raised:
            operation()
        self.assertEqual(code, raised.exception.code)
        self.assertEqual(before, inventory(self.root))

    def worker_receipt(self, xml=XML, exit_code=0):
        sources = {item['path']: item['sha256'] for item in self.files}
        return {'schema': 'd18-import-worker/v1', 'source_sha256': it.SOURCE_SHA,
            'source_before': sources, 'source_after': sources, 'cwd': '/tmp/project',
            'application_origin': '/tmp/project/flaskr/__init__.py', 'python_version': '3.12.10',
            'uid': 65532, 'gid': 65532,
            'dependencies': [{'name': 'flask', 'version': '3.1.3', 'requirement': 'flask', 'satisfied': True},
                             {'name': 'pytest', 'version': '8.4.2', 'requirement': 'pytest', 'satisfied': True}],
            'dependency_ready': True, 'collection': {'exit_code': 0, 'stdout_b64': encoded(b'2 tests collected\n'), 'stderr_b64': ''},
            'test': {'exit_code': exit_code, 'stdout_b64': encoded(b'offline engineering fixture\n'), 'stderr_b64': ''},
            'junit_b64': encoded(xml), 'stop_reason': None, 'children_exit_confirmed': True,
            'started_at': '2026-10-27T00:00:00+00:00', 'finished_at': '2026-10-27T00:00:01+00:00', 'error': None}

    def clean(self, exit_code=0):
        return {'cleanup_state': 'cleaned', 'container_id': CID, 'exit_confirmed': True,
            'removed': True, 'actual_pid_after_exit': 0, 'responsibility_retained': False,
            'container_exit_code': exit_code, 'oom_killed': False}

    def runtime_result(self, raw=None, cleanup=None, cancelled=False, session_fault=None):
        raw = self.worker_receipt() if raw is None else raw
        cleanup = self.clean() if cleanup is None else cleanup
        outer = self
        class FixtureSession:
            def __init__(self, root, folder, binding):
                self.folder = folder
                self.management = folder / 'original/tests/management'
                self.management.mkdir(parents=True, exist_ok=True)
                self.cid = None
                self.name = 'offline-owned-container'
                self.labels = {'project.d18': folder.name}
                self.binding_sha = 'f' * 64
                self.helper_unknown = False
                self.running_observed = True
            def command(self, arguments, **kwargs):
                if session_fault == 'helper_unknown_before_create':
                    self.helper_unknown = True
                    raise rt.RuntimeErrorState('offline_management_helper_exit_not_confirmed')
                value = {'exit_code': 0, 'helper_exit_confirmed': True, 'capture_complete': True,
                    'error': None, 'interrupted': None, 'capture': {'stdout': {'truncated': False}, 'stderr': {'truncated': False}},
                    'stdout': b'', 'stderr': b''}
                if arguments[:2] == ['image', 'inspect']:
                    value['stdout'] = json.dumps([{'Id': old.IMAGE}]).encode()
                elif arguments[:2] == ['container', 'create']:
                    value['stdout'] = CID.encode()
                elif arguments[:2] == ['container', 'start']:
                    value['stdout'] = lp.encoded(raw)
                else:
                    raise AssertionError('Unexpected engineering command')
                return value
            require = staticmethod(lambda value, accepted=(0,): value)
            def inspect(self, *args, **kwargs): return {'State': {'Running': False, 'Pid': 0, 'Status': 'exited', 'ExitCode': 0}}
            def boundary(self, *args): return None
            def monitor(self, *args): return None
            def signal_stop(self, *args): return None
            def recover_created(self): return False
            def cleanup(self): return deepcopy(cleanup)
        folder = self.manager.base / ('d18-' + uuid.uuid4().hex)
        folder.mkdir(parents=True)
        cancel = threading.Event()
        if cancelled:
            cancel.set()
        with patch.object(rt, 'DockerSession', FixtureSession), patch.object(rt, 'load_runner', return_value=(SimpleNamespace(junit_observer=lambda root: outer.observer),)):
            return rt.execute(self.root, folder, deepcopy(self.binding), deepcopy(self.files), cancel), folder

    def completed_manager_job(self, result=None, publish_override=None, before_run=None):
        job = self.admit()
        if before_run is not None:
            before_run(job)
        result = {'status': 'completed', 'summary': deepcopy(SUMMARY), 'reason': None, 'cleanup': self.clean()} if result is None else result
        def operation(root, folder, binding, files, cancel):
            tests = folder / 'original/tests'
            tests.mkdir(parents=True, exist_ok=True)
            for name in ('stdout.log', 'stderr.log', 'collection-stdout.log', 'collection-stderr.log'):
                lp.save_new(tests / name, b'offline fixture\n')
            lp.save_new(tests / 'junit.xml', XML)
            lp.save_new(tests / 'container-receipt.json', {**result['cleanup'], 'created_attempted': True, 'management_helper_unknown': False})
            return deepcopy(result)
        with patch.object(rt, 'execute', side_effect=operation):
            if publish_override is None:
                self.manager._run(job['id'], deepcopy(self.files), deepcopy(self.plan))
            else:
                with patch.object(it, 'publish', side_effect=publish_override):
                    self.manager._run(job['id'], deepcopy(self.files), deepcopy(self.plan))
        return self.manager.detail(job['id']), self.manager.base / job['id']

    def test_actual_approved_source_bytes_and_inventory_are_accepted_without_execution(self):
        self.assertEqual(22, len(rt.validate_input(self.binding, self.files)))
        self.assertEqual(it.SOURCE_SHA, lp.digest(lp.encoded([{key: item[key] for key in ('path','bytes','sha256')} for item in self.files])))

    def test_source_bytes_changed_or_unknown_fields_are_refused(self):
        for field, value in [('content_base64', encoded(b'changed')), ('bytes', True), ('sha256', '0' * 64)]:
            files = deepcopy(self.files)
            files[0][field] = value
            with self.subTest(field=field), self.assertRaises((ValueError, StoreError)):
                rt.validate_input(self.binding, files)
        files = deepcopy(self.files)
        files[0]['extra'] = 'not part of input'
        with self.assertRaises(ValueError): rt.validate_input(self.binding, files)

    def test_duplicate_case_paths_and_outside_paths_are_refused(self):
        for name in ('../outside.py', 'C:/outside.py', '/outside.py', 'a\\b.py'):
            files = deepcopy(self.files)
            files[0]['path'] = name
            with self.subTest(name=name), self.assertRaises((ValueError, StoreError)):
                rt.validate_input(self.binding, files)
        files = deepcopy(self.files)
        files[1]['path'] = files[0]['path'].upper()
        with self.assertRaises(ValueError): rt.validate_input(self.binding, files)

    def test_runtime_versions_and_time_limits_reject_boolean_values(self):
        for field in ('project_version', 'plan_revision', 'environment_revision', 'timeout_seconds'):
            binding = deepcopy(self.binding)
            binding[field] = True
            with self.subTest(field=field), self.assertRaises(ValueError): rt.validate_input(binding, self.files)

    def test_worker_pure_path_and_json_functions_do_not_execute_source(self):
        worker = self.worker_definitions
        self.assertEqual('tests/test_auth.py', worker.relative_path('tests/test_auth.py'))
        for name in ('../outside.py', '/outside.py', 'NUL.txt', 'a\\b.py', 'a//b.py'):
            with self.subTest(name=name), self.assertRaises(worker.WorkerError): worker.relative_path(name)
        with self.assertRaises(worker.WorkerError): worker.strict_json(b'{"name":1,"name":2}')

    def test_request_fields_and_boolean_versions_reject_without_new_job(self):
        value = self.request()
        value['command'] = 'unsupported ordinary field'
        self.reject('IMPORTED_TEST_FIELDS', lambda: self.manager.admit(value, 'offline-request-1'))
        for field in ('expected_project_version', 'expected_plan_revision', 'expected_environment_revision'):
            self.reject('IMPORTED_TEST_VERSION', lambda field=field: self.manager.admit(self.request(**{field:True}), 'offline-request-1'))

    def test_version_and_source_conflicts_reject_before_start(self):
        for field, value in [('expected_project_version',2),('expected_plan_revision',3),('expected_environment_revision',3),('expected_source_sha256','0'*64)]:
            with patch.object(self.manager, 'inputs', return_value=(self.record,self.subject,self.plan,self.binding)), patch.object(threading.Thread, 'start') as start:
                self.reject('IMPORTED_TEST_VERSION_CONFLICT', lambda: self.manager.admit(self.request(**{field:value}), 'offline-request-1'))
                start.assert_not_called()

    def test_unregistered_import_and_changed_snapshot_are_refused(self):
        self.reject('IMPORTED_TEST_SCOPE', lambda: self.manager.inputs('local-'+'0'*32))
        changed = deepcopy(self.record)
        changed['source_sha256'] = '0'*64
        with patch.object(it.EnvironmentRepository, '_subject', return_value=(changed,self.subject)):
            self.reject('IMPORTED_TEST_SOURCE', lambda: self.manager.inputs(it.IMPORT_ID))

    def test_same_key_replay_does_not_start_a_second_worker(self):
        first = self.admit()
        with patch.object(threading.Thread, 'start') as start:
            replay, created = self.manager.admit(self.request(), 'offline-imported-test-1')
            self.assertEqual(first, replay)
            self.assertFalse(created)
            start.assert_not_called()
        self.reject('IDEMPOTENCY_CONFLICT', lambda: self.manager.admit(self.request(expected_plan_revision=3),'offline-imported-test-1'))

    def test_active_and_unknown_responsibility_block_new_admission(self):
        first = self.admit()
        self.reject('IMPORTED_TEST_ACTIVE', lambda: self.manager.admit(self.request(), 'offline-request-2'))
        self.manager._update(first['id'], status='execution_unknown', phase='responsibility_retained')
        self.assertTrue(it.has_retained_responsibility(self.root))
        self.reject('IMPORTED_TEST_ACTIVE', lambda: self.manager.admit(self.request(), 'offline-request-2'))

    def test_cancel_is_only_a_request_and_restart_preserves_unknown(self):
        job = self.admit()
        value = self.manager.cancel(job['id'], {}, 'offline-cancel-1')
        self.assertEqual('cancel_requested', value['status'])
        self.assertIsNone(value['cleanup'])
        self.assertTrue(self.manager.events[job['id']].is_set())
        restored = it.ImportedTestManager(self.root,self.store)
        self.assertEqual('execution_unknown',restored.detail(job['id'])['status'])
        self.assertTrue(restored.has_active())

    def test_cancel_order_is_durable_before_event_is_signalled(self):
        job=self.admit()
        folder=self.manager.base/job['id']
        observed=[]
        def signalled():
            saved,_,_=it.event_state(folder)
            self.assertEqual('cancel_requested',saved['status'])
            self.assertEqual(123.5,saved['cancel_requested_order'])
            self.assertIsInstance(saved['cancel_requested_at'],str)
            observed.append(saved['cancel_requested_at'])
        self.manager.events[job['id']]=SimpleNamespace(set=signalled)
        with patch.object(it.time,'monotonic',return_value=123.5):
            self.manager.cancel(job['id'],{},'offline-cancel-order-1')
        self.assertEqual(1,len(observed))

    def test_cancel_resolution_keeps_original_result_and_observed_order(self):
        raw={'status':'completed','summary':deepcopy(SUMMARY),'reason':None,'cleanup':self.clean(),
            'completion_observed_order':200.0}
        original=deepcopy(raw)
        resolved,outcome=it.resolve_cancel(raw,{'cancel_requested_order':100.0})
        self.assertEqual('cancelled',resolved['status'])
        self.assertEqual('cancel_latched_before_completion_observation',outcome)
        self.assertEqual(original,raw)
        self.assertEqual(SUMMARY,resolved['summary'],'Original test observations remain independently available')
        resolved,outcome=it.resolve_cancel(raw,{'cancel_requested_order':300.0})
        self.assertEqual('completed',resolved['status'])
        self.assertEqual('completion_observed_before_request',outcome)
        resolved,outcome=it.resolve_cancel(raw,{})
        self.assertEqual(original,resolved);self.assertIsNone(outcome)

    def test_cancel_resolution_never_releases_unknown_responsibility(self):
        for completed,requested in ((50.0,100.0),(200.0,100.0),(None,100.0)):
            raw={'status':'execution_unknown','summary':None,'reason':'unconfirmed',
                'cleanup':{'cleanup_state':'unknown','responsibility_retained':True},
                'completion_observed_order':completed}
            resolved,_=it.resolve_cancel(raw,{'cancel_requested_order':requested})
            self.assertEqual('execution_unknown',resolved['status'])
            self.assertTrue(resolved['cleanup']['responsibility_retained'])

    def test_cancel_latched_first_is_cancelled_and_raw_runtime_result_is_preserved(self):
        result={'status':'completed','summary':deepcopy(SUMMARY),'reason':None,'cleanup':self.clean(),
            'completion_observed_order':200.0,'completion_observed_at':'2026-10-27T00:00:02+00:00'}
        def cancel_before(job):
            with patch.object(it.time,'monotonic',return_value=100.0):
                self.manager.cancel(job['id'],{},'offline-cancel-before-1')
        job,folder=self.completed_manager_job(result=result,before_run=cancel_before)
        self.assertEqual('cancelled',job['status'])
        self.assertEqual('cancel_latched_before_completion_observation',job['cancel_outcome'])
        self.assertEqual('completed',lp.read_json(folder/'runtime-result.json')['status'])
        self.assertEqual('cancelled',lp.read_json(folder/'quality-result.json')['status'])
        self.assertFalse(it.has_retained_responsibility(self.root))

    def test_completion_observed_first_is_not_relabelled_by_late_request(self):
        result={'status':'completed','summary':deepcopy(SUMMARY),'reason':None,'cleanup':self.clean(),
            'completion_observed_order':100.0,'completion_observed_at':'2026-10-27T00:00:01+00:00'}
        original=it.publish
        def late_request(folder,job,quality):
            with patch.object(it.time,'monotonic',return_value=200.0):
                self.manager.cancel(job['id'],{},'offline-late-cancel-1')
            return original(folder,job,quality)
        job,folder=self.completed_manager_job(result=result,publish_override=late_request)
        self.assertEqual('completed',job['status'])
        self.assertEqual('completion_observed_before_request',job['cancel_outcome'])
        self.assertEqual('completed',lp.read_json(folder/'runtime-result.json')['status'])
        self.assertFalse(it.has_retained_responsibility(self.root))

    def test_terminal_claim_without_original_cleanup_remains_retained(self):
        job = self.admit()
        self.manager._update(job['id'],status='completed',cleanup={key:self.clean()[key] for key in ('cleanup_state','exit_confirmed','removed','responsibility_retained')})
        self.assertTrue(it.has_retained_responsibility(self.root))
        self.assertTrue(it.ImportedTestManager(self.root,self.store).has_active())

    def test_worker_receipt_fields_and_types_are_closed(self):
        expected = rt.validate_input(self.binding,self.files)
        for field,value in [('extra','unknown'),('uid',True),('dependency_ready',1),('children_exit_confirmed',1),('source_sha256','0'*64)]:
            raw = self.worker_receipt()
            raw[field] = value
            with self.subTest(field=field), self.assertRaises((ValueError,TypeError)):
                rt.validate_worker(raw,expected)

    def test_ready_dependency_receipt_requires_actual_profile_dependencies(self):
        raw = self.worker_receipt()
        raw['dependencies'] = [{'name':'unrelated','version':'1.0','requirement':'unrelated','satisfied':True}]
        with self.assertRaises(ValueError): rt.validate_worker(raw,rt.validate_input(self.binding,self.files))

    def test_encoded_log_and_xml_limits_are_enforced(self):
        expected = rt.validate_input(self.binding,self.files)
        for phase,field,value in [('test','stdout_b64','!!!!'),('test','stderr_b64',encoded(b'x'*(rt.MAX_LOG+1)))]:
            raw = self.worker_receipt()
            raw[phase][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError): rt.validate_worker(raw,expected)
        raw = self.worker_receipt(b'x'*(rt.MAX_XML+1))
        with self.assertRaises(ValueError): rt.validate_worker(raw,expected)

    def session_and_inspect(self):
        folder=self.manager.base/('d18-'+uuid.uuid4().hex)
        folder.mkdir(parents=True)
        session=rt.DockerSession(self.root,folder,self.binding)
        session.cid=CID
        value={'Id':CID,'Name':'/'+session.name,'Image':old.IMAGE,
            'Config':{'Labels':deepcopy(session.labels),'User':'65532:65532','WorkingDir':'/tmp',
                'Entrypoint':['python'],'Cmd':['-I','-B','-c','fixed platform worker'],'OpenStdin':True,
                'Env':['PYTHONDONTWRITEBYTECODE=1','PYTEST_DISABLE_PLUGIN_AUTOLOAD=1','PYTHONNOUSERSITE=1']},
            'HostConfig':{'ReadonlyRootfs':True,'NetworkMode':'none','CapDrop':['ALL'],'Privileged':False,
                'Binds':None,'PortBindings':{},'Memory':512*1024*1024,'PidsLimit':64,'NanoCpus':1000000000,
                'Init':True,'Tmpfs':{'/tmp':'rw,nosuid,nodev,noexec,size=67108864,mode=1777'},
                'SecurityOpt':['no-new-privileges:true']},
            'Mounts':[{'Type':'tmpfs','Destination':'/tmp'}],
            'State':{'Running':False,'Pid':0,'Status':'exited','ExitCode':0,'OOMKilled':False}}
        return session,value

    def management_reply(self,stdout=b'',exit_code=0):
        return {'stdout':stdout,'stderr':b'','exit_code':exit_code,'helper_exit_confirmed':True,
            'capture_complete':True,'error':None,'capture':{'stdout':{'truncated':False},'stderr':{'truncated':False}}}

    def test_actual_boundary_fields_and_resource_ownership_are_required(self):
        session,value=self.session_and_inspect()
        self.assertIs(value,session.boundary(value,'fixed platform worker'))
        for section,key,replacement in [('HostConfig','ReadonlyRootfs',False),('HostConfig','NetworkMode','bridge'),
                ('HostConfig','Privileged',True),('HostConfig','Binds',['not permitted']),
                ('HostConfig','Memory',1024),('HostConfig','PidsLimit',65),('HostConfig','NanoCpus',2000000000),
                ('Config','User','0'),('Config','WorkingDir','/work'),('Config','Cmd',['not registered'])]:
            changed=deepcopy(value);changed[section][key]=replacement
            with self.subTest(field=key),self.assertRaises(rt.RuntimeErrorState):
                session.boundary(changed,'fixed platform worker')
        changed=deepcopy(value);changed['Config']['Labels']['source.d18']='0'*64
        with self.assertRaises(rt.RuntimeErrorState):session.own(changed)

    def test_cleanup_requires_exit_and_absence_before_releasing_responsibility(self):
        session,value=self.session_and_inspect()
        with patch.object(session,'inspect',side_effect=[value,None]),patch.object(session,'command',return_value=self.management_reply()) as command:
            result=session.cleanup()
        self.assertEqual('cleaned',result['cleanup_state'])
        self.assertTrue(result['exit_confirmed']);self.assertTrue(result['removed'])
        self.assertFalse(result['responsibility_retained'])
        self.assertEqual(['container','rm',CID],command.call_args.args[0])
        self.assertNotIn('--force',command.call_args.args[0])

    def test_cleanup_false_pid_and_unconfirmed_removal_remain_retained(self):
        session,value=self.session_and_inspect();value['State']['Pid']=False
        with patch.object(session,'inspect',return_value=value),patch.object(session,'command') as command:
            result=session.cleanup()
        self.assertTrue(result['responsibility_retained']);command.assert_not_called()
        session,value=self.session_and_inspect()
        with patch.object(session,'inspect',side_effect=[value,value]),patch.object(session,'command',return_value=self.management_reply()):
            result=session.cleanup()
        self.assertTrue(result['exit_confirmed']);self.assertFalse(result['removed'])
        self.assertTrue(result['responsibility_retained'])

    def test_failed_inspect_does_not_establish_absence_without_successful_listing(self):
        session,_=self.session_and_inspect()
        replies=[self.management_reply(exit_code=1),self.management_reply(exit_code=1)]
        with patch.object(session,'command',side_effect=replies):
            with self.assertRaises(rt.RuntimeErrorState):session.inspect(CID,absent_allowed=True)
        replies=[self.management_reply(exit_code=1),self.management_reply(stdout=CID.encode())]
        with patch.object(session,'command',side_effect=replies):
            with self.assertRaises(rt.RuntimeErrorState):session.inspect(CID,absent_allowed=True)
        replies=[self.management_reply(exit_code=1),self.management_reply()]
        with patch.object(session,'command',side_effect=replies):
            self.assertIsNone(session.inspect(CID,absent_allowed=True))

    def test_fixture_runtime_requires_valid_junit_and_cleanup(self):
        result,folder = self.runtime_result()
        self.assertEqual('completed',result['status'])
        self.assertEqual(SUMMARY,result['summary'])
        self.assertTrue((folder/'original/tests/junit.xml').is_file())
        self.assertEqual('cleaned',result['cleanup']['cleanup_state'])

    def test_missing_malformed_and_zero_junit_never_complete(self):
        for xml,code in [(b'',0),(b'<broken',0),(b'<testsuites><testsuite tests="0"/></testsuites>',5)]:
            with self.subTest(xml=xml):
                result,_ = self.runtime_result(self.worker_receipt(xml,code),self.clean(code))
                self.assertNotEqual('completed',result['status'])

    def test_real_assertion_failure_is_separate_from_execution_error(self):
        xml = b'<testsuites><testsuite tests="1" failures="1"><testcase name="engineering_failure"><failure message="fixture"/></testcase></testsuite></testsuites>'
        result,_ = self.runtime_result(self.worker_receipt(xml,1),self.clean(1))
        self.assertEqual('failed',result['status'])
        self.assertEqual(1,result['summary']['failed'])

    def test_source_or_application_origin_disagreement_cannot_complete(self):
        for field,value in [('source_after',{}),('application_origin','/work/flaskr/__init__.py'),('dependency_ready',False),('children_exit_confirmed',False)]:
            raw = self.worker_receipt()
            raw[field] = value
            with self.subTest(field=field):
                result,_ = self.runtime_result(raw)
                self.assertNotEqual('completed',result['status'])

    def test_container_exit_disagreement_and_oom_cannot_complete(self):
        for changes in ({'container_exit_code':1},{'oom_killed':True}):
            cleanup = self.clean()
            cleanup.update(changes)
            result,_ = self.runtime_result(cleanup=cleanup)
            self.assertEqual('error',result['status'])

    def test_cleanup_unknown_retains_responsibility_even_with_passed_xml(self):
        cleanup=self.clean()
        cleanup.update(cleanup_state='unknown',removed=False,responsibility_retained=True)
        result,_=self.runtime_result(cleanup=cleanup)
        self.assertEqual('execution_unknown',result['status'])
        self.assertTrue(result['cleanup']['responsibility_retained'])

    def test_management_helper_unknown_before_create_still_retains_responsibility(self):
        result,folder=self.runtime_result(session_fault='helper_unknown_before_create')
        self.assertEqual('execution_unknown',result['status'])
        self.assertTrue(result['cleanup']['responsibility_retained'])
        self.assertIsNone(result['completion_observed_order'])
        receipt=lp.read_json(folder/'original/tests/container-receipt.json')
        self.assertIs(receipt['created_attempted'],False)
        self.assertIs(receipt['management_helper_unknown'],True)

    def test_cancel_before_resource_creation_does_not_claim_test_success(self):
        result,_=self.runtime_result(cancelled=True)
        self.assertEqual('cancelled',result['status'])
        self.assertIsNone(result['summary'])
        self.assertEqual('not_created',result['cleanup']['cleanup_state'])

    def test_complete_manager_job_preserves_new_originals_and_downloads(self):
        job,folder=self.completed_manager_job()
        self.assertEqual('completed',job['status'])
        self.assertEqual(SUMMARY,job['summary'])
        self.assertFalse(it.has_retained_responsibility(self.root))
        self.assertEqual(XML,self.manager.download(job['id'],'junit'))
        self.assertIn(b'JUnit',self.manager.download(job['id'],'report'))
        self.assertEqual(22,len(inventory(folder/'original/source')))

    def test_changed_customer_archive_bytes_block_download(self):
        job,folder=self.completed_manager_job()
        path=folder/'customer.zip'
        path.write_bytes(path.read_bytes()+b'changed')
        self.reject('IMPORTED_TEST_PACKAGE_CHANGED',lambda:self.manager.download(job['id'],'package'))

    def test_missing_artifact_placeholders_are_not_exported_as_originals(self):
        original=it.publish
        def missing(folder,job,quality):
            tests=folder/'original/tests'
            receipt=lp.read_json(tests/'container-receipt.json')
            receipt['artifact_unavailable']=['junit.xml','stderr.log']
            (tests/'container-receipt.json').write_bytes(lp.encoded(receipt))
            (tests/'junit.xml').write_bytes(b'')
            (tests/'stderr.log').write_bytes(b'')
            return original(folder,job,quality)
        result={'status':'error','summary':None,'reason':'junit_missing','cleanup':self.clean()}
        job,folder=self.completed_manager_job(result=result,publish_override=missing)
        self.assertEqual('error',job['status']);self.assertIsNone(job['junit_url'])
        with zipfile.ZipFile(folder/'customer.zip') as archive:
            self.assertNotIn('original/tests/junit.xml',archive.namelist())
            self.assertNotIn('original/tests/stderr.log',archive.namelist())
            summary=json.loads(archive.read('quality-summary.json'))
            self.assertEqual(['junit.xml','stderr.log'],summary['artifact_unavailable'])
            self.assertNotIn('[原始JUnit]',archive.read('report.md').decode('utf-8'))
        self.assertFalse(it.has_retained_responsibility(self.root))

    def test_changed_executed_source_copy_cannot_be_published(self):
        original=it.publish
        def altered(folder,job,result):
            path=folder/'original/source'/self.record['files'][0]['path']
            path.write_bytes(b'changed execution copy')
            return original(folder,job,result)
        job,folder=self.completed_manager_job(publish_override=altered)
        self.assertEqual('error',job['status'])
        self.assertFalse((folder/'customer.zip').exists())

    def test_false_pid_and_edited_cleanup_summary_do_not_release_responsibility(self):
        job,folder=self.completed_manager_job()
        raw=lp.read_json(folder/'original/tests/container-receipt.json')
        raw['actual_pid_after_exit']=False
        (folder/'original/tests/container-receipt.json').write_bytes(lp.encoded(raw))
        self.assertTrue(it.has_retained_responsibility(self.root))

    def test_job_summary_disagreement_does_not_release_retained_responsibility(self):
        job,folder=self.completed_manager_job()
        changed=deepcopy(SUMMARY);changed['passed']=True
        self.manager._update(job['id'],summary=changed)
        self.assertTrue(it.has_retained_responsibility(self.root))
        self.assertTrue(it.ImportedTestManager(self.root,self.store).has_active())

    def test_http_shutdown_rejects_active_imported_task(self):
        from product_console import server as srv
        handler=srv.Handler.__new__(srv.Handler)
        handler.server=SimpleNamespace(store=object(),execution_admission_lock=threading.RLock())
        handler.command='POST';handler.headers={'Idempotency-Key':'offline-shutdown-1'}
        handler.read_body=Mock(return_value={});handler.send_json=Mock()
        with patch.object(srv,'project_tests_for',return_value=SimpleNamespace(has_active=lambda:False)), patch.object(srv,'imported_tests_for',return_value=SimpleNamespace(has_active=lambda:True)):
            with self.assertRaises(StoreError) as raised: handler.route('/api/local/shutdown',{})
        self.assertEqual('IMPORTED_TEST_ACTIVE',raised.exception.code)
        handler.send_json.assert_not_called()

    def test_cli_database_stop_retains_imported_responsibility_when_http_absent(self):
        from product_console.__main__ import ConsoleLifecycle,ConsoleError
        self.admit()
        lifecycle=ConsoleLifecycle.__new__(ConsoleLifecycle)
        lifecycle.root=self.root
        lifecycle.environment=SimpleNamespace(validate_tools=Mock(),stop=Mock(),status=Mock())
        lifecycle.read_owner=Mock(return_value=None)
        lifecycle.http_status=Mock(return_value={'state':'stopped'})
        lifecycle.free_port=Mock()
        with self.assertRaisesRegex(ConsoleError,'D18_TEST_RESPONSIBILITY_REMAINS_DATABASE_STOP_DENIED'):
            lifecycle.stop()
        lifecycle.environment.stop.assert_not_called()


def main():
    tested=['product_console/imported_tests.py','product_console/imported_test_runtime.py',rt.WORKER,'product_console/server.py','product_console/__main__.py']
    before={name:sha256((ROOT/name).read_bytes()).hexdigest() for name in tested}
    started=datetime.now(timezone.utc)
    stream=io.StringIO()
    result=unittest.TextTestRunner(stream=stream,verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(ImportedChecks))
    finished=datetime.now(timezone.utc)
    after={name:sha256((ROOT/name).read_bytes()).hexdigest() for name in tested}
    folder=ROOT/'runtime/d18/checks'/(started.strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:8])
    folder.mkdir(parents=True,exist_ok=False)
    raw=stream.getvalue().encode('utf-8')
    (folder/'unittest.log').write_bytes(raw)
    value={'schema':'d18-offline-imported-checks/v1','passed':result.wasSuccessful() and before==after,
        'tests_run':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped),
        'started_at':started.isoformat(),'finished_at':finished.isoformat(),'machine_seconds':(finished-started).total_seconds(),
        'product_sha256_before':before,'product_sha256_after':after,'source_sha256':sha256(Path(__file__).read_bytes()).hexdigest(),
        'log_sha256':sha256(raw).hexdigest(),'scope':'Offline engineering fixtures with explicit fake Docker sessions; no target code, dependency install, network or container actions.',
        'target_code_executions':0,'container_creations':0,'dependency_installs':0,'network_requests':0,'live_cleanup_verified':False}
    with (folder/'result.json').open('x',encoding='utf-8') as output:
        json.dump(value,output,ensure_ascii=False,indent=2,sort_keys=True);output.write('\n')
    sys.stdout.write(stream.getvalue())
    print(json.dumps({'passed':value['passed'],'tests_run':value['tests_run'],'result':str(folder/'result.json'),'input_stable':before==after},ensure_ascii=False))
    return 0 if value['passed'] else 1


if __name__=='__main__':
    raise SystemExit(main())
