"""D120 M接线正负例；mock只证明路由/身份分支，不冒充15份原生效果。"""
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
import json
import threading
import unittest
import uuid

from product_console.store import StoreError
from product_console.security import contracts as c
from product_console.security import native_adapter as adapter
from product_console.security import native_candidate as candidate
from product_console.security import native_container as container
from product_console.security import native_reader as reader
from product_console.security import native_tool as tool
from product_console.security.native_tasks import NativeTasks
from product_console.security.project_analysis import ProjectAnalysisViews
from product_console.security import routes

ROOT = Path(__file__).resolve().parents[3]
NEW = candidate.PACK
OLD = 'native-source/0.2.0-rc1'


def details():
    raw = b'def example():\n    return "ordinary"\n'
    entry = {'path': 'source.py', 'bytes': len(raw), 'sha256': c.digest(raw)}
    return {'snapshot': {'id': 'ss-' + '1' * 32, 'project_id': 'project-unit',
                         'name': 'M wiring', 'version_label': 'fixed',
                         'upload_id': 'su-' + '2' * 32, 'selection_sha256': '3' * 64,
                         'source_sha256': '4' * 64, 'files': [entry], 'excluded': []},
            'plan': {'sha256': '5' * 64}}


def installed(pack=OLD):
    # 这里只构造应用投影输入，candidate实际字节加载由另一组专属用例覆盖。
    identity = {'composition_sha256': '6' * 64, 'rule_pack_sha256': '7' * 64,
                'model_pack_sha256': '8' * 64, 'docker_sha256': '9' * 64,
                'composition_path': 'runtime/security/native-engine/v1/compositions/unit',
                'admission': 'engineering_only', 'engineering_workspaces': ['a' * 64],
                'worker_path': candidate.WORKER}
    name, version = pack.split('/')
    rules = {'schema': 'se.rule_pack/1', 'id': name, 'version': version,
             'license': 'CC0-1.0', 'rules': [{'id': 'native.sql'}, {'id': 'native.command'}]}
    models = {'schema': 'se.function_model_pack/1', 'id': name, 'version': version,
              'license': 'CC0-1.0', 'models': [{'id': 'unit-model'}]}
    return identity, ROOT, rules, models


class PackMapping(unittest.TestCase):
    def test_old_default_identity_unchanged(self):
        self.assertEqual(tool.PACK, OLD)
        self.assertEqual(tool.ADAPTER, 'native-source-adapter/0.2.0-rc1')

    def test_i2_adapter_and_stage_separate(self):
        self.assertEqual(tool.pack_version(NEW), ('native-i2-adapter/0.1.0-rc1', '0.2.0-rc1'))

    def test_old_pack_adapter_mappings_retained(self):
        for version in ('0.1.0-rc1', '0.1.1-rc1', '0.1.2-rc2', '0.1.3-rc1',
                        '0.1.3-rc2', '0.1.3-rc3', '0.2.0-rc1'):
            with self.subTest(version=version):
                self.assertEqual(tool.pack_version('native-source/' + version),
                                 ('native-source-adapter/' + version, version))

    def test_unknown_pack_not_guessed(self):
        with self.assertRaisesRegex(ValueError, 'NATIVE_PACK_VERSION_UNSUPPORTED'):
            tool.pack_version('native-source/latest')

    def test_project_format_only_two_registered_packs(self):
        self.assertTrue(tool.project_format(OLD)); self.assertTrue(tool.project_format(NEW))
        for value in ('native-source/0.1.3-rc3', 'e-development-mechanisms/latest', None, ''):
            with self.subTest(value=value): self.assertFalse(tool.project_format(value))

    def test_i2_output_version_is_explicit(self):
        self.assertEqual(adapter.version_identity({'rule_pack': NEW,
            'adapter_version': 'native-i2-adapter/0.1.0-rc1'}),
            ('native-i2-adapter/0.1.0-rc1', '0.2.0-rc1', NEW))

    def test_i2_not_projected_as_old_adapter(self):
        with self.assertRaises(ValueError):
            adapter.version_identity({'rule_pack': NEW, 'adapter_version': tool.ADAPTER})

    def test_only_original_rc1_retains_implicit_pack(self):
        self.assertEqual(adapter.version_identity({'adapter_version':
            'native-source-adapter/0.1.0-rc1'})[2], 'native-source/0.1.0-rc1')
        with self.assertRaises(ValueError):
            adapter.version_identity({'adapter_version': 'native-i2-adapter/0.1.0-rc1'})

    def test_inspect_explicit_candidate_does_not_load_old_pointer(self):
        with patch.object(candidate, 'load', return_value=installed(NEW)) as new_load, \
                patch.object(tool, 'installation') as old_load:
            value = tool.inspect(ROOT, candidate.REVISION)
        self.assertTrue(value['ready']); self.assertEqual(value['model_version'], '0.1.0-rc1')
        new_load.assert_called_once_with(ROOT, candidate.REVISION); old_load.assert_not_called()

    def test_inspect_changed_candidate_returns_not_ready_without_fallback(self):
        with patch.object(candidate, 'load', side_effect=ValueError('changed')), \
                patch.object(tool, 'installation') as old_load:
            value = tool.inspect(ROOT, candidate.REVISION)
        self.assertFalse(value['ready']); old_load.assert_not_called()


class Selection(unittest.TestCase):
    def select(self, revision=None, selected=None, detail=None):
        old, new = installed(), installed(NEW)
        with patch.object(adapter, 'installation', return_value=old) as old_load, \
                patch.object(candidate, 'load', return_value=new) as new_load:
            result = adapter.selection(ROOT, detail or details(), selected, engine_revision=revision)
        return result, old_load, new_load

    def test_default_uses_only_old_installation(self):
        (spec, _, _), old_load, new_load = self.select()
        old_load.assert_called_once_with(ROOT); new_load.assert_not_called()
        self.assertEqual(spec['rule_pack'], OLD)
        self.assertNotIn('engine_revision', spec); self.assertNotIn('worker_path', spec)

    def test_explicit_i2_uses_only_registered_candidate(self):
        (spec, _, _), old_load, new_load = self.select(candidate.REVISION)
        old_load.assert_not_called(); new_load.assert_called_once_with(ROOT, candidate.REVISION)
        self.assertEqual(spec['rule_pack'], NEW)
        self.assertEqual(spec['adapter_version'], candidate.ADAPTER)
        self.assertEqual(spec['engine_revision'], candidate.REVISION)
        self.assertEqual(spec['worker_path'], candidate.WORKER)

    def test_i2_plan_contains_new_identity_and_scope(self):
        (spec, plan, sha), _, _ = self.select(candidate.REVISION)
        self.assertIs(plan['specification'], spec)
        self.assertEqual(sha, c.digest(c.encoded(plan)))
        self.assertEqual(spec['project_source_sha256'], details()['snapshot']['source_sha256'])
        self.assertEqual(spec['project_inventory'], details()['snapshot']['files'])
        self.assertTrue(any('不继承旧11规则' in item for item in spec['gaps']))
        self.assertFalse(spec['source_execution']); self.assertFalse(spec['security_confirmation'])

    def test_selected_rules_keep_exact_requested_subset(self):
        (spec, plan, _), _, _ = self.select(candidate.REVISION, ['native.command'])
        self.assertEqual(spec['selected_rules'], ['native.command'])
        self.assertEqual(plan['rules'], [{'id': 'native.command'}])

    def test_selection_rejects_unknown_rules(self):
        with self.assertRaises(StoreError): self.select(candidate.REVISION, ['native.old-only'])

    def test_selection_rejects_duplicate_rules(self):
        with self.assertRaises(StoreError): self.select(candidate.REVISION, ['native.sql', 'native.sql'])

    def test_selection_rejects_empty_or_nonlist_rules(self):
        for selected in ([], 'native.sql', [None]):
            with self.subTest(selected=selected), self.assertRaises(StoreError):
                self.select(candidate.REVISION, selected)

    def test_unsupported_files_not_claimed_as_scanned(self):
        detail = details(); detail['snapshot']['files'].append(
            {'path': 'README.md', 'bytes': 5, 'sha256': 'b' * 64})
        (spec, _, _), _, _ = self.select(candidate.REVISION, detail=detail)
        self.assertEqual(spec['unsupported_file_count'], 1)
        self.assertEqual([row['path'] for row in spec['inputs']], ['source.py'])
        self.assertEqual(len(spec['project_inventory']), 2)

    def test_no_supported_source_is_not_zero_issue_pass(self):
        detail = details(); detail['snapshot']['files'] = []
        with self.assertRaises(StoreError) as caught: self.select(candidate.REVISION, detail=detail)
        self.assertEqual(caught.exception.code, 'SECURITY_NATIVE_SOURCE_EMPTY')
        self.assertEqual(caught.exception.status, 409)


class WorkerBoundary(unittest.TestCase):
    def request(self, new=True):
        spec = {'composition_sha256': '6' * 64, 'rule_pack': NEW if new else OLD}
        if new: spec.update(engine_revision=candidate.REVISION, worker_path=candidate.WORKER)
        return {'id': 'st-' + 'c' * 32, 'workspace': 'a' * 64, 'specification': spec}

    def test_old_worker_unchanged(self):
        self.assertEqual(container.worker_path(self.request(False)),
                         '/opt/project/security_engine/rules/worker.py')

    def test_i2_worker_requires_exact_registered_triplet(self):
        self.assertEqual(container.worker_path(self.request()), '/opt/project/' + candidate.WORKER)

    def test_i2_without_revision_rejected(self):
        request = self.request(); del request['specification']['engine_revision']
        with self.assertRaisesRegex(ValueError, 'NATIVE_EXPLICIT_REVISION_REQUIRED'):
            container.worker_path(request)

    def test_unknown_revision_rejected(self):
        request = self.request(); request['specification']['engine_revision'] = 'latest'
        with self.assertRaisesRegex(ValueError, 'NATIVE_WORKER_NOT_REGISTERED'):
            container.worker_path(request)

    def test_customer_script_path_rejected(self):
        request = self.request(); request['specification']['worker_path'] = 'target/run.py'
        with self.assertRaises(ValueError): container.worker_path(request)

    def test_i2_revision_cannot_masquerade_as_old_pack(self):
        request = self.request(); request['specification']['rule_pack'] = OLD
        with self.assertRaises(ValueError): container.worker_path(request)

    def test_create_arguments_preserve_isolation_and_limits(self):
        args = container.arguments(self.request(), ROOT / 'runtime/d120/unit-job', ROOT / 'runtime/d120/unit-composition')
        for item in ('--pull=never', '--network=none', '--read-only', '--cap-drop=ALL',
                     '--security-opt=no-new-privileges', '--pids-limit=64', '--cpus=2',
                     '--memory=1g', '--memory-swap=1g', '--user=10001:10001', '--restart=no'):
            self.assertIn(item, args)
        self.assertEqual(args[-7:], [tool.IMAGE, '-I', '-S', '-B', '-X', 'utf8',
                                    '/opt/project/' + candidate.WORKER])
        mounts = [args[i + 1] for i, value in enumerate(args[:-1]) if value == '--mount']
        self.assertEqual(len(mounts), 3)
        self.assertTrue(all(item.endswith(',readonly') for item in mounts))

    def test_execute_checks_original_host_memory_before_docker(self):
        # 不启动真实管理helper；小于4GiB时必须在任何Docker命令之前拒绝。
        directory = ROOT / 'runtime/d120/wiring-unit-inputs' / uuid.uuid4().hex
        directory.mkdir(parents=True)
        request = self.request(); request['specification']['docker_sha256'] = 'd' * 64
        fake = MagicMock(); fake.index = []; fake.unknown = False
        with patch.object(container, 'DockerCommands', return_value=fake), \
                patch.object(container.psutil, 'virtual_memory',
                             return_value=SimpleNamespace(available=4294967295)):
            receipt = container.execute(ROOT, directory, ROOT, request, cancel=threading.Event())
        fake.command.assert_not_called()
        self.assertIn('WINDOWS_MEMORY_BELOW_4GIB', receipt['error'])
        self.assertFalse(receipt['create_intent']); self.assertTrue(receipt['exit_confirmed'])
        preflight = json.loads((directory / 'memory-preflight.json').read_bytes())
        self.assertEqual(preflight['minimum_bytes'], 4294967296)
        self.assertTrue((directory / 'container-receipt.json').is_file())


class BeforeDispatch(Exception):
    pass


class AdapterBundle(unittest.TestCase):
    def parse(self, pack=NEW, wrong_source=False):
        with patch.object(adapter, 'installation', return_value=installed(pack)), \
                patch.object(candidate, 'load', return_value=installed(pack)):
            spec, _, _ = adapter.selection(ROOT, details(),
                engine_revision=candidate.REVISION if pack == NEW else None)
        request = {'id': 'st-unit', 'workspace': 'a' * 64, 'snapshot': {'id': 'ss-unit'},
                   'plan_sha256': 'b' * 64, 'specification': spec}
        output = {'observations': [{'id': 'candidate.unit'}], 'analysis_state': 'partial',
                  'coverage': [], 'gaps': [], 'tool_errors': [], 'diagnostics': []}
        analysis = {'input_sha256': '0' * 64 if wrong_source else spec['project_source_sha256']}
        with patch('engine_protocol.project.unbundle', return_value=(output, analysis)) as unbundle, \
                patch('engine_protocol.project.validate_bound') as bound, \
                patch.object(adapter, 'validate_raw', return_value=output) as raw_check:
            value = adapter.NativeAdapter().parse({'stdout': b'{}', 'request': request,
                                                   'reader': lambda entry: b'ordinary'})
        return value, spec, unbundle, bound, raw_check

    def test_i2_bundle_preserves_new_package_and_project_analysis(self):
        value, _, unbundle, _, _ = self.parse()
        unbundle.assert_called_once()
        self.assertEqual(value['rule_pack'], NEW); self.assertEqual(value['adapter_version'], candidate.ADAPTER)
        self.assertIn('project_analysis', value)

    def test_i2_bound_validator_gets_exact_rule_model_and_source_scope(self):
        _, spec, _, bound, raw_check = self.parse()
        job = bound.call_args.args[1]
        self.assertEqual(job['composition_sha256'], spec['composition_sha256'])
        self.assertEqual(job['rule_pack_sha256'], spec['rule_pack_sha256'])
        self.assertEqual(job['model_pack_sha256'], spec['model_pack_sha256'])
        self.assertEqual(bound.call_args.args[3], spec['project_inventory'])
        self.assertEqual(raw_check.call_args.kwargs['workspace'], 'a' * 64)

    def test_i2_candidate_raw_ref_points_inside_actual_bundle(self):
        value, _, _, _, _ = self.parse()
        self.assertEqual(value['observations'][0]['raw_ref'],
                         {'artifact': 'stdout.json', 'pointer': '/rule_result/observations/0'})

    def test_i2_wrong_project_source_not_normalized(self):
        with self.assertRaises(ValueError): self.parse(wrong_source=True)

    def test_old_project_bundle_retains_old_package(self):
        value, _, _, _, _ = self.parse(OLD)
        self.assertEqual(value['rule_pack'], OLD)
        self.assertEqual(value['adapter_version'], tool.ADAPTER)


class TaskAdmission(unittest.TestCase):
    def setUp(self):
        self.store = MagicMock(); self.store.workspace = 'a' * 64
        self.store.command.side_effect = BeforeDispatch
        self.owner = SimpleNamespace(root=ROOT, store=self.store, server=SimpleNamespace())
        self.tasks = NativeTasks(self.owner)
        self.payload = {'schema': 'security-native-run-request/v1',
            'snapshot_id': details()['snapshot']['id'], 'expected_plan_sha256': '5' * 64,
            'expected_selection_sha256': 'b' * 64, 'expected_composition_sha256': '6' * 64,
            'selected_rules': ['native.sql'], 'local_confirmed': True, 'engines': ['native-sast']}

    def call(self, payload=None, workspace='a' * 64, broken=False):
        self.store.workspace = workspace
        with patch('product_console.security.native_tasks.SecurityProjects') as projects, \
                patch.object(tool, 'installation', return_value=installed()) as old_load, \
                patch.object(candidate, 'load', side_effect=ValueError('changed') if broken else None,
                             return_value=installed(NEW)) as new_load, \
                patch('product_console.security.native_tasks.selection',
                      return_value=({'composition_sha256': '6' * 64}, {}, 'b' * 64)) as selected:
            projects.return_value.detail.return_value = details()
            try:
                self.tasks.admit(payload or self.payload, 'wiring-key')
            except BeforeDispatch:
                return old_load, new_load, selected

    def test_v1_keeps_old_selection_without_revision(self):
        old_load, new_load, selected = self.call()
        old_load.assert_called_once_with(ROOT); new_load.assert_not_called()
        self.assertIsNone(selected.call_args.kwargs['engine_revision'])

    def test_v2_selects_i2_without_touching_old_pointer(self):
        payload = {**self.payload, 'schema': 'security-native-run-request/v2',
                   'engine_revision': candidate.REVISION}
        old_load, new_load, selected = self.call(payload)
        old_load.assert_not_called(); new_load.assert_called_once_with(ROOT, candidate.REVISION)
        self.assertEqual(selected.call_args.kwargs['engine_revision'], candidate.REVISION)

    def test_v1_rejects_extra_revision(self):
        with self.assertRaises(StoreError): self.call({**self.payload, 'engine_revision': candidate.REVISION})
        self.store.command.assert_not_called()

    def test_v2_requires_revision(self):
        with self.assertRaises(StoreError): self.call({**self.payload, 'schema': 'security-native-run-request/v2'})
        self.store.command.assert_not_called()

    def test_v2_unknown_revision_rejected(self):
        with self.assertRaises(StoreError) as caught:
            self.call({**self.payload, 'schema': 'security-native-run-request/v2', 'engine_revision': 'latest'})
        self.assertEqual(caught.exception.status, 409); self.store.command.assert_not_called()

    def test_v2_unregistered_workspace_not_admitted(self):
        with self.assertRaises(StoreError) as caught:
            self.call({**self.payload, 'schema': 'security-native-run-request/v2',
                       'engine_revision': candidate.REVISION}, workspace='f' * 64)
        self.assertEqual(caught.exception.code, 'SECURITY_NATIVE_NOT_ADMITTED')
        self.store.command.assert_not_called()

    def test_changed_candidate_not_old_fallback_or_http500(self):
        with self.assertRaises(StoreError) as caught:
            self.call({**self.payload, 'schema': 'security-native-run-request/v2',
                       'engine_revision': candidate.REVISION}, broken=True)
        self.assertEqual(caught.exception.code, 'SECURITY_NATIVE_CANDIDATE_NOT_READY')
        self.assertEqual(caught.exception.status, 409); self.store.command.assert_not_called()

    def test_confirmation_not_inferred(self):
        with self.assertRaises(StoreError): self.call({**self.payload, 'local_confirmed': False})
        self.store.command.assert_not_called()

    def test_changed_selection_not_dispatched(self):
        with self.assertRaises(StoreError) as caught:
            self.call({**self.payload, 'expected_selection_sha256': '0' * 64})
        self.assertEqual(caught.exception.code, 'SECURITY_NATIVE_SELECTION_CHANGED')
        self.store.command.assert_not_called()


class SelectionRoutes(unittest.TestCase):
    def route(self, body, command='POST'):
        server = SimpleNamespace(root=ROOT, store=MagicMock(), stopping=False,
                                 execution_admission_lock=threading.RLock())
        handler = SimpleNamespace(command=command, server=server,
            read_body=MagicMock(return_value=body), send_json=MagicMock())
        manager = MagicMock(); manager.native.readiness.return_value = {'ready': False}
        with patch.object(routes, 'default_registry', return_value=None), \
                patch.object(routes, 'SecurityProjects'), patch.object(routes, 'manager_for', return_value=manager):
            answer = routes.security_routes(handler, routes.BASE + '/projects/ss-unit/native-selection', {}, 'unit-key')
        return answer, handler, manager

    def test_select_v1_calls_default_without_new_revision(self):
        answer, handler, manager = self.route({'schema': 'security-native-select-request/v1',
                                              'selected_rules': ['native.sql']})
        self.assertTrue(answer); manager.native.readiness.assert_called_once_with('ss-unit', ['native.sql'], None)
        handler.send_json.assert_called_once_with(200, {'ready': False})

    def test_select_v2_calls_explicit_i2(self):
        _, _, manager = self.route({'schema': 'security-native-select-request/v2',
            'selected_rules': ['native.sql'], 'engine_revision': candidate.REVISION})
        manager.native.readiness.assert_called_once_with('ss-unit', ['native.sql'], candidate.REVISION)

    def test_select_array_returns_contract400(self):
        with self.assertRaises(StoreError) as caught: self.route([])
        self.assertEqual(caught.exception.status, 400)
        self.assertEqual(caught.exception.code, 'SECURITY_FIELDS')

    def test_select_v1_extra_revision_rejected(self):
        with self.assertRaises(StoreError): self.route({'schema': 'security-native-select-request/v1',
            'selected_rules': ['native.sql'], 'engine_revision': candidate.REVISION})

    def test_select_v2_unknown_revision_is409(self):
        with self.assertRaises(StoreError) as caught: self.route({'schema': 'security-native-select-request/v2',
            'selected_rules': ['native.sql'], 'engine_revision': 'unregistered'})
        self.assertEqual(caught.exception.status, 409)

    def test_selection_does_not_start_task(self):
        _, _, manager = self.route({'schema': 'security-native-select-request/v2',
            'selected_rules': ['native.sql'], 'engine_revision': candidate.REVISION})
        manager.native.admit.assert_not_called(); manager.admit.assert_not_called()


class ProjectReadback(unittest.TestCase):
    def setUp(self):
        self.manager = MagicMock(); self.manager.root = ROOT; self.manager.store.workspace = 'a' * 64
        self.projects = MagicMock(); self.projects.detail.return_value = details()
        self.views = ProjectAnalysisViews(self.manager, self.projects)

    def test_unknown_pack_does_not_gain_project_map(self):
        request = {'schema': 'security-native-task-request/v1', 'workspace': 'a' * 64,
                   'snapshot': deepcopy(details()['snapshot']), 'specification': {'rule_pack': 'unregistered/1'}}
        self.manager.indexed.return_value = request
        self.manager.detail.return_value = {'index_state': 'committed', 'status': 'completed',
            'observed_status': 'completed', 'exit_confirmed': True,
            'cancel_requested': False, 'result': {'observation_count': 0}}
        with self.assertRaises(StoreError) as caught: self.views.load(request['snapshot']['id'], 'st-unit')
        self.assertEqual(caught.exception.code, 'SECURITY_PROJECT_ANALYSIS_LEGACY')

    def test_i2_run_is_eligible_and_checks_its_own_candidate(self):
        analysis = {'id': 'analysis-unit', 'processing_state': 'partial', 'coverage': {},
                    'composition_sha256': '6' * 64, 'execution_rules': [], 'limitations': []}
        for name in ('workspace', 'snapshot_id', 'project_id', 'input_sha256', 'rule_pack_sha256', 'model_pack_sha256'):
            analysis[name] = 'unit'
        for name in ('files', 'functions', 'imports', 'calls', 'gaps', 'plans', 'contexts'): analysis[name] = []
        request = {'id': 'st-unit', 'specification': {'rule_pack': NEW, 'engine_revision': candidate.REVISION}}
        self.manager.detail.return_value = {'status': 'completed', 'observed_status': 'completed'}
        with patch.object(self.views, 'runs', return_value=[{'id': 'st-unit', 'request': request}]), \
                patch.object(self.views, 'load', return_value=(analysis, request, {})), \
                patch.object(candidate, 'load', return_value=installed(NEW)) as checked, \
                patch('product_console.security.project_analysis.installation') as old:
            value = self.views.overview('ss-unit')
        self.assertTrue(value['available']); self.assertTrue(value['current_method'])
        self.assertEqual(value['rule_pack'], NEW); self.assertTrue(value['runs'][0]['has_project_format'])
        checked.assert_called_once_with(ROOT, candidate.REVISION); old.assert_not_called()

    def test_failed_i2_task_not_reconstructed_as_empty_map(self):
        request = {'id': 'st-unit', 'specification': {'rule_pack': NEW}}
        self.manager.detail.return_value = {'status': 'failed', 'observed_status': 'failed'}
        with patch.object(self.views, 'runs', return_value=[{'id': 'st-unit', 'request': request}]), \
                patch.object(self.views, 'load') as load:
            value = self.views.overview('ss-unit')
        self.assertFalse(value['available']); self.assertFalse(value['execution_enabled']); load.assert_not_called()


class HistoricalReader(unittest.TestCase):
    def setUp(self):
        # 仅保存M读取器结构材料，测试失败时同样保留，不在tearDown删除。
        self.directory = ROOT / 'runtime/d120/wiring-unit-inputs' / uuid.uuid4().hex
        self.directory.mkdir(parents=True)
        self.rules = {'rules': [{'id': 'native.sql', 'title': 'query condition', 'severity': 'high',
                                 'reason': 'source relation', 'repair': 'review query', 'cwe': 'CWE-89'}]}
        self.models = {'version': '0.1.0-rc1', 'models': [{'id': 'sink-model', 'rule': 'native.sql', 'role': 'sink'}]}
        self.manifest = b'{"schema":"M-reader-fixture"}'
        for name, raw in [('rulepack-manifest.json', c.encoded(self.rules)),
                          ('modelpack-manifest.json', c.encoded(self.models)),
                          ('composition-manifest.json', self.manifest), ('stdout.json', b'{}')]:
            (self.directory / name).write_bytes(raw)
        self.entry = details()['snapshot']['files'][0]
        self.spec = {'rule_pack': NEW, 'inputs': [self.entry],
                     'rule_pack_sha256': c.digest(c.encoded(self.rules)),
                     'model_pack_sha256': c.digest(c.encoded(self.models)),
                     'composition_sha256': c.digest(self.manifest), 'image_id': tool.IMAGE}
        plan = {'specification': self.spec}
        self.request = {'specification': self.spec, 'selection_plan': plan,
                        'selection_sha256': c.digest(c.encoded(plan))}
        self.row = {'rule_id': 'native.sql', 'summary': 'query condition', 'severity': 'high',
            'reason': 'source relation', 'repair': 'review query', 'cwe': 'CWE-89',
            'source': self.entry, 'fingerprint': 'e' * 64, 'classification': 'candidate_only',
            'source_model': None, 'sink_model': {'id': 'sink-model'}, 'evidence': {'runtime_trace': False},
            'input_location': None, 'sink_location': {'path': 'source.py'},
            'start': {'line': 1}, 'end': {'line': 1}, 'conditions': []}
        self.result = {'observations': [self.row], 'engine_version': '0.2.0-rc1',
                       'adapter_version': candidate.ADAPTER}

    def read(self):
        # RuleResult/位置实际核验由原适配器组与15份原生组承担；此处mock其已核返回只测阅读器接线。
        with patch.object(reader, 'NativeAdapter') as parsed:
            parsed.return_value.parse.return_value = deepcopy(self.result)
            return reader.read(self.request, self.result, {}, {'source.py': self.entry}, self.directory)

    def test_i2_readback_retains_new_pack_and_bundle_pointer(self):
        value = self.read()
        self.assertEqual(value['rule_pack'], NEW); self.assertEqual(value['adapter_version'], candidate.ADAPTER)
        self.assertEqual(value['rows'][0]['raw_pointer'], '/rule_result/observations/0')
        self.assertEqual(value['rows'][0]['classification'], 'candidate_only')

    def test_old_readback_retains_legacy_raw_pointer(self):
        self.spec['rule_pack'] = 'native-source/0.1.3-rc3'
        self.request['selection_sha256'] = c.digest(c.encoded(self.request['selection_plan']))
        value = self.read()
        self.assertEqual(value['rule_pack'], 'native-source/0.1.3-rc3')
        self.assertEqual(value['rows'][0]['raw_pointer'], '/observations/0')

    def test_old_project_pack_keeps_bundle_pointer(self):
        self.spec['rule_pack'] = OLD
        self.request['selection_sha256'] = c.digest(c.encoded(self.request['selection_plan']))
        self.assertEqual(self.read()['rows'][0]['raw_pointer'], '/rule_result/observations/0')

    def test_changed_retained_model_not_replaced_by_current_pack(self):
        (self.directory / 'modelpack-manifest.json').write_bytes(c.encoded({'models': []}))
        with self.assertRaisesRegex(ValueError, 'NATIVE_READER_PACKS'): self.read()

    def test_changed_selection_rejected_before_parsing(self):
        self.request['selection_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'NATIVE_READER_SELECTION'): self.read()

    def test_candidate_sink_model_must_exist_in_retained_pack(self):
        self.row['sink_model']['id'] = 'unknown-current-model'
        with self.assertRaisesRegex(ValueError, 'NATIVE_READER_SINK_MODEL'): self.read()


if __name__ == '__main__':
    unittest.main()
