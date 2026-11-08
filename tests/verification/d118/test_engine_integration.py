"""M桥接层工程替身；不运行E算法、不向供应商发送请求，不当真实项目效果成绩。"""
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
import json
import unittest
import uuid
from unittest.mock import Mock, patch

from product_console.security import contracts as c
from product_console.security.engine_integration import EngineIntegration, selected_task
from product_console.store import StoreError

ROOT = Path(__file__).resolve().parents[3]
TASK = 'st-' + '1' * 32
FAILED = 'st-' + '2' * 32
SNAPSHOT = 'ss-' + '3' * 32


class Commands:
    """明确的内存幂等替身；真实Postgres事务另由平台验收覆盖。"""
    workspace = 'a' * 64
    actor = 'engineering-only'

    def __init__(self):
        self.values = {}

    def command(self, key, action, payload, operation):
        identity = c.digest(c.encoded({'action': action, 'payload': payload}))
        if key in self.values:
            old, response = self.values[key]
            if old != identity:
                raise StoreError('IDEMPOTENCY_CONFLICT', 'engineering', 409)
            return deepcopy(response)
        response = operation(None)
        self.values[key] = (identity, deepcopy(response))
        return response


class Integration(unittest.TestCase):
    def setUp(self):
        self.home = ROOT / 'runtime/d118/unit-inputs' / uuid.uuid4().hex
        self.home.mkdir(parents=True)
        self.snapshot = {'id': SNAPSHOT, 'project_id': 'project', 'upload_id': 'upload',
            'source_sha256': 'b' * 64, 'selection_sha256': 'c' * 64,
            'files': [{'path': 'benign.py', 'bytes': 6, 'sha256': 'd' * 64}]}
        self.spec = {'rule_pack': 'native-source/0.2.0-rc1', 'adapter_version': 'native-source-adapter/0.2.0-rc1',
            'composition_sha256': 'e' * 64, 'rule_pack_sha256': 'f' * 64, 'model_pack_sha256': '1' * 64,
            'selected_rules': ['native.sql'], 'inputs': self.snapshot['files']}
        self.request = {'id': TASK, 'specification': self.spec, 'snapshot': self.snapshot}
        self.analysis = {'id': 'analysis', 'workspace': Commands.workspace, 'snapshot_id': SNAPSHOT,
            'project_id': 'project', 'input_sha256': 'b' * 64, 'composition_sha256': 'e' * 64,
            'rule_pack_sha256': 'f' * 64, 'model_pack_sha256': '1' * 64,
            'coverage': 'partial', 'limitations': ['unknown relation'],
            **{k: [] for k in ('files', 'functions', 'imports', 'calls', 'gaps', 'plans', 'contexts')}}
        self.raw = c.encoded({'observations': [{'id': 'candidate.one', 'rule_id': 'native.sql',
            'summary': 'engineering', 'source': {'path': 'benign.py'}, 'start': {'line': 1}}]})
        self.state = {'id': TASK, 'observed_status': 'completed', 'artifacts': {'result.json':
            {'bytes': len(self.raw), 'sha256': c.digest(self.raw)}}}
        self.install = {'ready': True, 'rule_pack': self.spec['rule_pack'], **{k: self.spec[k] for k in
            ('composition_sha256', 'rule_pack_sha256', 'model_pack_sha256')}, 'admission': 'evaluated'}
        self.readiness = {'ready': True, 'selection': {'specification': self.spec},
            'expected_plan_sha256': '4' * 64, 'expected_selection_sha256': '5' * 64, 'gaps': []}
        self.store = Commands()
        self.manager = SimpleNamespace(root=self.home, store=self.store,
            detail=lambda identity: self.state if identity == TASK else {'observed_status': 'failed'},
            native=SimpleNamespace(readiness=Mock(return_value=self.readiness)),
            download=lambda identity, name: self.raw)
        self.projects = SimpleNamespace(detail=Mock(return_value={'snapshot': self.snapshot}))
        self.service = EngineIntegration(self.manager, self.projects)
        self.service.views.runs = Mock(return_value=[{'id': FAILED, 'request': self.request}, {'id': TASK, 'request': self.request}])
        def load(snapshot, task):
            if task == FAILED:
                raise StoreError('PROJECT_ANALYSIS_NOT_COMPLETED', '工程失败原件', 409)
            return self.analysis, self.request, self.state
        self.service.views.load = Mock(side_effect=load)
        self.tool = patch('product_console.security.engine_integration.native_tool.inspect', return_value=self.install)
        self.tool.start(); self.addCleanup(self.tool.stop)

    def test_auto_select_normal_preserves_failed(self):
        v = self.service.view(SNAPSHOT)
        self.assertEqual(v['task_id'], TASK); self.assertEqual(len(v['runs']), 2)
        self.assertFalse(v['runs'][0]['usable']); self.assertFalse(v['dispatch_allowed'])

    def test_exact_failed_no_fallback(self):
        v = self.service.view(SNAPSHOT, FAILED)
        self.assertEqual(v['task_id'], FAILED); self.assertFalse(v['available'])
        self.assertEqual(v['selected_run']['id'], FAILED)

    def test_foreign_task_not_selected(self):
        with self.assertRaises(StoreError): self.service.view(SNAPSHOT, 'st-' + '9' * 32)

    def test_invalid_task_denied(self):
        with self.assertRaises(StoreError): self.service.view(SNAPSHOT, '../task')

    def test_view_has_exact_evidence_and_candidate(self):
        v = self.service.view(SNAPSHOT, TASK)
        self.assertEqual(v['selected_run']['result_sha256'], c.digest(self.raw))
        self.assertEqual(v['candidates'][0]['result_sha256'], c.digest(self.raw))
        self.assertIn('/runs/' + TASK + '/candidates/candidate.one', v['candidates'][0]['evidence_url'])

    def test_view_digest_stable_without_changes(self):
        self.assertEqual(self.service.view(SNAPSHOT)['view_sha256'], self.service.view(SNAPSHOT)['view_sha256'])

    def test_changed_method_changes_view(self):
        old = self.service.view(SNAPSHOT)['view_sha256']; self.install['composition_sha256'] = '0' * 64
        self.assertNotEqual(old, self.service.view(SNAPSHOT)['view_sha256'])

    def test_gap_preview_is_explicitly_bounded(self):
        self.analysis['gaps'] = [{'id': str(i)} for i in range(70)]
        v = self.service.view(SNAPSHOT)
        self.assertEqual(v['gaps_total'], 70); self.assertEqual(len(v['gaps']), 50)
        self.assertTrue(v['gap_preview_truncated'])

    def test_unknown_install_preserves_history(self):
        self.install.clear(); self.install.update(ready=False)
        v = self.service.view(SNAPSHOT)
        self.assertTrue(v['available']); self.assertIsNone(v['method']); self.assertFalse(v['current_method'])

    def prepare(self, key='engineering-request-one'):
        view = self.service.view(SNAPSHOT)
        return self.service.prepare(SNAPSHOT, {'schema': 'security-engine-integration-prepare/1',
            'task_id': view['task_id'], 'expected_view_sha256': view['view_sha256']}, key)

    def test_prepare_saves_original_without_execution(self):
        result = self.prepare()
        self.assertTrue(result['prepared']); self.assertFalse(result['request_template']['local_confirmed'])
        self.assertEqual(result['model_calls'], 0); self.assertFalse(result['dispatch_allowed'])
        raw = self.service.download(SNAPSHOT, result['id'])
        self.assertEqual(c.digest(raw), result['sha256'])

    def test_prepare_replay_does_not_new_file(self):
        a = self.prepare(); b = self.prepare()
        self.assertEqual(a, b); self.assertEqual(len(list(self.home.rglob('handoff.json'))), 1)

    def test_stale_view_rejected(self):
        with self.assertRaises(StoreError):
            self.service.prepare(SNAPSHOT, {'schema': 'security-engine-integration-prepare/1',
                'task_id': TASK, 'expected_view_sha256': '0' * 64}, 'engineering-request-stale')

    def test_no_ready_does_not_fake_template(self):
        self.readiness['ready'] = False
        self.assertIsNone(self.prepare()['request_template'])

    def test_changed_saved_handoff_rejected(self):
        v = self.prepare(); path = self.service._folder(v['id']) / 'handoff.json'
        body = json.loads(path.read_bytes()); body['model_calls'] = 1
        path.write_bytes(c.encoded(body))
        with self.assertRaises(StoreError): self.service.download(SNAPSHOT, v['id'])

    def test_handoff_whitespace_is_not_same_original(self):
        v = self.prepare(); path = self.service._folder(v['id']) / 'handoff.json'
        path.write_bytes(b' ' + path.read_bytes())
        with self.assertRaises(StoreError): self.service.download(SNAPSHOT, v['id'])

    def test_handoff_duplicate_key_rejected(self):
        v = self.prepare(); path = self.service._folder(v['id']) / 'handoff.json'
        raw = path.read_bytes(); path.write_bytes(b'{"model_calls":0,' + raw[1:])
        with self.assertRaises((StoreError, ValueError)): self.service.download(SNAPSHOT, v['id'])

    def test_handoff_nonfinite_rejected(self):
        v = self.prepare(); path = self.service._folder(v['id']) / 'handoff.json'
        path.write_bytes(path.read_bytes().replace(b'"model_calls":0', b'"model_calls":NaN'))
        with self.assertRaises((StoreError, ValueError)): self.service.download(SNAPSHOT, v['id'])

    def test_foreign_workspace_download_is_missing(self):
        v = self.prepare(); self.store.workspace = '9' * 64
        with self.assertRaises(StoreError): self.service.download(SNAPSHOT, v['id'])

    def test_foreign_snapshot_download_denied(self):
        v = self.prepare()
        with self.assertRaises(StoreError): self.service.download('other', v['id'])

    def test_handoff_path_traversal_denied(self):
        with self.assertRaises(StoreError): self.service.download(SNAPSHOT, '../result')

    def test_missing_candidate_not_invented(self):
        with self.assertRaises(StoreError): self.service.candidate(SNAPSHOT, TASK, 'not-present')

    def test_duplicate_query_denied(self):
        with self.assertRaises(StoreError): selected_task({'run': [TASK, TASK]})

    def test_unknown_query_denied(self):
        with self.assertRaises(StoreError): selected_task({'execute': ['true']})

    def test_exact_query(self): self.assertEqual(selected_task({'run': [TASK]}), TASK)

    def test_empty_query(self): self.assertIsNone(selected_task({}))

    def test_unknown_prepare_field_denied(self):
        with self.assertRaises(StoreError): self.service.prepare(SNAPSHOT, {'run': True}, 'engineering-request-one')


class RouteBoundaries(unittest.TestCase):
    def experience(self, code):
        from product_console.security.engine_experience import EngineExperienceView
        builder = SimpleNamespace(projects=SimpleNamespace(detail=Mock()),
            analysis=Mock(side_effect=StoreError('SECURITY_' + code, 'engineering', 409)))
        broker = SimpleNamespace(builder=lambda: builder, store=SimpleNamespace(workspace='a' * 64),
            repo=SimpleNamespace(ready=lambda: True))
        return EngineExperienceView(broker).view(SNAPSHOT, FAILED)

    def test_failed_exact_run_experience_pending_not_other_history(self):
        row = self.experience('PROJECT_ANALYSIS_NOT_COMPLETED')
        self.assertEqual(row['state'], 'pending_analysis'); self.assertEqual(row['task_id'], FAILED)
        self.assertEqual(row['items'], [])

    def test_legacy_exact_run_experience_pending(self):
        self.assertEqual(self.experience('PROJECT_ANALYSIS_LEGACY')['state'], 'pending_analysis')

    def test_foreign_run_experience_not_swallowed(self):
        with self.assertRaises(StoreError): self.experience('PROJECT_ANALYSIS_NOT_FOUND')

    def test_corrupt_run_experience_not_swallowed(self):
        with self.assertRaises(StoreError): self.experience('PROJECT_ANALYSIS_SOURCE_CHANGED')

    def test_non_read_query_never_reaches_prepare(self):
        from product_console.security.routes import security_routes
        handler = Mock(command='POST')
        with self.assertRaises(StoreError):
            security_routes(handler, '/api/security/v1/projects/' + SNAPSHOT + '/engine-integration/prepare', {'run': [TASK]}, 'key')

    def test_get_no_unknown_action(self):
        from product_console.security.engine_integration_routes import routes
        handler = Mock(command='GET')
        with patch('product_console.security.ai.routes.manager_for', return_value=Mock()):
            with self.assertRaises(StoreError):
                routes(handler, ['projects', SNAPSHOT, 'engine-integration', 'execute'], {}, None, Mock(), Mock())


if __name__ == '__main__': unittest.main()
