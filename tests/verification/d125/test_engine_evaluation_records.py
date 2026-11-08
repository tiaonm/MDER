"""持久层工程控制；模拟存储不冒充真实HTTP/事务或独立检测效果。"""
import base64
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
import unittest
import uuid
from product_console.security import contracts as c
from product_console.security.engine_evaluation_records import EngineEvaluations
from verification.d118.test_engine_integration import Commands, SNAPSHOT, TASK

ROOT = Path(__file__).resolve().parents[3]


class Records(unittest.TestCase):
    def setUp(self):
        self.root = ROOT / 'runtime/d125/engineering-inputs' / uuid.uuid4().hex
        source = self.root / 'runtime/security/v1/tasks' / TASK / 'job/source'
        source.mkdir(parents=True)
        self.raw = b'alpha = 1\nbeta = 2\n'
        (source / 'sample.py').write_bytes(self.raw)
        entry = {'path': 'sample.py', 'language': 'python', 'bytes': len(self.raw), 'sha256': c.digest(self.raw)}
        self.store = Commands()
        spec = {'inputs': [entry], 'selected_rules': ['native.sql'], 'rule_pack': 'engineering/1',
                'composition_sha256': '1' * 64, 'rule_pack_sha256': '2' * 64, 'model_pack_sha256': '3' * 64,
                'adapter_version': 'engineering/1'}
        self.request = {'schema': 'security-native-task-request/v1', 'id': TASK, 'workspace': self.store.workspace,
                        'snapshot': {'id': SNAPSHOT}, 'specification': spec}
        self.result = {'schema': 'security-native-result/v1', 'task_id': TASK, 'snapshot_id': SNAPSHOT,
            'engine': 'native-sast', 'engine_version': 'engineering/1', 'analysis_state': 'complete',
            'observations': [], 'gaps': [], 'tool_errors': [], 'rule_pack': spec['rule_pack'], 'adapter_version': spec['adapter_version'],
            'project_analysis': {'workspace': self.store.workspace, 'task_id': TASK, 'snapshot_id': SNAPSHOT,
                'source_execution': False, 'model_calls': 0, 'gaps': [], 'processing_state': 'complete',
                **{k: v for k, v in spec.items() if k.endswith('_sha256')}},
            **{k: v for k, v in spec.items() if k.endswith('_sha256')},
            'file_coverage': [{**entry, 'state': 'complete', 'reasons': []}]}
        self.result_bytes = c.encoded(self.result)
        self.state = {'id': TASK, 'index_state': 'committed', 'status': 'completed', 'observed_status': 'completed',
            'result': {'status': 'completed'}, 'exit_confirmed': True, 'cancel_requested': False,
            'artifacts': {name: {'bytes': len(raw), 'sha256': c.digest(raw)} for name, raw in
                [('result.json', self.result_bytes), ('request.json', c.encoded(self.request)), ('stdout.json', b'{}')]}}
        self.manager = SimpleNamespace(root=self.root, store=self.store, download=Mock(return_value=self.result_bytes))
        self.projects = SimpleNamespace(detail=Mock(return_value={}))
        self.service = EngineEvaluations(self.manager, self.projects)
        self.service.views.load = Mock(return_value=({}, self.request, self.state))
        self.dataset = {'schema': 'security-engine-evaluation-dataset/1', 'workspace': self.store.workspace,
            'id': 'engineering-case', 'name': '工程材料，不是独立保留集',
            'files': [{**entry, 'content_base64': base64.b64encode(self.raw).decode(),
                'origin': {'url': 'https://example.invalid/repo/blob/' + 'a' * 40 + '/sample.py',
                    'revision': 'a' * 40, 'license': 'engineering-only'}}],
            'cases': [{'id': 'normal', 'path': 'sample.py', 'mechanism': 'native.sql', 'start_line': 1,
                'end_line': 2, 'expected': 'normal', 'oracle': {'kind': 'upstream_annotation',
                    'reference': 'engineering-only', 'explanation': '工程构造器预期，不是外部安全真值。'}}],
            'separation': {'purpose': 'regression', 'used_for_development': True, 'declaration': '工程控制。'}}
        self.payload = {'schema': 'security-engine-run-evaluation-request/1', 'task_id': TASK,
            'expected_result_sha256': self.state['artifacts']['result.json']['sha256'], 'dataset': self.dataset}

    def create(self, key='engineering-evaluation-one'):
        return self.service.create(SNAPSHOT, self.payload, key)

    def test_record_keeps_exact_result_without_admission(self):
        v = self.create()
        self.assertEqual(v['result_sha256'], c.digest(self.result_bytes))
        self.assertEqual(v['report']['counts']['tn'], 1)
        self.assertFalse(v['report']['metrics']['eligible'])
        self.assertFalse(v['dispatch_allowed']); self.assertEqual(v['model_calls'], 0)

    def test_same_key_no_new_parse(self):
        self.assertEqual(self.create(), self.create()); self.assertEqual(self.service.views.load.call_count, 1)

    def test_same_key_changed_material_rejected(self):
        self.create(); self.payload['dataset']['name'] = 'changed'
        with self.assertRaises(c.StoreError): self.create()

    def test_new_instance_reads_original_not_reparse_or_dispatch(self):
        v = self.create(); fresh = EngineEvaluations(self.manager, self.projects)
        fresh.views.load = Mock(side_effect=AssertionError('GET must not dispatch'))
        raw = fresh.download(SNAPSHOT, v['id'])
        self.assertEqual(c.digest(raw), v['sha256']); self.assertNotIn(b'content_base64', raw)
        fresh.views.load.assert_not_called()

    def test_client_scores_and_flags_rejected(self):
        for field in ('observations', 'coverage', 'completed', 'review_context'):
            self.payload[field] = True
            with self.assertRaises(c.StoreError): self.create()
            del self.payload[field]

    def test_stale_result_denied_before_read(self):
        self.payload['expected_result_sha256'] = '0' * 64
        with self.assertRaises(c.StoreError): self.create()
        self.manager.download.assert_not_called()

    def test_incomplete_original_no_record(self):
        self.service.views.load.side_effect = c.StoreError('NOT_COMPLETED', 'engineering', 409)
        with self.assertRaises(c.StoreError): self.create()
        self.assertEqual(list(self.root.rglob('evaluation.json')), [])

    def test_changed_task_source_denied(self):
        (self.root / 'runtime/security/v1/tasks' / TASK / 'job/source/sample.py').write_bytes(b'changed')
        with self.assertRaises((c.StoreError, ValueError)): self.create()

    def test_foreign_snapshot_denied(self):
        v = self.create()
        with self.assertRaises(c.StoreError): self.service.download('ss-' + '9' * 32, v['id'])

    def test_foreign_workspace_denied(self):
        v = self.create(); self.store.workspace = 'foreign'
        with self.assertRaises(c.StoreError): self.service.download(SNAPSHOT, v['id'])

    def test_modified_record_denied(self):
        v = self.create(); p = self.service.folder(v['id']) / 'evaluation.json'; p.write_bytes(b' ' + p.read_bytes())
        with self.assertRaises(c.StoreError): self.service.download(SNAPSHOT, v['id'])

    def test_modified_dataset_denied(self):
        v = self.create(); p = self.service.folder(v['id']) / 'dataset.json'; p.write_bytes(b' ' + p.read_bytes())
        with self.assertRaises(c.StoreError): self.service.download(SNAPSHOT, v['id'])

    def test_missing_dataset_denied(self):
        v = self.create(); p = self.service.folder(v['id']) / 'dataset.json'; p.rename(p.with_suffix('.original'))
        with self.assertRaises(c.StoreError): self.service.download(SNAPSHOT, v['id'])

    def test_path_escape_denied(self):
        with self.assertRaises(c.StoreError): self.service.download(SNAPSHOT, '../other')


if __name__ == '__main__': unittest.main()
