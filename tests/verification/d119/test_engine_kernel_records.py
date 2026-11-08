"""M纯核记录层工程替身；真实获准经验与精确E私有类型另由平台主组验证。"""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
import unittest
import uuid
from product_console.security import contracts as c
from product_console.security.engine_kernel_records import KernelDrafts
from verification.d118.test_engine_integration import Commands, SNAPSHOT, TASK

ROOT = Path(__file__).resolve().parents[3]


class Records(unittest.TestCase):
    def setUp(self):
        self.root = ROOT / 'runtime/d119/record-unit-inputs' / uuid.uuid4().hex
        (self.root / 'config').mkdir(parents=True)
        (self.root / 'config/security-engine-kernel.json').write_bytes(b'{}')
        self.store = Commands(); self.manager = SimpleNamespace(root=self.root, store=self.store)
        self.projects = SimpleNamespace(detail=Mock(return_value={}))
        self.service = KernelDrafts(self.manager, self.projects, Mock())
        self.service.views.view = Mock(return_value={'available': True, 'task_id': TASK, 'view_sha256': 'a' * 64})
        self.kernel = SimpleNamespace(assert_current=Mock(), close=Mock())
        self.bridge = Mock(); self.bridge.propose.return_value = {'draft': {'decision': 'manual_implementation',
            'executable': False, 'production_admission': False}, 'model_calls': 0}
        self.loader = patch('product_console.security.engine_kernel_bridge.load_candidate_kernel', return_value=self.kernel)
        self.bridge_patch = patch('product_console.security.engine_kernel_bridge.EngineKernelBridge', return_value=self.bridge)
        self.loader.start(); self.bridge_patch.start(); self.addCleanup(self.loader.stop); self.addCleanup(self.bridge_patch.stop)
        self.payload = {'schema': 'security-engine-kernel-draft-request/1', 'task_id': TASK,
            'experience_version': 'aix-demo:2', 'expected_view_sha256': 'a' * 64,
            'intent': {'mechanism': 'sql-query-structure', 'language': 'python', 'exception_codes': [], 'targets': []}}

    def create(self, key='engineering-kernel-one'): return self.service.create(SNAPSHOT, self.payload, key)

    def test_manual_draft_is_saved_not_activated(self):
        value = self.create(); self.assertFalse(value['executable']); self.assertFalse(value['production_admission'])
        self.assertEqual(value['result']['draft']['decision'], 'manual_implementation')
        self.assertEqual(c.digest(self.service.download(SNAPSHOT, value['id'])), value['sha256'])
        self.assertEqual(self.kernel.close.call_count, 1)

    def test_same_command_returns_original(self):
        a, b = self.create(), self.create(); self.assertEqual(a, b); self.assertEqual(self.bridge.propose.call_count, 1)

    def test_client_permit_not_accepted(self):
        self.payload['permit'] = {'current_state': 'approved'}
        with self.assertRaises(c.StoreError): self.create()

    def test_client_mapping_not_accepted(self):
        self.payload['intent']['allowed_mechanisms'] = ['sql-query-structure']
        with self.assertRaises(c.StoreError): self.create()

    def test_stale_view_does_not_load_kernel(self):
        self.payload['expected_view_sha256'] = '0' * 64
        with self.assertRaises(c.StoreError): self.create()
        self.assertEqual(self.kernel.assert_current.call_count, 0)

    def test_missing_analysis_not_fallback(self):
        self.service.views.view.return_value['available'] = False
        with self.assertRaises(c.StoreError): self.create()

    def test_missing_descriptor_not_fallback(self):
        # 只改本用例自造目录，不删除任何历史或产品文件。
        (self.root / 'config/security-engine-kernel.json').rename(self.root / 'config/not-active.json')
        with self.assertRaises(c.StoreError): self.create()

    def test_typed_kernel_error_has_reason_and_no_file(self):
        self.bridge.propose.side_effect = ValueError('experience_or_permit_expired')
        with self.assertRaises(c.StoreError) as caught: self.create()
        self.assertIn('experience_or_permit_expired', caught.exception.message)
        self.assertEqual(list(self.root.rglob('draft.json')), [])

    def test_changed_kernel_not_saved(self):
        self.kernel.assert_current.side_effect = ValueError('changed')
        with self.assertRaises(c.StoreError): self.create()
        self.assertEqual(list(self.root.rglob('draft.json')), [])

    def test_foreign_snapshot_download_denied(self):
        value = self.create()
        with self.assertRaises(c.StoreError): self.service.download('foreign', value['id'])

    def test_foreign_workspace_download_denied(self):
        value = self.create(); self.store.workspace = 'foreign'
        with self.assertRaises(c.StoreError): self.service.download(SNAPSHOT, value['id'])

    def test_changed_original_denied(self):
        value = self.create(); p = self.service.folder(value['id']) / 'draft.json'; p.write_bytes(b' ' + p.read_bytes())
        with self.assertRaises(c.StoreError): self.service.download(SNAPSHOT, value['id'])

    def test_path_traversal_denied(self):
        with self.assertRaises(c.StoreError): self.service.download(SNAPSHOT, '../other')


if __name__ == '__main__': unittest.main()
