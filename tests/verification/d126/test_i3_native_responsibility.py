"""纯工程责任负例：手工回执只验证守卫，不冒充实际容器退出证明。"""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import unittest
from product_console.security import contracts as c
from verification.d126 import native as n


class NativeResponsibility(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name); self.directory = self.home / 'run-old/native/strict/case-one'
        self.directory.mkdir(parents=True)
        self.request = {'id': 'engineering-task'}
        (self.directory / 'request.json').write_bytes(c.encoded(self.request))
        self.receipt = {'schema': 'security-native-container-receipt/v1',
            'task_id': self.request['id'], 'request_sha256': c.digest(c.encoded(self.request)),
            'exit_confirmed': True, 'helpers_exit_confirmed': True,
            'cleanup_state': 'released_evidence_retained', 'create_intent': True,
            'container_removed': True}

    def save(self): (self.directory / 'container-receipt.json').write_bytes(c.encoded(self.receipt))

    def test_no_command_and_no_receipt_not_dispatched(self):
        self.assertEqual(n.resource_state(self.directory), 'not_dispatched')

    def test_started_command_missing_receipt_unknown(self):
        folder = self.directory / 'management'; folder.mkdir()
        (folder / 'one.intent.json').write_bytes(b'{}')
        self.assertEqual(n.resource_state(self.directory), 'unknown')

    def test_bound_released_receipt(self):
        self.save(); self.assertEqual(n.resource_state(self.directory), 'released')

    def test_missing_helper_exit_unknown(self):
        self.receipt.pop('helpers_exit_confirmed'); self.save()
        self.assertEqual(n.resource_state(self.directory), 'unknown')

    def test_other_request_digest_unknown(self):
        self.receipt['request_sha256'] = 'a' * 64; self.save()
        self.assertEqual(n.resource_state(self.directory), 'unknown')

    def test_other_task_unknown(self):
        self.receipt['task_id'] = 'another-task'; self.save()
        self.assertEqual(n.resource_state(self.directory), 'unknown')

    def test_unremoved_created_container_unknown(self):
        self.receipt['container_removed'] = False; self.save()
        self.assertEqual(n.resource_state(self.directory), 'unknown')

    def test_no_container_created_still_requires_helpers(self):
        self.receipt.update(create_intent=False, container_removed=False); self.save()
        self.assertEqual(n.resource_state(self.directory), 'released')

    def test_bool_is_not_numeric_release(self):
        self.receipt['exit_confirmed'] = 1; self.save()
        self.assertEqual(n.resource_state(self.directory), 'unknown')

    def test_all_old_versions_guarded_without_dispatch(self):
        self.receipt['helpers_exit_confirmed'] = False; self.save()
        with patch.object(n, 'HOME', self.home), patch.object(n, 'ROOT', self.home):
            with self.assertRaisesRegex(ValueError, 'RETAINED_NATIVE_RESOURCE_UNKNOWN'):
                n.assert_native_resources_released()

    def test_released_history_guard_allows_inspection(self):
        self.save()
        with patch.object(n, 'HOME', self.home), patch.object(n, 'ROOT', self.home):
            n.assert_native_resources_released()


if __name__ == '__main__': unittest.main()
