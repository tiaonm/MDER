"""D盘lease纯工程正负例：临时盘映射到工作区fixture，真正PS删除器永不调用。"""
from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT / 'tests')]
from verification.d132 import scratch as s


RELEASED = {'released': True, 'unknown': False, 'owned_live': []}


class ScratchTests(unittest.TestCase):
    def setUp(self):
        self.fixture = ROOT / 'runtime/d132/unit-scratch' / uuid.uuid4().hex
        self.workspace = self.fixture / 'project'
        self.workspace.mkdir(parents=True)
        self.patch_root = patch.object(s, 'DISK_ROOT', self.fixture / 'fake-D')
        self.patch_root.start(); self.addCleanup(self.patch_root.stop)
        self.calls = []

    def remover(self, lease, intent_sha):
        # 只返回替身回执，不调用真正删除或触碰D。absence还要由测试单独模拟。
        self.calls.append((lease.run_id, intent_sha))
        return subprocess.CompletedProcess([], 0, s.encoded({
            'schema': 'security-run-scratch-removal/1', 'run_id': lease.run_id,
            'lease_path': str(lease.path), 'deleted': True}), b'')

    def lease(self, **kw):
        return s.ScratchLease(self.workspace, observer=lambda _: dict(RELEASED),
                              remover=self.remover, **kw)

    def clean(self, lease, **kw):
        return lease.cleanup(resources_released=kw.pop('resources_released', True),
                             evidence_saved=kw.pop('evidence_saved', True), **kw)

    def test_new_unique_lease_has_bound_C_intent_and_tmp(self):
        lease = self.lease(); other = self.lease()
        self.assertNotEqual(lease.run_id, other.run_id)
        self.assertEqual(lease.path.parent.name, lease.workspace_sha256[:16])
        self.assertTrue(lease.temp.is_dir())
        self.assertEqual((lease.path / '.scratch-owner.json').read_bytes(),
                         (lease.receipt_directory / 'owner.json').read_bytes())
        self.assertTrue(lease.receipt_directory.is_relative_to(self.workspace / 'runtime/d132'))

    def test_readonly_validate_does_not_delete(self):
        lease = self.lease(); value = lease.validate(tree=True)
        self.assertTrue(value['tree_checked']); self.assertTrue(lease.path.exists())
        self.assertEqual(self.calls, [])

    def test_environment_routes_actual_python_tempfile_and_restores(self):
        lease = self.lease()
        before = {key: os.environ.get(key) for key in ('TEMP', 'TMP', 'TMPDIR')}
        before_cache = tempfile.tempdir
        with lease.environment():
            self.assertEqual({os.environ[key] for key in before}, {str(lease.temp)})
            descriptor, name = tempfile.mkstemp()
            os.close(descriptor)
            self.assertTrue(Path(name).is_relative_to(lease.temp))
        self.assertEqual({key: os.environ.get(key) for key in before}, before)
        self.assertEqual(tempfile.tempdir, before_cache)

    def test_environment_restores_after_failure(self):
        lease = self.lease(); before = dict(os.environ); cache = tempfile.tempdir
        with self.assertRaisesRegex(RuntimeError, 'fixture failure'):
            with lease.environment(): raise RuntimeError('fixture failure')
        self.assertEqual(dict(os.environ), before); self.assertEqual(tempfile.tempdir, cache)

    def test_concurrent_environment_cannot_take_over(self):
        lease, other = self.lease(), self.lease()
        with lease.environment():
            with self.assertRaisesRegex(ValueError, 'ENVIRONMENT_BUSY'):
                with other.environment(): pass

    def test_cleanup_inside_active_environment_retains(self):
        lease = self.lease()
        with lease.environment(): result = self.clean(lease)
        self.assertFalse(result['deleted']); self.assertEqual(self.calls, [])

    def test_confirmed_cleanup_mock_success_keeps_C_receipt(self):
        lease = self.lease()
        with patch.object(lease, '_absent', return_value=True): result = self.clean(lease)
        self.assertTrue(result['deleted']); self.assertEqual(len(self.calls), 1)
        self.assertTrue(Path(result['receipt_path']).is_file())
        self.assertTrue((lease.receipt_directory / 'owner.json').is_file())
        self.assertTrue((lease.receipt_directory / 'cleanup-intent.json').is_file())

    def test_saved_failed_run_is_deletable_only_with_explicit_release(self):
        # 是否失败不由工具猜测；调用方已分类保存证据且明确退出才允许清理。
        lease = self.lease()
        (lease.temp / 'fixture-cache.txt').write_text('temporary', encoding='utf8')
        with patch.object(lease, '_absent', return_value=True): result = self.clean(lease)
        self.assertTrue(result['deleted'])

    def test_false_unknown_or_integer_resource_proofs_retain(self):
        for released in (False, None, 1):
            result = self.clean(self.lease(), resources_released=released)
            self.assertFalse(result['deleted'])
        self.assertEqual(self.calls, [])

    def test_evidence_not_saved_or_not_boolean_retains(self):
        for saved in (False, None, 1):
            result = self.clean(self.lease(), evidence_saved=saved)
            self.assertFalse(result['deleted'])
        self.assertEqual(self.calls, [])

    def test_missing_observer_does_not_make_empty_set_proof(self):
        lease = self.lease(); lease._observer = None
        self.assertFalse(self.clean(lease)['deleted']); self.assertEqual(self.calls, [])

    def test_unknown_observation_retains(self):
        lease = self.lease()
        result = self.clean(lease, process_observer=lambda _: {'released': True, 'unknown': True, 'owned_live': []})
        self.assertFalse(result['deleted']); self.assertEqual(self.calls, [])

    def test_live_process_retains_without_killing(self):
        lease = self.lease()
        result = self.clean(lease, process_observer=lambda _: {'released': False, 'unknown': False, 'owned_live': [{'pid': 1}]})
        self.assertFalse(result['deleted']); self.assertEqual(self.calls, [])

    def test_malformed_observer_does_not_release(self):
        lease = self.lease()
        for value in (None, {}, {'released': True, 'unknown': False, 'owned_live': None},
                      {'released': 1, 'unknown': False, 'owned_live': []}):
            result = self.clean(lease, process_observer=lambda _, value=value: value)
            self.assertFalse(result['deleted'])
        self.assertEqual(self.calls, [])

    def test_observer_exception_retains(self):
        def broken(_): raise PermissionError('fixture unreadable')
        self.assertFalse(self.clean(self.lease(), process_observer=broken)['deleted'])
        self.assertEqual(self.calls, [])

    def test_unknown_observation_is_saved_before_rejection_with_PID(self):
        lease = self.lease()
        observed = {'released': False, 'unknown': True, 'owned_live': [],
                    'diagnostics': [{'pid': 73, 'create_time': 123.5, 'reason': 'owned_access_denied'}]}
        result = self.clean(lease, process_observer=lambda _: observed)
        self.assertFalse(result['deleted']); self.assertEqual(result['process_observation'], observed)
        reference = result['process_observation_ref']; raw = Path(reference['path']).read_bytes()
        self.assertEqual(s.digest(raw), reference['sha256'])
        self.assertEqual(json.loads(raw)['observation']['diagnostics'][0]['pid'], 73)
        self.assertFalse((lease.receipt_directory / 'cleanup-intent.json').exists())
        self.assertEqual(self.calls, [])

    def test_observer_exception_has_durable_unknown_diagnostic(self):
        lease = self.lease()
        def broken(_): raise PermissionError('fixture unreadable pid73')
        result = self.clean(lease, process_observer=broken)
        diagnostic = result['process_observation']['diagnostics'][0]
        self.assertEqual(diagnostic['reason'], 'observer_raised')
        self.assertEqual(diagnostic['error_type'], 'PermissionError')
        self.assertTrue(Path(result['process_observation_ref']['path']).is_file())
        self.assertFalse(result['deleted']); self.assertEqual(self.calls, [])

    def test_observer_exception_does_not_persist_unrelated_secret_text(self):
        lease = self.lease()
        def broken(_): raise RuntimeError('--token=private-fixture-token')
        result = self.clean(lease, process_observer=broken)
        self.assertFalse(result['deleted'])
        self.assertNotIn('private-fixture-token', json.dumps(result))
        raw = Path(result['process_observation_ref']['path']).read_bytes()
        self.assertNotIn(b'private-fixture-token', raw)

    def test_nonjson_observation_is_recorded_as_explicit_unknown(self):
        lease = self.lease()
        result = self.clean(lease, process_observer=lambda _: {'released': True, 'unknown': False,
            'owned_live': [], 'nonjson': {1, 2}})
        self.assertFalse(result['deleted']); self.assertTrue(result['process_observation']['unknown'])
        self.assertEqual(result['process_observation']['diagnostics'][0]['reason'], 'observer_result_not_json')
        self.assertTrue(Path(result['process_observation_ref']['path']).is_file())
        self.assertTrue(Path(result['receipt_path']).is_file()); self.assertEqual(self.calls, [])

    def test_malformed_json_observation_is_still_durably_recorded(self):
        lease = self.lease(); result = self.clean(lease, process_observer=lambda _: None)
        self.assertFalse(result['deleted']); self.assertIsNone(result['process_observation'])
        raw = Path(result['process_observation_ref']['path']).read_bytes()
        self.assertIsNone(json.loads(raw)['observation']); self.assertEqual(self.calls, [])

    def test_owner_marker_change_retains(self):
        lease = self.lease(); (lease.path / '.scratch-owner.json').write_bytes(b'changed')
        self.assertFalse(self.clean(lease)['deleted']); self.assertEqual(self.calls, [])

    def test_C_owner_mirror_change_retains(self):
        lease = self.lease(); (lease.receipt_directory / 'owner.json').write_bytes(b'changed')
        self.assertFalse(self.clean(lease)['deleted']); self.assertEqual(self.calls, [])

    def test_nonce_change_retains(self):
        lease = self.lease(); lease.nonce = '0' * 32
        self.assertFalse(self.clean(lease)['deleted']); self.assertEqual(self.calls, [])

    def test_foreign_run_cannot_be_target(self):
        lease, other = self.lease(), self.lease(); lease._path = other.path
        self.assertFalse(self.clean(lease)['deleted']); self.assertEqual(self.calls, [])

    def test_base_or_disk_root_cannot_be_target(self):
        for root_target in (True, False):
            lease = self.lease(); lease._path = s.DISK_ROOT if root_target else lease.path.parent
            self.assertFalse(self.clean(lease)['deleted'])
        self.assertEqual(self.calls, [])

    def test_arbitrary_base_and_receipt_escape_rejected(self):
        with self.assertRaisesRegex(ValueError, 'BASE_NOT_APPROVED'):
            self.lease(base=self.fixture / 'other')
        with self.assertRaisesRegex(ValueError, 'RECEIPT_OUTSIDE'):
            self.lease(receipt_directory=self.fixture / 'outside')

    def test_receipt_dotdot_cannot_escape_lexical_prefix(self):
        outside = self.workspace / 'outside'
        with self.assertRaisesRegex(ValueError, 'UNSAFE_NAME'):
            self.lease(receipt_directory=self.workspace / 'runtime/d132/../../outside')
        self.assertFalse(outside.exists())

    def test_receipt_ADS_or_trailing_alias_rejected_before_creation(self):
        for part in ('receipt:stream', 'receipt.', 'receipt '):
            with self.assertRaisesRegex(ValueError, 'UNSAFE_NAME'):
                self.lease(receipt_directory=self.workspace / 'runtime/d132' / part)

    def test_reparse_ancestor_or_child_retains(self):
        lease = self.lease(); original = s.ordinary
        def reject(path):
            if Path(path) == lease.path: raise ValueError('RUN_SCRATCH_REPARSE_PATH')
            return original(path)
        with patch.object(s, 'ordinary', side_effect=reject):
            self.assertFalse(self.clean(lease)['deleted'])
        self.assertEqual(self.calls, [])

    def test_named_stream_or_unknown_stream_state_retains(self):
        for reason in ('RUN_SCRATCH_NAMED_STREAM', 'RUN_SCRATCH_STREAM_CHECK_UNKNOWN'):
            lease = self.lease()
            with patch.object(s, 'no_named_streams', side_effect=ValueError(reason)):
                self.assertFalse(self.clean(lease)['deleted'])
        self.assertEqual(self.calls, [])

    def test_ADS_devices_and_path_alias_names_rejected(self):
        for name in ('file:stream', '..', 'bad.', 'bad ', 'x/y', 'x\\y', 'nul', 'COM1.txt', 'a\x00b'):
            with self.assertRaises(ValueError): s.safe_name(name)

    def test_live_lock_blocks_cleanup(self):
        lease = self.lease()
        with s.exclusive(lease.receipt_directory / 'lease.lock'):
            result = self.clean(lease)
        self.assertFalse(result['deleted']); self.assertEqual(self.calls, [])

    def test_tree_entry_limit_retains(self):
        lease = self.lease()
        with patch.object(s, 'MAX_ENTRIES', 1): result = self.clean(lease)
        self.assertFalse(result['deleted']); self.assertEqual(self.calls, [])

    def test_remove_failure_retains_logs_and_does_not_retry(self):
        lease = self.lease()
        def fail(lease, digest):
            self.calls.append(lease.run_id)
            return subprocess.CompletedProcess([], 1, b'', b'fixture deletion denied')
        lease._remover = fail
        first = self.clean(lease); second = self.clean(lease)
        self.assertFalse(first['deleted']); self.assertFalse(second['deleted'])
        self.assertEqual(len(self.calls), 1)
        self.assertEqual((lease.receipt_directory / 'cleanup-stderr.log').read_bytes(), b'fixture deletion denied')
        self.assertNotEqual(first['receipt_path'], second['receipt_path'])

    def test_success_ack_without_absence_is_not_deleted(self):
        lease = self.lease(); result = self.clean(lease)
        self.assertFalse(result['deleted'])
        self.assertIn('REMOVE_ABSENCE_NOT_CONFIRMED', result['reasons'][0])

    def test_wrong_run_ack_is_not_deleted(self):
        lease = self.lease()
        lease._remover = lambda *_: subprocess.CompletedProcess([], 0,
            s.encoded({'schema': 'security-run-scratch-removal/1', 'run_id': 'run-'+'0'*32,
                       'lease_path': str(lease.path), 'deleted': True}), b'')
        with patch.object(lease, '_absent', return_value=True): result = self.clean(lease)
        self.assertFalse(result['deleted'])

    def test_real_PS_remover_is_not_called_by_unit_success(self):
        lease = self.lease()
        with patch.object(lease, '_run_removal', side_effect=AssertionError('real PS forbidden')), \
             patch.object(lease, '_absent', return_value=True):
            self.assertTrue(self.clean(lease)['deleted'])

    def test_delete_script_requires_actual_utf8_BOM(self):
        path = self.fixture / 'remover.ps1'
        valid = b'\xef\xbb\xbf' + '# 中文编码契约\n'.encode('utf8')
        path.write_bytes(valid)
        self.assertEqual(s.check_remover_encoding(path), path.absolute())
        for raw in (valid[3:], b'', '# 错误编码'.encode('utf-16')):
            path.write_bytes(raw)
            with self.assertRaisesRegex(ValueError, 'UTF8_BOM_REQUIRED'):
                s.check_remover_encoding(path)

    def test_delete_script_invalid_utf8_and_duplicate_BOM_rejected(self):
        path = self.fixture / 'remover.ps1'
        path.write_bytes(b'\xef\xbb\xbf\xff')
        with self.assertRaises(UnicodeDecodeError): s.check_remover_encoding(path)
        path.write_bytes(b'\xef\xbb\xbf\xef\xbb\xbf# duplicated')
        with self.assertRaisesRegex(ValueError, 'DUPLICATE_BOM'): s.check_remover_encoding(path)

    def test_actual_remover_has_UTF8_BOM_not_just_mock_contract(self):
        path = ROOT / 'tools/maintenance/Remove-RunScratch.ps1'
        self.assertTrue(path.read_bytes().startswith(b'\xef\xbb\xbf'))
        self.assertEqual(s.check_remover_encoding(path), path.absolute())

    def test_dangling_junction_attributes_rejected_without_exists_guess(self):
        path = self.fixture / 'looks-missing'
        original = Path.lstat
        def lstat(item, *args, **kwargs):
            if item == path:
                return SimpleNamespace(st_mode=0o40755, st_file_attributes=1024)
            return original(item, *args, **kwargs)
        with patch.object(Path, 'lstat', lstat):
            with self.assertRaisesRegex(ValueError, 'REPARSE_PATH'): s.ordinary(path)


if __name__ == '__main__': unittest.main(verbosity=2)
