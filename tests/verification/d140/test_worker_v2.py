"""新包worker身份与拒绝边界的纯工程检查，不执行原生分析或目标源码。"""
from pathlib import Path
import hashlib
import importlib.util
import json
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location('d140_worker_v2', ROOT / 'tools/native_i3_v2/worker.py')
worker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(worker)
OLD_WORKER_SHA = 'e76f93c663e1817f7e29702dcc63b4b2eb6d2ab52f029f107b453e4db91765ad'


class WorkerV2(unittest.TestCase):
    """只验证封闭清单读取；简化良性清单不冒充实际可运行组合。"""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='d140-worker-')
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name).resolve()
        self.body = b'# benign worker identity fixture\n'
        path = self.base / worker.WORKER
        path.parent.mkdir(parents=True)
        path.write_bytes(self.body)
        self.manifest = {
            'schema': 'native-source-composition/1', 'version': 'd140-benign-manifest',
            'source_execution': False, 'rule_pack': worker.PACK,
            'files': [{'path': worker.WORKER, 'bytes': len(self.body),
                       'sha256': hashlib.sha256(self.body).hexdigest()}],
            'parent_composition_sha256': 'a' * 64,
            'base_binding_sha256': 'b' * 64,
            'base_only_b2_source_manifest': 'c' * 64,
            'e_increment_manifest_sha256': 'd' * 64,
            'e_increment_archive_sha256': 'e' * 64,
        }

    def checked(self, manifest=None, *, expected=None):
        # 每个负例同步清单自身摘要，证明成员门而非外层摘要偶然挡住它。
        value = self.manifest if manifest is None else manifest
        raw = json.dumps(value, ensure_ascii=False, sort_keys=True).encode('utf-8')
        (self.base / 'composition-manifest.json').write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest() if expected is None else expected
        with patch.dict(worker.os.environ, {'NATIVE_COMPOSITION_SHA256': digest}):
            return worker.checked_composition(self.base)

    def test_only_pack_and_worker_identity_changed(self):
        old = (ROOT / 'tools/native_i3_v1/worker.py').read_bytes()
        self.assertEqual(hashlib.sha256(old).hexdigest(), OLD_WORKER_SHA)
        expected = old.replace(b"PACK = 'e-development-mechanisms/0.2.0-rc1'",
                               b"PACK = 'e-development-mechanisms/0.2.1-rc1'")
        expected = expected.replace(b"WORKER = 'tools/native_i3_v1/worker.py'",
                                    b"WORKER = 'tools/native_i3_v2/worker.py'")
        self.assertEqual((ROOT / 'tools/native_i3_v2/worker.py').read_bytes(), expected)

    def test_compatible_abi_schema_and_original_limits_preserved(self):
        body = (ROOT / 'tools/native_i3_v2/worker.py').read_text(encoding='utf-8')
        self.assertIn("'schema': 'security-native-i3-abi/1'", body)
        self.assertIn('require(Bounds().file_ms == 5000', body)
        self.assertIn("'LINUX_MEMORY_BELOW_2GIB'", body)
        self.assertIn("cancelled=lambda: Path('/control/cancel').exists()", body)

    def test_new_package_constant(self):
        self.assertEqual(worker.PACK, 'e-development-mechanisms/0.2.1-rc1')
        self.assertEqual(worker.WORKER, 'tools/native_i3_v2/worker.py')

    def test_benign_manifest_is_read(self):
        self.assertEqual(self.checked(), self.manifest)

    def test_changed_manifest_digest_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'COMPOSITION_MANIFEST_CHANGED'):
            self.checked(expected='0' * 64)

    def test_old_package_cannot_be_silently_accepted(self):
        self.manifest['rule_pack'] = 'e-development-mechanisms/0.2.0-rc1'
        with self.assertRaisesRegex(ValueError, 'I3_COMPOSITION_SCHEMA'):
            self.checked()

    def test_true_source_execution_is_rejected(self):
        self.manifest['source_execution'] = True
        with self.assertRaisesRegex(ValueError, 'I3_COMPOSITION_SCHEMA'):
            self.checked()

    def test_unknown_manifest_field_is_rejected(self):
        self.manifest['extra'] = 'not admitted'
        with self.assertRaisesRegex(ValueError, 'I3_COMPOSITION_SCHEMA'):
            self.checked()

    def test_changed_member_bytes_are_rejected(self):
        (self.base / worker.WORKER).write_bytes(b'# different ordinary fixture\n')
        with self.assertRaisesRegex(ValueError, 'COMPOSITION_MEMBER_CHANGED|I3_FILE_LIMIT'):
            self.checked()

    def test_changed_member_hash_is_rejected(self):
        self.manifest['files'][0]['sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'COMPOSITION_MEMBER_CHANGED'):
            self.checked()

    def test_boolean_member_size_is_rejected(self):
        self.manifest['files'][0]['bytes'] = True
        with self.assertRaisesRegex(ValueError, 'I3_MEMBER_LIMIT'):
            self.checked()

    def test_unknown_member_field_is_rejected(self):
        self.manifest['files'][0]['extra'] = 'not admitted'
        with self.assertRaisesRegex(ValueError, 'I3_MEMBER_SCHEMA'):
            self.checked()

    def test_case_colliding_members_are_rejected(self):
        second = dict(self.manifest['files'][0])
        second['path'] = second['path'].upper()
        self.manifest['files'].append(second)
        with self.assertRaisesRegex(ValueError, 'I3_MEMBER_DUPLICATE'):
            self.checked()

    def test_unlisted_file_is_rejected(self):
        (self.base / 'unlisted.txt').write_text('benign', encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'I3_UNLISTED_MEMBER'):
            self.checked()

    def test_required_worker_cannot_be_removed(self):
        old = self.base / worker.WORKER
        replacement = self.base / 'other.py'
        replacement.write_bytes(self.body)
        old.unlink()
        self.manifest['files'][0]['path'] = 'other.py'
        with self.assertRaisesRegex(ValueError, 'I3_UNLISTED_MEMBER'):
            self.checked()

    def test_manifest_cannot_list_itself(self):
        self.manifest['files'][0]['path'] = 'composition-manifest.json'
        with self.assertRaisesRegex(ValueError, 'I3_MEMBER_DUPLICATE'):
            self.checked()

    def test_duplicate_json_keys_are_rejected(self):
        with self.assertRaisesRegex(ValueError, 'I3_DUPLICATE_JSON_KEY'):
            worker.document(b'{"flag":false,"flag":true}')

    def test_nonfinite_json_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'I3_NONFINITE_JSON'):
            worker.document(b'{"value":NaN}')

    def test_traversal_and_absolute_paths_are_rejected(self):
        for name in ('../a', '/a', 'a//b', 'a/./b', 'a/../b', 'C:/a', 'a\\b'):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'I3_PATH'):
                worker.relative(name)

    def test_ordinary_unicode_path_is_allowed(self):
        self.assertEqual(worker.relative('资料/正常.py'), '资料/正常.py')

    def test_outside_read_scope_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'I3_PATH_SCOPE'):
            worker.ordinary(self.base.parent / 'outside.txt', self.base)

    def test_file_read_size_limit_is_enforced(self):
        with self.assertRaisesRegex(ValueError, 'I3_FILE_LIMIT'):
            worker.read(self.base / worker.WORKER, self.base, len(self.body) - 1)
        self.assertEqual(worker.read(self.base / worker.WORKER, self.base, len(self.body)), self.body)


if __name__ == '__main__':
    unittest.main()
