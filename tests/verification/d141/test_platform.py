"""查询/命令修订的纯平台契约，不运行解析器、目标、Docker或模型。"""
from copy import deepcopy
from pathlib import Path
import json
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'src'))
from product_console.security import native_candidate as candidate
from product_console.security import native_adapter as adapter
from product_console.security import native_tool as tool

REVISION = 'e0014-i3'
PACK = 'e-development-mechanisms/0.2.2-rc1'
WORKER = 'tools/native_i3_v3/worker.py'
RULES = ['native.sql', 'native.command', 'native.path', 'native.ssrf']


class ActualProfileTests(unittest.TestCase):
    def test_actual_profile_binds_exact_e0014_and_parent(self):
        actual = candidate.profile(REVISION)
        self.assertEqual((actual.pack, actual.adapter, actual.worker),
            (PACK, 'native-i3-adapter/0.1.0-rc1', WORKER))
        self.assertEqual(actual.parent, '973e67478e66ca0c87d5416a0893264c157e46604608b973dc9cf557619ea69a')
        self.assertEqual(actual.increment_manifest, '488f63a1f92c524234072f3722953d99064f4d04dfcfc6a79d495c86c90a5aeb')
        self.assertEqual(actual.increment_archive, '4f34bf6896cc9cf4b043628d81386bdee7eab723fadbb2e3633455bbd49622cd')

    def test_author_immutable_artifacts_match_approved_actual_hashes(self):
        actual = candidate.profile(REVISION)
        directory = ROOT / '交付文档/引擎窗口/E0014_通用语义修订'
        self.assertEqual(candidate._digest((directory / 'manifest.json').read_bytes()), actual.increment_manifest)
        self.assertEqual(candidate._digest((directory / 'source.zip').read_bytes()), actual.increment_archive)

    def test_parent_profile_is_not_replaced_by_new_author_artifacts(self):
        old = candidate.profile('e0013-i3')
        self.assertEqual(old.pack, 'e-development-mechanisms/0.2.1-rc1')
        self.assertEqual(old.worker, 'tools/native_i3_v2/worker.py')
        self.assertEqual(old.parent, '35aa80cce2cfcd6342af6cd51ae50a3772cf676ef4a017d28353b938c57fcabe')
        self.assertEqual(old.increment_manifest, '6905742753bcf1d6539c2eee8ab6cff18517b2703bc2d939178a451542feaa3e')
        self.assertEqual(old.increment_archive, '6ab4d73faf5f145d95279210d9a6c6ff92e7ea988eae0d90161221599727a36a')

    def test_new_profile_does_not_authorize_unregistered_future_or_compatibility(self):
        for revision in ('latest', 'e0015-i3', 'e0014-i3-compat', '', None):
            with self.subTest(revision=revision), self.assertRaisesRegex(ValueError, 'REVISION_UNKNOWN'):
                candidate.profile(revision)


class SelectionTests(unittest.TestCase):
    def setUp(self):
        self.detail = {'snapshot': {'id': 'ss-d141', 'project_id': 'project-d141',
            'source_sha256': '1' * 64, 'excluded': [], 'files': [
                {'path': 'source.py', 'bytes': 8, 'sha256': '2' * 64},
                {'path': 'source.js', 'bytes': 8, 'sha256': '3' * 64},
                {'path': 'readme.md', 'bytes': 5, 'sha256': '4' * 64}]},
            'plan': {'sha256': '5' * 64}}
        self.install = {'rule_pack_sha256': '6' * 64, 'model_pack_sha256': '7' * 64,
            'composition_sha256': '8' * 64, 'composition_path': 'runtime/example',
            'docker_sha256': '9' * 64, 'worker_path': WORKER}
        self.rules = {'id': 'e-development-mechanisms', 'version': '0.2.2-rc1',
                      'rules': [{'id': name} for name in RULES]}
        self.models = {'models': [{'id': 'fixture-only'}]}

    def select(self, selected=None, revision=REVISION):
        # 只代入只读制品返回值，以证明平台投影；fixture不声称引擎/native已通过。
        with patch.object(candidate, 'load', return_value=(self.install, Path('.'), self.rules, self.models)) as read:
            result = adapter.selection(ROOT, self.detail, selected, engine_revision=revision)
            read.assert_called_once_with(ROOT, revision)
            return result

    def test_exact_pack_and_stage_mapping(self):
        self.assertEqual(tool.pack_version(PACK), ('native-i3-adapter/0.1.0-rc1', '0.2.0-rc1'))
        self.assertTrue(tool.project_format(PACK))

    def test_unknown_pack_has_no_latest_fallback(self):
        with self.assertRaisesRegex(ValueError, 'UNSUPPORTED'):
            tool.pack_version('e-development-mechanisms/0.2.3-rc1')
        self.assertFalse(tool.project_format('e-development-mechanisms/0.2.3-rc1'))

    def test_default_version_constants_do_not_move(self):
        self.assertEqual(tool.PACK, 'native-source/0.2.0-rc1')
        self.assertEqual(tool.ADAPTER, 'native-source-adapter/0.2.0-rc1')
        self.assertEqual(candidate.REVISION, 'e0007-i2')

    def test_new_selection_binds_exact_worker_pack_and_all_rules(self):
        spec, plan, digest = self.select()
        self.assertEqual((spec['engine_revision'], spec['rule_pack'], spec['worker_path']), (REVISION, PACK, WORKER))
        self.assertEqual(spec['selected_rules'], sorted(RULES))
        self.assertEqual(plan['specification'], spec)
        self.assertEqual(len(digest), 64)
        self.assertFalse(spec['source_execution'])
        self.assertFalse(spec['security_confirmation'])

    def test_new_selection_keeps_project_inventory_and_unsupported_files(self):
        spec, _, _ = self.select()
        self.assertEqual([row['path'] for row in spec['inputs']], ['source.py', 'source.js'])
        self.assertEqual(spec['project_inventory'], self.detail['snapshot']['files'])
        self.assertEqual(spec['unsupported_file_count'], 1)
        self.assertEqual(spec['project_source_sha256'], '1' * 64)

    def test_new_selection_keeps_four_mechanism_gaps_not_i2_claims(self):
        spec, _, _ = self.select()
        self.assertTrue(any('四机制' in gap for gap in spec['gaps']))
        self.assertFalse(any('I2开发包只含' in gap for gap in spec['gaps']))
        self.assertIn(adapter.GAPS[-1], spec['gaps'])

    def test_explicit_subset_does_not_add_other_rules(self):
        spec, _, _ = self.select(['native.sql'])
        self.assertEqual(spec['selected_rules'], ['native.sql'])
        self.assertEqual(RULES, ['native.sql', 'native.command', 'native.path', 'native.ssrf'])

    def test_empty_duplicate_or_foreign_rules_are_rejected(self):
        for values in ([], ['native.sql', 'native.sql'], ['native.foreign']):
            with self.subTest(values=values), self.assertRaises(Exception):
                self.select(values)

    def test_new_output_identity_requires_its_own_pack(self):
        self.assertEqual(adapter.version_identity({'rule_pack': PACK,
            'adapter_version': 'native-i3-adapter/0.1.0-rc1'}),
            ('native-i3-adapter/0.1.0-rc1', '0.2.0-rc1', PACK))
        with self.assertRaises(ValueError):
            adapter.version_identity({'rule_pack': PACK, 'adapter_version': 'native-i2-adapter/0.1.0-rc1'})

    def test_artifact_readiness_does_not_grant_workspace_admission(self):
        value = {'admission': 'engineering_only', 'engineering_workspaces': ['approved']}
        self.assertTrue(tool.admitted(value, 'approved'))
        self.assertFalse(tool.admitted(value, 'other'))
        self.assertFalse(tool.admitted({}, 'approved'))


class DescriptorTests(unittest.TestCase):
    """良性最小组合验证身份门，测试profile仅存在mock作用域，不写生产登记。"""
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='d141-platform-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.directory = self.root / 'runtime/security/native-engine/v1/compositions/benign-d141'
        self.directory.mkdir(parents=True)
        self.profile = candidate.CandidateProfile(REVISION, PACK, 'native-i3-adapter/0.1.0-rc1', WORKER,
            'a' * 64, 'b' * 64, 'c' * 64, 'fixture-engineering-only')
        self.rows = {'schema': 'se.rule_pack/1', 'id': 'e-development-mechanisms',
                     'version': '0.2.2-rc1', 'license': 'CC0-1.0', 'rules': [{'id': 'native.sql'}]}
        self.models = {'schema': 'se.function_model_pack/1', 'id': 'e-development-mechanisms',
                       'version': '0.2.2-rc1', 'license': 'CC0-1.0', 'models': [{'id': 'fixture-only'}]}
        self.contents = {WORKER: b'# benign worker, never executed\n',
            'security_engine/rules/runner.py': b'# benign runner, never executed\n',
            'security_engine/development/catalogue_i3.py': b'# benign catalogue, never executed\n',
            'rules/' + PACK + '/rules.json': candidate._canonical(self.rows),
            'rules/' + PACK + '/models.json': candidate._canonical(self.models)}
        self.manifest = {'schema': 'native-source-composition/1', 'version': 'fixture-d141',
            'source_execution': False, 'rule_pack': PACK, 'parent_composition_sha256': 'a' * 64,
            'base_binding_sha256': 'd' * 64, 'base_only_b2_source_manifest': 'e' * 64,
            'e_increment_manifest_sha256': 'b' * 64, 'e_increment_archive_sha256': 'c' * 64}
        self.row = {'revision': REVISION, 'rule_pack': PACK, 'worker_path': WORKER,
            'image_id': tool.IMAGE, 'admission': 'engineering_only', 'docker_sha256': 'f' * 64,
            'composition_path': self.directory.relative_to(self.root).as_posix(),
            'engineering_workspaces': ['1' * 64], 'rule_pack_sha256': candidate._digest(candidate._canonical(self.rows)),
            'model_pack_sha256': candidate._digest(candidate._canonical(self.models))}
        self.persist()

    def persist(self):
        for name, raw in self.contents.items():
            path = self.directory / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        self.manifest['files'] = [{'path': name, 'bytes': len(raw), 'sha256': candidate._digest(raw)}
                                 for name, raw in sorted(self.contents.items())]
        raw = candidate._canonical(self.manifest)
        (self.directory / 'composition-manifest.json').write_bytes(raw)
        self.row['composition_sha256'] = candidate._digest(raw)

    def validate(self):
        with patch.object(candidate, 'PROFILES', (*[p for p in candidate.PROFILES if p.revision != REVISION], self.profile)):
            return candidate.validate_candidate_descriptor(self.root, self.row, self.profile)

    def test_exact_new_descriptor_is_engineering_only(self):
        value, _, _, _ = self.validate()
        self.assertFalse(value['production_admission'])
        self.assertEqual(value['rule_pack'], PACK)

    def test_new_pack_requires_its_catalogue_member(self):
        path = 'security_engine/development/catalogue_i3.py'
        del self.contents[path]
        (self.directory / path).unlink()
        self.persist()
        with self.assertRaisesRegex(ValueError, 'REQUIRED_MEMBER'):
            self.validate()

    def test_old_worker_cannot_fill_new_identity(self):
        self.row['worker_path'] = 'tools/native_i3_v2/worker.py'
        with self.assertRaisesRegex(ValueError, 'CONFIG_IDENTITY'):
            self.validate()

    def test_old_pack_cannot_fill_new_identity(self):
        self.row['rule_pack'] = 'e-development-mechanisms/0.2.1-rc1'
        with self.assertRaisesRegex(ValueError, 'CONFIG_IDENTITY'):
            self.validate()

    def test_equal_rule_ids_do_not_allow_old_pack_bytes(self):
        self.rows['version'] = '0.2.1-rc1'
        self.contents['rules/' + PACK + '/rules.json'] = candidate._canonical(self.rows)
        self.row['rule_pack_sha256'] = candidate._digest(candidate._canonical(self.rows))
        self.persist()
        with self.assertRaisesRegex(ValueError, 'PACK_IDENTITY'):
            self.validate()

    def test_parent_and_e_increment_cannot_be_substituted(self):
        for key in ('parent_composition_sha256', 'e_increment_manifest_sha256', 'e_increment_archive_sha256'):
            with self.subTest(key=key):
                original = self.manifest[key]
                self.manifest[key] = '9' * 64
                self.persist()
                with self.assertRaisesRegex(ValueError, 'PARENT_OR_I2_IDENTITY'):
                    self.validate()
                self.manifest[key] = original

    def test_unlisted_file_cannot_enter_an_approved_composition(self):
        (self.directory / 'unlisted.py').write_bytes(b'# never executed\n')
        with self.assertRaisesRegex(ValueError, 'UNLISTED_MEMBER'):
            self.validate()

    def test_edited_member_cannot_keep_old_manifest(self):
        (self.directory / WORKER).write_bytes(b'# different benign worker\n')
        with self.assertRaisesRegex(ValueError, 'MEMBER_CHANGED'):
            self.validate()


if __name__ == '__main__':
    unittest.main()
