"""M/E经验适配工程验证；D118数据仅回放，不冒充实时批准或独立效果。"""
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import json
import sys
import unittest
import uuid
import zipfile

from product_console.security import contracts as c
from product_console.security.engine_kernel_bridge import (
    load_candidate_kernel, EngineKernelBridge, ApprovedMechanismMapping, MappingReference)

ROOT = Path(__file__).resolve().parents[3]
REAL = {'composition_path': 'runtime/d119/i2-integration-20261105-v1/candidate',
    'composition_sha256': '7f78333a20335ce8e57256d11ab5ac055cb0eae1fbe4ff372363bd46fc22efd9',
    'model_pack_sha256': '5e445ee316d4fd875feb001c04f97f970cae20b85d54f01398b4c7c1ba3d7f70'}


def resign(document):
    document['handoff_sha256'] = c.digest(c.encoded({k: v for k, v in document.items() if k != 'handoff_sha256'}))


class Bridge(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with zipfile.ZipFile(ROOT / '交付文档/引擎窗口/E0007_I2/source.zip') as archive:
            cls.pure = {name.removeprefix('src/'): archive.read(name) for name in archive.namelist()
                        if name.startswith('src/security_engine/experience/')}
        cls.model = (ROOT / 'rules/native-source/0.2.0-rc1/models.json').read_bytes()
        cls.document = json.loads((ROOT / 'runtime/d118/platform-integration-20261105-v1/run-20261105-012005-1c942a/view.json').read_bytes())['experience']
        # 本组串行共享一份只读基线，不再为每个方法复制相同源码/模型；旧失败材料保留。
        cls.directory = ROOT / 'runtime/d119/kernel-bridge-shared-inputs' / uuid.uuid4().hex / 'candidate'
        cls.directory.mkdir(parents=True)
        rows = []
        for name, raw in {**cls.pure, 'rules/native-source/0.2.0-rc1/models.json': cls.model}.items():
            path = cls.directory / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(raw)
            rows.append({'path': name, 'bytes': len(raw), 'sha256': c.digest(raw)})
        manifest = c.encoded({'schema': 'native-source-composition/1', 'source_execution': False, 'files': rows})
        (cls.directory / 'composition-manifest.json').write_bytes(manifest)
        cls.shared_descriptor = {**REAL, 'composition_path': cls.directory.relative_to(ROOT).as_posix(), 'composition_sha256': c.digest(manifest)}

    def setUp(self):
        self.descriptor = deepcopy(self.shared_descriptor)
        self.kernel = load_candidate_kernel(ROOT, self.descriptor); self.addCleanup(self.kernel.close)
        self.doc = deepcopy(self.document); self.row = self.doc['items'][0]
        self.now = datetime.now(timezone.utc)
        self.broker = SimpleNamespace(store=SimpleNamespace(workspace=self.doc['workspace']))
        self.mock_view = patch('product_console.security.engine_kernel_bridge.EngineExperienceView')
        view = self.mock_view.start(); self.addCleanup(self.mock_view.stop)
        self.read = view.return_value.view; self.read.side_effect = lambda *a, **k: deepcopy(self.doc)
        self.bridge = EngineKernelBridge(self.broker, self.kernel, clock=lambda: self.now)
        self.intent = {'mechanism': 'request-code-write', 'language': 'python', 'exception_codes': [], 'targets': []}

    def call(self, intent='default'):
        return self.bridge.propose(self.doc['snapshot_id'], self.doc['task_id'], self.row['id'], self.intent if intent == 'default' else intent)

    def mapping(self, *, mechanisms=('request-code-write',), references=None):
        return ApprovedMechanismMapping('engineering-mapping-not-human-approval', self.row['id'], self.row['payload_sha256'],
            self.row['source_result_sha256'], c.digest(c.encoded(self.doc['basis'])), mechanisms,
            references if references is not None else (MappingReference('engineering-original', '9' * 64),),
            self.now + timedelta(minutes=3), 'engineering-only')

    def test_no_mapping_is_manual(self):
        result = self.call(); self.assertEqual(result['decision'], 'manual_implementation')
        self.assertEqual(result['allowed_mechanisms'], []); self.assertFalse(result['executable'])

    def test_none_intent_remains_manual(self): self.assertEqual(self.call(None)['decision'], 'manual_implementation')

    def test_real_m_codec_not_rewritten(self):
        result = self.call(); self.assertEqual(result['M_handoff_sha256'], self.document['handoff_sha256'])
        self.assertEqual(result['M_handoff_sha256'], result['E_handoff_sha256'])

    def test_codec_chinese_sorted_none_bool_match(self):
        value = {'中文': True, 'a': None, 'z': [False, 2, '片段']}
        self.assertEqual(c.digest(c.encoded(value)), self.kernel.api.types.digest_value(value))
        self.assertFalse(c.encoded(value).endswith(b'\n'))

    def test_old_target_basis_not_changed_to_new_candidate(self):
        result = self.call(); self.assertEqual(result['target_basis'], self.doc['basis'])
        self.assertNotEqual(result['target_basis']['composition_sha256'], self.descriptor['composition_sha256'])
        self.assertEqual(result['implementation']['composition_sha256'], self.descriptor['composition_sha256'])

    def test_source_and_target_basis_both_preserved(self):
        result = self.call(); self.assertEqual(result['source_basis'], self.row['basis'])
        self.assertEqual(result['current_check']['target_basis'], self.doc['basis'])

    def test_source_rechecked_twice(self): self.call(); self.assertEqual(self.read.call_count, 2)

    def test_current_window_bounded(self):
        result = self.call(); a = datetime.fromisoformat(result['permit_checked_at']); b = datetime.fromisoformat(result['permit_valid_until'])
        self.assertLessEqual(b-a, timedelta(minutes=5)); self.assertGreater(b, a)

    def test_output_serializable_and_not_admission(self):
        result = self.call(); c.encoded(result); self.assertFalse(result['production_admission']); self.assertEqual(result['model_calls'], 0)

    def test_explicit_server_mapping_can_express_recipe(self):
        self.bridge.mapping_provider = lambda *a: self.mapping()
        result = self.call(); self.assertEqual(result['decision'], 'existing_recipe')
        self.assertFalse(result['draft']['production_admission'])

    def test_wrong_mechanism_not_borrowed(self):
        self.bridge.mapping_provider = lambda *a: self.mapping()
        result = self.call({**self.intent, 'mechanism': 'sql-query-structure'})
        self.assertEqual(result['decision'], 'manual_implementation')

    def test_explicit_engineering_new_model_is_data_only(self):
        self.bridge.mapping_provider = lambda *a: self.mapping(mechanisms=('sql-query-structure',))
        result = self.call({**self.intent, 'mechanism': 'sql-query-structure', 'targets': ['db.query']})
        self.assertEqual(result['decision'], 'new_model'); self.assertFalse(result['draft']['executable'])

    def test_json_mapping_is_not_server_approval(self):
        self.bridge.mapping_provider = lambda *a: {'allowed_mechanisms': ['request-code-write']}
        with self.assertRaises(c.StoreError): self.call()

    def test_mapping_without_evidence_denied(self):
        self.bridge.mapping_provider = lambda *a: self.mapping(references=())
        with self.assertRaises(c.StoreError): self.call()

    def test_mapping_expired_denied(self):
        self.bridge.mapping_provider = lambda *a: replace(self.mapping(), expires_at=self.now)
        with self.assertRaises(c.StoreError): self.call()

    def test_mapping_other_source_denied(self):
        self.bridge.mapping_provider = lambda *a: replace(self.mapping(), source_result_sha256='0' * 64)
        with self.assertRaises(c.StoreError): self.call()

    def test_mapping_other_basis_denied(self):
        self.bridge.mapping_provider = lambda *a: replace(self.mapping(), target_basis_sha256='0' * 64)
        with self.assertRaises(c.StoreError): self.call()

    def test_pending_current_state_denied(self):
        self.doc['state'] = 'pending_analysis'
        with self.assertRaises(c.StoreError): self.call()

    def test_other_workspace_denied(self):
        self.broker.store.workspace = 'other'
        with self.assertRaises(c.StoreError): self.call()

    def test_old_version_not_selected(self):
        self.doc['items'] = []; self.doc['eligible_count'] = 0; resign(self.doc)
        with self.assertRaises(c.StoreError): self.call()

    def test_expired_current_row_denied(self):
        self.row['expires_at'] = self.now.isoformat(); resign(self.doc)
        with self.assertRaises(c.StoreError): self.call()

    def test_changed_hash_denied(self):
        self.doc['handoff_sha256'] = '0' * 64
        with self.assertRaises(c.StoreError): self.call()

    def test_scope_not_retargeted_to_i2(self):
        self.doc['basis']['composition_sha256'] = self.descriptor['composition_sha256']; resign(self.doc)
        with self.assertRaises(c.StoreError): self.call()

    def test_user_permit_fields_not_in_intent(self):
        with self.assertRaises(c.StoreError): self.call({**self.intent, 'allowed_mechanisms': ['request-code-write']})

    def test_executable_target_expression_denied(self):
        with self.assertRaises(c.StoreError): self.call({**self.intent, 'targets': ['module.call()']})

    def test_naive_clock_denied(self):
        self.bridge.clock = lambda: datetime(2026, 11, 5)
        with self.assertRaises(c.StoreError): self.call()

    def test_revocation_during_calculation_denied(self):
        gone = deepcopy(self.doc); gone['items'] = []; gone['eligible_count'] = 0; resign(gone)
        self.read.side_effect = [deepcopy(self.doc), gone]
        with self.assertRaises(c.StoreError): self.call()

    def test_mapping_revision_changes_during_compute_denied(self):
        mappings = [self.mapping(), replace(self.mapping(), identity='new-mapping-revision')]
        self.bridge.mapping_provider = lambda *a: mappings.pop(0)
        with self.assertRaises(c.StoreError): self.call()

    def test_permit_expired_before_commit_denied(self):
        clock = iter((self.now, self.now + timedelta(minutes=3)))
        self.bridge.clock = lambda: next(clock)
        with self.assertRaises(c.StoreError): self.call()

    def test_module_content_change_after_load_denied(self):
        p = self.directory / 'security_engine/experience/types.py'; original = p.read_bytes()
        self.addCleanup(lambda: p.write_bytes(original))
        p.write_bytes(original + b'\n')
        with self.assertRaises(c.StoreError): self.kernel.assert_current()

    def test_same_api_exact_types_single_namespace(self):
        self.assertIs(self.kernel.api.package.ExperiencePermit, self.kernel.api.types.ExperiencePermit)

    def test_loaded_namespace_is_isolated(self):
        self.assertTrue(self.kernel.api.package.__name__.startswith('_m_e_kernel_'))
        self.assertNotEqual(self.kernel.api.package.__name__, 'security_engine.experience')

    def test_identity_includes_legacy_recipe_and_models(self):
        value = self.kernel.assert_current()
        self.assertEqual(value['model_pack_sha256'], REAL['model_pack_sha256'])
        self.assertEqual(len(value['pure_kernel_members']), 5)
        self.assertEqual(len(value['legacy_engine_sha256']), 64); self.assertEqual(len(value['legacy_recipe_sha256']), 64)

    def test_descriptor_cannot_add_arbitrary_source(self):
        with self.assertRaises(c.StoreError): load_candidate_kernel(ROOT, {**self.descriptor, 'module': 'other'})

    def test_candidate_outside_owned_runtime_denied(self):
        with self.assertRaises(c.StoreError): load_candidate_kernel(ROOT, {**self.descriptor, 'composition_path': 'src/security_engine'})

    def test_unknown_model_digest_denied(self):
        with self.assertRaises(c.StoreError): load_candidate_kernel(ROOT, {**self.descriptor, 'model_pack_sha256': '0' * 64})

    def test_wrong_composition_digest_denied(self):
        with self.assertRaises(c.StoreError): load_candidate_kernel(ROOT, {**self.descriptor, 'composition_sha256': '0' * 64})

    def test_real_i2_materialized_pure_package_loads(self):
        kernel = load_candidate_kernel(ROOT, REAL)
        try: self.assertEqual(kernel.api.types.VERSION, 'e-experience-kernel/0.1.0-rc1')
        finally: kernel.close()

    def test_close_releases_only_own_namespace(self):
        namespace = self.kernel.namespace; self.assertIn(namespace, sys.modules)
        self.kernel.close(); self.assertNotIn(namespace, sys.modules)

    def test_closed_kernel_cannot_be_reused(self):
        self.kernel.close()
        with self.assertRaises(c.StoreError): self.call()

    def test_private_package_does_not_use_sourcefileloader_or_pyc(self):
        with patch('importlib.machinery.SourceFileLoader.get_code', side_effect=AssertionError('unexpected pyc/source loader')):
            second = load_candidate_kernel(ROOT, self.descriptor)
            try:
                self.assertIs(second.api.package.ExperiencePermit, second.api.types.ExperiencePermit)
            finally: second.close()


if __name__ == '__main__': unittest.main()
