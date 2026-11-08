"""I3平台接线工程控制；良性微型原件不冒充完整引擎、ABI或真实项目验收。"""
from copy import deepcopy
from dataclasses import FrozenInstanceError
import ast
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import MagicMock, patch
import uuid

from product_console.security import contracts as c
from product_console.security import native_adapter as adapter, native_candidate as candidate
from product_console.security import native_container as container, native_tool as tool

ROOT = Path(__file__).resolve().parents[3]


class Fixture:
    """仅构造不被执行的受限目录；每例独立保留失败输入，不改旧冻结组合。"""
    def __init__(self, revision='e0008-i3'):
        self.root = ROOT / 'runtime/d126/unit-inputs/backend' / uuid.uuid4().hex
        self.directory = self.root / 'runtime/security/native-engine/v1/compositions/unit'
        self.directory.mkdir(parents=True)
        (self.root / 'config').mkdir()
        p = self.profile = candidate.profile(revision)
        name, version = p.pack.split('/')
        self.rules = {'schema': 'se.rule_pack/1', 'id': name, 'version': version,
                      'license': 'CC0-1.0', 'rules': [{'id': 'native.sql'}, {'id': 'native.path'}]}
        self.models = {'schema': 'se.function_model_pack/1', 'id': name, 'version': version,
                       'license': 'CC0-1.0', 'models': [{'id': 'engineering-only'}]}
        self.files = {p.worker: b'# M worker identity fixture; never executed\n',
                      'security_engine/rules/runner.py': b'# E identity fixture; never imported\n',
                      'rules/' + p.pack + '/rules.json': c.encoded(self.rules),
                      'rules/' + p.pack + '/models.json': c.encoded(self.models)}
        if p.pack == candidate.I3_PACK:
            self.files['security_engine/development/catalogue_i3.py'] = b'# Frozen source identity fixture\n'
        self.manifest = {'schema': 'native-source-composition/1', 'version': 'd126-engineering',
            'source_execution': False, 'rule_pack': p.pack, 'files': [], 'parent_composition_sha256': p.parent,
            'base_binding_sha256': '1' * 64, 'base_only_b2_source_manifest': '2' * 64,
            'e_increment_manifest_sha256': p.increment_manifest, 'e_increment_archive_sha256': p.increment_archive}
        self.row = {'revision': revision, 'composition_path': self.directory.relative_to(self.root).as_posix(),
            'composition_sha256': '0' * 64, 'rule_pack': p.pack, 'rule_pack_sha256': c.digest(c.encoded(self.rules)),
            'model_pack_sha256': c.digest(c.encoded(self.models)), 'image_id': tool.IMAGE, 'docker_sha256': 'd' * 64,
            'engineering_workspaces': ['a' * 64], 'worker_path': p.worker, 'admission': 'engineering_only'}
        self.config = {'schema': 'security-native-candidates/1', 'candidates': {revision: self.row}}
        self.freeze()

    def freeze(self):
        for name, raw in self.files.items():
            path = self.directory / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(raw)
        self.manifest['files'] = [{'path': p, 'bytes': len(raw), 'sha256': c.digest(raw)} for p, raw in sorted(self.files.items())]
        self.write_manifest()

    def write_manifest(self):
        raw = c.encoded(self.manifest)
        (self.directory / 'composition-manifest.json').write_bytes(raw)
        self.row['composition_sha256'] = c.digest(raw); self.write_config()

    def write_config(self):
        (self.root / 'config/security-native-candidates.json').write_bytes(c.encoded(self.config))

    def load(self): return candidate.load(self.root, self.profile.revision)


class CandidateProfiles(unittest.TestCase):
    def setUp(self): self.f = Fixture()
    def reject(self):
        with self.assertRaises((ValueError, OSError)): self.f.load()

    def test_i3_exact_package_adapter_and_no_promotion(self):
        value, directory, rules, models = self.f.load()
        self.assertEqual((value['rule_pack'], value['adapter_version']),
                         ('e-development-mechanisms/0.2.0-rc1', 'native-i3-adapter/0.1.0-rc1'))
        self.assertEqual(directory, self.f.directory); self.assertFalse(value['production_admission'])
        self.assertEqual((rules, models), (self.f.rules, self.f.models))

    def test_compat_new_algorithm_parent_with_original_package_and_worker(self):
        f = Fixture('e0008-i3-compat'); value, _, _, _ = f.load()
        self.assertEqual(value['rule_pack'], candidate.PACK)
        self.assertEqual(value['worker_path'], candidate.WORKER)
        self.assertEqual(value['adapter_version'], candidate.ADAPTER)
        self.assertEqual(f.manifest['parent_composition_sha256'], candidate.I3_PARENT)

    def test_legacy_i2_registry_remains_valid(self):
        f = Fixture(candidate.REVISION); self.assertEqual(f.load()[0]['rule_pack'], candidate.PACK)

    def test_registered_subset_does_not_require_other_candidate_materials(self):
        self.assertEqual(set(self.f.config['candidates']), {'e0008-i3'}); self.f.load()

    def test_unknown_revision_is_not_future_extension_authority(self):
        self.f.config['candidates']['latest'] = deepcopy(self.f.row); self.f.write_config(); self.reject()

    def test_missing_requested_candidate_does_not_fallback(self):
        self.f.config['candidates'] = {candidate.REVISION: deepcopy(self.f.row)}
        self.f.write_config(); self.reject()

    def test_i3_cannot_use_legacy_worker(self):
        self.f.row['worker_path'] = candidate.WORKER; self.f.write_config(); self.reject()

    def test_i3_cannot_claim_original_package(self):
        self.f.row['rule_pack'] = candidate.PACK; self.f.write_config(); self.reject()

    def test_compat_cannot_use_strict_worker(self):
        self.f = Fixture('e0008-i3-compat'); self.f.row['worker_path'] = candidate.I3_WORKER
        self.f.write_config(); self.reject()

    def test_i3_requires_accurate_parent_composition(self):
        self.f.manifest['parent_composition_sha256'] = candidate.PARENT; self.f.write_manifest(); self.reject()

    def test_i3_requires_its_own_E_manifest(self):
        self.f.manifest['e_increment_manifest_sha256'] = candidate.I2_MANIFEST; self.f.write_manifest(); self.reject()

    def test_i3_requires_its_own_E_archive(self):
        self.f.manifest['e_increment_archive_sha256'] = candidate.I2_ARCHIVE; self.f.write_manifest(); self.reject()

    def test_strict_catalogue_source_required(self):
        self.f.manifest['files'] = [r for r in self.f.manifest['files'] if not r['path'].endswith('catalogue_i3.py')]
        self.f.write_manifest(); self.reject()

    def test_profile_immutable_in_memory(self):
        with self.assertRaises(FrozenInstanceError): self.f.profile.worker = 'target.py'

    def test_schema_fields_stay_closed(self):
        self.f.row['extra_schema'] = 'loose'; self.f.write_config(); self.reject()

    def test_default_pointer_not_written(self):
        path = self.f.root / 'runtime/security/native-engine/v1/installation.json'
        path.write_bytes(b'original pointer'); self.f.load(); self.assertEqual(path.read_bytes(), b'original pointer')


class Wiring(unittest.TestCase):
    def installed(self, revision):
        p = candidate.profile(revision)
        f = Fixture(revision); return f.load()

    def selection(self, revision):
        from verification.d120.test_native_wiring import details
        with patch.object(candidate, 'load', return_value=self.installed(revision)), \
             patch.object(adapter, 'installation', side_effect=AssertionError('No default fallback')):
            return adapter.selection(ROOT, details(), engine_revision=revision)

    def test_i3_pack_mapping_registered(self):
        self.assertEqual(tool.pack_version(candidate.I3_PACK), ('native-i3-adapter/0.1.0-rc1', '0.2.0-rc1'))
        self.assertTrue(tool.project_format(candidate.I3_PACK))

    def test_unknown_package_no_nearest_version(self):
        with self.assertRaises(ValueError): tool.pack_version('e-development-mechanisms/0.2.1-rc1')

    def test_i3_selection_binds_source_and_strict_identity_notice(self):
        spec, plan, sha = self.selection('e0008-i3')
        self.assertEqual(spec['engine_revision'], 'e0008-i3')
        self.assertEqual(spec['worker_path'], candidate.I3_WORKER)
        self.assertTrue(any('req/request' in row for row in spec['gaps']))
        self.assertEqual(sha, c.digest(c.encoded(plan)))
        self.assertIn('project_inventory', spec)

    def test_compat_selection_does_not_claim_path_effects(self):
        spec, _, _ = self.selection('e0008-i3-compat')
        self.assertEqual(spec['rule_pack'], candidate.PACK)
        self.assertEqual(spec['worker_path'], candidate.WORKER)
        self.assertTrue(any('不代表I3' in row for row in spec['gaps']))

    def test_registered_workers_remain_distinct(self):
        for p in candidate.PROFILES:
            request = {'specification': {'engine_revision': p.revision, 'rule_pack': p.pack, 'worker_path': p.worker}}
            self.assertEqual(container.worker_path(request), '/opt/project/' + p.worker)

    def test_unknown_worker_triplet_denied(self):
        with self.assertRaises(ValueError):
            container.worker_path({'specification': {'engine_revision': 'latest', 'rule_pack': candidate.I3_PACK,
                'worker_path': candidate.I3_WORKER}})

    def test_explicit_revision_required_for_I3(self):
        with self.assertRaisesRegex(ValueError, 'EXPLICIT_REVISION_REQUIRED'):
            container.worker_path({'specification': {'rule_pack': candidate.I3_PACK}})

    def test_I3_container_isolation_not_relaxed(self):
        request = {'id': 'st-' + 'a' * 32, 'workspace': 'a' * 64, 'specification': {
            'engine_revision': 'e0008-i3', 'rule_pack': candidate.I3_PACK,
            'worker_path': candidate.I3_WORKER, 'composition_sha256': 'b' * 64}}
        args = container.arguments(request, ROOT / 'runtime/d126/job', ROOT / 'runtime/d126/composition')
        for option in ('--network=none', '--read-only', '--memory=1g', '--memory-swap=1g', '--cpus=2', '--pids-limit=64'):
            self.assertIn(option, args)
        self.assertEqual(args[-1], '/opt/project/' + candidate.I3_WORKER)

    def test_v2_admits_strict_revision_without_default(self):
        from verification.d120.test_native_wiring import TaskAdmission
        control = TaskAdmission(); control.setUp()
        payload = {**control.payload, 'schema': 'security-native-run-request/v2', 'engine_revision': 'e0008-i3'}
        old, new, selected = control.call(payload)
        old.assert_not_called(); new.assert_called_once_with(ROOT, 'e0008-i3')
        self.assertEqual(selected.call_args.kwargs['engine_revision'], 'e0008-i3')

    def test_v2_admits_compat_revision_separately(self):
        from verification.d120.test_native_wiring import TaskAdmission
        control = TaskAdmission(); control.setUp()
        payload = {**control.payload, 'schema': 'security-native-run-request/v2', 'engine_revision': 'e0008-i3-compat'}
        _, new, _ = control.call(payload); new.assert_called_once_with(ROOT, 'e0008-i3-compat')


class WorkerBoundary(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # 该模块顶层仅定义纯读取器，不调用main/ABI或导入目标；不运行E算法。
        path = ROOT / candidate.I3_WORKER
        spec = importlib.util.spec_from_file_location('_d126_i3_worker_unit', path)
        cls.worker = importlib.util.module_from_spec(spec); spec.loader.exec_module(cls.worker)
        cls.tree = ast.parse(path.read_text(encoding='utf8'))

    def test_new_worker_identity_distinct(self):
        self.assertEqual(self.worker.PACK, candidate.I3_PACK); self.assertEqual(self.worker.WORKER, candidate.I3_WORKER)

    def test_exact_manifest_read_only_check(self):
        f = Fixture()
        with patch.dict(self.worker.os.environ, {'NATIVE_COMPOSITION_SHA256': f.row['composition_sha256']}):
            self.assertEqual(self.worker.checked_composition(f.directory), f.manifest)

    def test_unknown_manifest_package_rejected(self):
        f = Fixture(); f.manifest['rule_pack'] = candidate.PACK; f.write_manifest()
        with patch.dict(self.worker.os.environ, {'NATIVE_COMPOSITION_SHA256': f.row['composition_sha256']}), self.assertRaises(ValueError):
            self.worker.checked_composition(f.directory)

    def test_duplicate_JSON_key_rejected(self):
        with self.assertRaises(ValueError): self.worker.document(b'{"a":1,"a":2}')

    def test_nonfinite_JSON_rejected(self):
        with self.assertRaises(ValueError): self.worker.document(b'{"a":NaN}')

    def test_strict_catalogue_import_from_checked_composition(self):
        imports = [node for node in ast.walk(self.tree) if isinstance(node, ast.ImportFrom)]
        self.assertTrue(any(node.module == 'security_engine.development.catalogue_i3' for node in imports))
        constants = [node.value for node in ast.walk(self.tree) if isinstance(node, ast.Constant)]
        self.assertIn('I3_CATALOGUE_DOCUMENTS_CHANGED', constants)
        self.assertIn('I3_FILE_DEADLINE_CHANGED', constants)
        self.assertIn('NATIVE_I3_ABI ', constants)


if __name__ == '__main__': unittest.main()
