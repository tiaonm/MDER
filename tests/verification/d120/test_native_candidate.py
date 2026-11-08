"""M候选加载正负例；原创微型文件只核身份，不代替完整原生效果或ABI验收。"""
from copy import deepcopy
from pathlib import Path
import hashlib
import json
import unittest
import uuid

from product_console.security import native_candidate as candidate
from product_console.security.native_tool import IMAGE

ROOT = Path(__file__).resolve().parents[3]


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False).encode('utf8')


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class NativeCandidate(unittest.TestCase):
    def setUp(self):
        # 失败输入也留在本轮自有目录；不以临时目录析构删除失败原件。
        self.root = ROOT / 'runtime/d120/candidate-unit-inputs' / uuid.uuid4().hex
        self.directory = self.root / 'runtime/security/native-engine/v1/compositions/sample'
        self.directory.mkdir(parents=True)
        (self.root / 'config').mkdir()
        self.rules = {'schema': 'se.rule_pack/1', 'id': 'e-development-mechanisms',
                      'version': '0.1.0-rc1', 'license': 'CC0-1.0', 'rules': [{'id': 'native.sql'}]}
        self.models = {'schema': 'se.function_model_pack/1', 'id': 'e-development-mechanisms',
                       'version': '0.1.0-rc1', 'license': 'CC0-1.0', 'models': [{'id': 'unit-model'}]}
        self.files = {candidate.WORKER: b'# M worker identity fixture, never imported\n',
                      'security_engine/rules/runner.py': b'# E runner identity fixture, never imported\n',
                      'rules/' + candidate.PACK + '/rules.json': encoded(self.rules),
                      'rules/' + candidate.PACK + '/models.json': encoded(self.models)}
        self.manifest = {'schema': 'native-source-composition/1', 'version': 'd120-unit',
                         'source_execution': False, 'rule_pack': candidate.PACK, 'files': [],
                         'parent_composition_sha256': candidate.PARENT,
                         'base_binding_sha256': '1' * 64, 'base_only_b2_source_manifest': '2' * 64,
                         'e_increment_manifest_sha256': candidate.I2_MANIFEST,
                         'e_increment_archive_sha256': candidate.I2_ARCHIVE}
        self.row = {'revision': candidate.REVISION,
                    'composition_path': self.directory.relative_to(self.root).as_posix(),
                    'composition_sha256': '0' * 64, 'rule_pack': candidate.PACK,
                    'rule_pack_sha256': digest(encoded(self.rules)),
                    'model_pack_sha256': digest(encoded(self.models)), 'image_id': IMAGE,
                    'docker_sha256': 'd' * 64, 'engineering_workspaces': ['a' * 64],
                    'worker_path': candidate.WORKER, 'admission': 'engineering_only'}
        self.config = {'schema': 'security-native-candidates/1',
                       'candidates': {candidate.REVISION: self.row}}
        self.freeze()

    def freeze(self):
        for name, raw in self.files.items():
            path = self.directory / name; path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        self.manifest['files'] = [{'path': p, 'bytes': len(raw), 'sha256': digest(raw)}
                                  for p, raw in sorted(self.files.items())]
        self.write_manifest()

    def write_manifest(self):
        raw = encoded(self.manifest)
        (self.directory / 'composition-manifest.json').write_bytes(raw)
        self.row['composition_sha256'] = digest(raw)
        self.write_config()

    def write_config(self):
        (self.root / 'config/security-native-candidates.json').write_bytes(encoded(self.config))

    def reject(self):
        with self.assertRaises(ValueError): candidate.load(self.root, candidate.REVISION)

    def test_explicit_checked_tuple_not_production(self):
        value, directory, rules, models = candidate.load(self.root, candidate.REVISION)
        self.assertEqual(directory, self.directory)
        self.assertEqual(rules, self.rules); self.assertEqual(models, self.models)
        self.assertEqual(value['adapter_version'], 'native-i2-adapter/0.1.0-rc1')
        self.assertEqual(value['rule_stage_version'], '0.2.0-rc1')
        self.assertEqual(value['admission'], 'engineering_only')
        self.assertFalse(value['production_admission'])

    def test_unknown_revision_rejected(self):
        with self.assertRaises(ValueError): candidate.load(self.root, 'latest')

    def test_missing_config_not_old_installation_fallback(self):
        (self.root / 'config/security-native-candidates.json').rename(self.root / 'config/not-active.json')
        with self.assertRaises(OSError): candidate.load(self.root, candidate.REVISION)

    def test_unknown_config_field(self):
        self.config['auto_latest'] = True; self.write_config(); self.reject()

    def test_unknown_config_schema(self):
        self.config['schema'] = 'security-native-candidates/999'; self.write_config(); self.reject()

    def test_unknown_registered_revision(self):
        self.config['candidates']['future'] = deepcopy(self.row); self.write_config(); self.reject()

    def test_unknown_candidate_field(self):
        self.row['execute_now'] = True; self.write_config(); self.reject()

    def test_duplicate_json_key(self):
        path = self.root / 'config/security-native-candidates.json'
        path.write_bytes(encoded(self.config).replace(b'"schema":', b'"schema":"shadow","schema":', 1))
        self.reject()

    def test_nonfinite_json(self):
        path = self.root / 'config/security-native-candidates.json'
        path.write_bytes(encoded(self.config).replace(b'"schema":', b'"extra":NaN,"schema":', 1))
        self.reject()

    def test_revision_mismatch(self):
        self.row['revision'] = 'other'; self.write_config(); self.reject()

    def test_wrong_image(self):
        self.row['image_id'] = 'sha256:' + '0' * 64; self.write_config(); self.reject()

    def test_no_production_self_promotion(self):
        self.row['admission'] = 'evaluated'; self.write_config(); self.reject()

    def test_empty_workspace_list(self):
        self.row['engineering_workspaces'] = []; self.write_config(); self.reject()

    def test_duplicate_workspace(self):
        self.row['engineering_workspaces'] *= 2; self.write_config(); self.reject()

    def test_workspace_wrong_type(self):
        self.row['engineering_workspaces'] = [True]; self.write_config(); self.reject()

    def test_bad_digest_format(self):
        self.row['docker_sha256'] = 'D' * 64; self.write_config(); self.reject()

    def test_unknown_pack(self):
        self.row['rule_pack'] = 'native-source/0.2.0-rc1'; self.write_config(); self.reject()

    def test_worker_path_not_client_selectable(self):
        self.row['worker_path'] = 'security_engine/rules/worker.py'; self.write_config(); self.reject()

    def test_parent_traversal(self):
        self.row['composition_path'] = '../outside'; self.write_config(); self.reject()

    def test_absolute_path(self):
        self.row['composition_path'] = 'C:/outside'; self.write_config(); self.reject()

    def test_backslash_path(self):
        self.row['composition_path'] = self.row['composition_path'].replace('/', '\\')
        self.write_config(); self.reject()

    def test_not_arbitrary_runtime_directory(self):
        self.row['composition_path'] = 'runtime/d119/candidate'; self.write_config(); self.reject()

    def test_extra_nested_composition_directory(self):
        self.row['composition_path'] += '/nested'; self.write_config(); self.reject()

    def test_manifest_digest_changed(self):
        path = self.directory / 'composition-manifest.json'; path.write_bytes(path.read_bytes() + b' ')
        self.reject()

    def test_manifest_unknown_field(self):
        self.manifest['relax'] = True; self.write_manifest(); self.reject()

    def test_wrong_parent_composition(self):
        self.manifest['parent_composition_sha256'] = '0' * 64; self.write_manifest(); self.reject()

    def test_wrong_e_archive(self):
        self.manifest['e_increment_archive_sha256'] = '0' * 64; self.write_manifest(); self.reject()

    def test_wrong_e_manifest(self):
        self.manifest['e_increment_manifest_sha256'] = '0' * 64; self.write_manifest(); self.reject()

    def test_source_execution_not_allowed(self):
        self.manifest['source_execution'] = True; self.write_manifest(); self.reject()

    def test_member_changed_after_manifest(self):
        path = self.directory / candidate.WORKER; path.write_bytes(path.read_bytes() + b'# different\n')
        self.reject()

    def test_member_size_bool_not_integer(self):
        self.manifest['files'][0]['bytes'] = True; self.write_manifest(); self.reject()

    def test_casefold_duplicate_member(self):
        self.manifest['files'].append({**self.manifest['files'][0],
                                       'path': self.manifest['files'][0]['path'].upper()})
        self.write_manifest(); self.reject()

    def test_unlisted_member_cannot_import(self):
        (self.directory / 'unlisted.py').write_bytes(b'# never imported\n'); self.reject()

    def test_unlisted_pyc_cannot_import(self):
        path = self.directory / 'security_engine/__pycache__/unlisted.pyc'
        path.parent.mkdir(parents=True); path.write_bytes(b'untrusted-stale-bytecode'); self.reject()

    def test_member_parent_traversal(self):
        self.manifest['files'][0]['path'] = '../outside'; self.write_manifest(); self.reject()

    def test_missing_worker_registration(self):
        self.manifest['files'] = [r for r in self.manifest['files'] if r['path'] != candidate.WORKER]
        self.write_manifest(); self.reject()

    def test_pack_data_wrong_identity_even_rehashed(self):
        self.models['id'] = 'native-source'
        self.files['rules/' + candidate.PACK + '/models.json'] = encoded(self.models)
        self.row['model_pack_sha256'] = digest(encoded(self.models)); self.freeze(); self.reject()

    def test_pack_sha_not_manifest_only(self):
        self.row['model_pack_sha256'] = '0' * 64; self.write_config(); self.reject()

    def test_pack_unknown_field_even_rehashed(self):
        self.rules['automatic_execution'] = True
        self.files['rules/' + candidate.PACK + '/rules.json'] = encoded(self.rules)
        self.row['rule_pack_sha256'] = digest(encoded(self.rules)); self.freeze(); self.reject()

    def test_pack_empty_models_even_rehashed(self):
        self.models['models'] = []
        self.files['rules/' + candidate.PACK + '/models.json'] = encoded(self.models)
        self.row['model_pack_sha256'] = digest(encoded(self.models)); self.freeze(); self.reject()

    def test_original_installation_never_written(self):
        path = self.root / 'runtime/security/native-engine/v1/installation.json'
        path.write_bytes(b'{"old":"unchanged"}')
        before = path.read_bytes(); candidate.load(self.root, candidate.REVISION)
        self.assertEqual(path.read_bytes(), before)
