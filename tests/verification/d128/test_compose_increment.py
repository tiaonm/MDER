"""只用良性微型投影验证增量合成，不读取或执行真实原生资料。"""
from copy import deepcopy
import importlib.util
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch
import uuid
import zipfile


ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location('native_i3_compose_increment', ROOT / 'tools/native_i3_v1/compose_increment.py')
compose = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(compose)


class Fixture:
    """每项独立目录保留输入与失败原件，不触碰真实 registry 或 E 归档。"""
    def __init__(self):
        self.root = ROOT / 'runtime/d128/compose-unit-inputs' / uuid.uuid4().hex
        self.root.mkdir(parents=True)
        self.registry = {'schema': 'security-native-candidates/1', 'default': 'keep-me', 'candidates': {}}
        self.scope = {'schema': 'd126-i3-frozen-inputs/1', 'groups': [], 'budget': {'file_deadline_ms': 5000},
                      'model_calls': 0, 'E_manifest_ref': {'opaque': 'keep-E0008'}, 'E_archive_ref': {'opaque': 'keep-E0008'}}
        self.parents = []
        for stratum, pack in [('compatibility', 'pack/0.1'), ('strict', 'pack/0.2')]:
            home = self.root / compose.COMPOSITIONS / ('parent-' + stratum)
            self.put(home / 'security_engine/analysis.py', b'# old benign implementation\n')
            self.put(home / 'rules' / pack / 'rules.json', b'{"rules":[]}')
            self.put(home / 'rules' / pack / 'models.json', b'{"models":[]}')
            self.put(home / 'tools/worker.py', b'# sealed worker; never executed\n')
            material = home / 'verification/cases.json'
            self.put(material, b'{"cases":["benign"]}')
            members = [self.member(p, home) for p in sorted(home.rglob('*')) if p.is_file()]
            document = {'schema': 'native-source-composition/1', 'version': 'old', 'source_execution': False,
                        'rule_pack': pack, 'files': members, 'base_binding_sha256': 'a' * 64,
                        'base_only_b2_source_manifest': {'preserved': True},
                        'parent_composition_sha256': 'b' * 64, 'e_increment_manifest_sha256': 'c' * 64,
                        'e_increment_archive_sha256': 'd' * 64}
            self.put(home / 'composition-manifest.json', document)
            candidate = {'revision': 'old-' + stratum, 'composition_path': home.relative_to(self.root).as_posix(),
                         'composition_sha256': self.ref(home / 'composition-manifest.json')['sha256'], 'rule_pack': pack,
                         'rule_pack_sha256': '1' * 64, 'model_pack_sha256': '2' * 64, 'worker_path': 'tools/worker.py',
                         'image_id': 'sha256:' + '3' * 64, 'docker_sha256': '4' * 64,
                         'engineering_workspaces': ['5' * 64], 'admission': 'engineering_only'}
            self.registry['candidates'][candidate['revision']] = candidate
            self.scope['groups'].append({'stratum': stratum, 'candidate': candidate, 'material': self.ref(material),
                                         'cases': [{'id': 'fixed', 'expected_rules': []}]})
            self.parents.append(home)
        self.scope_path = self.root / 'runtime/original/frozen-inputs.json'
        self.oracles_path = self.root / 'runtime/original/grading-oracles.json'
        self.put(self.scope_path, self.scope)
        self.oracles = {'schema': 'fixed-oracles/1', 'original_scope_sha256': self.ref(self.scope_path)['sha256'],
                        'strict_cases': [{'id': 'fixed', 'expected': []}], 'real_projects': ['fixed']}
        self.put(self.oracles_path, self.oracles)
        self.put(self.root / compose.REGISTRY, self.registry)
        self.contents = {'src/security_engine/analysis.py': b'# new benign implementation\n', 'handoff/note.md': b'benign evidence'}
        self.manifest = {'schema': 'e-engine-author-increment/1', 'immutable_after_handoff': True,
                         'delta_only': True, 'production_count': 1, 'members': []}
        self.manifest_path = self.root / 'handoff/manifest.json'
        self.archive_path = self.root / 'handoff/source.zip'
        self.approved_path = self.root / 'runtime/approved.json'
        self.approved = {'allowed_production_paths': ['src/security_engine/analysis.py']}
        self.freeze()

    def put(self, path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value if type(value) is bytes else compose._encoded(value))

    def ref(self, path):
        return compose._ref(self.root, path)

    def member(self, path, home):
        return self.ref(path) | {'path': path.relative_to(home).as_posix()}

    def freeze(self, rows=None, extra=None):
        rows = rows if rows is not None else [
            {'path': name, 'bytes': len(raw), 'sha256': compose._sha(raw),
             'role': 'production' if name.startswith('src/') else 'author_record',
             'change': 'modified' if name.startswith('src/') else 'new',
             'parent_sha256': compose._sha(b'# old benign implementation\n') if name.startswith('src/') else None}
            for name, raw in self.contents.items()]
        self.archive_path.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(self.archive_path, 'w') as archive:
            for name, raw in self.contents.items():
                archive.writestr(name, raw)
            if extra:
                archive.writestr(*extra)
        self.manifest['members'] = rows
        self.manifest['archive'] = self.ref(self.archive_path)
        self.put(self.manifest_path, self.manifest)
        self.approved.update(manifest=self.ref(self.manifest_path), archive=self.ref(self.archive_path))
        self.put(self.approved_path, self.approved)

    def run(self, **overrides):
        args = dict(base_scope_path=self.scope_path, base_oracles_path=self.oracles_path,
                    approved_path=self.approved_path, out_home=self.root / 'runtime/new',
                    destination_prefix='d128-i3', revisions={'compatibility': 'new-compat', 'strict': 'new-strict'})
        args.update(overrides)
        return compose.compose_increment(self.root, **args)


class ComposeIncrementTests(unittest.TestCase):
    def setUp(self):
        self.f = Fixture()

    def rejected(self, message, **kwargs):
        with self.assertRaisesRegex((ValueError, FileExistsError), message):
            self.f.run(**kwargs)

    def test_01_composes_both_strata_without_changing_originals(self):
        f = self.f
        before = {p: p.read_bytes() for home in f.parents for p in home.rglob('*') if p.is_file()}
        result = f.run()
        self.assertEqual(2, len(result['groups']))
        for path, raw in before.items():
            self.assertEqual(raw, path.read_bytes())
        self.assertEqual(f.scope, json.loads(f.scope_path.read_bytes()))
        self.assertEqual(f.oracles, json.loads(f.oracles_path.read_bytes()))
        self.assertFalse(result['original_expectations_changed'])

    def test_02_overlay_unlinks_new_end_and_inherited_file_remains_hardlinked(self):
        f = self.f
        result = f.run()
        for old, group in zip(f.parents, result['groups']):
            new = f.root / group['candidate']['composition_path']
            self.assertFalse(os.path.samefile(old / 'security_engine/analysis.py', new / 'security_engine/analysis.py'))
            self.assertTrue(os.path.samefile(old / 'tools/worker.py', new / 'tools/worker.py'))
            self.assertEqual(f.contents['src/security_engine/analysis.py'], (new / 'security_engine/analysis.py').read_bytes())

    def test_03_only_scope_hash_changes_in_oracles(self):
        f = self.f
        result = f.run()
        actual = json.loads((f.root / result['oracles_ref']['path']).read_bytes())
        self.assertEqual(f.oracles | {'original_scope_sha256': result['scope_ref']['sha256']}, actual)
        scope = json.loads((f.root / result['scope_ref']['path']).read_bytes())
        self.assertEqual(f.scope['budget'], scope['budget'])
        self.assertEqual(f.scope['E_manifest_ref'], scope['E_manifest_ref'])
        self.assertEqual(f.scope['E_archive_ref'], scope['E_archive_ref'])
        self.assertEqual(f.ref(f.scope_path), scope['original_scope_ref'])
        for old, new in zip(f.scope['groups'], scope['groups']):
            self.assertEqual(old['cases'], new['cases'])
            for key in ('rule_pack', 'worker_path', 'image_id', 'engineering_workspaces', 'admission'):
                self.assertEqual(old['candidate'][key], new['candidate'][key])

    def test_04_registry_append_and_exact_before_bytes(self):
        f = self.f
        raw = (f.root / compose.REGISTRY).read_bytes()
        result = f.run()
        after = json.loads((f.root / compose.REGISTRY).read_bytes())
        self.assertEqual('keep-me', after['default'])
        for key, value in f.registry['candidates'].items():
            self.assertEqual(value, after['candidates'][key])
        self.assertEqual(4, len(after['candidates']))
        self.assertEqual(raw, (f.root / result['registry_before_ref']['path']).read_bytes())

    def test_05_second_repair_preserves_first_original_references(self):
        f = self.f
        result = f.run()
        rows = deepcopy(f.manifest['members'])
        rows[0]['parent_sha256'] = rows[0]['sha256']
        f.contents[rows[0]['path']] = b'# second benign implementation\n'
        rows[0].update(bytes=len(f.contents[rows[0]['path']]), sha256=compose._sha(f.contents[rows[0]['path']]))
        f.freeze(rows)
        second = f.run(base_scope_path=f.root / result['scope_ref']['path'], base_oracles_path=f.root / result['oracles_ref']['path'],
                       out_home=f.root / 'runtime/new2', destination_prefix='d129-i3',
                       revisions={'compatibility': 'second-compat', 'strict': 'second-strict'})
        scope = json.loads((f.root / second['scope_ref']['path']).read_bytes())
        self.assertEqual(f.ref(f.scope_path), scope['original_scope_ref'])
        self.assertEqual(f.ref(f.oracles_path), scope['original_oracles_ref'])

    def test_06_rejects_manifest_identity_change(self):
        self.f.manifest_path.write_bytes(b'{}')
        self.rejected('REFERENCE_CHANGED')

    def test_07_rejects_archive_identity_change(self):
        self.f.archive_path.write_bytes(b'changed')
        self.rejected('REFERENCE_CHANGED')

    def test_08_rejects_extra_zip_member(self):
        self.f.freeze(extra=('extra.txt', b'extra'))
        self.rejected('ARCHIVE_MEMBER_SET')

    def test_09_rejects_missing_zip_member(self):
        rows = deepcopy(self.f.manifest['members'])
        rows.append({'path': 'missing.txt', 'bytes': 0, 'sha256': compose._sha(b'')})
        self.f.freeze(rows)
        self.rejected('ARCHIVE_MEMBER_SET')

    def test_10_rejects_casefold_member_collision(self):
        rows = deepcopy(self.f.manifest['members'])
        rows.append(rows[0] | {'path': rows[0]['path'].upper()})
        self.f.freeze(rows)
        self.rejected('MEMBER_COLLISION')

    def test_11_rejects_member_hash_change_with_archive_identity_updated(self):
        rows = deepcopy(self.f.manifest['members'])
        rows[0]['sha256'] = '0' * 64
        self.f.freeze(rows)
        self.rejected('ARCHIVE_MEMBER_CHANGED')

    def test_12_rejects_unapproved_production_path(self):
        self.f.approved['allowed_production_paths'] = ['src/security_engine/not-approved.py']
        self.f.freeze()
        self.rejected('PRODUCTION_SCOPE')

    def test_13_rejects_production_preimage_change(self):
        rows = deepcopy(self.f.manifest['members'])
        rows[0]['parent_sha256'] = '0' * 64
        self.f.freeze(rows)
        self.rejected('FRONT_IMAGE_CHANGED')

    def test_14_rejects_parent_member_change(self):
        (self.f.parents[0] / 'tools/worker.py').write_bytes(b'changed')
        self.rejected('PARENT_MEMBER_CHANGED')

    def test_15_rejects_unlisted_parent_file(self):
        (self.f.parents[0] / 'extra.txt').write_bytes(b'extra')
        self.rejected('PARENT_MEMBER_SET')

    def test_16_rejects_registry_parent_mismatch(self):
        self.f.registry['candidates']['old-strict']['worker_path'] = 'different.py'
        self.f.put(self.f.root / compose.REGISTRY, self.f.registry)
        self.rejected('PARENT_REGISTRY_CHANGED')

    def test_17_rejects_existing_revision_without_creating_projection(self):
        self.rejected('REVISION_EXISTS', revisions={'strict': 'old-strict', 'compatibility': 'new-compat'})
        self.assertFalse((self.f.root / compose.COMPOSITIONS / 'd128-i3-compatibility-r1').exists())

    def test_18_rejects_existing_projection(self):
        destination = self.f.root / compose.COMPOSITIONS / 'd128-i3-strict-r1'
        destination.mkdir()
        self.rejected('OUTPUT_EXISTS')

    def test_19_rejects_existing_frozen_output(self):
        self.f.put(self.f.root / 'runtime/new/frozen-inputs.json', b'old diagnostic')
        self.rejected('OUTPUT_EXISTS')

    def test_20_rejects_path_escape(self):
        self.rejected('ROOT_ESCAPE', out_home=self.f.root.parent / 'outside')

    def test_21_rejects_dotdot_and_ads_members(self):
        for name in ('../escape', 'src/file:stream', 'src/file.', 'src/NUL.py', '/absolute'):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'RELATIVE_PATH'):
                compose._relative(name)

    def test_22_rejects_changed_oracle_scope_binding(self):
        self.f.oracles['original_scope_sha256'] = '0' * 64
        self.f.put(self.f.oracles_path, self.f.oracles)
        self.rejected('SCOPE_ORACLE_BINDING')

    def test_23_rejects_symlink_or_reparse_parent(self):
        with patch.object(compose, '_reparse', side_effect=lambda p: p == self.f.parents[0] or False):
            self.rejected('REPARSE_PATH')

    def test_24_registry_failure_keeps_new_evidence_and_old_registry(self):
        f = self.f
        raw = (f.root / compose.REGISTRY).read_bytes()
        with patch.object(compose.os, 'replace', side_effect=OSError('simulated commit failure')):
            with self.assertRaisesRegex(OSError, 'simulated commit failure'):
                f.run()
        self.assertEqual(raw, (f.root / compose.REGISTRY).read_bytes())
        self.assertEqual(raw, (f.root / 'runtime/new/before' / compose.REGISTRY).read_bytes())
        self.assertTrue((f.root / 'runtime/new/frozen-inputs.json').is_file())
        self.assertFalse((f.root / 'config/.security-native-candidates.compose.lock').exists())

    def test_25_accepts_new_production_member_only_when_preimage_absent(self):
        f = self.f
        f.contents['src/security_engine/new_module.py'] = b'# harmless new module\n'
        f.approved['allowed_production_paths'].append('src/security_engine/new_module.py')
        f.manifest['production_count'] = 2
        rows = deepcopy(f.manifest['members'])
        rows.append({'path': 'src/security_engine/new_module.py', 'bytes': len(f.contents['src/security_engine/new_module.py']),
                     'sha256': compose._sha(f.contents['src/security_engine/new_module.py']),
                     'role': 'production', 'change': 'new', 'parent_sha256': None})
        f.freeze(rows)
        result = f.run()
        self.assertTrue((f.root / result['groups'][0]['candidate']['composition_path'] / 'security_engine/new_module.py').is_file())

    def test_26_no_archive_author_test_or_document_is_projected(self):
        result = self.f.run()
        for group in result['groups']:
            self.assertFalse((self.f.root / group['candidate']['composition_path'] / 'handoff').exists())

    def test_27_rejects_duplicate_json_keys(self):
        self.f.approved_path.write_bytes(b'{"manifest":{},"manifest":{}}')
        self.rejected('DUPLICATE_JSON_KEY')

    def test_28_rejects_invalid_revision_set(self):
        self.rejected('REVISIONS', revisions={'strict': 'same', 'compatibility': 'same'})


if __name__ == '__main__':
    unittest.main(verbosity=2)
