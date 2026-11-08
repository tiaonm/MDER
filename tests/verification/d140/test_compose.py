"""D140组合/登记纯契约检查：仅最小元数据与模拟目录生成器，不是实际原生执行。"""
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
import hashlib
import json
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[3]
for name in (ROOT, ROOT / 'src'):
    sys.path.insert(0, str(name))
from tools.native_i3_v2 import compose as tool
from product_console.security import native_candidate as candidate
from product_console.security.native_tool import IMAGE


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8')


class ComposeTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='d140-compose-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.home = self.root / 'runtime/d140'
        self.parent_dir = self.root / tool.base.COMPOSITIONS / 'benign-parent'
        self.parent_dir.mkdir(parents=True)
        self.pack = 'e-development-mechanisms/0.2.0-rc1'
        self.new_rules = {'schema': 'se.rule_pack/1', 'id': 'e-development-mechanisms',
                          'version': '0.2.1-rc1', 'license': 'CC0-1.0',
                          'rules': [{'id': 'native.sql'}]}
        self.new_models = {'schema': 'se.function_model_pack/1', 'id': 'e-development-mechanisms',
                           'version': '0.2.1-rc1', 'license': 'CC0-1.0',
                           'models': [{'id': 'benign.metadata-only'}]}
        old_rules = deepcopy(self.new_rules); old_rules['version'] = '0.2.0-rc1'
        old_models = deepcopy(self.new_models); old_models['version'] = '0.2.0-rc1'
        self.original = {
            'security_engine/rules/runner.py': b'# old benign runner\n',
            'security_engine/development/catalogue_i3.py': b'# unchanged benign catalogue\n',
            'tools/native_i3_v1/worker.py': b'# previous worker identity\n',
            'rules/' + self.pack + '/rules.json': encoded(old_rules),
            'rules/' + self.pack + '/models.json': encoded(old_models),
        }
        for name, body in self.original.items():
            p = self.parent_dir / name; p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(body)
        self.manifest = {
            'schema': 'native-source-composition/1', 'version': 'benign-old',
            'source_execution': False, 'rule_pack': self.pack,
            'parent_composition_sha256': 'a' * 64, 'base_binding_sha256': 'b' * 64,
            'base_only_b2_source_manifest': 'c' * 64,
            'e_increment_manifest_sha256': 'd' * 64, 'e_increment_archive_sha256': 'e' * 64,
            'files': [self.relative_ref(self.parent_dir / n, self.parent_dir) for n in sorted(self.original)],
        }
        (self.parent_dir / 'composition-manifest.json').write_bytes(encoded(self.manifest))
        self.parent = {'revision': 'e0012-i3', 'composition_path': self.parent_dir.relative_to(self.root).as_posix(),
                       'composition_sha256': self.ref(self.parent_dir / 'composition-manifest.json')['sha256'],
                       'rule_pack': self.pack, 'rule_pack_sha256': hashlib.sha256(encoded(old_rules)).hexdigest(),
                       'model_pack_sha256': hashlib.sha256(encoded(old_models)).hexdigest(),
                       'image_id': IMAGE, 'docker_sha256': 'f' * 64,
                       'engineering_workspaces': ['1' * 64],
                       'worker_path': 'tools/native_i3_v1/worker.py', 'admission': 'engineering_only'}
        (self.root / 'config').mkdir()
        self.registry = self.root / tool.base.REGISTRY
        self.registry.write_bytes(encoded({'schema': 'security-native-candidates/1',
                                          'candidates': {'e0012-i3': self.parent}}))
        worker = self.root / tool.WORKER; worker.parent.mkdir(parents=True); worker.write_bytes(b'# new benign worker\n')
        self.production = {'src/security_engine/rules/runner.py': b'# revised benign runner\n',
                           'src/security_engine/helper.py': b'# new benign helper\n'}
        self.rows = [{'path': name, 'bytes': len(body), 'sha256': hashlib.sha256(body).hexdigest(),
                      'role': 'production', 'change': 'modified' if 'runner.py' in name else 'new',
                      'parent_sha256': hashlib.sha256(self.original['security_engine/rules/runner.py']).hexdigest()
                      if 'runner.py' in name else None} for name, body in self.production.items()]
        self.approved = self.home / 'approved.json'
        self.write_increment()
        self.done = SimpleNamespace(returncode=0, stdout=encoded([self.new_rules, self.new_models]), stderr=b'')

    def ref(self, path):
        return self.relative_ref(path, self.root)

    def relative_ref(self, path, base):
        raw = path.read_bytes()
        return {'path': path.relative_to(base).as_posix(), 'bytes': len(raw),
                'sha256': hashlib.sha256(raw).hexdigest()}

    def write_increment(self):
        self.home.mkdir(parents=True, exist_ok=True)
        archive = self.home / 'increment.zip'
        with zipfile.ZipFile(archive, 'w', compression=zipfile.ZIP_DEFLATED) as z:
            for name, body in self.production.items():
                z.writestr(name, body)
        manifest = {'schema': 'e-engine-author-increment/1', 'immutable_after_handoff': True,
                    'delta_only': True, 'archive': self.ref(archive),
                    'members': self.rows, 'production_count': len(self.production)}
        manifest_path = self.home / 'increment.json'; manifest_path.write_bytes(encoded(manifest))
        self.approval = {'manifest': self.ref(manifest_path), 'archive': self.ref(archive),
                         'allowed_production_paths': sorted(self.production)}
        self.approved.write_bytes(encoded(self.approval))

    def build(self, *, name='benign-child', done=None):
        with patch.object(tool.subprocess, 'run', return_value=done or self.done) as called:
            result = tool.compose(self.root, parent=self.parent, approved_path=self.approved,
                                  out_home=self.home, name=name, revision='e0013-i3')
        return result, called

    def profile(self, *, parent=None, manifest=None, archive=None, worker=None):
        return candidate.CandidateProfile('e0013-i3', tool.PACK, 'native-i3-adapter/0.1.0-rc1',
            worker or tool.WORKER, parent or self.parent['composition_sha256'],
            manifest or self.approval['manifest']['sha256'], archive or self.approval['archive']['sha256'],
            'metadata-only engineering profile')

    def register(self, descriptor, *, profile=None, before=Path('runtime/d140/registry-before.json')):
        accepted = tuple(p for p in candidate.PROFILES if p.revision != 'e0013-i3') + (profile or self.profile(),)
        with patch.object(candidate, 'PROFILES', accepted):
            return tool.register(self.root, descriptor, before_path=before)

    def assert_parent_unchanged(self):
        for name, body in self.original.items():
            self.assertEqual((self.parent_dir / name).read_bytes(), body, name)

    def test_root_and_minimal_metadata_compose(self):
        receipt, _ = self.build()
        self.assertEqual(receipt['candidate']['rule_pack'], tool.PACK)
        self.assertEqual(receipt['candidate']['worker_path'], tool.WORKER)
        self.assertEqual(receipt['candidate']['image_id'], IMAGE)
        self.assertEqual(receipt['image_builds'], 0)
        self.assert_parent_unchanged()

    def test_modified_hardlink_detached_and_unchanged_link_shared(self):
        receipt, _ = self.build(); child = self.root / receipt['candidate']['composition_path']
        changed = 'security_engine/rules/runner.py'
        unchanged = 'security_engine/development/catalogue_i3.py'
        self.assertFalse((child / changed).samefile(self.parent_dir / changed))
        self.assertTrue((child / unchanged).samefile(self.parent_dir / unchanged))
        (child / changed).write_bytes(b'# second independent benign write\n')
        self.assert_parent_unchanged()

    def test_original_parent_hash_rechecked(self):
        (self.parent_dir / 'security_engine/rules/runner.py').write_bytes(b'# changed parent\n')
        with self.assertRaises(ValueError): self.build()
        self.assertFalse((self.root / tool.base.COMPOSITIONS / 'benign-child').exists())

    def test_modified_increment_preimage_rejected_before_subprocess(self):
        self.rows[0]['parent_sha256'] = '0' * 64; self.write_increment()
        with patch.object(tool.subprocess, 'run') as called:
            with self.assertRaisesRegex(ValueError, 'D140_INCREMENT_PREIMAGE'):
                tool.compose(self.root, parent=self.parent, approved_path=self.approved,
                             out_home=self.home, name='benign-child')
            called.assert_not_called()

    def test_new_increment_cannot_replace_existing_parent(self):
        self.rows[0].update(change='new', parent_sha256=None); self.write_increment()
        with self.assertRaisesRegex(ValueError, 'D140_INCREMENT_NEW_EXISTS'): self.build()

    def test_changed_increment_archive_rejected(self):
        with (self.home / 'increment.zip').open('ab') as f: f.write(b'extra')
        with self.assertRaisesRegex(ValueError, 'COMPOSE_REFERENCE_CHANGED'): self.build()

    def test_increment_scope_cannot_drop_authorized_production(self):
        self.approval['allowed_production_paths'] = self.approval['allowed_production_paths'][:1]
        self.approved.write_bytes(encoded(self.approval))
        with self.assertRaisesRegex(ValueError, 'COMPOSE_PRODUCTION_SCOPE'): self.build()

    def test_catalogue_failure_originals_retained(self):
        failure = SimpleNamespace(returncode=2, stdout=b'partial benign stdout', stderr=b'benign failure')
        with self.assertRaisesRegex(ValueError, 'D140_CATALOGUE_GENERATION_FAILED'): self.build(done=failure)
        self.assertEqual((self.home / 'catalogue.stdout').read_bytes(), failure.stdout)
        self.assertEqual((self.home / 'catalogue.stderr').read_bytes(), failure.stderr)
        self.assertFalse((self.home / 'composition-receipt.json').exists())
        self.assert_parent_unchanged()

    def test_wrong_catalogue_version_retains_originals(self):
        wrong = deepcopy(self.new_models); wrong['version'] = '0.2.0-rc1'
        done = SimpleNamespace(returncode=0, stdout=encoded([self.new_rules, wrong]), stderr=b'')
        with self.assertRaisesRegex(ValueError, 'D140_PACK_VERSION'): self.build(done=done)
        self.assertEqual((self.home / 'catalogue.stdout').read_bytes(), done.stdout)
        self.assertFalse((self.home / 'composition-receipt.json').exists())
        self.assert_parent_unchanged()

    def test_catalogue_uses_frozen_destination_and_isolated_flags(self):
        receipt, called = self.build(); argv = called.call_args.args[0]
        self.assertEqual(argv[1:6], ['-I', '-S', '-B', '-X', 'utf8'])
        self.assertEqual(argv[-1], str(self.root / receipt['candidate']['composition_path']))
        self.assertNotIn(str(self.root / 'src'), argv)
        self.assertEqual(called.call_args.kwargs['timeout'], 60)

    def test_missing_worker_rejected(self):
        (self.root / tool.WORKER).unlink()
        with self.assertRaises((ValueError, OSError)): self.build()

    def test_unlisted_parent_member_rejected(self):
        (self.parent_dir / 'extra.py').write_bytes(b'# benign')
        with self.assertRaisesRegex(ValueError, 'COMPOSE_PARENT_MEMBER_SET'): self.build()

    def test_existing_composition_not_overwritten(self):
        self.build()
        with self.assertRaisesRegex(ValueError, 'D140_COMPOSITION_OUTPUT_EXISTS'): self.build()
        self.assert_parent_unchanged()

    def test_existing_receipt_not_overwritten(self):
        (self.home / 'composition-receipt.json').write_bytes(b'original')
        with self.assertRaisesRegex(ValueError, 'D140_COMPOSITION_OUTPUT_EXISTS'): self.build()
        self.assertEqual((self.home / 'composition-receipt.json').read_bytes(), b'original')

    def test_invalid_composition_name_rejected(self):
        for name in ('../outside', 'UpperCase', 'bad/name', ''):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'D140_COMPOSITION_NAME'):
                self.build(name=name)

    def test_exact_profile_register_preserves_old_row_and_backup(self):
        receipt, _ = self.build(); before = self.registry.read_bytes()
        self.register(receipt['candidate'])
        self.assertEqual((self.home / 'registry-before.json').read_bytes(), before)
        registered = json.loads(self.registry.read_bytes())
        self.assertEqual(registered['candidates']['e0012-i3'], self.parent)
        self.assertEqual(registered['candidates']['e0013-i3'], receipt['candidate'])
        self.assertFalse((self.root / 'config/.security-native-candidates.compose.lock').exists())

    def test_duplicate_revision_not_overwritten(self):
        receipt, _ = self.build(); self.register(receipt['candidate']); before = self.registry.read_bytes()
        with self.assertRaisesRegex(ValueError, 'D140_REVISION_EXISTS'):
            self.register(receipt['candidate'], before=self.home / 'second-before.json')
        self.assertEqual(self.registry.read_bytes(), before)

    def test_existing_lock_not_taken_or_removed(self):
        receipt, _ = self.build(); lock = self.root / 'config/.security-native-candidates.compose.lock'
        lock.write_bytes(b'other owner'); before = self.registry.read_bytes()
        with self.assertRaises(FileExistsError): self.register(receipt['candidate'])
        self.assertEqual(lock.read_bytes(), b'other owner')
        self.assertEqual(self.registry.read_bytes(), before)

    def test_existing_backup_not_overwritten_and_lock_released(self):
        receipt, _ = self.build(); (self.home / 'registry-before.json').write_bytes(b'old snapshot')
        before = self.registry.read_bytes()
        with self.assertRaises(FileExistsError): self.register(receipt['candidate'])
        self.assertEqual(self.registry.read_bytes(), before)
        self.assertEqual((self.home / 'registry-before.json').read_bytes(), b'old snapshot')
        self.assertFalse((self.root / 'config/.security-native-candidates.compose.lock').exists())

    def test_profile_pack_and_worker_are_exact(self):
        receipt, _ = self.build(); before = self.registry.read_bytes()
        wrong = deepcopy(receipt['candidate']); wrong['rule_pack'] = self.pack
        with self.assertRaises(ValueError): self.register(wrong)
        with self.assertRaises(ValueError): self.register(receipt['candidate'], profile=self.profile(worker='tools/native_i3_v1/worker.py'))
        self.assertEqual(self.registry.read_bytes(), before)

    def test_all_three_profile_lineage_hashes_are_checked(self):
        receipt, _ = self.build(); before = self.registry.read_bytes()
        for field in ('parent', 'manifest', 'archive'):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'D140_PROFILE_LINEAGE'):
                self.register(receipt['candidate'], profile=self.profile(**{field: '0' * 64}))
        self.assertEqual(self.registry.read_bytes(), before)

    def test_malformed_descriptor_hashes_are_rejected(self):
        receipt, _ = self.build(); before = self.registry.read_bytes()
        for key in ('composition_sha256', 'rule_pack_sha256', 'model_pack_sha256', 'docker_sha256'):
            wrong = deepcopy(receipt['candidate']); wrong[key] = 'not-a-digest'
            with self.subTest(key=key), self.assertRaises(ValueError): self.register(wrong)
        self.assertEqual(self.registry.read_bytes(), before)

    def test_invalid_workspace_list_is_rejected(self):
        receipt, _ = self.build(); before = self.registry.read_bytes()
        for value in ([], ['invalid'], ['1' * 64, '1' * 64], '1' * 64):
            wrong = deepcopy(receipt['candidate']); wrong['engineering_workspaces'] = value
            with self.subTest(value=value), self.assertRaises(ValueError): self.register(wrong)
        self.assertEqual(self.registry.read_bytes(), before)

    def test_new_pack_document_hashes_are_checked(self):
        receipt, _ = self.build(); before = self.registry.read_bytes()
        for key in ('rule_pack_sha256', 'model_pack_sha256'):
            wrong = deepcopy(receipt['candidate']); wrong[key] = '0' * 64
            with self.subTest(key=key), self.assertRaises(ValueError): self.register(wrong)
        self.assertEqual(self.registry.read_bytes(), before)

    def test_member_tampering_prevents_registration(self):
        receipt, _ = self.build(); child = self.root / receipt['candidate']['composition_path']
        (child / 'security_engine/helper.py').write_bytes(b'# changed new member\n')
        before = self.registry.read_bytes()
        with self.assertRaises(ValueError): self.register(receipt['candidate'])
        self.assertEqual(self.registry.read_bytes(), before)

    def test_existing_staged_file_not_overwritten(self):
        receipt, _ = self.build(); staged = self.home / 'registry.next.json'; staged.write_bytes(b'other staged state')
        before = self.registry.read_bytes()
        with self.assertRaises(FileExistsError): self.register(receipt['candidate'])
        self.assertEqual(staged.read_bytes(), b'other staged state')
        self.assertEqual(self.registry.read_bytes(), before)
        self.assertFalse((self.root / 'config/.security-native-candidates.compose.lock').exists())

    def rewrite_manifest(self, descriptor):
        child = self.root / descriptor['composition_path']
        path = child / 'composition-manifest.json'; manifest = json.loads(path.read_bytes())
        manifest['files'] = [self.relative_ref(p, child) for p in sorted(child.rglob('*'))
                             if p.is_file() and p.name != 'composition-manifest.json']
        path.write_bytes(encoded(manifest)); descriptor['composition_sha256'] = self.ref(path)['sha256']

    def test_required_catalogue_cannot_be_omitted_even_with_new_manifest_hash(self):
        receipt, _ = self.build(); descriptor = receipt['candidate']; child = self.root / descriptor['composition_path']
        (child / 'security_engine/development/catalogue_i3.py').unlink()
        self.rewrite_manifest(descriptor); before = self.registry.read_bytes()
        with self.assertRaises(ValueError): self.register(descriptor)
        self.assertEqual(self.registry.read_bytes(), before)

    def test_required_worker_cannot_be_omitted_even_with_new_manifest_hash(self):
        receipt, _ = self.build(); descriptor = receipt['candidate']; child = self.root / descriptor['composition_path']
        (child / tool.WORKER).unlink()
        self.rewrite_manifest(descriptor); before = self.registry.read_bytes()
        with self.assertRaises(ValueError): self.register(descriptor)
        self.assertEqual(self.registry.read_bytes(), before)

    def test_wrong_pack_identity_cannot_be_hidden_by_rehashing_all_layers(self):
        receipt, _ = self.build(); descriptor = receipt['candidate']; child = self.root / descriptor['composition_path']
        wrong = deepcopy(self.new_rules); wrong['version'] = '0.2.0-rc1'
        path = child / 'rules' / tool.PACK / 'rules.json'; path.write_bytes(encoded(wrong))
        descriptor['rule_pack_sha256'] = hashlib.sha256(encoded(wrong)).hexdigest()
        self.rewrite_manifest(descriptor); before = self.registry.read_bytes()
        with self.assertRaises(ValueError): self.register(descriptor)
        self.assertEqual(self.registry.read_bytes(), before)

    def test_concurrent_registry_change_is_preserved(self):
        receipt, _ = self.build(); before = self.registry.read_bytes()
        concurrent = json.loads(before); concurrent['concurrent_metadata'] = 'another owner changed registry'
        competing = encoded(concurrent); original_put = tool.base._put

        def put_then_other_owner(root, path, body):
            original_put(root, path, body)
            if Path(path).name == 'registry.next.json':
                self.registry.write_bytes(competing)

        with patch.object(tool.base, '_put', side_effect=put_then_other_owner):
            with self.assertRaisesRegex(ValueError, 'D140_REGISTRY_RACE'):
                self.register(receipt['candidate'])
        self.assertEqual(self.registry.read_bytes(), competing)
        self.assertEqual((self.home / 'registry-before.json').read_bytes(), before)
        self.assertFalse((self.root / 'config/.security-native-candidates.compose.lock').exists())


if __name__ == '__main__':
    unittest.main()
