"""后续组合纯工程正负例：真实本机硬链接、良性字节，不运行引擎或容器。"""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[3]
for part in ('', 'src', 'tests'):
    sys.path.insert(0, str(ROOT / part))
from tools.native_i3_followup_v1 import compose as q
from product_console.security.native_candidate import ROW_FIELDS


class FixedContractTests(unittest.TestCase):
    def test_public_parent_and_four_versions_are_exact_not_last_or_default(self):
        value = q.parent_contract()
        self.assertEqual(value['manifest_ref'], q.PARENT_REF)
        self.assertEqual((value['manifest_ref']['bytes'], value['member_count']), (61820, 412))
        self.assertEqual(value['manifest_ref']['sha256'], '5124ef75abb73ab646b007a4a27523060a7124ce880ed8f62ce61ff50c6e401c')
        self.assertEqual(set(value['revisions']), {'e0017-i3', 'e0017-i3-compat15', 'e0017-i3-compat14', 'e0017-i3-compat13'})
        self.assertEqual(len(value['worker_members']), 3); self.assertEqual(len(value['packs']), 4)

    def test_public_entry_never_accepts_private_contract_override(self):
        with self.assertRaises(TypeError):
            q.compose(ROOT, parent={}, approved_path='unused', out_home='unused', name='unused', parent_contract={})

    def test_actual_e0016_producer_metadata_is_list_with_7_field_code_and_6_field_records(self):
        # 只核旧生产者元数据及父清单，不执行/组合E0016，也不读取任何新保留材料正文。
        approved = q.base._json((ROOT / 'runtime/d145/approved-increment.json').read_bytes())
        manifest = q.base._json(q.base._identity(ROOT, approved['manifest']).read_bytes())
        rows = manifest['production_mapping']; self.assertIs(type(rows), list)
        self.assertTrue(all(set(row) == {'archive_path', 'composition_path', 'role', 'parent_sha256'} for row in rows))
        members = q.base._rows(manifest['members'])
        fields = {'path', 'bytes', 'sha256', 'role', 'change', 'parent_sha256'}
        self.assertTrue(all(set(row) == (fields | {'parent_member'} if row['role'] == 'production' else fields) for row in members.values()))
        parent_ref = manifest['parent']['native_composition']
        parent = q.base._json(q.base._identity(ROOT, parent_ref).read_bytes())
        normalized = q._mapping_rows(manifest, approved['production_mapping'], members, q.parent_contract(), q.base._rows(parent['files']))
        self.assertEqual(len(normalized), 16)
        self.assertEqual(sum(row['role'] == 'production' for row in normalized.values()), 14)


class ComposeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='native-followup-hardlink-pure-'); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve(); self.base = self.root / q.base.COMPOSITIONS / 'benign-parent'
        self.base.mkdir(parents=True)
        self.old_body, self.new_body = b'VALUE = 1\n', b'VALUE = 2\n'
        self.write(self.base / 'security_engine/flow.py', self.old_body)
        self.write(self.base / 'keep.txt', b'benign linked unchanged\n')
        self.worker = 'tools/native_i3_v5/worker.py'
        workers = []
        for name, raw in ((self.worker, b'# benign worker never run\n'), ('tools/native_i3_v5/diagnostics.py', b'# benign diagnostics\n'), ('tools/native_i3_v5/__init__.py', b'')):
            path = self.write(self.base / name, raw); workers.append(self.member(path))
        self.packs = {}
        for pack in q.PACKS:
            stem, version = pack.split('/'); refs = []
            for leaf, schema, key in (('rules.json', 'se.rule_pack/1', 'rules'), ('models.json', 'se.function_model_pack/1', 'models')):
                doc = {'schema': schema, 'id': stem, 'version': version, 'license': 'CC0-1.0', key: [{'id': 'benign-static-record'}]}
                refs.append(self.member(self.write(self.base / 'rules' / pack / leaf, q.base._encoded(doc))))
            self.packs[pack] = refs
        manifest = {'schema': 'native-source-composition/1', 'version': 'benign-parent', 'source_execution': False,
            'rule_pack': q.PACK, 'files': [self.member(path) for path in sorted(q.base._tree(self.root, self.base))],
            'parent_composition_sha256': '1' * 64, 'base_binding_sha256': '2' * 64, 'base_only_b2_source_manifest': '3' * 64,
            'e_increment_manifest_sha256': '4' * 64, 'e_increment_archive_sha256': '5' * 64}
        manifest_path = self.write(self.base / 'composition-manifest.json', q.base._encoded(manifest))
        self.contract = {'manifest_ref': q.base._ref(self.root, manifest_path), 'member_count': len(manifest['files']),
            'worker': self.worker, 'worker_members': workers, 'packs': self.packs,
            'parent_revision': 'benign-parent', 'parent_pack': q.PACK, 'image_id': q.IMAGE, 'docker_sha256': q.DOCKER_SHA,
            'revisions': {'benign-next': q.PACK, 'benign-compat': 'e-development-mechanisms/0.2.1-rc1'}}
        self.parent = {'revision': 'benign-parent', 'composition_path': self.base.relative_to(self.root).as_posix(),
            'composition_sha256': self.contract['manifest_ref']['sha256'], 'rule_pack': q.PACK,
            'rule_pack_sha256': self.packs[q.PACK][0]['sha256'], 'model_pack_sha256': self.packs[q.PACK][1]['sha256'],
            'image_id': q.IMAGE, 'docker_sha256': q.DOCKER_SHA, 'engineering_workspaces': ['a' * 64],
            'worker_path': self.worker, 'admission': 'engineering_only'}
        self.assertEqual(set(self.parent), ROW_FIELDS)
        self.staged = 'engine_revisions/benign/flow.py'
        self.production = {'path': self.staged, 'bytes': len(self.new_body), 'sha256': q.base._sha(self.new_body),
            'role': 'production', 'change': 'modified', 'parent_member': 'security_engine/flow.py', 'parent_sha256': q.base._sha(self.old_body)}
        self.archive_path = self.root / 'input/increment.zip'
        self.archive_path.parent.mkdir(parents=True)
        with zipfile.ZipFile(self.archive_path, 'x') as archive: archive.writestr(self.staged, self.new_body)
        self.increment = {'schema': 'e-engine-author-increment/1', 'immutable_after_handoff': True, 'delta_only': True,
            'parent': {'native_composition': deepcopy(self.contract['manifest_ref'])}, 'archive': q.base._ref(self.root, self.archive_path),
            'production_count': 1, 'production_mapping': [{'archive_path': self.staged, 'composition_path': 'security_engine/flow.py',
                'role': 'production', 'parent_sha256': q.base._sha(self.old_body)}], 'members': [deepcopy(self.production)]}
        self.manifest_path = self.root / 'input/manifest.json'; self.approval_path = self.root / 'input/approved.json'
        self.approval = {'manifest': {}, 'archive': self.increment['archive'], 'allowed_production_paths': [self.staged],
                         'production_mapping': {self.staged: 'security_engine/flow.py'}}
        self.refresh()

    def write(self, path, raw):
        path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(raw); return path

    def member(self, path):
        row = q.base._ref(self.root, path); row['path'] = path.relative_to(self.base).as_posix(); return row

    def refresh(self):
        self.write(self.manifest_path, q.base._encoded(self.increment))
        self.approval['manifest'] = q.base._ref(self.root, self.manifest_path)
        self.write(self.approval_path, q.base._encoded(self.approval))

    def compose(self, **kwargs):
        args = {'parent': self.parent, 'approved_path': self.approval_path, 'out_home': self.root / 'receipts/new',
                'name': 'benign-next', 'revision': 'benign-next', 'pack': q.PACK, 'parent_contract': self.contract}
        args.update(kwargs)
        return q._compose(self.root, **args)

    def test_real_hardlink_is_preserved_for_unchanged_and_detached_before_replacement(self):
        # 不mock os.link：失败即真实失败，不能用复制假装通过链接安全门。
        receipt = self.compose(); destination = self.root / receipt['candidate']['composition_path']
        self.assertEqual((self.base / 'security_engine/flow.py').read_bytes(), self.old_body)
        self.assertEqual((destination / 'security_engine/flow.py').read_bytes(), self.new_body)
        self.assertFalse(os.path.samefile(self.base / 'security_engine/flow.py', destination / 'security_engine/flow.py'))
        self.assertTrue(os.path.samefile(self.base / 'keep.txt', destination / 'keep.txt'))
        self.assertTrue(os.path.samefile(self.base / self.worker, destination / self.worker))
        self.assertEqual(q.base._ref(self.root, self.base / 'composition-manifest.json'), self.contract['manifest_ref'])
        self.assertFalse(receipt['catalogue_generated']); self.assertEqual(receipt['image_builds'], 0)
        for pack, rows in self.packs.items():
            for row in rows: self.assertTrue(os.path.samefile(self.base / row['path'], destination / row['path']))

    def test_compatibility_changes_only_descriptor_and_manifest_pack_selection(self):
        pack = 'e-development-mechanisms/0.2.1-rc1'
        receipt = self.compose(name='benign-compat', revision='benign-compat', pack=pack)
        self.assertEqual(receipt['candidate']['rule_pack'], pack)
        self.assertEqual(receipt['candidate']['rule_pack_sha256'], self.packs[pack][0]['sha256'])
        self.assertEqual(len(receipt['retained_pack_refs']), 8)

    def test_extended_installation_parent_is_not_silently_projected(self):
        with self.assertRaisesRegex(ValueError, 'PARENT_DESCRIPTOR_ONLY'): self.compose(parent={**self.parent, 'schema': 'installation/1'})

    def test_wrong_parent_manifest_is_rejected_before_output(self):
        contract = deepcopy(self.contract); contract['manifest_ref']['sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'PARENT_MANIFEST_IDENTITY'): self.compose(parent_contract=contract)
        self.assertFalse((self.root / q.base.COMPOSITIONS / 'benign-next').exists())

    def test_production_mapping_is_required_and_exact_not_suffix_or_prefix_fallback(self):
        self.approval.pop('production_mapping'); self.refresh()
        with self.assertRaisesRegex(ValueError, 'APPROVAL_FIELDS'): self.compose()
        self.approval['production_mapping'] = {}; self.refresh()
        with self.assertRaisesRegex(ValueError, 'EXPLICIT_MAPPING_REQUIRED'): self.compose()

    def test_rule_pack_or_worker_cannot_be_modified_through_production_mapping(self):
        for target in ('rules/' + q.PACK + '/models.json', self.worker, '../security_engine/flow.py'):
            self.approval['production_mapping'] = {self.staged: target}; self.increment['production_mapping'][0]['composition_path'] = target; self.refresh()
            with self.subTest(target=target), self.assertRaises(ValueError): self.compose()

    def test_wrong_modified_preimage_or_new_existing_target_rejected(self):
        self.increment['members'][0]['parent_sha256'] = '0' * 64; self.refresh()
        self.increment['production_mapping'][0]['parent_sha256'] = '0' * 64; self.refresh()
        with self.assertRaisesRegex(ValueError, 'INCREMENT_PREIMAGE'): self.compose()
        self.increment['members'][0].update(change='new', parent_sha256=None); self.refresh()
        self.increment['production_mapping'][0]['parent_sha256'] = None; self.refresh()
        with self.assertRaisesRegex(ValueError, 'INCREMENT_PREIMAGE'): self.compose()

    def test_reparse_or_unlisted_parent_member_cannot_hide_in_tree(self):
        self.write(self.base / 'not-listed.py', b'# benign unlisted\n')
        with self.assertRaisesRegex(ValueError, 'PARENT_MEMBER_SET'): self.compose()

    def test_existing_output_is_never_overwritten(self):
        path = self.root / q.base.COMPOSITIONS / 'benign-next'; path.mkdir(); self.write(path / 'keep', b'original')
        with self.assertRaisesRegex(ValueError, 'OUTPUT_EXISTS'): self.compose()
        self.assertEqual((path / 'keep').read_bytes(), b'original')

    def test_changed_archive_payload_is_rejected_not_refreshed(self):
        self.archive_path.write_bytes(b'changed archive')
        with self.assertRaisesRegex(ValueError, 'REFERENCE_CHANGED'): self.compose()

    def test_archive_symlink_member_is_rejected_even_with_valid_digest(self):
        self.archive_path.unlink()
        info = zipfile.ZipInfo(self.staged); info.create_system = 3; info.external_attr = (stat.S_IFLNK | 0o777) << 16
        with zipfile.ZipFile(self.archive_path, 'x') as archive: archive.writestr(info, self.new_body)
        self.increment['archive'] = q.base._ref(self.root, self.archive_path); self.approval['archive'] = self.increment['archive']; self.refresh()
        with self.assertRaisesRegex(ValueError, 'ARCHIVE_MEMBER_TYPE'): self.compose()

    def test_missing_archive_member_and_false_production_count_are_rejected(self):
        self.increment['production_count'] = True; self.refresh()
        with self.assertRaisesRegex(ValueError, 'PRODUCTION_SCOPE'): self.compose()
        self.increment['production_count'] = 1
        missing = {**self.production, 'path': 'other/source.py', 'change': 'new', 'parent_sha256': None, 'parent_member': 'security_engine/other.py'}
        self.increment['members'].append(missing)
        self.increment['production_mapping'].append({'archive_path': missing['path'], 'composition_path': missing['parent_member'], 'role': 'production', 'parent_sha256': None})
        self.approval['production_mapping'][missing['path']] = missing['parent_member']; self.approval['allowed_production_paths'].append(missing['path']); self.refresh()
        with self.assertRaisesRegex(ValueError, 'ARCHIVE_MEMBER_SET'): self.compose()

    def test_member_unknown_control_fields_are_not_accepted(self):
        self.increment['members'][0]['run'] = 'must-never-run'; self.refresh()
        with self.assertRaisesRegex(ValueError, 'INCREMENT_MEMBER_FIELDS'): self.compose()

    def test_unknown_profile_cannot_write_registry(self):
        config = self.write(self.root / q.base.REGISTRY, b'{"schema":"security-native-candidates/1","candidates":{}}')
        before = config.read_bytes(); descriptor = {**self.parent, 'revision': 'not-approved-followup'}
        with self.assertRaises(ValueError): q.register(self.root, descriptor, before_path=self.root / 'before/config.json')
        self.assertEqual(config.read_bytes(), before); self.assertFalse((self.root / 'before/config.json').exists())

    def test_six_field_production_compatibility_requires_explicit_exact_mapping_parent(self):
        self.increment['members'][0].pop('parent_member'); self.refresh()
        receipt = self.compose()
        self.assertEqual(receipt['production_mapping'], self.approval['production_mapping'])

    def test_same_wire_shape_as_e0016_retains_nonproduction_pack_without_applying(self):
        expected = self.packs[q.PACK][0]; archive_name = 'staged/rules/rules.json'
        raw = (self.base / expected['path']).read_bytes()
        with zipfile.ZipFile(self.archive_path, 'a') as archive: archive.writestr(archive_name, raw)
        pack_row = {'path': archive_name, 'bytes': len(raw), 'sha256': q.base._sha(raw), 'role': 'development_pack', 'change': 'new', 'parent_sha256': None}
        self.increment['members'].append(pack_row)
        self.increment['production_mapping'].append({'archive_path': archive_name, 'composition_path': expected['path'], 'role': 'development_pack', 'parent_sha256': None})
        self.increment['archive'] = q.base._ref(self.root, self.archive_path); self.approval['archive'] = self.increment['archive']; self.refresh()
        receipt = self.compose(); destination = self.root / receipt['candidate']['composition_path']
        self.assertEqual(len(receipt['production_mapping']), 1)
        self.assertTrue(os.path.samefile(self.base / expected['path'], destination / expected['path']))

    def test_exact_parent_member_and_mapping_parent_must_agree(self):
        self.increment['members'][0]['parent_member'] = 'security_engine/not-the-member.py'; self.refresh()
        with self.assertRaisesRegex(ValueError, 'PRODUCER_PARENT_MEMBER'): self.compose()
        self.increment['members'][0]['parent_member'] = 'security_engine/flow.py'
        self.increment['production_mapping'][0]['parent_sha256'] = '0' * 64; self.refresh()
        with self.assertRaisesRegex(ValueError, 'PRODUCER_MAPPING_ROLE_OR_PARENT'): self.compose()

    def test_manifest_dict_is_not_an_accepted_substitute_for_actual_list_wire(self):
        self.increment['production_mapping'] = deepcopy(self.approval['production_mapping']); self.refresh()
        with self.assertRaisesRegex(ValueError, 'PRODUCER_MAPPING_LIST'): self.compose()

    def test_producer_mapping_closed_fields_and_duplicate_destinations_are_rejected(self):
        self.increment['production_mapping'][0]['ignored_command'] = 'must-not-run'; self.refresh()
        with self.assertRaisesRegex(ValueError, 'PRODUCER_MAPPING_FIELDS'): self.compose()
        self.increment['production_mapping'][0].pop('ignored_command')
        self.increment['production_mapping'].append(deepcopy(self.increment['production_mapping'][0])); self.refresh()
        with self.assertRaisesRegex(ValueError, 'PRODUCER_MAPPING_COLLISION'): self.compose()

    def test_nonproduction_record_cannot_be_hidden_in_executable_mapping(self):
        self.increment['members'][0]['role'] = 'author_record'
        self.increment['production_mapping'][0]['role'] = 'author_record'; self.refresh()
        with self.assertRaisesRegex(ValueError, 'PRODUCER_MAPPING_ROLE_OR_PARENT'): self.compose()

    def test_unknown_nonproduction_role_is_rejected_even_if_not_applied(self):
        raw = b'benign handoff metadata\n'; archive_name = 'records/note.md'
        with zipfile.ZipFile(self.archive_path, 'a') as archive: archive.writestr(archive_name, raw)
        self.increment['members'].append({'path': archive_name, 'bytes': len(raw), 'sha256': q.base._sha(raw),
            'role': 'unknown_freeform_role', 'change': 'new', 'parent_sha256': None})
        self.increment['archive'] = q.base._ref(self.root, self.archive_path); self.approval['archive'] = self.increment['archive']; self.refresh()
        with self.assertRaisesRegex(ValueError, 'INCREMENT_MEMBER_FIELDS'): self.compose()


if __name__ == '__main__': unittest.main()
