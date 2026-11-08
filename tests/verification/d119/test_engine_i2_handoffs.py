"""M侧I2格式与物料化身份检查；只核字节，不导入或执行E生产源码。"""
from copy import deepcopy
from io import BytesIO
from pathlib import Path
import json
import stat
import struct
import unittest
import uuid
import zipfile

from product_console.security import contracts as c
from product_console.security.engine_handoffs import inspect_handoff, verified_handoff

ROOT = Path(__file__).resolve().parents[3]
HOME = ROOT / 'runtime/d119/i2-integration-20261105-v1'
I2 = ROOT / '交付文档/引擎窗口/E0007_I2'


class I2Handoffs(unittest.TestCase):
    def setUp(self):
        self.root = HOME / 'unit-inputs' / uuid.uuid4().hex
        self.root.mkdir(parents=True)
        self.source = b'# benign engine-author material, never imported\n'
        self.path = 'src/security_engine/example.py'
        self.manifest = {
            'schema': 'e-engine-author-increment/1', 'increment': 'I2-engineering',
            'created_at': '2026-11-05T00:00:00+00:00', 'cumulative_after': 'I1-engineering',
            'supersedes_i1_production_overlay': True, 'immutable_after_handoff': True,
            'working_root': 'declared-only', 'platform_source_reference': '0.30.0rc1',
            'expected_parent_composition_sha256': 'a' * 64, 'production_count': 1,
            'production_members_sha256': 'b' * 64, 'development_test_material_count': 0,
            'archive': {'path': 'source.zip', 'bytes': 1, 'sha256': 'c' * 64},
            'members': [{'path': self.path, 'role': 'production', 'bytes': len(self.source),
                         'sha256': c.digest(self.source)}],
            'validation': {'native_acceptance': 'not_run'}, 'public_wire_changes': False,
            'formal_rule_pack_changes': False, 'production_admission': False,
            'parent_preimages_syntax_equal': True, 'kernel_note': 'author input, not admission'}

    def refs(self, *, archived=None, tweak_info=None):
        output = BytesIO()
        contents = archived if archived is not None else [(self.manifest['members'][0]['path'], self.source)]
        with zipfile.ZipFile(output, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
            for name, raw in contents:
                if tweak_info:
                    info = zipfile.ZipInfo(name); tweak_info(info); archive.writestr(info, raw)
                else:
                    archive.writestr(name, raw)
        archive_raw = output.getvalue()
        self.manifest['archive'] = {'path': 'source.zip', 'bytes': len(archive_raw), 'sha256': c.digest(archive_raw)}
        raw = c.encoded(self.manifest)
        (self.root / 'manifest.json').write_bytes(raw); (self.root / 'source.zip').write_bytes(archive_raw)
        return {'manifest': 'manifest.json', 'archive': 'source.zip', 'manifest_sha256': c.digest(raw),
                'archive_sha256': c.digest(archive_raw)}

    def rewrite(self, ref):
        raw = c.encoded(self.manifest); (self.root / 'manifest.json').write_bytes(raw)
        return {**ref, 'manifest_sha256': c.digest(raw)}

    def reject(self, ref=None):
        with self.assertRaises(c.StoreError): inspect_handoff(self.root, ref or self.refs())

    def test_i2_readonly_identity_not_admission(self):
        ref = self.refs(); manifest, contents = verified_handoff(self.root, ref)
        self.assertEqual(contents[self.path], self.source)
        row = inspect_handoff(self.root, ref)
        self.assertEqual(row['supersedes'], 'I1-engineering')
        self.assertEqual(row['parent_platform_source'], '0.30.0rc1')
        self.assertFalse(row['production_admitted']); self.assertEqual(row['native_acceptance'], 'pending')

    def test_real_i2_48_members_exact_bytes(self):
        ref = {'manifest': '交付文档/引擎窗口/E0007_I2/manifest.json',
            'archive': '交付文档/引擎窗口/E0007_I2/source.zip',
            'manifest_sha256': '91627191045812d312985a3c6d8ca13a13198f2dc40e2947e5471c0f8bf2c8bb',
            'archive_sha256': '945eda2a5caaa4c9e255ef60107a7855fc07f83562adb810500cab7c6145c1c6'}
        manifest, contents = verified_handoff(ROOT, ref)
        self.assertEqual(len(contents), 48)
        self.assertEqual(sum(x['role'] == 'production' for x in manifest['members']), 16)
        self.assertFalse(inspect_handoff(ROOT, ref)['production_admitted'])

    def test_old_i1_explicit_compatibility(self):
        self.manifest = {'increment': 'old-i1', 'members': [{k: v for k, v in self.manifest['members'][0].items() if k != 'role'}],
                         'public_protocol_changes': False}
        ref = self.refs(); del self.manifest['archive']
        row = inspect_handoff(self.root, self.rewrite(ref))
        self.assertEqual(row['increment'], 'old-i1'); self.assertFalse(row['production_admitted'])

    def test_unknown_schema_rejected(self):
        self.manifest['schema'] = 'e-engine-author-increment/999'; self.reject()

    def test_unknown_top_field_rejected(self):
        self.manifest['relax_validation'] = True; self.reject()

    def test_i1_cannot_smuggle_new_schema_fields(self):
        self.manifest = {'increment': 'old', 'members': [], 'public_protocol_changes': False,
                         'unrecognized': True}
        self.reject(self.refs(archived=[]))

    def test_public_wire_change_rejected(self):
        self.manifest['public_wire_changes'] = True; self.reject()

    def test_formal_rules_change_rejected(self):
        self.manifest['formal_rule_pack_changes'] = True; self.reject()

    def test_author_cannot_grant_production(self):
        self.manifest['production_admission'] = True; self.reject()

    def test_mutable_increment_rejected(self):
        self.manifest['immutable_after_handoff'] = False; self.reject()

    def test_missing_role_rejected(self):
        del self.manifest['members'][0]['role']; self.reject()

    def test_unknown_role_rejected(self):
        self.manifest['members'][0]['role'] = 'run_anywhere'; self.reject()

    def test_production_cannot_claim_test_path(self):
        self.manifest['members'][0]['path'] = 'tests/verification/security_engine_v2/example.py'; self.reject()

    def test_test_role_cannot_claim_production_path(self):
        self.manifest['members'][0]['role'] = 'development_test_or_material'; self.reject()

    def test_production_cannot_claim_platform(self):
        self.manifest['members'][0]['path'] = 'src/product_console/example.py'; self.reject()

    def test_parent_path_rejected(self):
        self.manifest['members'][0]['path'] = '../outside.py'; self.reject()

    def test_absolute_path_rejected(self):
        self.manifest['members'][0]['path'] = 'C:/outside.py'; self.reject()

    def test_production_non_source_rejected(self):
        self.manifest['members'][0]['path'] = 'src/security_engine/example.cmd'; self.reject()

    def test_role_population_mismatch(self):
        self.manifest['production_count'] = 2; self.reject()

    def test_development_population_mismatch(self):
        self.manifest['development_test_material_count'] = 1; self.reject()

    def test_bool_population_not_integer(self):
        self.manifest['production_count'] = True; self.reject()

    def test_inner_archive_sha_mismatch(self):
        ref = self.refs(); self.manifest['archive']['sha256'] = '0' * 64; self.reject(self.rewrite(ref))

    def test_inner_archive_size_mismatch(self):
        ref = self.refs(); self.manifest['archive']['bytes'] += 1; self.reject(self.rewrite(ref))

    def test_inner_archive_wrong_filename(self):
        ref = self.refs(); self.manifest['archive']['path'] = '../source.zip'; self.reject(self.rewrite(ref))

    def test_archive_member_sha_mismatch(self):
        self.manifest['members'][0]['sha256'] = '0' * 64; self.reject()

    def test_archive_member_size_mismatch(self):
        self.manifest['members'][0]['bytes'] += 1; self.reject()

    def test_unlisted_archive_member_rejected(self):
        self.reject(self.refs(archived=[(self.path, self.source), ('extra.py', b'# extra')]))

    def test_casefold_duplicate_manifest_path_rejected(self):
        self.manifest['members'].append({**self.manifest['members'][0], 'path': self.path.upper()})
        self.manifest['production_count'] = 2; self.reject()

    def test_symlink_archive_member_rejected(self):
        def symlink(info): info.create_system = 3; info.external_attr = (stat.S_IFLNK | 0o777) << 16
        self.reject(self.refs(tweak_info=symlink))

    def modified_archive(self, ref, mutate):
        """仅改本用例新归档，并更新外层SHA，实际覆盖ZIP内部拒绝门。"""
        raw = bytearray((self.root / 'source.zip').read_bytes()); mutate(raw)
        body = bytes(raw); (self.root / 'source.zip').write_bytes(body)
        self.manifest['archive']['bytes'] = len(body); self.manifest['archive']['sha256'] = c.digest(body)
        return {**self.rewrite(ref), 'archive_sha256': c.digest(body)}

    def test_encrypted_archive_member_rejected(self):
        ref = self.refs()
        def mark_encrypted(raw):
            central = raw.index(b'PK\x01\x02'); struct.pack_into('<H', raw, central + 8, 1)
            local = raw.index(b'PK\x03\x04'); struct.pack_into('<H', raw, local + 6, 1)
        self.reject(self.modified_archive(ref, mark_encrypted))

    def test_zip_declared_expansion_budget_rejected_before_read(self):
        ref = self.refs()
        def oversize(raw):
            central = raw.index(b'PK\x01\x02'); struct.pack_into('<I', raw, central + 24, 40 * 1024 * 1024)
        self.reject(self.modified_archive(ref, oversize))

    def test_duplicate_archive_member_rejected(self):
        self.reject(self.refs(archived=[(self.path, self.source), (self.path, self.source)]))

    def test_archive_directory_rejected(self):
        name = 'src/security_engine/'; self.manifest['members'][0].update(path=name, role='production')
        self.reject(self.refs(archived=[(name, self.source)]))

    def test_actual_candidate_keeps_parent_completion(self):
        projection = json.loads((HOME / 'projection.json').read_bytes())
        candidate = ROOT / projection['composition_path']
        manifest_raw = (candidate / 'composition-manifest.json').read_bytes()
        self.assertEqual(c.digest(manifest_raw), projection['composition_sha256'])
        self.assertEqual(c.digest((candidate / 'security_engine/semantics/completion.py').read_bytes()),
                         '0621921ca9adb11381016e1b145d6fe5a175171ce18847d6f9c2f32536e95c12')
        self.assertFalse(projection['production_admitted']); self.assertFalse(projection['installation_pointer_changed'])


if __name__ == '__main__': unittest.main()
