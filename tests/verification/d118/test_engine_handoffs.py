"""交接与资料目录工程验证：不导入ZIP中的源码，不把作者成绩算原生验收。"""
from pathlib import Path
from io import BytesIO
import json
import unittest
import uuid
import zipfile
from product_console.security import contracts as c
from product_console.security.engine_handoffs import inspect_handoff, handoff_catalog
from product_console.security.engine_evaluation_library import material_catalog

ROOT = Path(__file__).resolve().parents[3]


class Handoffs(unittest.TestCase):
    def setUp(self):
        self.root = ROOT / 'runtime/d118/catalog-unit-inputs' / uuid.uuid4().hex
        self.root.mkdir(parents=True)
        self.raw = b'# benign data, not imported\n'
        self.manifest = {'increment': 'engineering-only', 'members': [
            {'path': 'src/security_engine/example.py', 'bytes': len(self.raw), 'sha256': c.digest(self.raw)}],
            'public_protocol_changes': False}

    def refs(self):
        out = BytesIO()
        with zipfile.ZipFile(out, 'w') as z:
            for row in self.manifest['members']: z.writestr(row['path'], self.raw)
        body = c.encoded(self.manifest)
        (self.root / 'manifest.json').write_bytes(body); (self.root / 'source.zip').write_bytes(out.getvalue())
        return {'manifest': 'manifest.json', 'archive': 'source.zip', 'manifest_sha256': c.digest(body),
                'archive_sha256': c.digest(out.getvalue())}

    def test_valid_bytes_do_not_grant_native_admission(self):
        row = inspect_handoff(self.root, self.refs())
        self.assertTrue(row['identity_verified']); self.assertFalse(row['production_admitted'])
        self.assertEqual(row['native_acceptance'], 'pending')

    def test_changed_archive_rejected(self):
        ref = self.refs(); (self.root / 'source.zip').write_bytes(b'not-original')
        with self.assertRaises(c.StoreError): inspect_handoff(self.root, ref)

    def test_member_digest_rejected(self):
        self.manifest['members'][0]['sha256'] = '0' * 64
        with self.assertRaises(c.StoreError): inspect_handoff(self.root, self.refs())

    def test_public_wire_change_requires_new_integration(self):
        self.manifest['public_protocol_changes'] = True
        with self.assertRaises(c.StoreError): inspect_handoff(self.root, self.refs())

    def test_m_owned_file_in_e_zip_rejected(self):
        self.manifest['members'][0]['path'] = 'src/product_console/server.py'
        with self.assertRaises(c.StoreError): inspect_handoff(self.root, self.refs())

    def test_zip_traversal_rejected(self):
        self.manifest['members'][0]['path'] = '../outside.py'
        with self.assertRaises(c.StoreError): inspect_handoff(self.root, self.refs())

    def test_size_bool_rejected(self):
        self.manifest['members'][0]['bytes'] = True
        with self.assertRaises(c.StoreError): inspect_handoff(self.root, self.refs())

    def test_missing_catalog_no_implicit_search(self): self.assertEqual(handoff_catalog(self.root), [])

    def test_real_e_i1_snapshot_identity_only(self):
        config = json.loads((ROOT / 'config/security-engine-handoffs.json').read_bytes())
        row = inspect_handoff(ROOT, config['increments'][0])
        self.assertEqual(row['increment'], 'e-core-links/0.1.0-rc1'); self.assertFalse(row['production_admitted'])

    def test_missing_material_catalog_explicit(self):
        self.assertEqual(material_catalog(self.root, 'workspace')['materials'], [])

    def test_foreign_workspace_cannot_see_reference(self):
        self.assertEqual(material_catalog(ROOT, 'not-registered-workspace')['materials'], [])

    def test_real_reference_not_approved_holdout(self):
        value = material_catalog(ROOT, '5f32a1881c97b9a2c8bde43261c948ac6419941cceb60df9f9c29a6ebf85dff0')
        self.assertEqual(value['materials'][0]['summary']['files'], 10)
        self.assertFalse(value['materials'][0]['qualification']['independent_eligible'])


if __name__ == '__main__': unittest.main()
