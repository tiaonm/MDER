# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""New versions must not silently reinterpret D108 or invent review evidence."""
import ast
from copy import deepcopy
import json
from pathlib import Path
import unittest
from engine_protocol.rules import digest
from product_console.security.native_adapter import NativeAdapter, version_identity
from product_console.security.native_tool import pack_version
from security_engine.rules.framework import collect
from security_engine.rules.bindings import entry_family

ROOT = Path(__file__).resolve().parents[2]


class Poll:
    def poll(self, **kwargs): pass  # Syntax-only engineering control, not runtime budget acceptance.


class Contracts(unittest.TestCase):
    def test_01_old_pack_dispatch(self):
        self.assertEqual(pack_version('native-source/0.1.0-rc1'), ('native-source-adapter/0.1.0-rc1','0.1.0-rc1'))
    def test_02_new_pack_dispatch(self):
        self.assertEqual(pack_version('native-source/0.1.1-rc1'), ('native-source-adapter/0.1.1-rc1','0.1.1-rc1'))
    def test_03_unknown_pack_rejected(self):
        with self.assertRaises(ValueError): pack_version('native-source/unknown')
    def test_04_old_normalized_results_unchanged(self):
        for tid in ('st-1bf6487b1f6d57c6841d95949dec879f','st-869d05b381d65bd3b2495ad65f9d268b'):
            folder = ROOT / 'runtime/security/v1/tasks' / tid
            request = json.loads((folder/'request.json').read_bytes())
            actual = NativeAdapter().parse({'request':request, 'stdout':(folder/'stdout.json').read_bytes(),
                'reader':lambda e:(folder/'job/source'/e['path']).read_bytes()})
            old = json.loads((folder/'result.json').read_bytes())
            self.assertTrue(all(old[k] == value for k,value in actual.items()))
    def test_05_bad_stage_cannot_enter_old_reader(self):
        folder = ROOT / 'runtime/security/v1/tasks/st-869d05b381d65bd3b2495ad65f9d268b'
        request = json.loads((folder/'request.json').read_bytes()); raw = json.loads((folder/'stdout.json').read_bytes())
        raw['rule_stage_version'] = '0.1.1-rc1'
        with self.assertRaises(ValueError):
            NativeAdapter().parse({'request':request,'stdout':json.dumps(raw).encode(),'reader':lambda e:(folder/'job/source'/e['path']).read_bytes()})
    def facts(self, body): return collect(ast.parse(body), Poll())
    def test_06_direct_model(self):
        self.assertIn('Record', self.facts('from django.db import models\nclass Record(models.Model):\n pass')[0])
    def test_07_model_alias(self):
        self.assertIn('Record', self.facts('from django.db.models import Model as Base\nclass Record(Base):\n pass')[0])
    def test_08_custom_manager_not_default(self):
        self.assertNotIn('Record', self.facts('from django.db import models\nclass Record(models.Model):\n objects=custom')[0])
    def test_09_meta_not_default(self):
        self.assertNotIn('Record', self.facts('from django.db import models\nclass Record(models.Model):\n class Meta: pass')[0])
    def test_10_monkeypatch_not_default(self):
        self.assertNotIn('Record', self.facts('from django.db import models\nclass Record(models.Model):\n pass\nRecord.objects=custom')[0])
    def test_11_class_rebound_not_default(self):
        self.assertNotIn('Record', self.facts('from django.db import models\nclass Record(models.Model):\n pass\nRecord=custom')[0])
    def test_12_global_rebind_not_default(self):
        self.assertNotIn('Record', self.facts('from django.db import models\nclass Record(models.Model):\n pass\ndef patch():\n global Record\n Record=custom')[0])
    def test_13_star_import_not_default(self):
        self.assertEqual(self.facts('from django.db import models\nclass Record(models.Model):\n pass\nfrom custom import *')[0], {})
    def test_14_plain_name_not_django(self):
        self.assertEqual(self.facts('class Record(Model):\n pass')[0], {})
    def test_15_eight_review_sources_bound(self):
        review = json.loads((ROOT/'runtime/d109/source-review-20261103-v1/source-review.json').read_bytes())
        self.assertEqual(len(review['items']), 8)
        for row in review['items']:
            ref = row['raw_ref']; raw = (ROOT/ref['path']).read_bytes()
            self.assertEqual(digest(raw), ref['sha256'])
            actual = json.loads(raw)['observations'][int(ref['pointer'].split('/')[-1])]
            self.assertEqual(actual['fingerprint'],row['fingerprint'])
            for proof in row['evidence']:
                p = ROOT/'runtime/security/v1/tasks'/row['task_id']/'job/source'/proof['path']
                body = p.read_bytes(); self.assertEqual(digest(body),proof['sha256'])
                text = '\n'.join(body.decode('utf-8-sig').splitlines()[proof['start_line']-1:proof['end_line']])
                self.assertIn(proof['required_source_fact'],text)
    def test_16_review_not_human_or_confirmation(self):
        value = json.loads((ROOT/'runtime/d109/source-review-20261103-v1/source-review.json').read_bytes())
        self.assertIsNone(value['accuracy'])
        self.assertEqual({r['origin'] for r in value['items']},{'source_review'})
        self.assertEqual({r['decision'] for r in value['items']},{'retain_candidate'})
    def test_17_models_not_project_names(self):
        value = (ROOT/'rules/native-source/0.1.1-rc1/models.json').read_text('utf8').lower()
        self.assertNotIn('pygoat',value); self.assertNotIn('nodegoat',value)
    def test_18_base64_not_sanitizer(self):
        value = json.loads((ROOT/'rules/native-source/0.1.1-rc1/models.json').read_bytes())
        model = next(r for r in value['models'] if r['id']=='python.052.base64')
        self.assertEqual(model['returns_from'],[0]); self.assertEqual(model['sanitizes'],[])
    def test_19_new_adapter_requires_pack(self):
        with self.assertRaises(ValueError): version_identity({'adapter_version':'native-source-adapter/0.1.1-rc1'})
    def test_20_adapter_pack_mismatch_rejected(self):
        with self.assertRaises(ValueError): version_identity({'rule_pack':'native-source/0.1.0-rc1','adapter_version':'native-source-adapter/0.1.1-rc1'})
    def test_21_imported_manager_override_blocks_identity(self):
        self.assertNotIn('Record', self.facts('from .models import Record\nRecord.objects=custom_manager')[1])
    def test_22_objects_method_is_not_default_manager(self):
        self.assertNotIn('Record', self.facts('from django.db import models\nclass Record(models.Model):\n def objects(self): return custom_manager')[0])
    def test_23_mixed_project_python_remains_django(self):
        self.assertEqual(entry_family('python','request',django=True,express=True),'django')
    def test_24_mixed_project_javascript_remains_express(self):
        self.assertEqual(entry_family('javascript','req',django=True,express=True),'express')
    def test_25_python_name_not_express_evidence(self):
        self.assertIsNone(entry_family('python','req',django=False,express=True))
