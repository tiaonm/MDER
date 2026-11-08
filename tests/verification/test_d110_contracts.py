# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Engineering contracts for source-binding repair, distinct from native effects."""
import ast
import json
from pathlib import Path
import unittest
from engine_protocol.rules import digest
from security_engine.rules.framework import collect
from security_engine.rules.catalog import Catalogue
from product_console.security.native_adapter import NativeAdapter,version_identity

ROOT=Path(__file__).resolve().parents[2]


class Poll:
    def poll(self,**kwargs):pass


class Contracts(unittest.TestCase):
    def test_01_frozen_original_86_unchanged(self):
        import base64
        from verification.d108_cases import cases as a
        from verification.d109_cases import cases as b
        path=ROOT/'runtime/d109/source-review-20261103-v1/d109-candidate-r3-oracle.json'
        original=json.loads(path.read_bytes());current=a()+b()
        self.assertEqual(len(original),86)
        for old,now in zip(original,current):
            self.assertEqual(old['id'],now['id']);self.assertEqual(old['expected_rules'],now['expected_rules'])
            self.assertEqual(base64.b64decode(old['source_base64']),now['text']if type(now['text'])is bytes else now['text'].encode('utf8'))
    def test_02_identical_import_fact(self):
        self.assertEqual(collect(ast.parse('import base64\nimport base64'),Poll())[1]['base64'],('base64',None,0))
    def test_03_deleted_import_not_proof(self):
        self.assertNotIn('base64',collect(ast.parse('import base64\nimport base64\ndel base64'),Poll())[1])
    def test_04_assigned_import_not_proof(self):
        self.assertNotIn('base64',collect(ast.parse('import base64\nimport base64\nbase64=custom'),Poll())[1])
    def test_05_conditional_only_not_proof(self):
        self.assertNotIn('base64',collect(ast.parse('if choice:\n import base64\nelse:\n import base64'),Poll())[1])
    def test_06_old_rc1_results_remain_exact(self):
        for tid in ('st-c6334dbe44e85d3eb5a2cf1771825a8e','st-bd268cf5989357b4aed3fdbc4a5c9d59'):
            folder=ROOT/'runtime/security/v1/tasks'/tid;request=json.loads((folder/'request.json').read_bytes())
            actual=NativeAdapter().parse({'request':request,'stdout':(folder/'stdout.json').read_bytes(),
                'reader':lambda e:(folder/'job/source'/e['path']).read_bytes()})
            expected=json.loads((folder/'result.json').read_bytes())
            self.assertTrue(all(expected[k]==v for k,v in actual.items()))
    def test_07_new_version_explicit(self):
        self.assertEqual(version_identity({'adapter_version':'native-source-adapter/0.1.2-rc2','rule_pack':'native-source/0.1.2-rc2'}),('native-source-adapter/0.1.2-rc2','0.1.2-rc2','native-source/0.1.2-rc2'))
    def test_08_mixed_version_rejected(self):
        with self.assertRaises(ValueError):version_identity({'adapter_version':'native-source-adapter/0.1.1-rc1','rule_pack':'native-source/0.1.2-rc2'})
    def test_09_print_not_pure_or_passthrough(self):
        value=json.loads((ROOT/'rules/native-source/0.1.2-rc2/models.json').read_bytes())
        model=next(r for r in value['models']if r['id']=='python.054.print')
        self.assertEqual(model['role'],'opaque');self.assertEqual(model['returns_from'],[]);self.assertEqual(model['sanitizes'],[])
    def test_10_frozen_expected_locations(self):
        value=json.loads((ROOT/'runtime/d109/source-review-20261103-v1/run-20261103-144502-5b6b83/real-comparison-st-1bf6487b1f6d57c6841d95949dec879f.json').read_bytes())
        self.assertEqual(value['added'],[]);self.assertEqual(value['new_count'],5)
        self.assertEqual({r['status']for r in value['comparison']},{'retained'})
    def test_11_rule_catalogue_closed(self):
        p=ROOT/'rules/native-source/0.1.2-rc2'
        cat=Catalogue.parse(json.loads((p/'rules.json').read_bytes()),json.loads((p/'models.json').read_bytes()))
        self.assertEqual(len(cat.rules),8);self.assertEqual(len(cat.models),55)
    def test_12_unknown_role_still_rejected(self):
        p=ROOT/'rules/native-source/0.1.2-rc2';r=json.loads((p/'rules.json').read_bytes());m=json.loads((p/'models.json').read_bytes());m['models'][0]['role']='arbitrary'
        with self.assertRaises(ValueError):Catalogue.parse(r,m)
