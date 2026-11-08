# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D111 data contracts; authored fixtures are not production/run evidence."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
import base64
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import unittest
from engine_protocol.rules import digest
from security_engine.rules.catalog import Catalogue
from product_console.security.native_tool import pack_version

ROOT = Path(__file__).resolve().parents[2]
HOME = ROOT / 'runtime/d111/nosql-template-20261103-v1'


def docs():
    p = ROOT / 'rules/native-source/0.1.3-rc1'
    return json.loads((p/'rules.json').read_bytes()), json.loads((p/'models.json').read_bytes())


class Contracts(unittest.TestCase):
    def test_01_closed_catalogue(self):
        cat = Catalogue.parse(*docs()); self.assertEqual((len(cat.rules),len(cat.models)),(11,67))
    def test_02_old_rules_preserved(self):
        old=json.loads((ROOT/'rules/native-source/0.1.2-rc2/rules.json').read_bytes())
        self.assertEqual(docs()[0]['rules'][:8],old['rules'])
    def test_03_selected_rule_ids_unique(self):
        r,_=docs(); self.assertEqual(len({x['id']for x in r['rules']}),11)
    def test_04_new_version_explicit(self):
        self.assertEqual(pack_version('native-source/0.1.3-rc1'),('native-source-adapter/0.1.3-rc1','0.1.3-rc1'))
    def test_05_old_version_not_relabelled(self):
        self.assertEqual(pack_version('native-source/0.1.2-rc2'),('native-source-adapter/0.1.2-rc2','0.1.2-rc2'))
    def test_06_unknown_version_denied(self):
        with self.assertRaises(ValueError):pack_version('native-source/auto')
    def test_07_unknown_role_denied(self):
        r,m=docs();m['models'][0]['role']='execute'
        with self.assertRaises(ValueError):Catalogue.parse(r,m)
    def test_08_unknown_condition_denied(self):
        r,m=docs();m['models'][0]['condition']='arbitrary'
        with self.assertRaises(ValueError):Catalogue.parse(r,m)
    def test_09_models_not_executable(self):
        _,m=docs();self.assertFalse(any(set(x)&{'code','script','eval','hook'}for x in m['models']))
    def test_10_console_not_pure_or_flow(self):
        m=next(x for x in docs()[1]['models']if x['id']=='javascript.066.console')
        self.assertEqual((m['role'],m['returns_from'],m['sanitizes']),('opaque',[],[]))
    def test_11_print_opaque_unchanged(self):
        m=next(x for x in docs()[1]['models']if x['id']=='python.054.print');self.assertEqual(m['role'],'opaque')
    def test_12_noSQL_first_argument_only(self):
        m=next(x for x in docs()[1]['models']if x['id']=='javascript.060.nosql');self.assertEqual(m['argument'],0)
    def test_13_query_model_not_generic_find(self):
        r,m=docs();c=Catalogue.parse(r,m);self.assertIsNone(c.resolve('javascript','custom.find'))
    def test_14_template_model_not_res_render(self):
        c=Catalogue.parse(*docs());self.assertIsNone(c.resolve('javascript','express.response.render'))
    def test_15_template_text_arg_not_context(self):
        c=Catalogue.parse(*docs());m=c.resolve('javascript','nunjucks.renderString');self.assertEqual((m['argument'],m['rule']),(0,'native.template'))
    def test_16_structural_autoescape_is_distinct(self):
        c=Catalogue.parse(*docs());m=c.resolve('javascript','swig.setDefaults');self.assertEqual((m['role'],m['condition'],m['rule']),('structural','autoescape_disabled','native.templateescape'))
    def test_17_string_only_query_structure(self):
        m=next(x for x in docs()[1]['models']if x['id']=='javascript.043');self.assertEqual(m['sanitizes'],['CWE-943']);self.assertEqual(m['returns_type'],'str')
    def test_18_numeric_noSQL_support(self):
        m=next(x for x in docs()[1]['models']if x['id']=='javascript.047');self.assertIn('CWE-943',m['sanitizes'])
    def test_19_original109_exact_oracle(self):
        from verification.d108_cases import cases as a
        from verification.d109_cases import cases as b
        from verification.d110_cases import cases as c
        old=json.loads((ROOT/'runtime/d110/real-source-binding-20261103-v1/d110-candidate-r2-oracle.json').read_bytes())
        now=a()+b()+c();self.assertEqual(len(now),109)
        for x,y in zip(old,now):
            self.assertEqual(x['path'],y['path']);self.assertEqual(x['expected_rules'],y['expected_rules'])
            self.assertEqual(base64.b64decode(x['source_base64']),y['text']if isinstance(y['text'],bytes)else y['text'].encode('utf8'))
    def test_20_new48_unique(self):
        from verification.d111_cases import cases
        rows=cases();self.assertEqual(len(rows),48);self.assertEqual(len({x['path']for x in rows}),48)
        self.assertTrue(any(not x['expected_rules']for x in rows));self.assertTrue(any(x['expected_rules']for x in rows))
    def test_21_fixed_third_identity(self):
        m=json.loads((HOME/'third-source/manifest.json').read_bytes());self.assertEqual((m['tag'],m['commit']),('1.0.1','921250ba01a8e947f280c410eef5c0ea53328710'))
        self.assertFalse(m['source_execution']);self.assertFalse(m['installed_dependencies'])
    def test_22_third_file_bytes(self):
        m=json.loads((HOME/'third-source/manifest.json').read_bytes())
        for x in m['files']:
            raw=(HOME/'third-source/source'/x['path']).read_bytes();self.assertEqual((len(raw),hashlib.sha256(raw).hexdigest()),(x['bytes'],x['sha256']))
    def test_23_pack_manifest(self):
        p=ROOT/'rules/native-source/0.1.3-rc1'
        for x in json.loads((p/'manifest.json').read_bytes())['files']:
            raw=(p/x['path']).read_bytes();self.assertEqual((len(raw),hashlib.sha256(raw).hexdigest()),(x['bytes'],x['sha256']))
    def test_24_compile_trusted_author_files(self):
        # Compile only our trusted Python implementation, NEVER project sources.
        for p in list((working_path(ROOT, 'security_engine/rules')).glob('*.py'))+list((working_path(ROOT, 'verification')).glob('d111*.py')):
            compile(p.read_bytes(),str(p),'exec')
    def test_25_callback_is_not_pure(self):
        import os,subprocess,sys
        label=os.environ['D111_AUTHOR_COMPOSITION']
        composition=ROOT/'runtime/security/native-engine/v1/compositions'/label
        meta=json.loads((HOME/(label+'.json')).read_bytes())
        self.assertEqual(hashlib.sha256((composition/'composition-manifest.json').read_bytes()).hexdigest(),meta['sha256'])
        # Pure model-effect unit only, with the EXACT frozen private dependency
        # projection; no parser/runtime gate is changed and no native credit.
        script="""import sys,json
from pathlib import Path
from types import SimpleNamespace as NS
sys.path.insert(0,sys.argv[1])
from security_engine.rules.engine import RuleEngine
from security_engine.semantics.domain import State
from security_engine.semantics.limits import Bounds
d=json.loads((Path(sys.argv[1])/'rules/native-source/0.1.3-rc1/models.json').read_bytes())
descriptor=next(x for x in d['models']if x['id']=='javascript.056.mongo.callback')
owner=NS(descriptors={'fixture':descriptor},model_calls={},budget=NS(bounds=Bounds()),catalogue=NS(model_sha='a'*64))
request=NS(caller='fixture',context=(),site='fixture',state=State(True))
result=RuleEngine.model(owner,request,NS(target='fixture'))
assert result.may_throw and 'opaque_model_effect' in result.value.unknowns
print('callback_effect_checked')
"""
        run=subprocess.run([sys.executable,'-I','-B','-X','utf8','-c',script,str(composition)],capture_output=True,timeout=30)
        self.assertEqual(run.returncode,0,run.stderr.decode('utf8','replace'));self.assertIn(b'callback_effect_checked',run.stdout)
    def test_26_extra_boundaries_distinct(self):
        from verification.d111_boundary_cases import cases,crossfile_cases
        self.assertEqual(len(cases()),26);self.assertEqual(len(crossfile_cases()),3)
    def test_27_initial_d111_oracle_not_rewritten(self):
        from verification.d111_cases import cases
        from verification.d111_boundary_cases import cases as extra,crossfile_cases
        old=json.loads((HOME/'d111-candidate-r7-oracle.json').read_bytes())
        now={x['path']:x for x in cases()+extra()+crossfile_cases()}
        for x in old:
            if not x['path'].startswith('d111/'):continue
            self.assertEqual(x['expected_rules'],now[x['path']]['expected_rules'])
            self.assertEqual(base64.b64decode(x['source_base64']),now[x['path']]['text'].encode('utf8'))
    def test_28_previous178_bytes_unchanged(self):
        from verification.d108_cases import cases as a
        from verification.d109_cases import cases as b
        from verification.d110_cases import cases as c
        from verification.d111_cases import cases as d
        from verification.d111_boundary_cases import cases as e,crossfile_cases as f
        now={r['path']:r for r in a()+b()+c()+d()+e()+f()}
        old=json.loads((HOME/'d111-candidate-r9-oracle.json').read_bytes())
        self.assertEqual(len(old),178)
        for row in old:
            source=now[row['path']]['text'];source=source if type(source)is bytes else source.encode('utf8')
            self.assertEqual(base64.b64decode(row['source_base64']),source)
            self.assertEqual(row['expected_rules'],now[row['path']]['expected_rules'])
