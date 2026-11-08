"""D150新版反序列化语义正负例；输入仅AST解析，不执行文件或反序列化。"""
from pathlib import Path
import json
import unittest
from product_console.security.ai import deserialization_engine_v2 as e
from product_console.security import contracts as c

DJANGO="from django.http import HttpResponse\nimport pickle,yaml,base64\n"
FLASK="from flask import Flask,request\nimport pickle,yaml,base64\napp=Flask(__name__)\n"

class NewDeserializationTests(unittest.TestCase):
    """明确测试机制而非项目名；真实来源回归由M另存固定18项预期。"""
    def analyze(self, body, header=DJANGO, files=None):
        source=(header+body).encode()
        if files is None:return e.analyze(source,'app/view.py',e.recipe())
        return next(r for r in e.analyze_project({'app/view.py':source,**files},e.recipe())['files'] if r['path']=='app/view.py')
    def hit(self,r):self.assertTrue(r['candidates'],r);return r['candidates'][0]
    def miss(self,r):self.assertFalse(r['candidates'],r)
    def gap(self,r):self.miss(r);self.assertTrue(r['gaps'],r)

    def test_01_hex_request_is_transform(self):
        self.hit(self.analyze("def view(request):\n return pickle.loads(bytes.fromhex(request.POST['blob']))\n"))
    def test_02_hex_literal_is_not_request(self):
        r=self.analyze("value=pickle.loads(bytes.fromhex('00'))\n");self.miss(r);self.assertFalse(r['gaps'])
    def test_03_hex_rebound_bytes_not_transform(self):
        self.gap(self.analyze("bytes=object()\ndef view(request):\n return pickle.loads(bytes.fromhex(request.body))\n"))
    def test_04_hex_unknown_argument_expansion(self):
        self.gap(self.analyze("def view(request,kwargs):\n return pickle.loads(bytes.fromhex(**kwargs))\n"))
    def test_05_file_roundtrip_source(self):
        self.hit(self.analyze("def view(request):\n with open('state','wb') as f: f.write(bytes.fromhex(request.body))\n with open('state','rb') as f: return pickle.load(f)\n"))
    def test_06_file_owned_serialization_normal(self):
        r=self.analyze("def view(request):\n with open('state','wb') as f: pickle.dump({'name':'normal'},f)\n with open('state','rb') as f: return pickle.load(f)\n");self.miss(r);self.assertFalse(r['gaps'],r)
    def test_07_different_file_is_unknown(self):
        self.gap(self.analyze("def view(request):\n with open('one','wb') as f: f.write(request.body)\n with open('two','rb') as f: return pickle.load(f)\n"))
    def test_08_unknown_path_cannot_borrow_content(self):
        self.gap(self.analyze("def view(request,name):\n with open(name,'wb') as f: f.write(request.body)\n with open('one','rb') as f: return pickle.load(f)\n"))
    def test_09_dynamic_mode_unknown(self):
        self.gap(self.analyze("def view(request,mode):\n f=open('one',mode)\n f.write(request.body)\n return pickle.load(f)\n"))
    def test_10_reopen_truncate_kills_origin(self):
        r=self.analyze("def view(request):\n with open('one','wb') as f: f.write(request.body)\n with open('one','wb'): pass\n with open('one','rb') as f: return pickle.load(f)\n");self.miss(r);self.assertFalse(r['gaps'],r)
    def test_11_append_unknown_does_not_prove_input(self):
        self.gap(self.analyze("def view(request):\n with open('one','ab') as f: f.write(request.body)\n with open('one','rb') as f: return pickle.load(f)\n"))
    def test_12_alias_same_handle_preserves(self):
        self.hit(self.analyze("def view(request):\n f=open('one','wb')\n g=f\n g.write(request.body)\n g.close()\n with open('one','rb') as h: return pickle.load(h)\n"))
    def test_13_close_alias_is_closed(self):
        self.gap(self.analyze("def view(request):\n f=open('one','wb+')\n f.write(request.body)\n g=f\n g.close()\n return pickle.load(f)\n"))
    def test_14_context_exit_closes_handle(self):
        self.gap(self.analyze("def view(request):\n with open('one','wb+') as f: f.write(request.body)\n return pickle.load(f)\n"))
    def test_15_write_then_read_same_handle_eof_not_candidate(self):
        self.miss(self.analyze("def view(request):\n f=open('one','wb+')\n f.write(request.body)\n return pickle.load(f)\n"))
    def test_16_seek_zero_restores_start(self):
        self.hit(self.analyze("def view(request):\n f=open('one','wb+')\n f.write(request.body)\n f.seek(0)\n return pickle.load(f)\n"))
    def test_17_unknown_seek_invalidates(self):
        self.gap(self.analyze("def view(request,where):\n f=open('one','wb+')\n f.write(request.body)\n f.seek(where)\n return pickle.load(f)\n"))
    def test_18_unknown_call_invalidates_handle(self):
        self.gap(self.analyze("def view(request):\n f=open('one','wb+')\n f.write(request.body)\n unknown(f)\n f.seek(0)\n return pickle.load(f)\n"))
    def test_19_branch_does_not_share_file_heap(self):
        r=self.analyze("def view(request):\n if request.method=='POST':\n  with open('one','wb') as f:f.write(request.body)\n else:\n  with open('one','wb') as f:f.write(b'normal')\n with open('one','rb') as f:return pickle.load(f)\n");self.assertTrue(r['candidates'] or r['gaps'],r)
    def test_20_plain_read_without_write_unknown(self):
        self.gap(self.analyze("def view(request):\n with open('one','rb') as f:return pickle.loads(f.read())\n"))
    def test_21_read_size_not_full_content(self):
        self.gap(self.analyze("def view(request):\n with open('one','wb') as f:f.write(request.body)\n with open('one','rb') as f:return pickle.loads(f.read(4))\n"))
    def test_22_file_scopes_do_not_inherit_previous_request(self):
        self.gap(self.analyze("def first(request):\n with open('one','wb') as f:f.write(request.body)\ndef second(request):\n with open('one','rb') as f:return pickle.load(f)\n"))
    def test_23_default_yaml_exact_pin_detects(self):
        r=self.analyze("def view(request):\n return yaml.load(request.body)\n",files={'app/requirements.txt':b'PyYAML==3.13\n'});row=self.hit(r);self.assertIn(c.digest(b'PyYAML==3.13\n'),json.dumps(row));self.assertIn('declared_dependency',json.dumps(row))
    def test_24_default_yaml_single_file_unknown(self):
        self.gap(self.analyze("def view(request):\n return yaml.load(request.body)\n"))
    def test_25_yaml_range_unknown(self):
        self.gap(self.analyze("def view(request):\n return yaml.load(request.body)\n",files={'app/requirements.txt':b'PyYAML>=3.13\n'}))
    def test_26_yaml_conflicting_pin_unknown(self):
        self.gap(self.analyze("def view(request):\n return yaml.load(request.body)\n",files={'app/requirements.txt':b'PyYAML==3.13\nPyYAML==6.0\n'}))
    def test_27_yaml_marker_unknown(self):
        self.gap(self.analyze("def view(request):\n return yaml.load(request.body)\n",files={'app/requirements.txt':b'PyYAML==3.13; python_version<"3"\n'}))
    def test_28_yaml_include_unknown(self):
        self.gap(self.analyze("def view(request):\n return yaml.load(request.body)\n",files={'app/requirements.txt':b'PyYAML==3.13\n-r extra.txt\n'}))
    def test_29_yaml_sibling_not_borrowed(self):
        self.gap(self.analyze("def view(request):\n return yaml.load(request.body)\n",files={'other/requirements.txt':b'PyYAML==3.13\n'}))
    def test_30_yaml_nearest_scope_not_borrowed(self):
        self.gap(self.analyze("def view(request):\n return yaml.load(request.body)\n",files={'requirements.txt':b'PyYAML==3.13\n','app/requirements.txt':b'Flask==2.0\n'}))
    def test_31_yaml_supported_modern_requires_loader(self):
        self.gap(self.analyze("def view(request):\n return yaml.load(request.body)\n",files={'app/requirements.txt':b'PyYAML==6.0\n'}))
    def test_32_yaml_unknown_version_kept(self):
        self.gap(self.analyze("def view(request):\n return yaml.load(request.body)\n",files={'app/requirements.txt':b'PyYAML==5.3\n'}))
    def test_33_dependency_byte_location_crlf_bom(self):
        raw=b'\xef\xbb\xbf# header\r\npyyaml == 3.13\r\n';row=self.hit(self.analyze("def view(request):\n return yaml.load(request.body)\n",files={'app/requirements.txt':raw}));point=next(p for p in row['evidence'] if p['role']=='declared_dependency');self.assertEqual(raw[point['start_byte']:point['end_byte']],b'pyyaml == 3.13');self.assertFalse(point['installed'])
    def test_34_explicit_loader_ignores_missing_pin(self):
        self.hit(self.analyze("def view(request):\n return yaml.load(request.body,Loader=yaml.Loader)\n"))
    def test_35_explicit_safe_loader_stays_normal(self):
        r=self.analyze("def view(request):\n return yaml.load(request.body,Loader=yaml.SafeLoader)\n",files={'app/requirements.txt':b'PyYAML==3.13\n'});self.miss(r);self.assertFalse(r['gaps'])
    def test_36_flask_literal_route_parameter(self):
        self.hit(self.analyze("@app.route('/data/<input>')\ndef view(input):\n return pickle.loads(bytes.fromhex(input))\n",FLASK))
    def test_37_flask_typed_route_parameter(self):
        self.hit(self.analyze("@app.get('/data/<path:blob>')\ndef view(blob):\n return pickle.loads(blob)\n",FLASK))
    def test_38_unbound_route_name_not_source(self):
        self.gap(self.analyze("@other.route('/data/<blob>')\ndef view(blob):\n return pickle.loads(blob)\n",FLASK))
    def test_39_dynamic_route_not_source(self):
        self.gap(self.analyze("@app.route(RULE)\ndef view(blob):\n return pickle.loads(blob)\n",FLASK))
    def test_40_unlisted_argument_not_source(self):
        self.gap(self.analyze("@app.route('/data/<shown>')\ndef view(shown,hidden):\n return pickle.loads(hidden)\n",FLASK))
    def test_41_flask_constructor_shadow_unknown(self):
        self.gap(self.analyze("Flask=object()\napp=Flask()\n@app.route('/data/<blob>')\ndef view(blob):\n return pickle.loads(blob)\n",FLASK))
    def test_42_ordinary_language_limits_not_discarded(self):
        r=self.analyze("def view(request):\n unknown(request.body)\n",DJANGO);self.miss(r);self.assertTrue(r['coverage_limitations']);self.assertFalse(r['gaps'])
    def test_43_unknown_transform_reaches_sink_gap(self):
        self.gap(self.analyze("def view(request):\n data=unknown(request.body)\n return pickle.loads(data)\n"))
    def test_44_unknown_loader_keeps_gap(self):
        self.gap(self.analyze("def view(request,loader):\n return yaml.load(request.body,Loader=loader)\n"))
    def test_45_nested_sink_not_cleaned_as_unrelated(self):
        self.gap(self.analyze("def view(request):\n def inner():\n  return pickle.loads(request.body)\n return inner()\n"))
    def test_46_loop_sink_gap_remains(self):
        self.gap(self.analyze("def view(request):\n for x in request.POST['values']:\n  pickle.loads(x)\n"))
    def test_47_metadata_files_not_language_failures(self):
        r=e.analyze_project({'requirements.txt':b'PyYAML==3.13\n'},e.recipe());self.assertEqual(r['files'],[]);self.assertTrue(r['dependency_evidence'])
    def test_48_v1_files_remain_same_identity(self):
        from product_console.security.ai import deserialization_engine as old
        self.assertEqual(old.RECIPE_ID,'python-request-deserialization/0.1.0-rc1');self.assertNotEqual(old.RECIPE_ID,e.RECIPE_ID)

    def test_49_unused_nested_helper_limits_preserved(self):
        r=self.analyze("def view(request):\n value=b'normal'\n try:\n  def helper():unknown()\n except ValueError:\n  value=request.body\n finally:\n  pickle.loads(value)\n");self.miss(r);self.assertTrue(r['coverage_limitations']);self.assertTrue(all('start_line' in g for g in r['coverage_limitations']))
    def test_50_nested_real_sink_not_method_normal(self):
        self.gap(self.analyze("def view(request):\n def helper():pickle.loads(request.body)\n return None\n"))
    def test_51_registered_wrapper_unknown_stays_method_gap(self):
        self.gap(self.analyze("from helper import parse\ndef view(request):\n return parse(request.body)\n"))
    def test_52_unrelated_hyphenated_distribution_not_pyyaml(self):
        self.gap(self.analyze("def view(request):\n return yaml.load(request.body)\n",files={'app/requirements.txt':b'py-yaml==3.13\n'}))
    def test_53_parent_pin_applies_with_no_nearer_boundary(self):
        self.hit(self.analyze("def view(request):\n return yaml.load(request.body)\n",files={'requirements.txt':b'PyYAML==3.13\n'}))
    def test_54_invalid_dependency_encoding_does_not_bind(self):
        self.gap(self.analyze("def view(request):\n return yaml.load(request.body)\n",files={'app/requirements.txt':b'PyYAML==3.13\n\xff'}))
    def test_55_duplicate_same_pin_closes_consistently(self):
        self.hit(self.analyze("def view(request):\n return yaml.load(request.body)\n",files={'app/requirements.txt':b'PyYAML==3.13\npyyaml==3.13\n'}))
    def test_56_explicit_loader_identity_not_overridden_by_pin(self):
        self.gap(self.analyze("def view(request,loader):\n return yaml.load(request.body,Loader=loader)\n",files={'app/requirements.txt':b'PyYAML==3.13\n'}))
    def test_57_dependency_path_validated_before_read(self):
        with self.assertRaises(c.StoreError):e.analyze_project({'../requirements.txt':b'PyYAML==3.13'},e.recipe())
    def test_58_nearest_empty_pin_does_not_borrow_parent(self):
        self.gap(self.analyze("def view(request):\n return yaml.load(request.body)\n",files={'requirements.txt':b'PyYAML==3.13\n','app/requirements.txt':b''}))
    def test_59_default_yaml_pin_does_not_resurrect_shadow(self):
        self.gap(self.analyze("yaml=object()\ndef view(request):\n return yaml.load(request.body)\n",files={'app/requirements.txt':b'PyYAML==3.13\n'}))
    def test_60_same_app_route_rebinding_invalidates_source(self):
        self.gap(self.analyze("app=object()\n@app.route('/x/<blob>')\ndef view(blob):\n return pickle.loads(blob)\n",FLASK))
    def test_61_file_then_same_request_other_file_unknown(self):
        self.gap(self.analyze("def view(request):\n with open('x','wb') as f:f.write(request.body)\n with open('different','rb') as h:return pickle.load(h)\n"))
    def test_62_unknown_loop_cannot_keep_old_constant_file(self):
        self.gap(self.analyze("def view(request,items):\n with open('x','wb') as f:f.write(b'normal')\n for value in items:\n  with open('x','wb') as f:f.write(value)\n with open('x','rb') as f:return pickle.load(f)\n"))
    def test_63_safe_parser_unknown_still_reaches_later_sink(self):
        self.hit(self.analyze("def view(request):\n value=yaml.safe_load(request.body)\n with open('x','wb') as f:f.write(value['blob'])\n with open('x','rb') as f:return pickle.load(f)\n"))
    def test_64_file_conditions_are_not_runtime_claim(self):
        row=self.hit(self.analyze("def view(request):\n with open('x','wb') as f:f.write(request.body)\n with open('x','rb') as f:return pickle.load(f)\n"));self.assertTrue(any('同函数' in text for text in row['conditions']))

    def test_65_after_sink_output_is_not_sink_dependency(self):
        r=self.analyze("def view(request):\n with open('x','wb') as f:\n  f.write(request.body)\n with open('x','rb') as f:\n  pickle.load(f)\n  print(request.body)\n");self.hit(r);self.assertFalse(r['gaps'],r);self.assertTrue(r['coverage_limitations'])
    def test_66_unknown_file_write_content_does_not_become_safe(self):
        self.gap(self.analyze("def view(request,value):\n with open('x','wb') as f:f.write(value)\n with open('x','rb') as f:return pickle.load(f)\n"))

    def test_67_later_reassignment_not_before_sink_dependency(self):
        r=self.analyze("def view(request):\n value=request.body\n pickle.loads(value)\n value=unknown(request.body)\n");self.hit(r);self.assertFalse(r['gaps'],r);self.assertTrue(r['coverage_limitations'])
    def test_68_unknown_before_sink_remains_method_gap(self):
        self.gap(self.analyze("def view(request):\n value=unknown(request.body)\n return pickle.loads(value)\n"))
    def test_69_opaque_side_effect_unknown_is_not_deleted(self):
        r=self.analyze("from external import notify\ndef view(request):\n notify(request.body)\n");self.miss(r);self.assertFalse(r['gaps']);self.assertTrue(r['coverage_limitations']);self.assertEqual(r['coverage_limitations'][0]['reason'],'cross_file_or_unmodeled_callable')
    def test_70_returned_external_wrapper_remains_method_gap(self):
        self.gap(self.analyze("from external import parse\ndef view(request):\n return parse(request.body)\n"))
    def test_71_same_api_unknown_result_reaches_sink_not_clean(self):
        self.gap(self.analyze("from external import notify\ndef view(request):\n value=notify(request.body)\n return pickle.loads(value)\n"))
    def test_72_provided_star_source_boundaries_preserved(self):
        raw=b'from helper import *\n';r=e.analyze_project({'app/main.py':raw,'app/helper.py':b'def ordinary(value):return value\n','app/requirements.txt':b''},e.recipe());row=next(v for v in r['files']if v['path']=='app/main.py');self.assertFalse(row['gaps']);self.assertTrue(row['coverage_limitations']);self.assertTrue(any(p.get('dependency_sha256')==c.digest(b'def ordinary(value):return value\n')for p in row['binding_evidence']))
    def test_73_missing_star_source_is_not_clean(self):
        r=e.analyze_project({'app/main.py':b'from core import *\n','app/requirements.txt':b''},e.recipe());self.assertTrue(r['files'][0]['gaps'])
    def test_74_provided_star_real_sink_keeps_gap(self):
        r=e.analyze_project({'app/main.py':b'from helper import *\n','app/helper.py':b'import pickle\ndef parse(data):return pickle.loads(data)\n','app/requirements.txt':b''},e.recipe());self.assertTrue(next(v for v in r['files']if v['path']=='app/main.py')['gaps'])
    def test_75_provided_star_transitive_missing_not_clean(self):
        r=e.analyze_project({'app/main.py':b'from helper import *\n','app/helper.py':b'from missing import *\n','app/requirements.txt':b''},e.recipe());self.assertTrue(next(v for v in r['files']if v['path']=='app/main.py')['gaps'])
    def test_76_provided_star_dynamic_load_not_clean(self):
        r=e.analyze_project({'app/main.py':b'from helper import *\n','app/helper.py':b'def parse(data):return eval(data)\n','app/requirements.txt':b''},e.recipe());self.assertTrue(next(v for v in r['files']if v['path']=='app/main.py')['gaps'])
    def test_77_dependency_single_file_byte_budget(self):
        with self.assertRaises(c.StoreError):e.analyze_project({'requirements.txt':b'#'+b'x'*262144},e.recipe())
    def test_78_dependency_line_budget(self):
        with self.assertRaises(c.StoreError):e.analyze_project({'requirements.txt':b'\n'*10001},e.recipe())
    def test_79_dep_budget_does_not_truncate_and_accept_pin(self):
        with self.assertRaises(c.StoreError):self.analyze("def view(request):\n return yaml.load(request.body)\n",files={'app/requirements.txt':b'PyYAML==3.13\n'+b'#\n'*10001})
    def test_80_unknown_receiver_named_like_ordinary_api_not_whitelisted(self):
        self.gap(self.analyze("def view(request,receiver):\n value=receiver.commit(request.body)\n return pickle.loads(value)\n"))

if __name__=='__main__':unittest.main()
