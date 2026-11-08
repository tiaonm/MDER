"""D153良性宿主工程验收：只解析AST及十六进制字面量，不执行目标/反序列化。"""
import ast
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import unittest

from product_console.security.ai import deserialization_engine_v3 as old
from product_console.security.ai import deserialization_engine_v4 as e

HEADER = 'from django.http import HttpResponse\nimport pickle,base64,yaml\n'
HEX = 'def view(request):\n return pickle.loads(bytes.fromhex(request.body))\n'


class MinorAndSignature(unittest.TestCase):
    """分别断言绑定、类型、版本声明与来源，不把无候选一概判为安全。"""
    def analyze(self, body=HEX, minor=None, materials=None, path='cases/view.py'):
        files = {path: (HEADER + body).encode()}
        if minor is not None:
            files['.python-version'] = (minor + '\n').encode()
        files.update(materials or {})
        project = e.analyze_project(files, e.recipe())
        self.assertFalse(project['source_execution'])
        self.assertFalse(project['security_confirmation'])
        return next(row for row in project['files'] if row['path'] == path)

    def hit(self, row):
        self.assertTrue(row['candidates'], row)
        self.assertEqual(row['candidates'][0]['rule_id'], e.RECIPE_ID)
        return row

    def normal(self, row):
        self.assertFalse(row['candidates'], row)
        self.assertFalse(row['gaps'], row)
        return row

    def limited(self, row):
        self.assertFalse(row['candidates'], row)
        self.assertTrue(row['gaps'], row)
        return row

    def test_01_explicit_data_keyword_is_binding_not_type_failure(self):
        row = self.normal(self.analyze('def view(request):\n return pickle.loads(data=request.body)\n'))
        self.assertEqual(row['binding_error_evidence'][0]['reason'], 'pickle_loads_argument_binding_error')
        self.assertFalse(row['type_evidence'])

    def test_02_text_positional_is_type_not_binding_failure(self):
        row = self.normal(self.analyze('def view(request):\n return pickle.loads(request.POST["data"])\n'))
        self.assertTrue(row['type_evidence'])
        self.assertFalse(row['binding_error_evidence'])

    def test_03_binary_positional_is_conditional_candidate(self):
        self.hit(self.analyze('def view(request):\n return pickle.loads(request.body)\n'))

    def test_04_four_keyword_only_configuration_arguments_allowed(self):
        self.hit(self.analyze('def view(request):\n return pickle.loads(request.body,fix_imports=False,encoding="ASCII",errors="strict",buffers=None)\n'))

    def test_05_second_positional_argument_is_binding_failure(self):
        row = self.normal(self.analyze('def view(request):\n return pickle.loads(request.body,False)\n'))
        self.assertTrue(row['binding_error_evidence'])

    def test_06_unknown_keyword_is_binding_failure(self):
        row = self.normal(self.analyze('def view(request):\n return pickle.loads(request.body,other=True)\n'))
        self.assertTrue(row['binding_error_evidence'])

    def test_07_duplicate_keyword_is_not_silently_last_write_wins(self):
        row = self.normal(self.analyze('def view(request):\n return pickle.loads(request.body,encoding="ASCII",encoding="UTF-8")\n'))
        self.assertTrue(row['binding_error_evidence'])

    def test_08_missing_data_is_binding_failure(self):
        row = self.normal(self.analyze('def view(request):\n return pickle.loads()\n'))
        self.assertTrue(row['binding_error_evidence'])

    def test_09_star_expansion_does_not_create_input_binding(self):
        row = self.limited(self.analyze('def view(request):\n return pickle.loads(*request.POST["args"])\n'))
        self.assertFalse(row['binding_error_evidence'])

    def test_10_keyword_expansion_does_not_create_data(self):
        row = self.limited(self.analyze('def view(request):\n return pickle.loads(**request.POST["args"])\n'))
        self.assertFalse(row['type_evidence'])

    def test_11_data_keyword_plus_expansion_stays_explicit_unknown(self):
        row = self.limited(self.analyze('def view(request):\n return pickle.loads(data=request.body,**request.POST["args"])\n'))
        self.assertFalse(row['binding_error_evidence'])

    def test_12_loads_alias_keeps_accurate_signature(self):
        row = self.normal(self.analyze('from pickle import loads as decode\ndef view(request):\n return decode(data=request.body)\n'))
        self.assertTrue(row['binding_error_evidence'])

    def test_13_rebound_loads_not_exempted_from_unknown(self):
        self.limited(self.analyze('from helper import external\npickle.loads=external\ndef view(request):\n return pickle.loads(request.body)\n'))

    def test_14_project_module_shadow_not_registered_pickle(self):
        self.limited(self.analyze('def view(request):\n return pickle.loads(request.body)\n', materials={'pickle.py': b'def loads(data):\n return data\n'}))

    def test_15_bytes_fromhex_312_is_type_failure(self):
        row = self.normal(self.analyze(minor='3.12'))
        self.assertEqual(row['type_evidence'][0]['reason'], 'fromhex_requires_text_for_declared_3_12')
        self.assertFalse(row['binding_error_evidence'])

    def test_16_bytes_fromhex_314_preserves_conditional_origin(self):
        row = self.hit(self.analyze(minor='3.14'))
        self.assertTrue(any(x['reason'] == 'fromhex_valid_ASCII_hex_required' for x in row['coverage_limitations']))
        self.assertFalse(row['type_evidence'])

    def test_17_absent_version_never_uses_host_minor(self):
        row = self.limited(self.analyze())
        self.assertEqual(row['runtime_resolution']['status'], 'not_provided')
        self.assertTrue(any(x['reason'] == 'fromhex_runtime_minor_unknown' for x in row['gaps']))
        self.assertFalse(row['type_evidence'])

    def test_18_conflicting_declarations_stay_unknown(self):
        row = self.limited(self.analyze(materials={'.python-version': b'3.12\n3.14\n'}))
        self.assertEqual(row['runtime_resolution']['status'], 'conflicting_or_incomplete')
        self.assertEqual(len(row['runtime_resolution']['evidence']), 2)

    def test_19_unsupported_minor_is_not_rounded_to_supported(self):
        row = self.limited(self.analyze(minor='3.13'))
        self.assertEqual(row['runtime_resolution']['status'], 'unsupported_declared')
        self.assertIsNone(row['runtime_resolution']['minor'])

    def test_20_patch_declaration_normalizes_to_minor(self):
        self.assertEqual(self.hit(self.analyze(minor='3.14.0'))['runtime_resolution']['minor'], '3.14')
        self.assertEqual(self.normal(self.analyze(minor='3.12.16'))['runtime_resolution']['minor'], '3.12')

    def test_21_nearest_ancestor_wins(self):
        row = self.hit(self.analyze(materials={'.python-version': b'3.12\n', 'cases/.python-version': b'3.14\n'}))
        self.assertEqual(row['runtime_resolution']['selected_path'], 'cases/.python-version')

    def test_22_invalid_nearest_declaration_shadows_supported_parent(self):
        row = self.limited(self.analyze(materials={'.python-version': b'3.14\n', 'cases/.python-version': b'3.13\n'}))
        self.assertEqual(row['runtime_resolution']['status'], 'unsupported_declared')

    def test_23_sibling_declaration_is_not_borrowed(self):
        self.assertEqual(self.limited(self.analyze(materials={'other/.python-version': b'3.14\n'}))['runtime_resolution']['status'], 'not_provided')

    def test_24_single_file_has_no_ambient_declaration(self):
        self.limited(e.analyze((HEADER + HEX).encode(), 'cases/view.py', e.recipe()))

    def test_25_raw_BOM_CRLF_evidence_positions_are_exact(self):
        raw = b'\xef\xbb\xbf\r\n 3.14.0\r\n'
        row = self.hit(self.analyze(materials={'.python-version': raw}))
        point = row['runtime_resolution']['evidence'][0]
        self.assertEqual(raw[point['start_byte']:point['end_byte']], b' 3.14.0')
        self.assertEqual(point['source_sha256'], hashlib.sha256(raw).hexdigest())
        self.assertEqual(point['start_line'], 2)

    def test_26_invalid_encoding_preserves_raw_reference(self):
        row = self.limited(self.analyze(materials={'.python-version': b'\xff3.14'}))
        self.assertEqual(row['runtime_resolution']['status'], 'invalid_encoding')
        self.assertTrue(row['runtime_resolution']['evidence'])

    def test_27_oversized_runtime_declaration_is_unknown_not_truncated(self):
        row = self.limited(self.analyze(materials={'.python-version': b'3.14' + b' ' * 4096}))
        self.assertEqual(row['runtime_resolution']['status'], 'material_limit')

    def test_28_invalid_declaration_is_not_executable_configuration(self):
        row = self.limited(self.analyze(minor='python3.14; ignored'))
        self.assertEqual(row['runtime_resolution']['status'], 'invalid_declaration')

    def test_29_text_fromhex_control_supported_at_both_minors(self):
        body = 'def view(request):\n return pickle.loads(bytes.fromhex(request.POST["state"]))\n'
        for minor in ('3.12', '3.14', None):
            with self.subTest(minor=minor):
                self.hit(self.analyze(body, minor=minor))

    def test_30_fromhex_keyword_is_binding_failure(self):
        row = self.normal(self.analyze('def view(request):\n return pickle.loads(bytes.fromhex(string=request.body))\n', minor='3.14'))
        self.assertEqual(row['binding_error_evidence'][0]['reason'], 'bytes_fromhex_argument_binding_error')

    def test_31_fromhex_star_keeps_gap(self):
        self.limited(self.analyze('def view(request):\n return pickle.loads(bytes.fromhex(*request.POST["args"]))\n', minor='3.14'))

    def test_32_bytes_name_shadow_keeps_unknown_identity(self):
        self.limited(self.analyze('from helper import bytes\ndef view(request):\n return pickle.loads(bytes.fromhex(request.body))\n', minor='3.14'))

    def test_33_fromhex_bound_alias_uses_target_declaration(self):
        self.hit(self.analyze('decode=bytes.fromhex\ndef view(request):\n return pickle.loads(decode(request.body))\n', minor='3.14'))

    def test_34_file_relay_preserves_314_origin(self):
        body = 'def view(request):\n data=bytes.fromhex(request.body)\n with open("state","wb") as stream:stream.write(data)\n with open("state","rb") as stream:return pickle.load(stream)\n'
        self.hit(self.analyze(body, minor='3.14'))
        self.normal(self.analyze(body, minor='3.12'))

    def test_35_E_argument_and_return_summary_are_actually_consumed(self):
        row = self.hit(self.analyze('def decode(value):\n return bytes.fromhex(value)\ndef view(request):\n return pickle.loads(decode(request.body))\n', minor='3.14'))
        self.assertTrue(row['e_summary_evidence'])
        self.assertIn('local_function_parameter', {x['role'] for x in row['candidates'][0]['evidence']})

    def test_36_E_unknown_minor_cannot_restore_precise_return(self):
        row = self.limited(self.analyze('def decode(value):\n return bytes.fromhex(value)\ndef view(request):\n return pickle.loads(decode(request.body))\n'))
        self.assertTrue(any(x['reason'] == 'fromhex_runtime_minor_unknown' for x in row['gaps']))

    def test_37_E_312_failure_stops_caller_sink(self):
        self.normal(self.analyze('def decode(value):\n return bytes.fromhex(value)\ndef view(request):\n return pickle.loads(decode(request.body))\n', minor='3.12'))

    def test_38_hex_literal_contents_not_assumed_valid(self):
        row = self.normal(self.analyze('def view(request):\n return pickle.loads(bytes.fromhex("not hex"))\n', minor='3.14'))
        self.assertEqual(row['type_evidence'][0]['exception'], 'ValueError')

    def test_39_non_ASCII_bytes_314_is_ValueError_not_host_decode_error(self):
        row = self.normal(self.analyze('def view(request):\n return pickle.loads(bytes.fromhex(b"\\xff"))\n', minor='3.14'))
        self.assertEqual(row['type_evidence'][0]['exception'], 'ValueError')

    def test_40_valid_literal_is_constant_not_request_taint(self):
        self.normal(self.analyze('def view(request):\n return pickle.loads(bytes.fromhex(b"00"))\n', minor='3.14'))

    def test_41_unknown_argument_type_is_not_assumed_bytes(self):
        row = self.limited(self.analyze('def view(value):\n return pickle.loads(bytes.fromhex(value))\n', minor='3.14'))
        self.assertTrue(any(x['reason'] == 'fromhex_argument_type_unknown' for x in row['gaps']))

    def test_42_binding_failure_still_evaluates_arguments_once(self):
        source = b'import pickle\npickle.loads(data=trace())\n'
        class Spy(e.Analyzer):
            def __init__(self):
                super().__init__(source, 'case.py', e.recipe())
                self.calls = []
            def expr(self, node, env, depth=0):
                if isinstance(node, ast.Call):
                    self.calls.append(ast.unparse(node.func))
                return super().expr(node, env, depth)
        spy = Spy()
        with self.assertRaises(old.DefiniteRaise):
            spy.expr(spy.tree.body[1].value, {'pickle': e.Value('api', 'pickle')})
        self.assertEqual(spy.calls.count('trace'), 1)
        self.assertEqual(spy.calls.count('pickle.loads'), 1)

    def test_43_dynamic_callee_is_not_double_evaluated_by_probe(self):
        source = b'factory().loads(trace())\n'
        class Spy(e.Analyzer):
            def __init__(self):
                super().__init__(source, 'case.py', e.recipe())
                self.calls = []
            def expr(self, node, env, depth=0):
                if isinstance(node, ast.Call):
                    self.calls.append(ast.unparse(node.func))
                return super().expr(node, env, depth)
        spy = Spy()
        spy.expr(spy.tree.body[0].value, {})
        self.assertEqual(spy.calls.count('factory'), 1)
        self.assertEqual(spy.calls.count('trace'), 1)

    def test_44_data_binding_error_does_not_skip_named_expression(self):
        source = b'import pickle\npickle.loads(data=(saved:=b"fixed"))\n'
        analyzer = e.Analyzer(source, 'case.py', e.recipe())
        env = {'pickle': e.Value('api', 'pickle')}
        with self.assertRaises(old.DefiniteRaise):
            analyzer.expr(analyzer.tree.body[1].value, env)
        self.assertEqual(env['saved'], e.Value('constant', b'fixed'))

    def test_45_inheritance_does_not_mutate_old_recipe_or_Value(self):
        before = old.recipe()
        self.analyze(minor='3.14')
        self.assertIs(e.Value, old.Value)
        self.assertTrue(issubclass(e.Analyzer, old.Analyzer))
        self.assertEqual(old.recipe(), before)
        self.assertEqual(old.RECIPE_ID, 'python-request-deserialization/0.3.0-rc1')

    def test_46_runtime_material_not_analyzed_as_source(self):
        project = e.analyze_project({'view.py': (HEADER + HEX).encode(), '.python-version': b'3.14\n'}, e.recipe())
        self.assertEqual(len(project['files']), 1)
        self.assertEqual(project['runtime_evidence'][0]['path'], '.python-version')
        self.assertFalse(project['runtime_evidence'][0]['installed'])

    def test_47_parse_failure_still_carries_runtime_resolution(self):
        project = e.analyze_project({'view.py': b'def bad(', '.python-version': b'3.14\n'}, e.recipe())
        row = self.limited(project['files'][0])
        self.assertEqual(row['runtime_resolution']['minor'], '3.14')

    def test_48_recipe_cannot_be_relabelled_or_runtime_injected(self):
        altered = deepcopy(e.recipe())
        altered['runtime_condition']['supported_declared_minors'] = ['3.12']
        with self.assertRaises(Exception):
            e.validate_recipe(altered)

    def test_49_no_generic_all_Python3_claim_in_candidate(self):
        row = self.hit(self.analyze(minor='3.14'))
        self.assertTrue(all('本方法按注册Python3' not in text for text in row['candidates'][0]['conditions']))
        self.assertEqual(row['runtime_condition']['supported_declared_minors'], ['3.12', '3.14'])
        self.assertFalse(row['runtime_resolution']['deployment_verified'])

    def test_50_internal_new_ID_corpus_uses_real_materials(self):
        corpus = json.loads((Path('rules/python-request-deserialization/0.4.0-rc1') / 'corpus.json').read_bytes())
        self.assertEqual(len(corpus['cases']), 40)
        for case in corpus['cases']:
            with self.subTest(id=case['id']):
                self.assertTrue(case['id'].startswith('v4-'))
                files = {case['path']: case['source'].encode(), **{path: raw.encode() for path, raw in case.get('materials', {}).items()}}
                project = e.analyze_project(files, e.recipe())
                row = next(x for x in project['files'] if x['path'] == case['path'])
                {'candidate': self.hit, 'no_candidate': self.normal, 'gap': self.limited}[case['expected']](row)

    def test_51_isolated_dynamic_API_retains_inherited_other_limit(self):
        # 没有准确sink身份时不扩改v3方法分母；原unknown限制仍保存，不能当完整安全。
        row = self.analyze('def view(request,owner):\n return owner().loads(request.body)\n')
        self.assertFalse(row['candidates'])
        self.assertTrue(any(x['reason'] == 'unresolved_callable_identity' for x in row['coverage_limitations']))

    def test_52_binding_failure_does_not_erase_argument_sink(self):
        row = self.hit(self.analyze('def view(request):\n return pickle.loads(data=pickle.loads(request.body))\n'))
        self.assertEqual(len(row['candidates']), 1)
        self.assertTrue(row['binding_error_evidence'])

    def test_53_argument_failure_precedes_outer_binding_failure(self):
        row = self.normal(self.analyze('def view(request):\n return pickle.loads(data=bytes.fromhex(request.body))\n', minor='3.12'))
        self.assertEqual(row['type_evidence'][0]['reason'], 'fromhex_requires_text_for_declared_3_12')
        self.assertFalse(row['binding_error_evidence'])

    def test_54_star_expansion_still_evaluates_nested_argument_sink(self):
        row = self.hit(self.analyze('def view(request):\n return pickle.loads(*(pickle.loads(request.body),))\n'))
        self.assertEqual(len(row['candidates']), 1)
        self.assertTrue(any(x['reason'] == 'expanded_sink_arguments' for x in row['gaps']))
        self.assertFalse(row['binding_error_evidence'])

    def test_55_old_conversion_data_is_not_new_literal_hex_fact(self):
        row = self.limited(self.analyze('def view(request):\n return pickle.loads(bytes.fromhex(str(b"00")))\n', minor='3.14'))
        self.assertTrue(any(x['reason'] == 'fromhex_literal_representation_unknown' for x in row['gaps']))


if __name__ == '__main__':
    unittest.main(verbosity=2)
