"""D152旧五项的证据与良性类型复核；不运行语料、分析器或目标应用。"""
import ast
import hashlib
import inspect
import json
from pathlib import Path
import pickle
import sys
import unittest

ROOT = Path(__file__).resolve().parents[3]
CORPUS = 'rules/python-request-deserialization/0.2.0-rc1/corpus.json'
COMPARISON = 'runtime/d151/regression/run-20261108-195511-de98fd/unchanged-legacy40-comparison.json'
DIFFERENCES = {'django-post-keyword','flask-cookie','ordinary-wrapper','hex-origin','file-origin-relay'}


def read(name):
    """只读冻结本地材料；链接仅作依据引用，不触发外部取件。"""
    return json.loads((ROOT/name).read_bytes())


class LegacySemanticsReview(unittest.TestCase):
    """工程证据通过不改变旧35/40，不提供新的独立准确率成绩。"""
    @classmethod
    def setUpClass(cls):
        cls.binding = read('runtime/d152/review-binding.json')
        cls.corpus = read(CORPUS)
        cls.old = {row['id']: row for row in cls.corpus['cases']}
        cls.comparison = read(COMPARISON)
        cls.rows = {row['id']: row for row in cls.comparison['cases']}

    def test_01_exact_input_bytes(self):
        for row in self.binding['files']:
            raw = (ROOT/row['path']).read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(),row['sha256'],row['path'])
            self.assertEqual(len(raw),row['bytes'],row['path'])

    def test_02_old_denominator_and_score_unchanged(self):
        self.assertEqual(len(self.corpus['cases']),40)
        self.assertEqual(len(self.comparison['cases']),40)
        self.assertEqual(sum(row['passed'] for row in self.comparison['cases']),35)
        self.assertIs(self.comparison['passed'],False)
        self.assertIs(self.comparison['expectations_modified'],False)

    def test_03_exact_five_differences(self):
        self.assertEqual({row['id'] for row in self.comparison['cases'] if not row['passed']},DIFFERENCES)
        self.assertEqual({self.rows[name]['expected'] for name in DIFFERENCES-{'ordinary-wrapper'}},{'candidate'})
        self.assertEqual(self.rows['ordinary-wrapper']['expected'],'gap')

    def test_04_exact_source_and_original_labels(self):
        for row in self.comparison['cases']:
            original=self.old[row['id']]
            self.assertEqual(row['expected'],original['expected'])
            self.assertEqual(row['source_sha256'],hashlib.sha256(original['source'].encode('utf8')).hexdigest())

    def test_05_saved_type_proofs_are_original_spans(self):
        for name in DIFFERENCES-{'ordinary-wrapper'}:
            row=self.rows[name]; actual=row['actual']; raw=self.old[name]['source'].encode('utf8')
            self.assertFalse(actual['candidates']);self.assertFalse(actual['gaps'])
            proofs=actual['type_evidence'];self.assertEqual(len(proofs),1)
            proof=proofs[0]
            self.assertEqual(proof['exception'],'TypeError')
            self.assertEqual(proof['source_sha256'],row['source_sha256'])
            self.assertTrue(0<=proof['start_byte']<proof['end_byte']<=len(raw))
            self.assertEqual(proof['start_line'],raw[:proof['start_byte']].count(b'\n')+1)
            self.assertIn(proof,actual['coverage_limitations'])

    def test_06_wrapper_keeps_real_binding_and_unknowns(self):
        row=self.rows['ordinary-wrapper']['actual']
        self.assertEqual(len(row['candidates']),1);self.assertFalse(row['gaps'])
        hit=row['candidates'][0];self.assertEqual(hit['classification'],'candidate_only')
        self.assertTrue(hit['review_required'])
        roles={item['role'] for item in hit['evidence']}
        self.assertTrue({'request_input','local_function_argument','local_function_parameter','deserialization_sink'}<=roles)
        receipts=row['e_summary_evidence'];self.assertEqual(len(receipts),1)
        r=receipts[0];self.assertEqual(r['function_name'],'wrapper')
        self.assertEqual(r['E_summary_processing_state'],'complete')
        self.assertFalse(r['E_applied_state_unknowns']);self.assertFalse(r['E_applied_value_unknowns'])
        self.assertTrue(r['return_parameter_relations']);self.assertTrue(r['summary_ref'])
        self.assertTrue(row['coverage_limitations'])
        self.assertFalse(r['native_acceptance']);self.assertFalse(r['formal_frontend_called'])

    def test_07_django_keyword_call_is_not_positional(self):
        # 只解析旧文本，不执行view；确认复核确实针对原调用形状。
        calls=[n for n in ast.walk(ast.parse(self.old['django-post-keyword']['source'])) if isinstance(n,ast.Call)]
        call=next(n for n in calls if isinstance(n.func,ast.Attribute) and n.func.attr=='loads')
        self.assertFalse(call.args);self.assertEqual([k.arg for k in call.keywords],['data'])

    def test_08_host_scope_is_exact_312(self):
        # 不在其他minor假装得到3.12运行成绩；3.14仅引用官方文档，没有安装或运行。
        self.assertEqual(sys.version_info[:2],(3,12))
        self.assertEqual(self.binding['host_python'],'.'.join(map(str,sys.version_info[:3])))

    def test_09_loads_data_positional_only(self):
        self.assertIs(inspect.signature(pickle.loads).parameters['data'].kind,inspect.Parameter.POSITIONAL_ONLY)

    def test_10_loads_rejects_text_before_processing(self):
        # 固定空文本不是序列化流，类型检查即拒绝；绝不向loads传入任何语料字节。
        with self.assertRaises(TypeError):pickle.loads('')

    def test_11_loads_rejects_keyword_before_processing(self):
        # 故意没有位置实参，参数绑定必先拒绝；不提供可解包对象或自定义函数。
        with self.assertRaises(TypeError):pickle.loads(data=b'')

    def test_12_fromhex_rejects_bytes_in_host312(self):
        with self.assertRaises(TypeError):bytes.fromhex(b'00')

    def test_13_fromhex_text_benign_control(self):
        # 只转换一个零字节，不将输出传给任何解析器、文件或网络。
        self.assertEqual(bytes.fromhex('00'),b'\0')

    def test_14_fromhex_memoryview_in_host312(self):
        with self.assertRaises(TypeError):bytes.fromhex(memoryview(b'00'))

    def test_15_major3_is_not_exact_minor_binding(self):
        condition=read('rules/python-request-deserialization/0.3.0-rc1/recipe.json')['runtime_condition']
        self.assertEqual(condition['python_major'],3)
        self.assertNotIn('python_minor',condition)
        # 此断言是暴露过宽前提的工程证据，不是为缺失版本门给通过成绩。
        self.assertIs(condition['deployment_verified'],False)
        docs=read('runtime/d152/official-semantics.json')
        self.assertIs(docs['fromhex_314_bytes_input_change']['runtime_314_tested'],False)

    def test_16_no_independent_effect_substitution(self):
        closeout=read('runtime/d151/closeout.json')
        self.assertIs(closeout['new_unseen_test_executed'],False)
        self.assertIsNone(closeout['independent_effect_passed'])
        self.assertFalse(closeout['production_admitted'])


if __name__=='__main__':unittest.main()
