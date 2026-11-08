"""函数选区只准备获准原字节；不运行目标，不调用模型。"""
from copy import deepcopy
import unittest
from product_console.security import contracts as c
from product_console.security.ai.context import function_regions


class FunctionRegions(unittest.TestCase):
    # 使用良性片段固定原跨度；不以任何真实独立项目作为工程输入。
    def setUp(self):
        self.raw=b'def handle(request):\n    return request.body\n'
        digest=c.digest(self.raw)
        self.entry={'path':'app.py','bytes':len(self.raw),'sha256':digest}
        span={'file_sha256':digest,'start_byte':0,'end_byte':len(self.raw),'start_line':1,
              'start_column_byte':0,'end_line':3,'end_column_byte':0}
        self.analysis={'id':'analysis-x','contexts':[],'functions':[{'id':'fn-x','name':'handle','path':'app.py',
            'span':span,'entry_role':'request_handler'}],'calls':[],'gaps':[]}

    def region(self):
        return function_regions(self.analysis,{'app.py':self.entry},lambda entry:self.raw)

    def test_exact_source_and_scope(self):
        result=self.region()[0]
        self.assertEqual(result['function_ids'],['fn-x'])
        self.assertEqual(result['snippets'][0]['text'],self.raw.decode())
        self.assertTrue(result['requires_confirmation'])
        self.assertEqual(result['kind'],'independent_review')

    def test_does_not_modify_analysis(self):
        before=deepcopy(self.analysis);self.region();self.assertEqual(self.analysis,before)

    def test_deterministic_ids(self):
        self.assertEqual(self.region(),self.region())

    def test_does_not_duplicate_old_independent_region(self):
        self.analysis['contexts']=[{'kind':'independent_review','focus_function':'fn-x'}]
        self.assertEqual(self.region(),[])

    def test_candidate_region_does_not_prevent_independent_review(self):
        self.analysis['contexts']=[{'kind':'candidate_review','focus_function':'fn-x'}]
        self.assertEqual(len(self.region()),1)

    def test_source_hash_changed_rejected(self):
        self.raw+=b'# changed\n'
        with self.assertRaises(c.StoreError):self.region()

    def test_span_foreign_hash_rejected(self):
        self.analysis['functions'][0]['span']['file_sha256']='0'*64
        with self.assertRaises(c.StoreError):self.region()

    def test_span_out_of_bounds_rejected(self):
        self.analysis['functions'][0]['span']['end_byte']+=20
        with self.assertRaises(c.StoreError):self.region()

    def test_missing_position_remains_unavailable(self):
        self.analysis['functions'][0]['span']=None
        self.assertEqual(self.region(),[])

    def test_bound_limits_preparation_not_claimed_coverage(self):
        self.assertEqual(function_regions(self.analysis,{'app.py':self.entry},lambda _:self.raw,maximum=0),[])


if __name__=='__main__':unittest.main()
