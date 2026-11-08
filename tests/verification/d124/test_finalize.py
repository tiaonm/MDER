"""D124只读闭合判据负例；深拷贝实际原件，不篡改原结果或启动任何进程。"""
from copy import deepcopy
from pathlib import Path
import json
import unittest

from verification.d124 import finalize

ROOT=Path(__file__).resolve().parents[3]
BATCH=ROOT/'runtime/d120/i2-source-20261105-v1/run-platform-d123-20261105-180650-bfa612'


class FinalizeChecks(unittest.TestCase):
    def setUp(self):
        # 实际原件只读作为本次工具判据校准；每个变体均仅修改内存中的深拷贝。
        self.platform=deepcopy(json.loads((BATCH/'result.json').read_bytes()))
        self.browser=deepcopy(json.loads((BATCH/'browser-result.json').read_bytes()))

    def check(self):return finalize.validate_execution_evidence(self.platform,self.browser)

    def rejected(self):
        with self.assertRaises(ValueError):self.check()

    def test_exact_recorded_functional_checks_allow_history_only_completion(self):
        before=deepcopy((self.platform,self.browser))
        self.assertIsNone(self.check())
        self.assertEqual(before,(self.platform,self.browser))
        self.assertFalse(self.platform['passed'])

    def test_missing_original_platform_check_rejected(self):
        self.platform['checks'].pop();self.rejected()

    def test_failed_original_platform_check_rejected(self):
        self.platform['checks'][0]['ok']=False;self.rejected()

    def test_duplicate_platform_check_name_rejected(self):
        self.platform['checks'][1]['name']=self.platform['checks'][0]['name'];self.rejected()

    def test_error_cannot_be_absent_or_changed_to_another_failure(self):
        original=deepcopy(self.platform)
        for errors in ([],[{'phase':'browser','type':'ValueError','message':"'bytes'"}],
                       [{'phase':'browser','type':'KeyError','message':"'other'"}]):
            with self.subTest(errors=errors):
                self.platform=deepcopy(original);self.platform['errors']=errors;self.rejected()

    def test_browser_failure_missing_or_duplicate_check_is_not_reused(self):
        original=deepcopy(self.browser)
        variants=[]
        variant=deepcopy(original);variant['ok']=False;variants.append(variant)
        variant=deepcopy(original);variant['checks'][0]['ok']=False;variants.append(variant)
        variant=deepcopy(original);variant['checks'].pop();variants.append(variant)
        variant=deepcopy(original);variant['checks'][1]['name']=variant['checks'][0]['name'];variants.append(variant)
        variant=deepcopy(original);variant['errors']=['page error'];variants.append(variant)
        for ordinal,variant in enumerate(variants):
            with self.subTest(variant=ordinal):self.browser=variant;self.rejected()

    def test_resource_closeout_unknown_or_database_not_preserved_rejected(self):
        original=deepcopy(self.platform)
        paths=[('native_threads_exited',),('platform','platform_thread_exited'),
               ('platform','ai_threads_exited'),('platform','listener_closed'),
               ('platform','requests_drained'),('database','ok'),('database','data_preserved')]
        for path in paths:
            with self.subTest(path=path):
                self.platform=deepcopy(original);value=self.platform['cleanup']
                for key in path[:-1]:value=value[key]
                value[path[-1]]=False;self.rejected()
        self.platform=deepcopy(original);self.platform['cleanup']['database']['state']='unknown';self.rejected()

    def test_integer_true_alias_does_not_prove_original_check_success(self):
        self.platform['checks'][0]['ok']=1;self.rejected()


if __name__=='__main__':unittest.main()
