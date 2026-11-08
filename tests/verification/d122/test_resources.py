"""独立窗口中断后资源责任保持；只检查原创小文件，不运行任何进程。"""
from pathlib import Path
import json,unittest,uuid
from unittest.mock import patch
from verification.d122 import acceptance as a
ROOT=Path(__file__).resolve().parents[3]

class ResourceChecks(unittest.TestCase):
    def setUp(self):
        self.root=ROOT/'runtime/d122/resource-unit-inputs'/uuid.uuid4().hex
        self.home=self.root/'runtime/d122';self.home.mkdir(parents=True)
    def put(self,path,body):
        p=self.root/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(body),encoding='utf8')
    def check(self):
        with patch.object(a,'ROOT',self.root),patch.object(a,'HOME',self.home):a.prior_resources_closed()
    def test_empty_responsibility_does_not_block(self):self.check()
    def test_health_intent_without_exit_keeps_unknown(self):
        self.put('runtime/d122/run-1/health/management/a.intent.json',{})
        with self.assertRaises(ValueError):self.check()
    def test_claim_without_container_closeout_keeps_unknown(self):
        self.put('runtime/d122/case-claims/approval/case.json',{'run_directory':'runtime/d120/run/case'})
        with self.assertRaises(ValueError):self.check()
    def test_completed_owned_resources_allow_readback(self):
        self.put('runtime/d122/run-1/health/management/a.intent.json',{})
        self.put('runtime/d122/run-1/health/management/a.json',{'helper_exit_confirmed':True,'job_active_processes':0})
        self.put('runtime/d122/case-claims/approval/case.json',{'run_directory':'runtime/d120/run/case'})
        self.put('runtime/d120/run/case/container-receipt.json',{'exit_confirmed':True,'helpers_exit_confirmed':True,
                                                               'create_intent':True,'container_removed':True})
        self.check()
    def test_resource_blocked_child_is_not_algorithm_failure(self):
        self.assertEqual(a.native_status(1,{'passed':False,'passed_cases':2,'status':'blocked_resource'}),'blocked_resource')
    def test_budget_blocked_child_remains_blocked(self):
        self.assertEqual(a.native_status(1,{'passed':False,'status':'blocked_budget'}),'blocked_budget')
    def test_real_failed_child_is_not_promoted(self):
        self.assertEqual(a.native_status(1,{'passed':False,'passed_cases':2,'status':'failed'}),'failed')
    def test_only_fifteen_actual_passes_complete_native_stage(self):
        self.assertEqual(a.native_status(0,{'passed':True,'passed_cases':15,'status':'passed'}),'passed')
        self.assertEqual(a.native_status(0,{'passed':True,'passed_cases':2,'status':'passed'}),'failed')
