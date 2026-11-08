"""D123既有通过任务的复用判据；仅使用小字典，不派发CLI、平台或原生。"""
from copy import deepcopy
import hashlib
import json
import unittest

from verification.d123 import reuse


def selection_digest(value):
    # 与公共契约相同的规范字节，不拿任意声明字符串代替选择计划绑定。
    raw=json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode('utf8')
    return hashlib.sha256(raw).hexdigest()


class RetainedTaskChecks(unittest.TestCase):
    def setUp(self):
        self.task='st-'+'a'*32;self.snapshot_id='ss-'+'b'*32;self.workspace='c'*64
        self.inputs=[{'path':'app.py','bytes':13,'sha256':'1'*64,'language':'python'}]
        self.spec={'inputs':deepcopy(self.inputs),'source_execution':False,
            'composition_sha256':'2'*64,'rule_pack_sha256':'3'*64,'model_pack_sha256':'4'*64}
        self.snapshot={'id':self.snapshot_id}
        plan={'schema':'unit-fixed-selection/1','specification':deepcopy(self.spec)}
        self.request={'id':self.task,'snapshot':{'id':self.snapshot_id},'workspace':self.workspace,
            'specification':deepcopy(self.spec),'selection_plan':plan,
            'selection_sha256':selection_digest(plan)}
        self.state={'id':self.task,'snapshot_id':self.snapshot_id,'workspace':self.workspace,
            'status':'completed','observed_status':'completed','exit_confirmed':True,
            'cleanup_state':'released_evidence_retained'}
        self.normalized={'observation_count':1,'analysis_state':'partial'}
        self.result={'task_id':self.task,'snapshot_id':self.snapshot_id,**self.normalized,
            **{name:self.spec[name]for name in ('composition_sha256','rule_pack_sha256','model_pack_sha256')}}

    def check(self):
        return reuse.validate_retained(self.request,self.result,self.state,self.spec,
                                       self.snapshot,self.inputs,self.normalized)

    def test_exact_retained_task_is_accepted(self):self.assertIsNone(self.check())

    def test_readback_validation_does_not_mutate_originals(self):
        before=deepcopy((self.request,self.result,self.state,self.spec,self.snapshot,self.inputs,self.normalized))
        self.check()
        self.assertEqual(before,(self.request,self.result,self.state,self.spec,self.snapshot,self.inputs,self.normalized))

    def test_noncompleted_state_rejected(self):
        self.state['status']='failed'
        with self.assertRaises(ValueError):self.check()

    def test_noncompleted_observation_rejected(self):
        self.state['observed_status']='running'
        with self.assertRaises(ValueError):self.check()

    def test_unconfirmed_exit_rejected(self):
        self.state['exit_confirmed']=False
        with self.assertRaises(ValueError):self.check()

    def test_unknown_cleanup_rejected(self):
        self.state['cleanup_state']='execution_unknown'
        with self.assertRaises(ValueError):self.check()

    def test_task_id_mismatch_rejected(self):
        # 三端身份逐个变化，不能仅比较其中一对就复用任务。
        for field in ('request','state','result'):
            with self.subTest(field=field):
                self.setUp();body=getattr(self,field);body['task_id'if field=='result'else'id']='st-'+'d'*32
                with self.assertRaises(ValueError):self.check()

    def test_snapshot_identity_mismatch_rejected(self):
        for field in ('request','state','result','snapshot'):
            with self.subTest(field=field):
                self.setUp()
                if field=='request':self.request['snapshot']['id']='ss-'+'e'*32
                elif field=='snapshot':self.snapshot['id']='ss-'+'e'*32
                else:getattr(self,field)['snapshot_id']='ss-'+'e'*32
                with self.assertRaises(ValueError):self.check()

    def test_request_specification_mismatch_rejected(self):
        self.request['specification']['composition_sha256']='5'*64
        with self.assertRaises(ValueError):self.check()

    def test_current_source_inputs_mismatch_rejected(self):
        self.inputs[0]['sha256']='6'*64
        with self.assertRaises(ValueError):self.check()

    def test_source_execution_cannot_be_enabled_or_loosely_false(self):
        for value in (True,0,None):
            with self.subTest(value=value):
                self.setUp();self.spec['source_execution']=value
                self.request['specification']=deepcopy(self.spec)
                self.request['selection_plan']['specification']=deepcopy(self.spec)
                self.request['selection_sha256']=selection_digest(self.request['selection_plan'])
                with self.assertRaises(ValueError):self.check()

    def test_cross_workspace_task_rejected(self):
        self.state['workspace']='7'*64
        with self.assertRaises(ValueError):self.check()

    def test_result_rule_model_or_composition_mismatch_rejected(self):
        for key in ('composition_sha256','rule_pack_sha256','model_pack_sha256'):
            with self.subTest(key=key):
                self.setUp();self.result[key]='8'*64
                with self.assertRaises(ValueError):self.check()

    def test_actual_reparse_difference_rejected(self):
        self.normalized['observation_count']=2
        with self.assertRaises(ValueError):self.check()

    def test_selection_digest_mismatch_rejected(self):
        self.request['selection_sha256']='0'*64
        with self.assertRaises(ValueError):self.check()

    def test_rehashed_wrong_plan_specification_is_still_rejected(self):
        self.request['selection_plan']['specification']['inputs'][0]['path']='different.py'
        self.request['selection_sha256']=selection_digest(self.request['selection_plan'])
        with self.assertRaises(ValueError):self.check()


if __name__=='__main__':unittest.main()
