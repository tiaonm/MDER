"""资源接续最小纯契约，手写良性模板仅验证调用门，不执行原生/容器。"""
from copy import deepcopy
import hashlib
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch
import uuid

ROOT=Path(__file__).resolve().parents[3]
for part in ('','src','tests','tests/verification'):
    sys.path.insert(0,str(ROOT/part))
from verification.d143 import resource_resume as e


class MemoryChecks(unittest.TestCase):
    def test_low_then_ready_returns_original_actual_object(self):
        low,ready=SimpleNamespace(available=3),SimpleNamespace(available=4)
        sample=Mock(side_effect=[low,ready]);now=[0]
        result=e.bounded_memory(sample,4,clock=lambda:now[0],sleep=lambda seconds:now.__setitem__(0,now[0]+seconds))
        self.assertIs(result,ready);self.assertEqual(low.available,3);self.assertEqual(now[0],2)

    def test_always_low_waits_only_sixty_seconds_without_raising_value(self):
        actual=SimpleNamespace(available=3);now=[0]
        result=e.bounded_memory(lambda:actual,4,clock=lambda:now[0],sleep=lambda seconds:now.__setitem__(0,now[0]+seconds))
        self.assertIs(result,actual);self.assertEqual(actual.available,3);self.assertEqual(now[0],60)

    def test_ready_sample_is_unchanged_and_no_sleep(self):
        actual=SimpleNamespace(available=5);sleep=Mock()
        self.assertIs(e.bounded_memory(lambda:actual,4,sleep=sleep),actual);sleep.assert_not_called()

    def test_sampling_and_body_exceptions_restore_original_function(self):
        original=Mock(return_value=SimpleNamespace(available=5));ps=SimpleNamespace(virtual_memory=original)
        with self.assertRaisesRegex(ValueError,'body'):
            with e.host_sampling(ps,4):
                self.assertIs(ps.virtual_memory(),original.return_value)
                raise ValueError('body')
        self.assertIs(ps.virtual_memory,original)
        original.side_effect=ValueError('sampling')
        with self.assertRaisesRegex(ValueError,'sampling'):
            with e.host_sampling(ps,4):
                ps.virtual_memory()
        self.assertIs(ps.virtual_memory,original)


class GuardChecks(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='d143-resource-pure-');self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);parent=e.load_entry();self.r,_=parent.runtime(ROOT)
        p=patch.object(self.r,'ROOT',self.root);p.start();self.addCleanup(p.stop)
        self.cases=[]
        for index,identity in enumerate(e.PENDING):
            source=self.root/('source/'+str(index)+'.js');self.write(source,b'const value = 1;\n')
            row={'path':'benign.js','language':'javascript',**{k:self.r.ref(source)[k] for k in ('bytes','sha256')},
                 'source_ref':self.r.ref(source)}
            project={'name':'case-'+str(index),'files':[row],'model_cases':[{'id':identity}]}
            scope=self.root/('runtime/d142/models/ci/'+str(index)+'/j/evaluation-scope.json')
            self.write(scope,{'schema':'synthetic-scope','case':identity})
            self.cases.append({'case_id':identity,'project':project,'scope_ref':self.r.ref(scope)})
        iso=self.root/'isolation.json';self.write(iso,{'worlds':{'models':self.cases}})
        self.install={key:key+'-identity' for key in ('composition_sha256','rule_pack_sha256','model_pack_sha256',
            'image_id','docker_sha256','worker_path','adapter_version')}
        self.install.update(revision='e0015-i3-compat13',rule_pack='e-development-mechanisms/0.2.1-rc1',composition_path='composition')
        method=self.root/'method.json';self.write(method,self.install);(self.root/'composition').mkdir()
        self.template={'schema':'d134-native-evaluation-request/1','id':'st-'+'a'*32,'workspace':'benign',
            'snapshot':{'id':'original','project_id':'original'},'scope_sha256':'old','plan_sha256':'old',
            'source_identity_kind':'non_platform_source_identity','platform_registered':False,
            'specification':{key:value for key,value in self.install.items() if key!='revision'}}
        self.template['specification'].update(engine_revision=self.install['revision'],inputs=[],project_inventory=[],
            project_id='original',project_source_sha256='old',selected_rules=['native.path'],source_execution=False)
        self.job={'schema':'se.rule_job/1','task_id':'original','snapshot_id':'original','project_id':'original',
                  'files':[],'source_execution':False}
        request=self.root/'retained-request.json';job=self.root/'retained-job.json'
        self.write(request,self.template);self.write(job,self.job)
        retained=self.root/'retained.json';self.write(retained,{'projects':[{'evidence_refs':{
            'request.json':self.r.ref(request),'job/job.json':self.r.ref(job)}}]})
        p=patch.object(e,'MODELS_EXECUTION',self.r.ref(retained));p.start();self.addCleanup(p.stop)
        self.plan={'case_isolation_ref':self.r.ref(iso),'method_ref':self.r.ref(method)}
        self.execute=Mock(return_value='actual-underlying-called')
        self.guard=e.NativeGuard(self.r,self.plan,self.execute)

    def write(self,path,value):
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(value if type(value) is bytes else self.r.encoded(value))

    def fixture(self,index=0):
        definition=self.cases[index];project=definition['project']
        path=self.root/definition['scope_ref']['path'];directory=path.parent/'run-native-models-aaaaaaaa/projects'/project['name']
        rows=[{k:row[k] for k in ('path','bytes','sha256','language')} for row in project['files']]
        inventory=[{k:row[k] for k in ('path','bytes','sha256')} for row in rows]
        source_sha=hashlib.sha256(self.r.encoded(inventory)).hexdigest()
        pid=str(uuid.uuid5(uuid.NAMESPACE_URL,'benign:'+project['name']+':'+source_sha))
        snapshot='d134-source-'+source_sha[:32];task='st-'+str(index)*32
        request=deepcopy(self.template);request.update(id=task,snapshot={'id':snapshot,'project_id':pid},
            plan_sha256=definition['scope_ref']['sha256'],scope_sha256=definition['scope_ref']['sha256'])
        request['specification'].update(project_id=pid,inputs=rows,project_inventory=inventory,project_source_sha256=source_sha)
        self.write(directory/'request.json',request)
        self.write(directory/'launch-intent.json',{'case_id':definition['case_id'],'task_id':task,
            'scope_sha256':request['scope_sha256'],'request_ref':self.r.ref(directory/'request.json')})
        job=deepcopy(self.job);job.update(task_id=task,snapshot_id=snapshot,project_id=pid,files=rows)
        self.write(directory/'job/job.json',job)
        self.write(directory/'job/source/benign.js',self.r.read_ref(project['files'][0]['source_ref']))
        return directory,request

    def call(self,directory,request,composition=None):
        return self.guard(self.root,directory,self.root/'composition' if composition is None else composition,request)

    def test_exact_pending_four_each_call_once_and_duplicates_are_not_retried(self):
        pairs=[self.fixture(index) for index in range(4)]
        for directory,request in pairs:
            self.assertEqual(self.call(directory,request),'actual-underlying-called')
        self.assertEqual(self.execute.call_count,4)
        with self.assertRaisesRegex(ValueError,'ONLY_PENDING_FOUR'):
            self.call(*pairs[0])
        self.assertEqual(self.execute.call_count,4)

    def test_old_succeeded_case_or_other_phase_is_blocked_before_native(self):
        directory,request=self.fixture();intent=self.r.document((directory/'launch-intent.json').read_bytes())
        intent['case_id']='python-popen';self.write(directory/'launch-intent.json',intent)
        with self.assertRaisesRegex(ValueError,'ONLY_PENDING_FOUR'):
            self.call(directory,request)
        self.execute.assert_not_called()

    def test_changed_compat_pack_input_or_source_execution_flag_is_rejected(self):
        directory,original=self.fixture()
        for field,value in (('rule_pack','other-pack'),('source_execution',True),('engine_revision','e0015-i3')):
            with self.subTest(field=field):
                request=deepcopy(original);request['specification'][field]=value
                with self.assertRaisesRegex(ValueError,'COMPLETE_REQUEST_CHANGED'):
                    self.call(directory,request)
        request=deepcopy(original);request['specification']['inputs'][0]['sha256']='f'*64
        with self.assertRaisesRegex(ValueError,'COMPLETE_REQUEST_CHANGED'):
            self.call(directory,request)
        self.execute.assert_not_called()

    def test_changed_copied_source_or_job_header_is_rejected(self):
        directory,request=self.fixture();source=directory/'job/source/benign.js';source.write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError,'SOURCE_COPY_CHANGED'):
            self.call(directory,request)
        self.execute.assert_not_called()
        directory,request=self.fixture();job=self.r.document((directory/'job/job.json').read_bytes())
        job['source_execution']=True;self.write(directory/'job/job.json',job)
        with self.assertRaisesRegex(ValueError,'COMPLETE_JOB_CHANGED'):
            self.call(directory,request)
        self.execute.assert_not_called()

    def test_launch_identity_and_composition_are_not_interchangeable(self):
        directory,request=self.fixture()
        with self.assertRaisesRegex(ValueError,'COMPOSITION_BOUNDARY'):
            self.call(directory,request,self.root/'other-composition')
        intent=self.r.document((directory/'launch-intent.json').read_bytes());intent['task_id']='other-task'
        self.write(directory/'launch-intent.json',intent)
        with self.assertRaisesRegex(ValueError,'LAUNCH_BINDING'):
            self.call(directory,request)
        self.execute.assert_not_called()

    def test_failure_consumes_only_that_pending_call_and_is_not_automatically_retried(self):
        directory,request=self.fixture();self.execute.side_effect=ValueError('underlying failure')
        with self.assertRaisesRegex(ValueError,'underlying failure'):
            self.call(directory,request)
        with self.assertRaisesRegex(ValueError,'ONLY_PENDING_FOUR'):
            self.call(directory,request)
        self.assertEqual(self.execute.call_count,1)


class IdentityChecks(unittest.TestCase):
    def test_changed_frozen_r2_is_not_compiled(self):
        with tempfile.TemporaryDirectory(prefix='d143-resource-entry-pure-') as name:
            path=Path(name)/e.ENTRY['path'];path.parent.mkdir(parents=True);path.write_bytes(b'not executed')
            with self.assertRaisesRegex(ValueError,'FROZEN_ENTRY_CHANGED'):
                e.load_entry(name)

    def test_runtime_keeps_original_limits_and_530_ledger_owner(self):
        r,a=e.runtime()
        self.assertEqual(r.HOME,ROOT/'runtime/d142')
        self.assertEqual(a.HOME,ROOT/'runtime/d143/r2/resource-resume1')
        self.assertEqual(r.BUDGET['docker_commands_maximum'],720)
        self.assertEqual(r.BUDGET['host_minimum_bytes'],4*1024**3)
        self.assertEqual(r.BUDGET['file_deadline_ms'],5000)

    def test_both_r2_accounting_refs_are_added_once_without_accumulating_reads(self):
        r=SimpleNamespace(read_ref=Mock(side_effect=lambda identity:identity),
            document=lambda identity:{'seconds':102.59400000004098 if identity==e.WALLS[0] else 499.9069999998901})
        self.assertEqual(e.extra_wall(r),602.5009999999311)
        self.assertEqual(e.extra_wall(r),602.5009999999311)

    def test_original_prepare_job_generated_pending_requests_are_accepted_without_native(self):
        # 精确原prepare_job生成四份协议；仅测试私有目录，不写旧case运行树或实际派发记录。
        r2=e.load_entry();d143=r2.load_entry();d142=d143.load_parent()
        r,_=d142.runtime(ROOT)
        base=ROOT/'runtime/d143/r2/resource-resume1';base.mkdir(parents=True,exist_ok=True)
        temp=tempfile.TemporaryDirectory(prefix='pure-original-prepare-',dir=base)
        private=Path(temp.name).resolve()
        self.assertTrue(private.is_relative_to(base.resolve()));self.addCleanup(temp.cleanup)
        isolation=r.document((r.HOME/'case-isolation-plan.json').read_bytes())
        originals=[row for row in isolation['worlds']['models'] if row['case_id'] in e.PENDING]
        copied=deepcopy(originals)
        for index,row in enumerate(copied):
            path=private/str(index)/'j/evaluation-scope.json';path.parent.mkdir(parents=True)
            path.write_bytes(r.read_ref(originals[index]['scope_ref']));row['scope_ref']=r.ref(path)
        iso=private/'case-inputs.json';iso.write_bytes(r.encoded({'worlds':{'models':copied}}))
        scope=r.document((r.HOME/'models/evaluation-scope.json').read_bytes())
        plan={'case_isolation_ref':r.ref(iso),'method_ref':scope['method_ref']}
        execute=Mock(return_value='mock-native-not-run');guard=e.NativeGuard(r,plan,execute)
        for original,copied_case in zip(originals,copied):
            module,value=d142.case_module(r,'models',original,deadline=time.monotonic()+30)
            install,composition,rules,_=module.checked_method(value)
            directory=r.location(copied_case['scope_ref']['path']).parent/'run-native-models-abcdef12/projects'/original['project']['name']
            request,_job=module.prepare_job(directory,original['project'],value,install,rules)
            module.put(directory/'launch-intent.json',{'case_id':original['case_id'],'task_id':request['id'],
                'scope_sha256':request['scope_sha256'],'request_ref':module.ref(directory/'request.json'),
                'execution_confirmation':False,'synthetic_guard_only':True})
            self.assertEqual(guard(ROOT,directory,composition,request),'mock-native-not-run')
        self.assertEqual(execute.call_count,4)


if __name__=='__main__':
    unittest.main()
