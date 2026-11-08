"""D122环境恢复接续正负例；只操作小型原创字典/文件，不启动任何执行环境。"""
from copy import deepcopy
from pathlib import Path
import hashlib
import json
import unittest
import uuid
from unittest.mock import patch

from verification.d122 import acceptance
from product_console.store import StoreError

ROOT=Path(__file__).resolve().parents[3]
IMAGE='sha256:33ea05663a0b1918b4dbcd22bb62c353217928a5a8e8535f9bc6b72189926c30'
ENDPOINT='npipe:////./pipe/dockerDesktopLinuxEngine'
MISSING_PIPE=('DockerCommandError:DOCKER_COMMAND_UNCONFIRMED (exit=1): failed to connect '
              'to the docker API at '+ENDPOINT+'; open //./pipe/dockerDesktopLinuxEngine: '
              'The system cannot find the file specified.')


class EnvironmentRecoveryChecks(unittest.TestCase):
    def setUp(self):
        # 环境失败的判定需要完整且互相一致的事实，不能仅凭error字符串放开失败锁。
        self.identity={'case_id':'py-outbound-wrapper','case_sha256':'1'*64,
            'case_material_sha256':'2'*64,'frozen_inputs_sha256':'3'*64,
            'composition_sha256':'4'*64,'rule_pack_sha256':'5'*64,
            'model_pack_sha256':'6'*64,'driver_sha256':'7'*64,'M_validators_sha256':'8'*64}
        self.grade={'schema':'d120-native-case-grade/1','identity':deepcopy(self.identity),
            'state':'failed','ok':False,'source_execution':False,'model_calls':0,
            'production_admission':False,'independent_holdout':False,
            'error':'RuntimeError:D120_CONTAINER_EXECUTION_FAILED:'+MISSING_PIPE,
            'checks':[{'name':'native_execution_and_validation','ok':False,'details':MISSING_PIPE}],
            'artifacts':[],'docker_commands_used_total':1}
        self.cleanup={'schema':'security-native-container-receipt/v1',
            'task_id':'st-'+'9'*32,'request_sha256':'a'*64,'container':None,
            'create_intent':False,'container_exit_observed':False,'container_removed':False,
            'exit_code':None,'helpers_exit_confirmed':True,'exit_confirmed':True,
            'capture_complete':False,'cleanup_state':'released_evidence_retained',
            'evidence_deleted':False,'error':MISSING_PIPE,'stop_reason':None}
        self.index={'unknown_helper':False,'commands':[{
            'arguments':['image','inspect',IMAGE],'endpoint':ENDPOINT,
            'exit_code':1,'helper_exit_confirmed':True,'capture_complete':True,
            'job_active_processes':0,'error':None,'interrupted':None,
            'output_truncated':False,'launch_intent':True,
            'stdout':{'path':'command.stdout','bytes':3,'sha256':'b'*64},
            'stderr':{'path':'command.stderr','bytes':224,'sha256':'c'*64}}]}

    def check(self,**updates):
        values={'grade':self.grade,'identity':self.identity,'cleanup':self.cleanup,
                'index':self.index,'expected_sha':'d'*64,'actual_sha':'d'*64,'image_id':IMAGE}
        values.update(updates)
        return acceptance.validate_recovery(**values)

    def rejected(self,**updates):
        with self.assertRaises(ValueError):self.check(**updates)

    def test_exact_uncreated_missing_pipe_failure_is_recoverable(self):
        self.assertIsNone(self.check())

    def test_accepted_check_does_not_mutate_old_failure(self):
        before=deepcopy((self.grade,self.cleanup,self.index));self.check()
        self.assertEqual(before,(self.grade,self.cleanup,self.index))

    def test_changed_grade_schema_rejected(self):
        self.grade['schema']='other/1';self.rejected()

    def test_success_grade_is_not_environment_recovery(self):
        self.grade.update(state='passed',ok=True);self.rejected()

    def test_blocked_resource_not_mistaken_for_this_failure(self):
        self.grade['state']='blocked_resource';self.rejected()

    def test_nonboolean_failed_flag_rejected(self):
        self.grade['ok']=0;self.rejected()

    def test_other_case_identity_rejected(self):
        self.grade['identity']['case_id']='js-outbound-normal';self.rejected()

    def test_changed_composition_identity_rejected(self):
        self.grade['identity']['composition_sha256']='e'*64;self.rejected()

    def test_changed_driver_identity_rejected(self):
        self.grade['identity']['driver_sha256']='e'*64;self.rejected()

    def test_extra_identity_field_cannot_be_silently_ignored(self):
        self.grade['identity']['alternate_driver']='unapproved';self.rejected()

    def test_actual_model_call_rejected(self):
        self.grade['model_calls']=1;self.rejected()

    def test_boolean_model_count_rejected(self):
        self.grade['model_calls']=False;self.rejected()

    def test_source_execution_rejected(self):
        self.grade['source_execution']=True;self.rejected()

    def test_nonboolean_source_flag_rejected(self):
        self.grade['source_execution']=0;self.rejected()

    def test_changed_grade_bytes_rejected(self):self.rejected(actual_sha='e'*64)

    def test_invalid_equal_grade_sha_rejected(self):self.rejected(expected_sha='same',actual_sha='same')

    def test_cleanup_schema_rejected(self):
        self.cleanup['schema']='other/1';self.rejected()

    def test_real_container_create_intent_rejected(self):
        self.cleanup['create_intent']=True;self.rejected()

    def test_nonboolean_create_flag_rejected(self):
        self.cleanup['create_intent']=0;self.rejected()

    def test_container_identity_even_without_create_flag_rejected(self):
        self.cleanup['container']='1'*64;self.rejected()

    def test_observed_container_exit_rejected(self):
        self.cleanup['container_exit_observed']=True;self.rejected()

    def test_removed_container_rejected(self):
        self.cleanup['container_removed']=True;self.rejected()

    def test_container_exit_code_zero_still_proves_a_different_path(self):
        self.cleanup['exit_code']=0;self.rejected()

    def test_unreleased_helper_rejected(self):
        self.cleanup['helpers_exit_confirmed']=False;self.rejected()

    def test_unconfirmed_exit_rejected(self):
        self.cleanup['exit_confirmed']=False;self.rejected()

    def test_error_without_missing_pipe_reason_rejected(self):
        self.cleanup['error']='DOCKER_COMMAND_UNCONFIRMED: image digest mismatch';self.rejected()

    def test_other_docker_endpoint_error_rejected(self):
        self.cleanup['error']=MISSING_PIPE.replace('dockerDesktopLinuxEngine','otherEngine');self.rejected()

    def test_timeout_error_not_recoverable_under_this_permit(self):
        self.cleanup['error']='DOCKER_COMMAND_UNCONFIRMED: deadline exceeded';self.rejected()

    def test_engine_algorithm_failure_not_recoverable(self):
        self.cleanup.update(create_intent=True,container='f'*64,error='engine rule assertion failed')
        self.rejected()

    def test_zero_management_commands_rejected(self):
        self.index['commands']=[];self.rejected()

    def test_extra_management_command_rejected(self):
        self.index['commands'].append(deepcopy(self.index['commands'][0]));self.rejected()

    def test_container_management_instead_of_image_inspect_rejected(self):
        self.index['commands'][0]['arguments']=['container','inspect','f'*64];self.rejected()

    def test_different_inspected_image_rejected(self):
        self.index['commands'][0]['arguments'][-1]='sha256:'+'0'*64;self.rejected()

    def test_image_inspect_extra_argument_rejected(self):
        self.index['commands'][0]['arguments'].append('--format={{json .}}');self.rejected()

    def test_wrong_management_endpoint_rejected(self):
        self.index['commands'][0]['endpoint']='tcp://127.0.0.1:2375';self.rejected()

    def test_successful_inspect_not_missing_engine_failure(self):
        self.index['commands'][0]['exit_code']=0;self.rejected()

    def test_boolean_exit_code_not_integer_one(self):
        self.index['commands'][0]['exit_code']=True;self.rejected()

    def test_management_helper_still_active_rejected(self):
        self.index['commands'][0]['helper_exit_confirmed']=False;self.rejected()

    def test_active_job_process_rejected(self):
        self.index['commands'][0]['job_active_processes']=1;self.rejected()

    def test_boolean_job_count_not_integer_zero(self):
        self.index['commands'][0]['job_active_processes']=False;self.rejected()

    def test_incomplete_management_capture_rejected(self):
        self.index['commands'][0]['capture_complete']=False;self.rejected()

    def test_unknown_helper_rejected(self):
        self.index['unknown_helper']=True;self.rejected()

    def test_missing_unknown_helper_field_not_assumed_false(self):
        del self.index['unknown_helper'];self.rejected()

    def test_truncated_management_output_rejected(self):
        self.index['commands'][0]['output_truncated']=True;self.rejected()

    def test_management_error_rejected(self):
        self.index['commands'][0]['error']='helper capture failed';self.rejected()

    def test_interrupted_management_rejected(self):
        self.index['commands'][0]['interrupted']='cancelled';self.rejected()


class ParentBindingChecks(unittest.TestCase):
    def setUp(self):
        # 每方法独立小材料；保留输入方便诊断，不触碰真实发布和旧启动器。
        self.root=ROOT/'runtime/d122/unit-inputs'/uuid.uuid4().hex;self.root.mkdir(parents=True)
        self.old_launcher=b'old launcher bytes\n';self.new_launcher=b'new approved launcher bytes\n'
        self.write('Run-Semantic-Acceptance.cmd',self.new_launcher)
        self.write('source.py',b'# unchanged source\n');self.write('frozen/material.json',b'{"fixed":true}\n')
        self.binding={'schema':'workspace-layout-release/1','files':[
            self.reference('Run-Semantic-Acceptance.cmd',self.old_launcher),self.reference('source.py')],
            'external_inputs':[self.reference('frozen/material.json')]}
        self.launcher=self.reference('Run-Semantic-Acceptance.cmd')

    def write(self,name,raw):
        path=self.root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)

    def reference(self,name,raw=None):
        if raw is None:raw=(self.root/name).read_bytes()
        return {'path':name,'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}

    def check(self):return acceptance.check_parent(self.root,self.binding,self.launcher)

    def test_only_launcher_uses_new_bound_bytes(self):self.check()

    def test_changed_ordinary_source_rejected(self):
        self.write('source.py',b'# unapproved source edit\n')
        with self.assertRaises(ValueError):self.check()

    def test_changed_external_input_rejected(self):
        self.write('frozen/material.json',b'{"fixed":false}\n')
        with self.assertRaises(ValueError):self.check()

    def test_wrong_new_launcher_sha_rejected(self):
        self.launcher['sha256']='0'*64
        with self.assertRaises(ValueError):self.check()

    def test_wrong_new_launcher_size_rejected(self):
        self.launcher['bytes']+=1
        with self.assertRaises(ValueError):self.check()

    def test_missing_external_input_rejected(self):
        self.binding['external_inputs'][0]['path']='frozen/missing.json'
        with self.assertRaises((ValueError,FileNotFoundError)):self.check()

    def test_parent_traversal_rejected(self):
        self.binding['files'][1]['path']='../source.py'
        with self.assertRaises((ValueError,StoreError)):self.check()

    def test_absolute_parent_member_rejected(self):
        self.binding['files'][1]['path']='C:/outside/source.py'
        with self.assertRaises((ValueError,StoreError)):self.check()

    def test_new_launcher_cannot_be_some_other_member(self):
        self.write('tools/other.cmd',self.new_launcher)
        self.launcher=self.reference('tools/other.cmd')
        with self.assertRaises(ValueError):self.check()


class CoordinatorChecks(unittest.TestCase):
    def setUp(self):
        # 只复用小型字典构造；native.main/run_case均被替身拦截，绝不运行原生引擎。
        sample=EnvironmentRecoveryChecks();sample.setUp()
        self.grade=sample.grade;self.identity=sample.identity
        self.root=ROOT/'runtime/d122/coordinator-unit-inputs'/uuid.uuid4().hex
        self.home=self.root/'runtime/d122';self.native_home=self.root/'runtime/d120/inputs'
        self.home.mkdir(parents=True);self.native_home.mkdir(parents=True)
        self.case={'id':self.identity['case_id']};self.gate_state='ready';self.gate_states=[];self.want_passed=False
        self.old=self.native_home/'run-native-old'/'case-01-py-outbound-wrapper'/'grade.json'
        self.write_json(self.old,self.grade)
        self.write_json(self.old.parent/'container-receipt.json',sample.cleanup)
        self.write_json(self.old.parent/'management-index.json',sample.index)
        row={'path':self.old.relative_to(self.root).as_posix(),'bytes':self.old.stat().st_size,
             'sha256':hashlib.sha256(self.old.read_bytes()).hexdigest()}
        self.approval={'cases':[{'id':self.case['id'],'grade':row}]}
        self.prior_value=(self.old,self.grade);self.recorded_prior=None;self.called_native_run=0

    def write_json(self,path,body):
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(acceptance.native.c.encoded(body))

    def fake_run(self,directory,case,*args):
        # 对齐原run_case的真实边界：输入准备后先作内部资源准入，不能用更早的ready替代。
        gate=acceptance.native.preflight()
        self.called_native_run+=1
        return {'ok':gate['state']=='ready',
                'state':'passed'if gate['state']=='ready'else gate['state']}

    def fake_preflight(self):
        return {'state':self.gate_states.pop(0)if self.gate_states else self.gate_state}

    def fake_main(self,args):
        native=acceptance.native
        self.recorded_prior=native.prior_grade(self.case,{}, {'image_id':IMAGE},passed=self.want_passed)
        accepted=self.want_passed and self.recorded_prior is not None
        if self.recorded_prior is None:
            outer=native.preflight()
            if outer['state']=='ready':
                directory=self.native_home/('run-native-new-'+uuid.uuid4().hex)/'case-01-py-outbound-wrapper'
                observed=native.run_case(directory,self.case,{}, {'image_id':IMAGE},None,None)
                accepted=observed['ok']
        path=self.native_home/('run-native-result-'+uuid.uuid4().hex)/'result.json'
        self.write_json(path,{'passed':accepted,'passed_cases':1 if accepted else 0})
        print(json.dumps({'result':str(path),'passed':accepted}))
        return 0 if accepted else 1

    def recover(self):
        native=acceptance.native;out=self.home/('out-'+uuid.uuid4().hex);out.mkdir()
        with patch.object(acceptance,'ROOT',self.root),patch.object(acceptance,'HOME',self.home),\
             patch.object(native,'ROOT',self.root),patch.object(native,'HOME',self.native_home),\
             patch.object(native,'prior_grade',return_value=self.prior_value),\
             patch.object(native,'run_case',side_effect=self.fake_run),\
             patch.object(native,'main',side_effect=self.fake_main),\
             patch.object(native,'identity',return_value=self.identity),\
             patch.object(native,'preflight',side_effect=self.fake_preflight),\
             patch.object(acceptance,'check_scope',return_value=({},self.approval)):
            return acceptance.recover_native(out,self.approval)

    def claim(self):
        identity=acceptance.native.c.digest(acceptance.native.c.encoded(self.approval))
        return self.home/'case-claims'/identity/(self.case['id']+'.json')

    def test_approved_uncreated_failure_receives_exactly_one_claim(self):
        code,_,result=self.recover()
        self.assertEqual(code,0);self.assertTrue(result['passed'])
        self.assertIsNone(self.recorded_prior);self.assertEqual(self.called_native_run,1)
        self.assertEqual(json.loads(self.claim().read_bytes())['old_grade'],self.approval['cases'][0]['grade'])

    def test_repeat_recovery_keeps_old_failure_locked(self):
        self.recover();first=self.claim().read_bytes();self.called_native_run=0
        code,_,result=self.recover()
        self.assertNotEqual(code,0);self.assertFalse(result['passed'])
        self.assertIsNotNone(self.recorded_prior);self.assertEqual(self.called_native_run,0)
        self.assertEqual(self.claim().read_bytes(),first)

    def test_later_different_failed_grade_cannot_use_original_permit(self):
        changed=deepcopy(self.grade);changed['error']='a later engine failure'
        path=self.native_home/'run-native-later'/'case-01-py-outbound-wrapper'/'grade.json'
        self.write_json(path,changed);self.prior_value=(path,changed)
        code,_,result=self.recover()
        self.assertNotEqual(code,0);self.assertFalse(result['passed'])
        self.assertIsNotNone(self.recorded_prior);self.assertEqual(self.called_native_run,0)
        self.assertFalse(self.claim().exists())

    def test_resource_gate_does_not_spend_claim(self):
        self.gate_state='blocked_resource';code,_,result=self.recover()
        self.assertNotEqual(code,0);self.assertFalse(result['passed'])
        self.assertFalse(self.claim().exists())

    def test_passed_prior_is_returned_without_recovery_or_claim(self):
        self.want_passed=True;passed=deepcopy(self.grade);passed.update(ok=True,state='passed')
        self.prior_value=(self.old,passed)
        code,_,result=self.recover()
        self.assertEqual(code,0);self.assertTrue(result['passed'])
        self.assertIs(self.recorded_prior,self.prior_value)
        self.assertFalse(self.claim().exists());self.assertEqual(self.called_native_run,0)

    def test_outer_ready_but_actual_gate_blocked_does_not_spend_claim(self):
        self.gate_states=['ready','blocked_resource']
        code,_,result=self.recover()
        self.assertNotEqual(code,0);self.assertFalse(result['passed'])
        self.assertEqual(self.called_native_run,1);self.assertFalse(self.claim().exists())
        self.assertEqual(self.gate_states,[])

    def test_resource_restored_after_internal_gate_block_can_continue(self):
        self.gate_states=['ready','blocked_resource'];self.recover()
        self.assertFalse(self.claim().exists())
        self.gate_states=['ready','ready'];code,_,result=self.recover()
        self.assertEqual(code,0);self.assertTrue(result['passed'])
        self.assertTrue(self.claim().exists());self.assertEqual(self.gate_states,[])


class TotalBudgetChecks(unittest.TestCase):
    def client(self):
        # 不调用真实构造器、不读取Docker程序或创建配置；只验证派发前的纯预算门。
        value=acceptance.RecoveryDocker.__new__(acceptance.RecoveryDocker)
        value.cleanup_only=False
        return value

    def test_499_allows_only_cleanup_and_still_uses_original_counter(self):
        client=self.client();args=['container','inspect','f'*64];marker={'fixture':'cleanup allowed'}
        with patch.object(acceptance,'docker_call_total',return_value=499),\
             patch.object(acceptance.native,'docker_commands',return_value=15)as original_counter,\
             patch.object(acceptance.native.DockerCommands,'command',return_value=marker)as helper:
            self.assertIs(client.command(args),marker)
            original_counter.assert_called_once_with();helper.assert_called_once_with(args)
        self.assertTrue(client.cleanup_only)

    def test_500_blocks_even_cleanup_before_original_cli_dispatch(self):
        client=self.client()
        with patch.object(acceptance,'docker_call_total',return_value=500),\
             patch.object(acceptance.native,'docker_commands',return_value=15)as original_counter,\
             patch.object(acceptance.native.DockerCommands,'command')as helper:
            with self.assertRaisesRegex(ValueError,'TOTAL_DOCKER_BUDGET'):
                client.command(['container','inspect','f'*64])
            original_counter.assert_not_called();helper.assert_not_called()

    def test_480_blocks_noncleanup_without_cli_dispatch(self):
        client=self.client()
        with patch.object(acceptance,'docker_call_total',return_value=480),\
             patch.object(acceptance.native,'docker_commands',return_value=15)as original_counter,\
             patch.object(acceptance.native.DockerCommands,'command')as helper:
            with self.assertRaisesRegex(ValueError,'TOTAL_DOCKER_CLEANUP_RESERVE'):
                client.command(['image','inspect',IMAGE])
            original_counter.assert_not_called();helper.assert_not_called()
        self.assertTrue(client.cleanup_only)

    def test_original_native_counter_gate_cannot_be_bypassed(self):
        client=self.client()
        with patch.object(acceptance,'docker_call_total',return_value=20),\
             patch.object(acceptance.native,'docker_commands',return_value=500)as original_counter,\
             patch.object(acceptance.native.DockerCommands,'command')as helper:
            with self.assertRaisesRegex(RuntimeError,'D120_DOCKER_HARD_BUDGET'):
                client.command(['image','inspect',IMAGE])
            original_counter.assert_called_once_with();helper.assert_not_called()


if __name__=='__main__':unittest.main()
