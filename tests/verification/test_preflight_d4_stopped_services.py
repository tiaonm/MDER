# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Pure guards and local owned stdlib worker; no daemon, project, DB or VM."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
from copy import deepcopy
from contextlib import redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(working_path(ROOT, 'verification')))
import preflight_d4_stopped_services as cold
from prepare_d4_profile import SESSION
from setup_d4_linux import service_role


class ColdPreflightTests(unittest.TestCase):
    def setUp(self):
        fixtures=ROOT/'runtime/d4/component-fixtures';fixtures.mkdir(parents=True,exist_ok=True)
        temporary=tempfile.TemporaryDirectory(dir=fixtures);self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name)

    def test_default_is_inert_without_profile_reads_or_operator_creation(self):
        with patch.object(cold,'preflight') as execute, patch.object(cold,'Operator') as operator, redirect_stdout(io.StringIO()) as output:
            self.assertEqual(cold.main([]),0)
        execute.assert_not_called();operator.assert_not_called()
        self.assertEqual(json.loads(output.getvalue()),{'prepared_only':True,'task_io':0})

    def test_execute_requires_explicit_exact_final_baseline_before_task_io(self):
        with patch.object(cold,'plans') as plans, patch.object(cold,'Operator') as operator:
            for value in (None,'0'*64,'693d28f0','../rc5'):
                with self.subTest(value=value),self.assertRaises(ValueError):cold.preflight(value)
        plans.assert_not_called();operator.assert_not_called()

    def test_unique_cold_roles_use_the_actual_existing_role_validator(self):
        for role in ('cold-stopped-rc5-proof-9fc568da','cold-stopped-rc5-control-9fc568da'):
            self.assertEqual(service_role(role),role)

    def worker(self,*,wrong_gate=False,constructor_error=False):
        runtime=self.root/'runtime';runtime.mkdir()
        marker=self.root/'constructed.json'
        module='controlled_cold_constructor'
        (self.root/(module+'.py')).write_text(
            "import json, pathlib\n"
            "def create_app(settings):\n"
            "    if settings.get('fail'):raise ValueError('private-value-must-not-appear')\n"
            "    pathlib.Path(settings['marker']).write_text(json.dumps({'constructed':True}))\n"
            "    class App:\n"
            "        def resolve(self,*args):raise RuntimeError('route must never run')\n"
            "        def serve(self,*args):raise RuntimeError('listener must never start')\n"
            "    return App()\n",encoding='utf-8')
        settings=self.root/'settings.json';settings.write_text(json.dumps({'marker':str(marker),'fail':constructor_error}),encoding='utf-8')
        nonce='a'*32
        environment={'PATH':os.defpath,'PYTHONPATH':str(self.root),'PYTHONDONTWRITEBYTECODE':'1'}
        if os.name=='nt':environment['SYSTEMROOT']=os.environ['SYSTEMROOT']
        process=subprocess.Popen([sys.executable,'-B','-c',cold.WORKER,str(runtime),module,str(settings),nonce],
            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=environment)
        try:
            ready=cold.wait_fact(runtime/'ready.json',time.monotonic()+5)
            self.assertTrue((runtime/'ready.json').read_bytes().endswith(b'\n'))
            self.assertFalse((runtime/'ready.json').read_bytes().endswith(b'\\n'))
            self.assertFalse(marker.exists(),'constructor ran before original PID capture gate')
            self.assertEqual(ready['nonce_sha256'],hashlib.sha256(nonce.encode()).hexdigest())
            self.assertEqual(ready['settings_sha256'],hashlib.sha256(settings.read_bytes()).hexdigest())
            cold.write_gate(runtime/'construct-gate.json','b'*32 if wrong_gate else nonce)
            result=cold.wait_fact(runtime/'construction-result.json',time.monotonic()+5)
            self.assertTrue((runtime/'construction-result.json').read_bytes().endswith(b'\n'))
            self.assertIsNone(process.poll(),'worker exited before result/exit gate could be checked')
            cold.write_gate(runtime/'exit-gate.json',nonce)
            stdout,stderr=process.communicate(timeout=5)
            self.assertEqual(stdout,b'');self.assertEqual(stderr,b'')
            return result,marker.exists(),process.returncode
        finally:
            # Test-owned analogue only. Production has no kill/stop fallback.
            if process.poll() is None:process.kill()
            process.communicate(timeout=2)

    def test_owned_worker_constructs_only_after_gate_then_naturally_exits(self):
        result,constructed,status=self.worker()
        self.assertTrue(result['constructed']);self.assertTrue(constructed);self.assertEqual(status,0)
        self.assertFalse(result['server_started']);self.assertEqual(result['routes_called'],0)

    def test_wrong_nonce_never_constructs_and_still_allows_natural_failure_exit(self):
        result,constructed,status=self.worker(wrong_gate=True)
        self.assertFalse(result['constructed']);self.assertFalse(constructed);self.assertEqual(status,1)
        self.assertEqual(result['error_type'],'ValueError')

    def test_constructor_exception_is_failure_and_does_not_disclose_private_value(self):
        result,constructed,status=self.worker(constructor_error=True)
        self.assertFalse(result['constructed']);self.assertFalse(constructed);self.assertEqual(status,1)
        self.assertNotIn('private-value',json.dumps(result))

    def actual(self,is_proof):
        role='cold-stopped-rc5-proof-12345678' if is_proof else 'cold-stopped-rc5-control-12345678'
        handle={'id':'a'*64,'created':'2026-10-23T07:00:00Z','image':cold.IMAGE,'role':role,'name':'quality-d4-'+SESSION+'-'+role}
        runtime=self.root/'runtime';mounts={self.root/'source':False};command=['-B','-c','controlled-worker']
        expected={str(path):(str(path),rw) for path,rw in mounts.items()}|{str(runtime):(str(runtime),True)}
        if is_proof:expected|={'/usr/bin/docker':('/usr/bin/docker',False),'/var/run/docker.sock':('/var/run/docker.sock',True)}
        actual={'Id':handle['id'],'Created':handle['created'],'Image':handle['image'],'Name':'/'+handle['name'],
            'Config':{'Cmd':command,'Entrypoint':['/usr/local/bin/python3.12'],'User':'0:0',
                'Labels':{'quality-platform.d4.session':SESSION,'quality-platform.d4.service':role}},
            'HostConfig':{'ReadonlyRootfs':True,'CapDrop':['ALL'],'CapAdd':None,'Privileged':False,'NetworkMode':'host',
                'IpcMode':'none','PidsLimit':128,'Memory':512*1024*1024,'NanoCpus':1000000000,'RestartPolicy':{'Name':'no'},
                'AutoRemove':False,'SecurityOpt':['no-new-privileges'],'PidMode':'host' if is_proof else '',
                'CgroupnsMode':'host' if is_proof else 'private'},
            'Mounts':[{'Destination':target,'Source':source,'RW':rw,'Type':'bind','Propagation':'rprivate'} for target,(source,rw) in expected.items()],
            'State':{'Running':True,'Pid':345}}
        return handle,actual,command,mounts,runtime

    def test_actual_isolation_rejects_extra_capability_mount_or_wrong_pid_namespace(self):
        for is_proof in (False,True):
            handle,actual,command,mounts,runtime=self.actual(is_proof)
            cold.validate_actual(handle,actual,[],command,mounts,is_proof,runtime)
            for change in ('capability','mount','pid'):
                changed=deepcopy(actual)
                if change=='capability':changed['HostConfig']['CapAdd']=['SYS_PTRACE']
                elif change=='mount':changed['Mounts'].append({'Destination':'/secret','Source':'/secret','RW':False})
                else:changed['HostConfig']['PidMode']='' if is_proof else 'host'
                with self.subTest(is_proof=is_proof,change=change),self.assertRaises(ValueError):
                    cold.validate_actual(handle,changed,[],command,mounts,is_proof,runtime)

    def test_active_original_pid_or_cgroup_cannot_be_confirmed_ended(self):
        group=self.root/'own-cgroup';group.mkdir();(group/'cgroup.events').write_text('populated 1\n')
        original={'processes':[{'pid':42,'starttime':100,'state':'S'}],'cgroup':str(group)}
        for identity in ({'pid':42,'starttime':100,'state':'S'},None):
            with self.subTest(identity=identity),patch.object(cold,'process_identity',return_value=identity),self.assertRaises(ValueError):
                cold.confirm_ended(original)

    def test_daemon_host_pid_label_disable_is_exact_and_only_for_proof(self):
        for is_proof in (False,True):
            handle,actual,command,mounts,runtime=self.actual(is_proof)
            actual['HostConfig']['SecurityOpt']=['no-new-privileges','label=disable']
            if is_proof:cold.validate_actual(handle,actual,[],command,mounts,is_proof,runtime)
            else:
                with self.assertRaises(ValueError):cold.validate_actual(handle,actual,[],command,mounts,is_proof,runtime)
            for options in (['no-new-privileges','label=foreign'],['no-new-privileges','label=disable','seccomp=unconfined']):
                actual['HostConfig']['SecurityOpt']=options
                with self.assertRaises(ValueError):cold.validate_actual(handle,actual,[],command,mounts,is_proof,runtime)

    def test_gone_original_and_cgroup_are_confirmed_without_inventing_current_pid(self):
        original={'processes':[{'pid':42,'starttime':100,'state':'S'}],'cgroup':str(self.root/'gone-cgroup')}
        with patch.object(cold,'process_identity',return_value=None):proof=cold.confirm_ended(original)
        self.assertTrue(proof['confirmed']);self.assertFalse(proof['cgroup']['exists'])
        self.assertEqual(proof['original_processes'][0]['end'],'gone')


if __name__=='__main__':unittest.main(verbosity=2)
