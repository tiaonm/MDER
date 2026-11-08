# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Offline security-boundary negative tests; these do not create a container."""
import copy
import importlib.util
from pathlib import Path
import unittest
from types import SimpleNamespace

SOURCE=Path(__file__).resolve().parents[3]/'tools/d8_kali/docker_actor.py'
spec=importlib.util.spec_from_file_location('d8_kali_actor_unit',SOURCE)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)


def fixture():
    actor=object.__new__(module.Actor)
    actor.cid='a'*64;actor.name='d8-test-target';actor.role='target';actor.network='d8-test-net'
    actor.environment={'PYTHONDONTWRITEBYTECODE':'1','PYTHONUNBUFFERED':'1',
        'D8_INSTANCE_NONCE':'b'*64,'D8_VARIANT':'V','session_evidence_delivery':'enabled'}
    actor.labels={'d8.nonce':'b'*64,'d8.role':'target','d8.name':'d8-test-target'}
    actor.mounts=[('/srv/quality-platform-d8-test/releases/d8-kali-0.1.0rc1','/app',False),
                  ('/srv/quality-platform-d8-test/case/runfacts/target','/runfacts',True),
                  ('/srv/quality-platform-d8-test/case/public/session','/session',True)]
    actor.observation=None
    row={'Id':actor.cid,'Name':'/'+actor.name,'Image':module.IMAGE,'Created':'2026-10-25T00:00:00Z',
         'Config':{'User':'65534:65534','Cmd':['python','-X','utf8','-B','/app/container_worker.py','--role','target'],
                   'Entrypoint':None,'Tty':False,'OpenStdin':True,'Labels':actor.labels,
                   'Env':[key+'='+value for key,value in actor.environment.items()]},
         'HostConfig':{'ReadonlyRootfs':True,'Init':True,'Privileged':False,'CapDrop':['ALL'],'CapAdd':None,
             'Memory':268435456,'MemorySwap':268435456,'PidsLimit':32,'NanoCpus':1000000000,
             'CgroupnsMode':'private','PidMode':'','IpcMode':'private','NetworkMode':actor.network,
             'PortBindings':{},'SecurityOpt':['no-new-privileges'], 'Ulimits':[{'Name':'core','Hard':0,'Soft':0}],
             'Tmpfs':{'/tmp':'rw,noexec,nosuid,nodev,size=16m,uid=65534,gid=65534'},
             'LogConfig':{'Type':'json-file','Config':{'max-size':'256k','max-file':'1'}}},
         'Mounts':[{'Type':'bind','Source':source,'Destination':dest,'Mode':'','RW':rw,'Propagation':'rprivate'}
                    for source,dest,rw in actor.mounts],
         'NetworkSettings':{'Networks':{actor.network:{}}}}
    return actor,row


class Boundaries(unittest.TestCase):
    def test_observed_missing_container_cli_response_is_admitted(self):
        response=SimpleNamespace(returncode=1,stdout=b'[]\n',
            stderr=b'Error response from daemon: No such container: d8-test-target\n')
        self.assertTrue(module.absent_container(response,'d8-test-target'))

    def test_missing_response_for_another_resource_is_refused(self):
        response=SimpleNamespace(returncode=1,stdout=b'[]\n',
            stderr=b'Error response from daemon: No such container: other-target\n')
        self.assertFalse(module.absent_container(response,'d8-test-target'))

    def test_daemon_failure_is_not_resource_absence(self):
        response=SimpleNamespace(returncode=1,stdout=b'',stderr=b'Cannot connect to Docker daemon\n')
        self.assertFalse(module.absent_container(response,'d8-test-target'))

    def test_successful_empty_listing_is_not_missing_container_proof(self):
        response=SimpleNamespace(returncode=0,stdout=b'[]\n',stderr=b'')
        self.assertFalse(module.absent_container(response,'d8-test-target'))

    def test_declared_spec_passes_offline_only(self):
        actor,row=fixture();actor._assert_spec(row)

    def test_control_credential_env_is_refused(self):
        actor,row=fixture();row['Config']['Env'].append('D8_SSH_KEY=private-reference')
        with self.assertRaisesRegex(RuntimeError,'unexpected_container_environment'):actor._assert_spec(row)

    def test_undeclared_socket_mount_is_refused(self):
        actor,row=fixture();row['Mounts'].append({'Type':'bind','Source':'/var/run/docker.sock',
            'Destination':'/var/run/docker.sock','Mode':'','RW':True,'Propagation':'rprivate'})
        with self.assertRaisesRegex(RuntimeError,'complete_bind_mount_conflict'):actor._assert_spec(row)

    def test_shared_propagation_is_refused(self):
        actor,row=fixture();row['Mounts'][0]['Propagation']='rshared'
        with self.assertRaisesRegex(RuntimeError,'complete_bind_mount_profile'):actor._assert_spec(row)

    def test_writable_source_is_refused(self):
        actor,row=fixture();row['Mounts'][0]['RW']=True
        with self.assertRaisesRegex(RuntimeError,'complete_bind_mount_conflict'):actor._assert_spec(row)

    def test_host_network_is_refused(self):
        actor,row=fixture();row['HostConfig']['NetworkMode']='host'
        with self.assertRaisesRegex(RuntimeError,'no_published_ports_required'):actor._assert_spec(row)

    def test_added_capability_is_refused(self):
        actor,row=fixture();row['HostConfig']['CapAdd']=['SYS_PTRACE']
        with self.assertRaisesRegex(RuntimeError,'container_capabilities'):actor._assert_spec(row)

    def test_extra_device_is_refused(self):
        actor,row=fixture();row['HostConfig']['Devices']=[{'PathOnHost':'/dev/sda'}]
        with self.assertRaisesRegex(RuntimeError,'unexpected_host_attachment'):actor._assert_spec(row)

    def test_immutable_mount_order_can_change_without_identity_change(self):
        actor,row=fixture()
        actor.observation={'docker':{'Created':row['Created'],'Mounts':sorted(copy.deepcopy(row['Mounts']),key=lambda m:m['Destination']),
            'Config':copy.deepcopy(row['Config']),'HostConfig':copy.deepcopy(row['HostConfig'])}}
        row['Mounts'].reverse();actor._assert_spec(row)

    def test_uncertain_stop_never_reissues_signal(self):
        actor=object.__new__(module.Actor);actor.removed=False;actor.stop_result=None;actor.stop_started=True
        actor.command=lambda *args,**kwargs: self.fail('uncertain stop dispatched a command')
        with self.assertRaisesRegex(RuntimeError,'uncertain_stop_cannot_be_retried'):actor.stop()

    def test_confirmed_stop_replays_fact_without_command(self):
        actor=object.__new__(module.Actor);actor.removed=True;actor.stop_result={'stop':{'resource_removed':True},'detail':{}}
        actor.command=lambda *args,**kwargs: self.fail('confirmed stop dispatched a command')
        self.assertIs(actor.stop(),actor.stop_result)


if __name__=='__main__':unittest.main()
