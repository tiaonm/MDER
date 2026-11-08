"""Read-only stopped/removed producer: signatures, raw files and CLI doubles."""
from copy import deepcopy
import json
import base64
import os
from pathlib import Path, PurePosixPath
import unittest
from unittest.mock import Mock, patch

from verification import test_d4_recovery_proof as historical
from quality_platform import d4_stopped_removed_proof as stopped
from quality_platform import d4_recovery_proof as legacy
from quality_platform.d2_common import canonical, sign, verify
from quality_platform.d4_docker import CLIResult
from quality_platform.release import release_files


class FakeOS:
    def __init__(self):self.calls=0;self.error=None
    def observe(self,resource):
        self.calls+=1
        if self.error:raise legacy.RecoveryProofError(self.error)
        return {'original_processes':[{**p,'end':'gone','active':False} for p in resource['proof']['processes']],
            'cgroup':{'path':resource['proof']['cgroup'],'exists':False,'populated':None,'active_processes':[]},
            'listener':{'applicable':False,'original':None,'original_cleanup_listener_absent':True,'current_probe':'not_applicable_none_pytest'},
            'observed_at':stopped.utcnow()}


class StoppedProofTests(unittest.TestCase):
    def setUp(self):
        f=historical.RecoveryProofTests('test_exact_never_started_object_removed_once_with_real_signed_independent_proof')
        f.setUp();self.addCleanup(f.doCleanups);self.f=f
        self.version=patch.object(stopped,'__version__','0.4.0rc5');self.version.start();self.addCleanup(self.version.stop)
        for number in range(3):(f.platform/('more-'+str(number)+'.txt')).write_bytes(b'fixed-source')
        f.put(f.source_baseline,{'schema':'project-portability-baseline/v1','files':release_files(f.platform)})
        f.manifest.update(execution_platform_version='0.4.0rc4',execution_baseline_sha256=f.file_sha(f.source_baseline))
        f.case.update(schema=stopped.CASE_SCHEMA,proof_kind='stopped_removed')
        f.case['source_release'].update(version='0.4.0rc4',baseline_sha256=f.file_sha(f.source_baseline))
        f.settings['mode']=stopped.MODE
        f.settings['port']=18558
        self.intake=f.root/'intake'/f.manifest['scope_id']/f.manifest['run_id']/f.manifest['operation_id'];self.intake.mkdir(parents=True)
        f.case['original_intake_root']=str(self.intake)
        approval={'schema':'d4-unified-resolution-user-approval/v1','specification_section':9,'specification_original_sha256':'e'*64,
            'run_id':f.manifest['run_id'],'operation_id':f.manifest['operation_id']}
        f.put(f.approval,approval);f.case['approval']['sha256']=f.file_sha(f.approval)
        cid=f.case['container']['container_id'];action=f.action
        initial={'host_pid':12345,'listener':None,'processes':[{'pid':12345,'starttime':45678}]}
        final={'exit_code':137,'listener_absent':True,'observed_at':'2026-10-23T06:00:00Z',
            'original_processes':[{'pid':12345,'starttime':45678,'end':'gone','active':False}],'pid':0,'running':False,'status':'removed'}
        work=PurePosixPath(f.case['original_supervisor']['runs_root'])/f.manifest['run_id']/f.manifest['operation_id']/'workspace'
        self.resource={'action_key':'pytest','action_id':action,'handle':{'schema':'d4-docker-handle/v1',
            'container_id':cid,'name':f.case['container']['name'],'created_at':f.case['container']['created_at'],
            'binding':{},'spec_sha256':'0'*64},'initial':initial,'proof':{'host_pid':12345,'processes':deepcopy(initial['processes']),
            'cgroup':'/sys/fs/cgroup/system.slice/docker-'+cid+'.scope'},'nonce':'c'*64,'output':str(work/'actions'/action),'final':final}
        # Build the independent expected binding, then store it as the original
        # journal fixture. No original actual object or upstream code executes.
        with patch.object(stopped,'require'):
            binding=stopped.rebuild_binding(f.case,f.manifest,self.resource)
        self.resource['handle'].update(binding=binding,spec_sha256=legacy.digest(binding))
        self.resource['handle']['name']=stopped.DockerBackend._name(binding);f.case['container']['name']=self.resource['handle']['name']
        f.journal.update(started_at='2026-10-23T05:00:00Z',resources=[deepcopy(self.resource)])
        f.journal['dispatches'][0]['start_attempted']=True
        self.items=[]
        for suffix,value in [('/observation.json',b'{"checks":[],"coverage":null}'),('/pytest/execution.json',b'{"exit_code":0}'),
                ('/pytest/junit.xml',b'<testsuite tests="1"/>'),('/pytest/stdout.log',b'original stdout'),('/pytest/stderr.log',b'')]:
            name=f.manifest['task_id']+suffix;path=self.intake/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(value)
            self.items.append({'path':name,'size_bytes':len(value),'sha256':legacy.raw_digest(value)})
        body={key:f.manifest[key] for key in (*legacy.BINDINGS,*legacy.FROZEN)}
        body.update(schema='d4-supervisor-receipt/v1',status='unknown',error='DOCKER_STOP_UNCONFIRMED',started_at=f.journal['started_at'],
            received_at='2026-10-23T06:00:01Z',manifest_digest=legacy.digest(f.manifest),actions=deepcopy(f.journal['actions']),
            resources=[{'action_key':'pytest','action_id':action,**{key:f.case['container'][key] for key in ('container_id','created_at','image_id')},
                'initial':deepcopy(initial),'final':deepcopy(final)}],
            cleanup={'confirmed':True,'attempts':[{'container_id':cid,'confirmed':True,'observation':deepcopy(final),'source':'supervisor_os_observation'},
                {'confirmed':True,'resource':'operation:'+f.manifest['operation_id'],'source':'supervisor_aggregate',
                 'observation':{'os_and_original_namespace_checked':True,'owned_resources':1}}]},intake={'files':self.items})
        self.body=body;self.os=FakeOS();self.fake=historical.ProofDocker();self.save_originals()

    def save_originals(self):
        f=self.f;f.journal['resources']=[deepcopy(self.resource)];f.journal['manifest_digest']=legacy.digest(f.manifest)
        f.put(f.manifest_path,f.manifest);f.put(f.journal_path,f.journal)
        self.body['manifest_digest']=legacy.digest(f.manifest)
        f.unknown=sign(self.body,f.key);f.put(f.unknown_path,f.unknown)
        for name,path in [('manifest',f.manifest_path),('unknown',f.unknown_path),('journal',f.journal_path)]:
            f.case['original'][name]['sha256']=f.file_sha(path)
            if name!='journal':f.case['original'][name]['digest']=legacy.digest(f.manifest if name=='manifest' else f.unknown)
        f.save_case();f.request['unknown_digest']=legacy.digest(f.unknown)

    def provider(self):return stopped.StoppedRemovedProof(self.f.settings,runner=self.fake,os_observer=self.os)

    def test_signed_readonly_resolution_preserves_originals_and_replays_without_daemon_or_os(self):
        f=self.f;before=[p.read_bytes() for p in (f.manifest_path,f.unknown_path,f.journal_path)]
        provider=self.provider();result=provider.resolve(f.request);body=verify(result['envelope'],f.public)
        self.assertEqual(body['status'],'resolved');self.assertTrue(body['cleanup']['confirmed'])
        self.assertEqual(body['proof_kind'],'stopped_removed');self.assertNotIn('never_started',body)
        self.assertEqual(body['stopped_removed']['first_stop_diagnostics'],'not_recorded_in_original')
        self.assertEqual({item['path'] for item in body['files']},stopped.PROOF_FILES)
        self.assertEqual(body['stopped_removed']['intake_files'],self.items)
        self.assertEqual(json.loads((self.intake/(f.manifest['task_id']+'/observation.json')).read_bytes())['checks'],[])
        calls=len(self.fake.calls);self.assertEqual(provider.resolve(f.request),result);self.assertEqual(len(self.fake.calls),calls);self.assertEqual(self.os.calls,1)
        self.assertEqual(before,[p.read_bytes() for p in (f.manifest_path,f.unknown_path,f.journal_path)])
        self.assertTrue(all(argv[1:3] in (['container','inspect'],['container','ls']) for argv,_ in self.fake.calls))

    def test_any_daemon_mutation_is_denied_even_internal_caller(self):
        provider=self.provider()
        for command in ('create','start','exec','stop','rm','kill'):
            with self.subTest(command=command),self.assertRaisesRegex(legacy.RecoveryProofError,'READ_ONLY'):
                provider.cli(['container',command,self.f.case['container']['container_id']],'container-after-id.json')
        self.assertEqual(self.fake.calls,[])

    def test_missing_initial_proof_extra_resource_and_wrong_final_fail_before_daemon(self):
        for mutate in (lambda r:r.pop('proof'),lambda r:r['proof'].update(processes=[]),lambda r:r['final'].update(status='exited')):
            old=deepcopy(self.resource);mutate(self.resource);self.save_originals()
            with self.assertRaises(legacy.RecoveryProofError):self.provider()
            self.resource=old
        self.assertEqual(self.fake.calls,[])

    def test_raw_intake_change_is_unknown_and_never_patches_original_observation(self):
        (self.intake/self.items[1]['path']).write_bytes(b'changed')
        body=self.provider().resolve(self.f.request)['envelope']['body']
        self.assertEqual(body['status'],'unknown');self.assertEqual(body['error'],'RECOVERY_ORIGINAL_INTAKE_CHANGED')
        self.assertEqual(self.fake.calls,[])

    def test_daemon_transport_error_is_not_treated_as_missing_container(self):
        self.fake=Mock(return_value=CLIResult(1,b'',b'Cannot connect to the Docker daemon'))
        body=self.provider().resolve(self.f.request)['envelope']['body']
        self.assertEqual(body['status'],'unknown');self.assertFalse(body['cleanup']['confirmed'])

    def test_pid_reuse_and_active_cgroup_are_unknown_without_side_effect(self):
        self.os.error='RECOVERY_ORIGINAL_PID_REUSED'
        body=self.provider().resolve(self.f.request)['envelope']['body']
        self.assertEqual(body['status'],'unknown');self.assertEqual(body['error'],self.os.error)
        self.assertEqual(self.fake.mutations('rm'),0)

    def test_extra_original_resource_is_rejected_not_ignored(self):
        self.f.journal['resources'].append(deepcopy(self.resource))
        self.f.put(self.f.journal_path,self.f.journal)
        self.f.case['original']['journal']['sha256']=self.f.file_sha(self.f.journal_path);self.f.save_case()
        with self.assertRaisesRegex(legacy.RecoveryProofError,'RESOURCE_SET_INVALID'):self.provider()
        self.assertEqual(self.fake.calls,[])

    def test_host_observer_rejects_reused_active_and_populated_cgroup(self):
        observer=stopped.StoppedOS(proc_root=self.f.root/'proc',cgroup_root=self.f.root/'cgroups')
        self.host_view_fixture(observer)
        observer.reader.identity=Mock(return_value={'pid':12345,'starttime':45679,'state':'Z'})
        with self.assertRaisesRegex(legacy.RecoveryProofError,'PID_REUSED'):observer.observe(self.resource)
        observer.reader.identity.return_value={'pid':12345,'starttime':45678,'state':'S'}
        with self.assertRaisesRegex(legacy.RecoveryProofError,'PROCESS_ACTIVE'):observer.observe(self.resource)
        observer.reader.identity.return_value=None
        group=observer.cgroup_root/PurePosixPath(self.resource['proof']['cgroup']).relative_to('/sys/fs/cgroup')
        group.mkdir(parents=True);(group/'cgroup.events').write_text('populated 1\nfrozen 0\n')
        (group/'cgroup.procs').write_text('')
        with self.assertRaisesRegex(legacy.RecoveryProofError,'CGROUP_ACTIVE'):observer.observe(self.resource)
        (group/'cgroup.events').write_text('populated 0\nfrozen 0\n')
        fact=observer.observe(self.resource)
        self.assertEqual(fact['cgroup']['populated'],0);self.assertEqual(fact['original_processes'][0]['end'],'gone')
        self.assertEqual(observer.last_host_view['host_init']['comm'],'systemd')

    def host_view_fixture(self,observer):
        (observer.proc_root/'1').mkdir(parents=True,exist_ok=True)
        (observer.proc_root/'self').mkdir(parents=True,exist_ok=True)
        (observer.proc_root/'1/stat').write_text('1 (systemd) S '+'0 '*18+'100 0\n')
        (observer.proc_root/'self/status').write_text('Name:\tpython\nNSpid:\t'+str(os.getpid())+'\n')
        (observer.proc_root/'self/mountinfo').write_text('30 20 0:25 / /sys/fs/cgroup ro,nosuid,nodev,noexec - cgroup2 cgroup rw\n')

    def test_private_pid_or_cgroup_view_cannot_turn_invisible_host_process_into_gone(self):
        observer=stopped.StoppedOS(proc_root=self.f.root/'proc',cgroup_root=self.f.root/'cgroups')
        self.host_view_fixture(observer);observer.reader.identity=Mock(return_value=None)
        (observer.proc_root/'1/stat').write_text('1 (python) S '+'0 '*18+'100 0\n')
        with self.assertRaisesRegex(legacy.RecoveryProofError,'HOST_PID_VIEW_REQUIRED'):observer.observe(self.resource)
        observer.reader.identity.assert_not_called()
        self.host_view_fixture(observer)
        (observer.proc_root/'self/status').write_text('NSpid:\t'+str(os.getpid())+'\t1\n')
        with self.assertRaisesRegex(legacy.RecoveryProofError,'HOST_PID_VIEW_REQUIRED'):observer.observe(self.resource)
        self.host_view_fixture(observer)
        (observer.proc_root/'self/mountinfo').write_text('30 20 0:25 /system.slice/private.scope /sys/fs/cgroup ro - cgroup2 cgroup rw\n')
        with self.assertRaisesRegex(legacy.RecoveryProofError,'HOST_CGROUP_VIEW_REQUIRED'):observer.observe(self.resource)
        observer.reader.identity.assert_not_called()

    def test_shutdown_requires_resolved_signed_proof_and_authenticated_control(self):
        from starlette.requests import Request
        provider=self.provider();app=legacy.create_app(self.f.settings,provider=provider)
        callback=Mock();app.state.shutdown_callback=callback
        endpoint=next(route.endpoint for route in app.routes if route.path=='/shutdown')
        def request(fp='1'*64):
            async def receive():return {'type':'http.request','body':b'{}','more_body':False}
            return Request({'type':'http','method':'POST','path':'/shutdown','headers':[],'tls_fingerprint':fp},receive=receive)
        def invoke(value):
            pending=endpoint(value)
            try:
                pending.send(None)
            except StopIteration as done:
                return done.value
            finally:
                pending.close()
            self.fail('controlled endpoint fixture unexpectedly required external I/O')
        with self.assertRaisesRegex(legacy.RecoveryProofError,'UNRESOLVED'):invoke(request())
        callback.assert_not_called()
        provider.resolve(self.f.request)
        with self.assertRaisesRegex(legacy.RecoveryProofError,'CALLER_DENIED'):invoke(request('2'*64))
        self.assertEqual(invoke(request()),{'ok':True});callback.assert_called_once()

    def test_extra_caller_fields_and_replay_conflict_cannot_select_another_resource(self):
        provider=self.provider()
        with self.assertRaises(legacy.RecoveryProofError):provider.resolve(self.f.request|{'container_id':'a'*64})
        provider.resolve(self.f.request)
        with self.assertRaisesRegex(legacy.RecoveryProofError,'COMMAND_CONFLICT'):provider.resolve(self.f.request|{'idempotency_key':'other'})

    def test_new_mode_internal_route_is_unified_and_legacy_created_route_absent(self):
        app=legacy.create_app(self.f.settings,provider=self.provider())
        self.assertEqual({r.path for r in app.routes},{'/management/resolve','/management/inspect','/shutdown'})

    def test_actual_original_raw_resource_and_binding_pass_without_current_state_invention(self):
        path=Path(__file__).parent/'fixtures/d4_stopped_control.json'
        fixture=json.loads(path.read_bytes())['files']
        def original(name):
            row=fixture[name];value=base64.b64decode(row['bytes_base64'],validate=True)
            self.assertEqual(legacy.raw_digest(value),row['sha256']);self.assertEqual(len(value),row['size_bytes']);return value
        manifest=json.loads(original('manifest.json'));journal=json.loads(original('journal.json'));envelope=json.loads(original('unknown.json'))
        public=self.f.root/'actual-public.pem';public.write_bytes(original('receipt-public.pem'))
        receipt=verify(envelope,public)
        resource=journal['resources'][0];binding=resource['handle']['binding']
        case={'bindings':{key:manifest[key] for key in ('workspace_id','scope_id','run_id','operation_id')}|{'action_id':resource['action_id']},
              'container':{key:resource['handle'][key] for key in ('container_id','name','created_at')}|{'image_id':binding['image_id']},
              'original_supervisor':{'source_root':manifest['source_root'],'runs_root':'/srv/quality-platform-d4-6a76cca0b89a/runs/rc4/inventree'},
              'source_release':{'platform_root':'/srv/quality-platform-d4-6a76cca0b89a/releases/platform-0.4.0rc4'}}
        self.assertEqual(stopped.original_resource(case,manifest,journal,receipt),resource)
        self.assertEqual(stopped.rebuild_binding(case,manifest,resource),binding)

    def test_real_producer_envelope_is_accepted_by_core_validator_without_shape_rewrite(self):
        from quality_platform.d4_recovery_control import D4RecoveryRepository
        f=self.f;provider=self.provider();envelope=provider.resolve(f.request)['envelope']
        repo=object.__new__(D4RecoveryRepository)
        repo.case=f.case;repo.case_sha256=f.settings['case_sha256'];repo.settings={'receipt_public_key':str(f.public)}
        repo.release_bindings=lambda:({'execution_platform_version':'0.4.0rc4','execution_baseline_sha256':f.manifest['execution_baseline_sha256']},
            {'management_platform_version':'0.4.0rc5','management_baseline_sha256':provider.management_baseline['baseline_sha256']})
        self.assertEqual(repo.validate_proof(envelope,f.manifest,self.body,f.request),envelope['body'])


if __name__=='__main__':unittest.main(verbosity=2)
