# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Finite RC7 guards and real factory/signature/store branches, without PG/SSH.

DB rows below are explicit pure fixtures, not recorded PostgreSQL results. Core
bodies are built by the actual core factory; Ed25519 and EvidenceStore verify
real local bytes. No service, signal, Docker or network is used.
"""
import ast
from contextlib import redirect_stdout
from copy import deepcopy
import hashlib
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0,str(Path(__file__).resolve().parent))
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'platform/src'))
import retire_d4_ready_rc7_services as retire
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from quality_platform.d2_common import canonical,sign,D2Error
from quality_platform.d2_contract import core,OBJECTS
from quality_platform.d4_evidence import D4EvidenceStore,SUBJECT_FIELDS,EvidenceError


def uid():return str(uuid4())


def audit_fixture(runs,scopes):
    checks=[{'run_id':None,'name':name,'status':'passed','detail':{'baseline_sha256':retire.SOURCE}}
            for name in retire.GLOBAL_CHECKS]
    for run in runs:
        checks.extend({'run_id':run,'name':name,'status':'passed','detail':{
            'execution_platform_version':'0.4.0rc7','execution_baseline_sha256':retire.SOURCE}}
            for name in retire.PER_RUN_CHECKS)
    return {'schema':'d4-rc7-final-database-audit/v1','platform_version':'0.4.0rc7',
        'baseline_sha256':retire.SOURCE,'platform_files':46,'auditor_sha256':retire.AUDITOR_SHA,
        'phase':'first-project' if len(runs)==4 else 'both-projects','exit_satisfied':True,
        'fatal_error':None,'summary':{'passed':len(checks),'failed':0},'scope_ids':scopes,
        'run_ids':runs,'runs':[{'run_id':r,'scope_id':scopes[0],'execution_state':'completed',
            'cleanup_state':'cleaned'} for r in runs],'checks':checks}


class Cursor:
    def __init__(self,rows):self.rows=rows
    def fetchone(self):return self.rows[0] if self.rows else None
    def fetchall(self):return self.rows


class FixtureDB:
    """Only the actual verify_closed SELECTs; metadata filters enforce Scope."""
    def __init__(self):self.runs=[];self.entities={};self.receipts={};self.index={};self.reservations={};self.queries=[]
    def execute(self,query,params=()):
        self.queries.append((query,params))
        if query=='SELECT run_id,workspace_id,scope_id,manifest FROM d2.runs ORDER BY run_id':return Cursor(self.runs)
        if query.startswith('SELECT body FROM d2.entities WHERE'):
            kind,identifier,ws,scope=params
            return Cursor([{'body':self.entities[params]}] if params in self.entities else [])
        if query.startswith('SELECT envelope,digest FROM d2.receipts'):return Cursor([self.receipts[params[0]]] if params[0] in self.receipts else [])
        if query.startswith('SELECT observation_id,reference FROM d2.observation_index'):return Cursor([self.index[params[0]]] if params[0] in self.index else [])
        if query.startswith('SELECT level,unit,settled FROM d2.reservations'):return Cursor(self.reservations.get(params[0],[]))
        raise AssertionError('Unexpected/non-read-only query: '+query)


class ClosedFixture:
    def __init__(self,root):
        self.root,self.db=root,FixtureDB()
        self.public=root/'control-secrets/rc7/receipt-public.pem';self.public.parent.mkdir(parents=True)
        self.private=root/'fixture-private.pem';key=Ed25519PrivateKey.generate()
        self.private.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        self.public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))
        self.store=D4EvidenceStore(root/'store/rc7');self.workspace,self.scope=uid(),uid()
        self.audit={'runs':[],'checks':[]};self.manifests=[];self.artifact_keys=[]
        for number in range(4):self.add_run(number)
        self.facts={k:{'count':4 if k in {'receipts','observation_index','intakes'} else 0}
                    for k in ('receipts','observation_index','intakes','d4_unknowns','d4_resolutions')}

    def make(self,kind,owner,**values):
        # Resolve fixture-only required values through the real schema, then
        # let core() build defaults, content digests and validate every field.
        for field in OBJECTS[kind]['fields']:
            name=field['name']
            if name in values or name in {'workspace_id','scope_id','created_at','created_by','content_digest'} \
                or name in OBJECTS[kind]['primary_key'] or field.get('default',{}).get('kind')=='literal':continue
            pg=field['postgresql_type']
            values[name]=None if not field['required'] else uid() if pg=='uuid' else 'fixture-'+name if pg=='text' else {} if pg=='jsonb' else 1 if pg=='bigint' else '2026-10-23T08:00:00Z'
        return core(kind,owner,self.workspace,self.scope,**values)

    def entity(self,kind,identifier,body):
        self.db.entities[(kind,identifier,self.workspace,self.scope)]=body

    def add_run(self,number):
        m={k:uid() for k in ('run_id','task_id','attempt_id','operation_id','target_snapshot_id','instance_id',
            'driver_revision','provenance_ref','source_assurance_ref','identity_ref')}
        m.update(workspace_id=self.workspace,scope_id=self.scope,generation=1,target_ref='fixture-target',
            execution_platform_version='0.4.0rc7',execution_baseline_sha256=retire.SOURCE)
        self.manifests.append(m);run,task=m['run_id'],m['task_id'];report={'checks':[{'name':'fixed-fixture'}],'gaps':['fixture only']}
        body={**m,'received_at':'2026-10-23T08:00:00Z','status':'finished','cleanup':{'confirmed':True,'attempts':[]}}
        files={task+'/observation.json':canonical(report),task+'/pytest/stdout.log':b'original\x00\xff',
            task+'/pytest/stderr.log':b'',task+'/pytest/execution.json':b'{"exit_code":0}',
            task+'/pytest/junit.xml':b'<testsuite><testcase name="fixed"/></testsuite>'}
        ref=self.store.finish(self.store.stage('pytest',{k:body[k] for k in SUBJECT_FIELDS},files))
        verified=self.store.verify(ref);body['intake']={'files':verified['files']}
        envelope=sign(body,self.private);digest=hashlib.sha256(canonical(envelope)).hexdigest()
        self.db.receipts[m['operation_id']]={'envelope':envelope,'digest':digest}
        artifact_ids=[]
        for item in verified['files']:
            version,upload=uid(),uid()
            self.entity('ObjectVersionKey',version,{'relative_path':'evidence/'+run+'/'+item['path'],'sha256':item['sha256'],'size_bytes':item['size_bytes']})
            self.entity('UploadSessionKey',upload,{'run_id':run,'receipt_digest':digest})
            artifact=self.make('Artifact','evidence_service',artifact_state='committed',object_version_ref=version,
                upload_session_ref=upload,sha256=item['sha256'],size_bytes=item['size_bytes'],media_type='application/octet-stream',
                provenance_ref=m['provenance_ref'],retention_policy_ref=uid(),committed_at='2026-10-23T08:00:00Z')
            identifier=artifact['artifact_id'];self.entity('Artifact',identifier,artifact);artifact_ids.append(identifier)
            self.artifact_keys.append(('Artifact',identifier,self.workspace,self.scope))
        aset,completion=uid(),uid()
        self.entity('ArtifactSetKey',aset,{'artifact_ids':artifact_ids,'reference':ref})
        self.entity('CompletionManifestKey',completion,{'attempt_id':m['attempt_id'],'operation_id':m['operation_id'],
            'receipt_digest':digest,'required_artifact_ids':artifact_ids,'cleanup':body['cleanup'],'reference':ref})
        observation=self.make('Observation','evidence_service',origin_kind='platform_execution',attempt_id=m['attempt_id'],
            related_task_id=task,target_snapshot_id=m['target_snapshot_id'],observed_by_ref=uid(),occurred_at='2026-10-23T08:00:00Z',
            committed_at='2026-10-23T08:00:00Z',observation_schema_ref=uid(),payload={'report':report},artifact_set_ref=aset,
            provenance_ref=m['provenance_ref'],source_assurance_ref=m['source_assurance_ref'])
        obs=observation['observation_id'];self.entity('Observation',obs,observation)
        self.db.index[run]={'observation_id':obs,'reference':ref}
        self.entity('Run',run,self.make('Run','orchestrator',run_id=run,execution_state='completed',cleanup_state='cleaned'))
        self.entity('Task',task,self.make('Task','orchestrator',task_id=task,run_id=run,active_attempt_id=m['attempt_id'],execution_state='completed',cleanup_state='cleaned'))
        self.entity('Attempt',m['attempt_id'],self.make('Attempt','orchestrator',attempt_id=m['attempt_id'],task_id=task,
            operation_id=m['operation_id'],completion_manifest_ref=completion,execution_state='completed',cleanup_state='cleaned'))
        self.entity('ExecutionOperation',m['operation_id'],self.make('ExecutionOperation','supervisor',operation_id=m['operation_id'],
            attempt_id=m['attempt_id'],execution_state='completed'))
        self.db.runs.append({'run_id':run,'workspace_id':self.workspace,'scope_id':self.scope,'manifest':m})
        self.db.reservations[run]=[{'level':level,'unit':unit,'settled':True}
            for level in ('Task','Run','Assessment','Scope','Workspace') for unit in ('start_unit','http_request_unit')]
        self.audit['runs'].append({'run_id':run,'scope_id':self.scope,'execution_state':'completed'})
        for name,detail in {'signed_resolved_receipt_binds_original_pid_starttime_listener_and_real_cleanup':{'receipt_sha256':digest},
            'observation_index_resolves_committed_same_scope_attempt_target_source':{'observation_id':obs},
            'original_signed_intake_and_committed_manifest_all_file_bytes_match':{'manifest_sha256':ref['manifest_sha256']}}.items():
            self.audit['checks'].append({'run_id':run,'name':name,'detail':detail})

    def gate(self):
        q=SimpleNamespace(checked=lambda p,**kw:Path(p),strict_json=json.loads)
        gate=retire.NormalGate(self.root,q);gate.deadline=time.monotonic()+15
        gate.audit=self.audit;gate.control={'receipt_public_key':str(self.public)}
        return gate


class ReadyRc7Tests(unittest.TestCase):
    def test_defaults_and_both_unbound_phases_do_no_task_io(self):
        with patch.object(Path,'read_bytes',side_effect=AssertionError('read')),redirect_stdout(StringIO()):
            self.assertEqual(retire.main([]),0)
            for phase in ('first-supervisor','final-pair'):
                with self.assertRaisesRegex(ValueError,'not bound'):retire.execute(phase)

    def test_first_phase_only_selects_original_inventree_supervisor(self):
        runs=[uid() for _ in range(4)];scope=uid()
        proof={'audit':retire.ROOT/'database-audits/rc7/first-project/20261023T000000Z-abcdef01/result.json',
               'audit_sha256':'a'*64,'run_ids':runs,'scope_ids':[scope]}
        with patch.object(retire,'PHASE_PROOFS',{'first-supervisor':proof}):
            retire.select_phase('first-supervisor')
            self.assertEqual(retire.SERVICES,(retire.FIRST_SUPERVISOR,));self.assertNotIn(retire.CONTROL,retire.SERVICES)
        with self.assertRaises(ValueError):retire.select_phase('any-other-role')

    def test_rc5_settings_or_stopped_historical_control_can_never_be_selected(self):
        for changed in ('settings','handle'):
            row=deepcopy(retire.CONTROL)
            if changed=='settings':row['settings']=retire.ROOT/'control-secrets/rc5/settings.ready-v1.json'
            else:row['handle']['id']='742144'+'a'*58
            with self.subTest(changed=changed),self.assertRaises(ValueError):retire.bound_service(row,'control')

    def test_audit_requires_each_real_named_record_no_unknown_and_exact_frozen_source(self):
        runs=[uid() for _ in range(4)];scopes=[uid()];value=audit_fixture(runs,scopes)
        with patch.object(retire,'EXPECTED_RUNS',runs,create=True),patch.object(retire,'EXPECTED_SCOPES',scopes,create=True),patch.object(retire,'ACTIVE_PHASE','first-supervisor',create=True):
            retire.validate_audit(value)
            for change in ('missing-check','unknown','source','auditor','scope'):
                bad=deepcopy(value)
                if change=='missing-check':bad['checks'].pop()
                elif change=='unknown':bad['runs'][0]['execution_state']='execution_unknown'
                elif change=='source':bad['baseline_sha256']='f'*64
                elif change=='auditor':bad['auditor_sha256']='f'*64
                else:bad['scope_ids']=[uid()]
                with self.subTest(change=change),self.assertRaises(ValueError):retire.validate_audit(bad)

    def test_actual_base_auditor_names_match_complete_required_per_run_set(self):
        tree=ast.parse(Path(__file__).with_name('audit_d4_database.py').read_bytes())
        method=next(n for c in tree.body if isinstance(c,ast.ClassDef) and c.name=='Audit' for n in c.body if isinstance(n,ast.FunctionDef) and n.name=='audit_run')
        names={n.args[0].value for n in ast.walk(method) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=='check' and n.args and isinstance(n.args[0],ast.Constant)}
        names.discard('core_entities_and_registered_project_resolve_in_same_scope')
        self.assertEqual(names,{n for n in retire.PER_RUN_CHECKS if not n.startswith('normal_rc7_')})

    def test_shutdown_ack_cannot_replace_original_pid_cgroup_listener_or_grace_limit(self):
        state={'Running':False,'Pid':0,'Status':'exited'};original={'pid':123,'starttime':456}
        with patch.object(retire.time,'monotonic',return_value=10):
            self.assertTrue(retire.physical_stop_confirmed(state,None,original,cgroup_ended=True,listener_absent=True,deadline=11))
            for live,current,group,listener in ((state,{'pid':123,'starttime':456,'state':'S'},True,True),
                (state,None,False,True),(state,None,True,False),({'Running':True,'Pid':123,'Status':'running'},None,True,True),
                ({'Running':False,'Pid':False,'Status':'exited'},None,True,True)):
                with self.subTest(state=live,current=current,group=group,listener=listener):
                    self.assertFalse(retire.physical_stop_confirmed(live,current,original,cgroup_ended=group,listener_absent=listener,deadline=11))
            with self.assertRaisesRegex(ValueError,'exceeded 15s'):
                retire.physical_stop_confirmed(state,None,original,cgroup_ended=True,listener_absent=True,deadline=9)

    def test_expired_or_other_listener_shutdown_is_rejected_before_tls_connection(self):
        for port,url,deadline in ((18554,'https://127.0.0.1:18554',9),(18558,'https://127.0.0.1:18558',11),
                                  (18554,'https://remote.invalid:18554',11)):
            with self.subTest(port=port,url=url),patch.object(retire.time,'monotonic',return_value=10), \
                 patch.object(retire.ssl,'create_default_context',side_effect=AssertionError('must not connect')),self.assertRaises(ValueError):
                retire.shutdown_once({'url':url},port,deadline)

    def test_verify_closed_actual_factory_signature_and_store_positive_and_negative_branches(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[2]/'runtime/d4/component-tests') as directory:
            root=Path(directory);fixture=ClosedFixture(root);runs=[m['run_id'] for m in fixture.manifests]
            with patch.object(retire,'ROOT',root),patch.object(retire,'EXPECTED_RUNS',runs,create=True):
                result=fixture.gate().verify_closed(fixture.db,fixture.facts)
                self.assertEqual(set(result),set(runs));self.assertEqual(sum(v['committed_artifacts'] for v in result.values()),20)
                self.assertTrue(all(v['reservations_settled']==10 for v in result.values()))
                original_db,original_audit=deepcopy(fixture.db),deepcopy(fixture.audit)
                first=fixture.manifests[0];run,op=first['run_id'],first['operation_id']
                for change in ('signature','artifact','scope','observation-parent','completion-parent','version-path','unsettled','unknown'):
                    fixture.db,fixture.audit=deepcopy(original_db),deepcopy(original_audit);facts=deepcopy(fixture.facts)
                    if change=='signature':
                        receipt=fixture.db.receipts[op];receipt['envelope']['signature']='A'*88
                        receipt['digest']=hashlib.sha256(canonical(receipt['envelope'])).hexdigest()
                        next(r for r in fixture.audit['checks'] if r['run_id']==run and 'signed_resolved_receipt' in r['name'])['detail']['receipt_sha256']=receipt['digest']
                    elif change=='artifact':fixture.db.entities.pop(fixture.artifact_keys[0])
                    elif change=='scope':fixture.db.runs[0]['scope_id']=uid()
                    elif change=='observation-parent':
                        obs=fixture.db.index[run]['observation_id'];fixture.db.entities[('Observation',obs,fixture.workspace,fixture.scope)]['related_task_id']=uid()
                    elif change=='completion-parent':
                        attempt=fixture.db.entities[('Attempt',first['attempt_id'],fixture.workspace,fixture.scope)]
                        fixture.db.entities[('CompletionManifestKey',attempt['completion_manifest_ref'],fixture.workspace,fixture.scope)]['operation_id']=uid()
                    elif change=='version-path':
                        artifact=fixture.db.entities[fixture.artifact_keys[0]]
                        fixture.db.entities[('ObjectVersionKey',artifact['object_version_ref'],fixture.workspace,fixture.scope)]['relative_path']='evidence/another-run/arbitrary'
                    elif change=='unsettled':fixture.db.reservations[run][0]['settled']=False
                    else:facts['d4_unknowns']['count']=1
                    with self.subTest(change=change),self.assertRaises((ValueError,D2Error,EvidenceError)):
                        fixture.gate().verify_closed(fixture.db,facts)
                self.assertTrue(all(query.startswith('SELECT ') for query,_ in fixture.db.queries))


if __name__=='__main__':unittest.main(verbosity=2)
