# D2固定受控链的控制与DB提交：身份、父引用、动作记账、监督回执及证据提交分阶段核对。
"""One controlled D2 coordinator; no public generic object mutation endpoint."""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .d2_common import D2Error, canonical, fingerprint, sha, sign, verify, serve_mtls, utcnow, mtls_post
from .d2_contract import OBJECTS, core, uid, validate, valid_uuid
from .d2_evidence import EvidenceStore, render_report
from .release import verify_release, regular_path
from .recipe import _decode


def digest(body):
    return hashlib.sha256(canonical(body)).hexdigest()


class Repository:
    def __init__(self, settings):
        self.settings = settings
        self.db = json.loads(Path(settings['db_file']).read_text(encoding='utf-8'))['control']
        self.store = EvidenceStore(Path(settings['evidence_root']))

    def connect(self):
        return psycopg.connect(**self.db, row_factory=dict_row)

    def meta(self, c, key):
        row = c.execute('SELECT value FROM d2.meta WHERE key=%s', (key,)).fetchone()
        if not row:
            raise D2Error('REGISTERED_FACT_MISSING')
        return row['value']

    # 工作区／Scope／对象种类共同限定引用；不可变正文按已有摘要字段核其规范正文摘要。
    def get(self, c, kind, id, ws, scope, *, lock=False):
        if not valid_uuid(id):
            raise D2Error('REFERENCE_INVALID')
        row = c.execute('SELECT * FROM d2.entities WHERE kind=%s AND id=%s AND workspace_id=%s AND scope_id=%s' + (' FOR UPDATE' if lock else ''),
                        (kind,id,ws,scope)).fetchone()
        if not row:
            raise D2Error('REFERENCE_SCOPE_OR_TYPE_MISMATCH')
        stored=row['body']
        if row['immutable'] and stored.get('digest') and stored['digest']!=digest({k:v for k,v in stored.items() if k!='digest'}):
            raise D2Error('REGISTERED_FACT_DIGEST_MISMATCH')
        if row['immutable'] and stored.get('content_digest') and stored['content_digest']!=digest({k:v for k,v in stored.items() if k!='content_digest'}):
            raise D2Error('IMMUTABLE_CORE_DIGEST_MISMATCH')
        return row['body']

    def support(self, c, kind, ws, scope, body, *, id=None, owner='registry'):
        id = id or uid()
        body = {'workspace_id':ws,'scope_id':scope,'id':id,'kind':kind,'revision':1,**body}
        body['digest'] = digest(body)
        c.execute('INSERT INTO d2.entities VALUES(%s,%s,%s,%s,%s,%s,1,true)',
                  (kind,id,ws,scope,owner,Jsonb(body)))
        return id

    def insert(self, c, object_kind, owner, ws, scope, **values):
        kind=object_kind
        body = core(kind,owner,ws,scope,**values)
        id = body[OBJECTS[kind]['primary_key'][0]]
        immutable = kind not in {'Run','Task','Attempt','ExecutionOperation','ExecutionGrant','Artifact','Scope','Assessment'}
        c.execute('INSERT INTO d2.entities VALUES(%s,%s,%s,%s,%s,%s,%s,%s)',
                  (kind,id,ws,scope,owner,Jsonb(body),body.get('row_version',1),immutable))
        if kind in ['Run','Task','Attempt']:
            c.execute('INSERT INTO d2.events(event_id,kind,id,version,edge,fact) VALUES(%s,%s,%s,1,%s,%s)',(uid(),kind,id,'EX00',Jsonb({'fixed_plan':True,'server_created':True})))
        for field in OBJECTS[kind]['fields']:
            ref = field.get('reference')
            value = body.get(field['name'])
            if ref and value is not None:
                target_kind = ref['target']
                self.get(c,target_kind,value,ws,scope)
                c.execute('INSERT INTO d2.entity_links VALUES(%s,%s,%s,%s,%s,%s,%s)',
                          (kind,id,field['name'],target_kind,value,ws,scope))
        return body

    def principal(self, c, fp, role, *, scope=None):
        row = c.execute('SELECT * FROM d2.principals WHERE fingerprint=%s AND enabled', (fp,)).fetchone()
        if not row or row['role'] != role or (scope is not None and str(row['scope_id']) != scope):
            raise D2Error('IDENTITY_OR_SCOPE_DENIED')
        return str(row['workspace_id']),str(row['scope_id'])

    def revision(self, c, id, definition_kind, ws, scope):
        row = self.get(c,'RegisteredRevisionKey',id,ws,scope)
        expected = self.meta(c,'fixture')['revisions'][definition_kind]
        if row['definition_kind'] != definition_kind or row['namespace'] != 'd2/v1' or id != expected['id'] or row['digest'] != expected['digest']:
            raise D2Error('REVISION_TYPE_OR_DIGEST_MISMATCH')
        return row

    # 配置恰好三文件且摘要、固定配方及目标源码相符，不通过声明更换执行目标。
    def config(self):
        folder = regular_path(Path(self.settings['project_config']),directory=True)
        if {p.name for p in folder.iterdir()} != {'startup.yaml','business_rules.yaml','identity_data.yaml'}:
            raise D2Error('PROJECT_CONFIG_FILE_SET_INVALID')
        configs = {}
        for name in ['startup','business_rules','identity_data']:
            path = regular_path(folder/(name+'.yaml'))
            configs[name] = _decode(path.read_bytes())
        expected = self.settings['config_digests']
        if {name:sha(folder/(name+'.yaml')) for name in configs} != expected:
            raise D2Error('FROZEN_PROJECT_CONFIG_CHANGED')
        start = configs['startup']
        recipe = self.settings['recipe']
        if start != {'schema':'startup/v1','profile':'d2-local-windows-v1','recipe':recipe}:
            raise D2Error('STARTUP_RECIPE_INVALID')
        if configs['business_rules'] != self.settings['business_rules'] or configs['identity_data'] != self.settings['identity_data']:
            raise D2Error('RULES_OR_IDENTITY_BINDING_INVALID')
        if sha(regular_path(Path(recipe['script_path']))) != recipe['script_sha256']:
            raise D2Error('TARGET_SOURCE_CHANGED')
        return configs

    # 只准备固定计划输入；已有Run的Scope不因配方变化被静默替换，旧准备事实保留。
    def bootstrap(self):
        self.config()
        with self.connect() as c:
            if c.execute("SELECT 1 FROM d2.meta WHERE key='fixture'").fetchone():
                previous=self.meta(c,'fixture')
                snapshot=self.get(c,'TargetSnapshot',previous['target_snapshot_id'],previous['workspace_id'],previous['scope_id'])
                if snapshot['snapshot_body']==self.settings['recipe']:
                    return previous
                if c.execute('SELECT 1 FROM d2.runs WHERE scope_id=%s',(previous['scope_id'],)).fetchone():
                    raise D2Error('FIXTURE_CHANGE_REQUIRES_NEW_APPROVED_PLAN')
                # Before any Run, retain the unsuitable prepared snapshot and
                # retire its Scope; create new immutable planning inputs below.
                old=self.get(c,'Scope',previous['scope_id'],previous['workspace_id'],previous['scope_id'],lock=True)
                retired={**old,'disabled_at':utcnow(),'row_version':old['row_version']+1}
                validate('Scope',retired,'scope_service')
                c.execute("UPDATE d2.entities SET body=%s,version=version+1 WHERE kind='Scope' AND id=%s AND version=%s",(Jsonb(retired),old['scope_id'],old['row_version']))
                c.execute('INSERT INTO d2.meta VALUES(%s,%s)',('prepared_fixture_history:'+old['scope_id'],Jsonb(previous)))
            ws, scope = uid(),uid()
            self.support(c,'WorkspaceKey',ws,scope,{'name':'D2 controlled workspace'},id=ws,owner='scope_service')
            project = self.support(c,'ProjectKey',ws,scope,{'name':'D2 controlled API'},owner='scope_service')
            revisions = {}
            for name in ['policy','driver','check','observation_schema','retention']:
                id = self.support(c,'RegisteredRevisionKey',ws,scope,{'definition_kind':name,'namespace':'d2/v1','definition':{'profile':'d2-local-windows-v1','type':name}},owner='revision_registry')
                revisions[name] = {'id':id,'digest':self.get(c,'RegisteredRevisionKey',id,ws,scope)['digest']}
            self.insert(c,'Scope','scope_service',ws,scope,scope_id=scope,scope_kind='project',project_id=project,policy_revision_ref=revisions['policy']['id'])
            provenance = self.support(c,'ProvenanceKey',ws,scope,{'origin':'signed_supervisor_capture','receipt_public_key_sha256':sha(self.settings['receipt_public_key'])},owner='evidence_service')
            assurance = self.support(c,'SourceAssuranceKey',ws,scope,{'profile':'trusted_local_supervisor','limitations':['same Windows host','no independent reviewer','no untrusted code isolation']},owner='evidence_service')
            source = self.support(c,'IntakeRecordKey',ws,scope,{'config_digests':self.settings['config_digests']},owner='intake_service')
            target = self.support(c,'TargetKey',ws,scope,{'resource_key':'loopback-tcp:18761','recipe':self.settings['recipe']},owner='target_service')
            snapshot = self.insert(c,'TargetSnapshot','target_service',ws,scope,target_id=target,snapshot_kind='controlled_source',source_ref=source,snapshot_body=self.settings['recipe'],provenance_ref=provenance)
            target_set = self.support(c,'TargetSetKey',ws,scope,{'snapshot_ids':[snapshot['target_snapshot_id']]},owner='target_service')
            assessment = self.insert(c,'Assessment','assessment_service',ws,scope,assessment_kind='quality',purpose='D2 one HTTP observation',initial_target_set_ref=target_set,idempotency_key='D2-fixed-assessment')
            budget = self.support(c,'BudgetEnvelopeKey',ws,scope,{'start_unit':1,'http_request_unit':6,'levels':['Task','Run','Assessment','Scope','Workspace']},owner='budget_service')
            plan = self.insert(c,'PlanSpec','plan_service',ws,scope,assessment_id=assessment['assessment_id'],kind='quality',spec_body=self.settings['business_rules'],policy_revision_ref=revisions['policy']['id'],budget_envelope_ref=budget,idempotency_key='D2-fixed-plan')
            requirement = self.support(c,'EvidenceRequirementKey',ws,scope,{'namespace':'d2/v1','definition_kind':'http_four_files','required':['request.json','response.json','body.sha256','meta.json'],'execution_receipt':True},owner='evidence_service')
            expected = self.support(c,'ExpectedSourceKey',ws,scope,{'source_ref':source,'sha256':self.settings['recipe']['script_sha256'],'meaning':'reviewed health protocol, not a business quality assertion'},owner='plan_service')
            check = self.insert(c,'CheckSpec','plan_service',ws,scope,plan_spec_id=plan['plan_spec_id'],check_key='controlled_health_observation',check_definition_ref=revisions['check']['id'],evidence_profile_ref=requirement,expected_source_ref=expected,driver_revision_ref=revisions['driver']['id'],check_body=self.settings['business_rules']['checks'][0])
            supervisor_id = self.support(c,'PrincipalRef',ws,scope,{'fingerprint':self.settings['supervisor_fingerprint'],'role':'supervisor'},owner='identity_service')
            for role,fp in [('operator',self.settings['operator_fingerprint']),('supervisor',self.settings['supervisor_fingerprint'])]:
                c.execute('INSERT INTO d2.principals VALUES(%s,%s,%s,%s,true) ON CONFLICT(fingerprint) DO UPDATE SET role=EXCLUDED.role,workspace_id=EXCLUDED.workspace_id,scope_id=EXCLUDED.scope_id,enabled=true',(fp,role,ws,scope))
            fixture = dict(workspace_id=ws,scope_id=scope,assessment_id=assessment['assessment_id'],plan_spec_id=plan['plan_spec_id'],check_spec_id=check['check_spec_id'],target_snapshot_id=snapshot['target_snapshot_id'],target_ref=self.settings['recipe']['target_ref'],provenance_ref=provenance,source_assurance_ref=assurance,supervisor_id=supervisor_id,revisions=revisions,resource_key='loopback-tcp:18761')
            c.execute('INSERT INTO d2.meta VALUES(%s,%s) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value',('fixture',Jsonb(fixture)))
            c.execute('INSERT INTO d2.meta VALUES(%s,%s) ON CONFLICT DO NOTHING',('generation',Jsonb(1)))
            return fixture

    # 状态边先经契约验证，再以row_version做CAS并追加事件；CAS本身不等于运行期世代屏障。
    def update(self,c,kind,body,edge,fact,**changes):
        from .d2_contract import assert_transition
        assert_transition(kind,body,edge,changes)
        if kind=='ExecutionOperation':
            attempt=self.get(c,'Attempt',body['attempt_id'],body['workspace_id'],body['scope_id'])
            if changes.get('execution_state')!=attempt['execution_state']:
                raise D2Error('OPERATION_MIRROR_MISMATCH')
        owner = 'supervisor' if kind == 'ExecutionOperation' else 'orchestrator'
        previous = body['row_version']
        after = {**body,**changes,'row_version':previous+1}
        validate(kind,after,owner)
        result = c.execute('UPDATE d2.entities SET body=%s,version=%s WHERE kind=%s AND id=%s AND version=%s',
                          (Jsonb(after),previous+1,kind,body[OBJECTS[kind]['primary_key'][0]],previous))
        if result.rowcount != 1:
            raise D2Error('CAS_MISMATCH')
        c.execute('INSERT INTO d2.events(event_id,kind,id,version,edge,fact) VALUES(%s,%s,%s,%s,%s,%s)',
                  (uid(),kind,body[OBJECTS[kind]['primary_key'][0]],previous+1,edge,Jsonb(fact)))
        return after

    # 事务内固定本次Run对象、授权、五层预算及目标锁，最后写outbox；不在准入事务里派发外部动作。
    def admit(self,fp,payload):
        if set(payload) != {'idempotency_key','plan_spec_id','scope_id','center'} or payload['center'] not in ['quality','security'] or not isinstance(payload['idempotency_key'],str) or not 1<=len(payload['idempotency_key'])<=128:
            raise D2Error('RUN_COMMAND_INVALID')
        self.config()
        verify_release(Path(self.settings['platform_root']),Path(self.settings['baseline_path']))
        with self.connect() as c:
            ws, scope = self.principal(c,fp,'operator',scope=payload['scope_id'])
            # One Scope root lock serializes admission; shared parent accounts are locked below.
            scope_body = self.get(c,'Scope',scope,ws,scope,lock=True)
            if scope_body['disabled_at'] is not None:
                raise D2Error('SCOPE_DISABLED')
            existing = c.execute('SELECT * FROM d2.commands WHERE fingerprint=%s AND idempotency_key=%s',(fp,payload['idempotency_key'])).fetchone()
            if existing:
                if existing['digest'] != digest(payload):
                    raise D2Error('IDEMPOTENCY_PAYLOAD_MISMATCH')
                return existing['result']
            f = self.meta(c,'fixture')
            plan = self.get(c,'PlanSpec',payload['plan_spec_id'],ws,scope)
            check = self.get(c,'CheckSpec',f['check_spec_id'],ws,scope)
            if plan['plan_spec_id'] != f['plan_spec_id'] or check['plan_spec_id'] != plan['plan_spec_id']:
                raise D2Error('PLAN_PARENT_MISMATCH')
            for name, ref in f['revisions'].items():
                self.revision(c,ref['id'],name,ws,scope)
            for ref,name in [(scope_body['policy_revision_ref'],'policy'),(plan['policy_revision_ref'],'policy'),(check['driver_revision_ref'],'driver'),(check['check_definition_ref'],'check')]:
                self.revision(c,ref,name,ws,scope)
            if plan['assessment_id']!=f['assessment_id'] or check['check_body']!=self.settings['business_rules']['checks'][0]:
                raise D2Error('PLAN_OR_CHECK_BINDING_MISMATCH')
            if c.execute('SELECT 1 FROM d2.target_locks WHERE resource_key=%s',(f['resource_key'],)).fetchone():
                raise D2Error('TARGET_CONFLICT')
            if payload['center'] != 'quality':
                raise D2Error('SECURITY_EXECUTOR_NOT_IN_D2')
            run_id,task_id,attempt_id,operation_id = uid(),uid(),uid(),uid()
            generation = self.meta(c,'generation')
            identity = self.support(c,'IdentityBindingKey',ws,scope,{'identity':'anonymous','credential_source':None,'target_snapshot_id':f['target_snapshot_id'],'auth_context':{'kind':'anonymous','state':'active','expires_at':(datetime.now(timezone.utc)+timedelta(seconds=90)).isoformat()}},owner='grant_service')
            env = self.support(c,'EnvironmentBindingKey',ws,scope,{'profile':'d2-local-windows-v1','interpreter':self.settings['recipe']['interpreter'],'config_digests':self.settings['config_digests']},owner='supervisor')
            backend = self.support(c,'ExecutionBackendKey',ws,scope,{'profile':'d2-local-windows-v1','holder_ref':f['supervisor_id']},owner='supervisor')
            compiled = self.support(c,'CompiledPlanKey',ws,scope,{'plan_spec_id':plan['plan_spec_id'],'plan_digest':plan['content_digest'],'nodes':[{'key':'health','check_spec_id':check['check_spec_id']}],'edges':[]},owner='compiler')
            binding = self.support(c,'RunBindingSetKey',ws,scope,{'plan_spec_id':plan['plan_spec_id'],'compiled_plan_ref':compiled,'target_snapshot_id':f['target_snapshot_id'],'identity_ref':identity,'environment_ref':env,'data_refs':[]},owner='orchestrator')
            run = self.insert(c,'Run','orchestrator',ws,scope,run_id=run_id,assessment_id=f['assessment_id'],plan_spec_id=plan['plan_spec_id'],compiled_plan_ref=compiled,binding_set_ref=binding,idempotency_key=payload['idempotency_key'])
            task = self.insert(c,'Task','orchestrator',ws,scope,task_id=task_id,run_id=run_id,plan_spec_id=plan['plan_spec_id'],check_spec_id=check['check_spec_id'],graph_node_key='health')
            attempt = self.insert(c,'Attempt','orchestrator',ws,scope,attempt_id=attempt_id,task_id=task_id,attempt_no=1,operation_id=operation_id)
            manifest = {k:f[k] for k in ['workspace_id','scope_id','target_snapshot_id','target_ref','provenance_ref','source_assurance_ref']}
            manifest.update(profile='d2-local-windows-v1',run_id=run_id,task_id=task_id,attempt_id=attempt_id,operation_id=operation_id,instance_id=uid(),generation=generation,recipe=self.settings['recipe'],driver_revision=f['revisions']['driver']['id'],identity_ref=identity,compiled_plan_ref=compiled,binding_set_ref=binding,backend_binding_ref=backend)
            manifest_id = self.support(c,'ExecutionManifestKey',ws,scope,{'manifest':manifest,'manifest_digest':digest(manifest)},owner='compiler')
            proxy = self.support(c,'ProxyPolicyBindingKey',ws,scope,{'manifest_ref':manifest_id,'host':'127.0.0.1','port':18761,'method':'GET','path':'/health','redirects':False},owner='compiler')
            quota = self.support(c,'QuotaKey',ws,scope,{'attempt_id':attempt_id,'start':1,'probe':5,'check':1},owner='grant_service')
            reservation = self.support(c,'BudgetReservationKey',ws,scope,{'run_id':run_id,'units':{'start_unit':1,'http_request_unit':6}},owner='budget_service')
            now = datetime.now(timezone.utc)
            lease = self.support(c,'JobLeaseKey',ws,scope,{'attempt_id':attempt_id,'holder_ref':f['supervisor_id'],'generation':generation,'expires_at':(now+timedelta(seconds=90)).isoformat(),'state':'active'},owner='orchestrator')
            grant = self.insert(c,'ExecutionGrant','grant_service',ws,scope,attempt_id=attempt_id,manifest_ref=manifest_id,manifest_digest=digest(manifest),proxy_policy_binding_id=proxy,holder_ref=f['supervisor_id'],control_generation=generation,not_before=now.isoformat(),expires_at=(now+timedelta(seconds=60)).isoformat(),quota_ref=quota,budget_reservation_ref=reservation,idempotency_key=operation_id)
            token_body = {k:manifest[k] for k in ['workspace_id','scope_id','run_id','attempt_id','operation_id','generation']}
            token_body.update(grant_id=grant['grant_id'],manifest_digest=digest(manifest),holder_fingerprint=self.settings['supervisor_fingerprint'],audience='d2-supervisor',not_before=grant['not_before'],expires_at=grant['expires_at'])
            token = sign(token_body,self.settings['grant_private_key'])
            c.execute('INSERT INTO d2.runs(run_id,workspace_id,scope_id,manifest,token,resource_key) VALUES(%s,%s,%s,%s,%s,%s)',(run_id,ws,scope,Jsonb(manifest),Jsonb(token),f['resource_key']))
            c.execute('INSERT INTO d2.target_locks VALUES(%s,%s,false)',(f['resource_key'],run_id))
            for level,account in sorted([('Task',task_id),('Run',run_id),('Assessment',f['assessment_id']),('Scope',scope),('Workspace',ws)]):
                for unit,amount in [('http_request_unit',6),('start_unit',1)]:
                    ceiling = amount if level in ['Task','Run'] else 10000
                    c.execute('INSERT INTO d2.accounts(workspace_id,scope_id,level,account_id,unit,ceiling) VALUES(%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING',(ws,scope,level,account,unit,ceiling))
                    row = c.execute('SELECT * FROM d2.accounts WHERE workspace_id=%s AND scope_id=%s AND level=%s AND account_id=%s AND unit=%s FOR UPDATE',(ws,scope,level,account,unit)).fetchone()
                    if row['reserved']+row['consumed']+amount > row['ceiling']:
                        raise D2Error('BUDGET_EXHAUSTED:'+level+':'+unit)
                    c.execute('UPDATE d2.accounts SET reserved=reserved+%s WHERE workspace_id=%s AND scope_id=%s AND level=%s AND account_id=%s AND unit=%s',(amount,ws,scope,level,account,unit))
                    c.execute('INSERT INTO d2.reservations(run_id,workspace_id,scope_id,level,account_id,unit,amount) VALUES(%s,%s,%s,%s,%s,%s,%s)',(run_id,ws,scope,level,account,unit,amount))
            attempt=self.update(c,'Attempt',attempt,'EXQ_preparing',{'grant_id':grant['grant_id'],'lease_ref':lease},execution_state='preparing',active_grant_id=grant['grant_id'],job_lease_ref=lease)
            task=self.update(c,'Task',task,'EXQ_preparing',{'active_attempt_id':attempt_id},execution_state='preparing',active_attempt_id=attempt_id)
            run=self.update(c,'Run',run,'EXRUN_preparing',{'unique_task_ids':[task_id]},execution_state='preparing')
            for kind,obj in [('Attempt',attempt),('Task',task),('Run',run)]:
                self.update(c,kind,obj,'CL_need',{'resource_manifest':manifest_id},cleanup_state='pending')
            # Circular nullable links are installed only after all parents exist.
            for kind,id,field,targetkind,targetid in [('Attempt',attempt_id,'active_grant_id','ExecutionGrant',grant['grant_id']),('Attempt',attempt_id,'job_lease_ref','JobLeaseKey',lease),('Task',task_id,'active_attempt_id','Attempt',attempt_id)]:
                c.execute('INSERT INTO d2.entity_links VALUES(%s,%s,%s,%s,%s,%s,%s)',(kind,id,field,targetkind,targetid,ws,scope))
            event_id = uid()
            c.execute('INSERT INTO d2.outbox(event_id,run_id,payload) VALUES(%s,%s,%s)',(event_id,run_id,Jsonb({'manifest':manifest,'token':token})))
            result = dict(ok=True,run_id=run_id,task_id=task_id,attempt_id=attempt_id,operation_id=operation_id,event_id=event_id)
            c.execute('INSERT INTO d2.commands VALUES(%s,%s,%s,%s)',(fp,payload['idempotency_key'],digest(payload),Jsonb(result)))
            return result

    # 核签名、持有者、manifest与父对象，活动动作另核grant／lease／身份期限及当前generation。
    def authorized_operation(self,c,fp,token,operation_id,*,active=True):
        ws,scope = self.principal(c,fp,'supervisor')
        body = verify(token,self.settings['grant_public_key'])
        if body.get('holder_fingerprint') != fp or body.get('audience') != 'd2-supervisor' or body.get('operation_id') != operation_id:
            raise D2Error('TOKEN_HOLDER_OR_BINDING_INVALID')
        row = c.execute('SELECT * FROM d2.runs WHERE run_id=%s AND workspace_id=%s AND scope_id=%s FOR UPDATE',(body.get('run_id'),ws,scope)).fetchone()
        if not row or row['token'] != token:
            raise D2Error('TOKEN_BINDING_INVALID')
        m = row['manifest']
        for field in ['workspace_id','scope_id','run_id','attempt_id','operation_id','generation']:
            if body.get(field) != m[field]:
                raise D2Error('TOKEN_BINDING_INVALID')
        if body['manifest_digest'] != digest(m):
            raise D2Error('MANIFEST_DIGEST_MISMATCH')
        attempt = self.get(c,'Attempt',m['attempt_id'],ws,scope)
        grant = self.get(c,'ExecutionGrant',body['grant_id'],ws,scope)
        lease = self.get(c,'JobLeaseKey',attempt['job_lease_ref'],ws,scope)
        if grant['attempt_id'] != m['attempt_id'] or grant['grant_id'] != attempt['active_grant_id'] or lease['attempt_id'] != m['attempt_id']:
            raise D2Error('GRANT_LEASE_PARENT_MISMATCH')
        if active:
            now = datetime.now(timezone.utc)
            if grant['grant_state'] != 'active' or not datetime.fromisoformat(grant['not_before'])<=now<datetime.fromisoformat(grant['expires_at']):
                raise D2Error('GRANT_INACTIVE')
            if lease['state'] != 'active' or now>=datetime.fromisoformat(lease['expires_at']):
                raise D2Error('LEASE_INACTIVE')
            identity=self.get(c,'IdentityBindingKey',m['identity_ref'],ws,scope)
            auth=identity.get('auth_context',{})
            if identity.get('identity')!='anonymous' or identity.get('target_snapshot_id')!=m['target_snapshot_id'] or auth.get('state')!='active' or now>=datetime.fromisoformat(auth['expires_at']):
                raise D2Error('AUTH_CONTEXT_INACTIVE')
            quota=self.get(c,'QuotaKey',grant['quota_ref'],ws,scope)
            if quota.get('attempt_id')!=m['attempt_id'] or {k:quota.get(k) for k in ['start','probe','check']}!={'start':1,'probe':5,'check':1}:
                raise D2Error('QUOTA_BINDING_INVALID')
            if self.meta(c,'generation') != body['generation']:
                raise D2Error('CONTROL_GENERATION_MISMATCH')
            if attempt['execution_state'] != 'preparing':
                raise D2Error('ATTEMPT_NOT_EXECUTABLE')
        return row,m,attempt,grant

    # 稳定operation只允许首次领取执行；重放只回claim=false，不产生第二次业务启动权。
    def register(self,fp,payload):
        with self.connect() as c:
            row,m,attempt,grant = self.authorized_operation(c,fp,payload['token'],payload['manifest']['operation_id'])
            if payload['manifest'] != m:
                raise D2Error('MANIFEST_PAYLOAD_MISMATCH')
            old = c.execute('SELECT * FROM d2.operations WHERE operation_id=%s FOR UPDATE',(m['operation_id'],)).fetchone()
            if old:
                return {'operation_id':m['operation_id'],'claim':False}
            c.execute('INSERT INTO d2.operations(operation_id,run_id,attempt_id,manifest_digest,claimed) VALUES(%s,%s,%s,%s,true)',(m['operation_id'],m['run_id'],m['attempt_id'],digest(m)))
            self.insert(c,'ExecutionOperation','supervisor',m['workspace_id'],m['scope_id'],operation_id=m['operation_id'],attempt_id=m['attempt_id'],backend_binding_ref=m['backend_binding_ref'],manifest_ref=grant['manifest_ref'],manifest_digest=digest(m),execution_state='preparing',start_requested_at=utcnow())
            return {'operation_id':m['operation_id'],'claim':True}

    # 固定动作顺序与序号先在事务内扣五层预算；已记动作返回execute=false，不能凭旧扣账再发送。
    def action(self,fp,payload):
        with self.connect() as c:
            row,m,attempt,grant = self.authorized_operation(c,fp,payload['token'],payload['operation_id'])
            kind = payload.get('kind')
            match = re.fullmatch(re.escape(m['operation_id'])+':'+str(kind)+r':([1-5])',payload.get('action_key',''))
            if kind not in ['start','probe','check'] or not match or (kind != 'probe' and match[1] != '1'):
                raise D2Error('ACTION_NOT_IN_MANIFEST')
            ordinal = int(match[1])
            op = c.execute('SELECT * FROM d2.operations WHERE operation_id=%s',(m['operation_id'],)).fetchone()
            if not op or not op['claimed']:
                raise D2Error('OPERATION_NOT_CLAIMED')
            old = c.execute('SELECT * FROM d2.actions WHERE operation_id=%s AND kind=%s AND ordinal=%s',(m['operation_id'],kind,ordinal)).fetchone()
            if old:
                return {'allowed':True,'execute':False,'action_id':str(old['action_id'])}
            prior = c.execute('SELECT kind,ordinal FROM d2.actions WHERE operation_id=%s',(m['operation_id'],)).fetchall()
            if kind != 'start' and not any(p['kind']=='start' for p in prior):
                raise D2Error('ACTION_ORDER_INVALID')
            if kind == 'probe' and (any(p['kind']=='check' for p in prior) or ordinal != 1+sum(p['kind']=='probe' for p in prior)):
                raise D2Error('ACTION_ORDER_INVALID')
            if kind == 'check' and not any(p['kind']=='probe' for p in prior):
                raise D2Error('ACTION_ORDER_INVALID')
            unit = 'start_unit' if kind=='start' else 'http_request_unit'
            reservations = c.execute('SELECT * FROM d2.reservations WHERE run_id=%s AND unit=%s ORDER BY level FOR UPDATE',(m['run_id'],unit)).fetchall()
            if len(reservations)!=5 or any(r['settled'] or r['used']>=r['amount'] for r in reservations):
                raise D2Error('ACTION_BUDGET_UNAVAILABLE')
            for r in reservations:
                c.execute('UPDATE d2.accounts SET reserved=reserved-1,consumed=consumed+1 WHERE workspace_id=%s AND scope_id=%s AND level=%s AND account_id=%s AND unit=%s',(r['workspace_id'],r['scope_id'],r['level'],r['account_id'],unit))
            c.execute('UPDATE d2.reservations SET used=used+1 WHERE run_id=%s AND unit=%s',(m['run_id'],unit))
            action_id = uid()
            c.execute('INSERT INTO d2.actions(operation_id,kind,ordinal,action_id) VALUES(%s,%s,%s,%s)',(m['operation_id'],kind,ordinal,action_id))
            return {'allowed':True,'execute':True,'action_id':action_id}

    # 签名与绑定仅是第一门，动作集合、捕获及清理事实完整才推进收集态。
    def receipt(self,fp,envelope):
        body = verify(envelope,self.settings['receipt_public_key'])
        with self.connect() as c:
            ws,scope = self.principal(c,fp,'supervisor')
            row = c.execute('SELECT * FROM d2.runs WHERE run_id=%s AND workspace_id=%s AND scope_id=%s FOR UPDATE',(body.get('run_id'),ws,scope)).fetchone()
            if not row:
                raise D2Error('RECEIPT_SCOPE_INVALID')
            m = row['manifest']
            for field in ['workspace_id','scope_id','run_id','task_id','attempt_id','operation_id','target_snapshot_id','instance_id','target_ref','driver_revision','provenance_ref','source_assurance_ref','identity_ref']:
                if body.get(field) != m[field]:
                    raise D2Error('RECEIPT_PARENT_OR_SOURCE_MISMATCH')
            if body.get('manifest_digest') != digest(m):
                raise D2Error('RECEIPT_MANIFEST_MISMATCH')
            old = c.execute('SELECT * FROM d2.receipts WHERE operation_id=%s',(m['operation_id'],)).fetchone()
            if old:
                if old['digest'] != digest(envelope):
                    raise D2Error('RECEIPT_REPLAY_PAYLOAD_MISMATCH')
                return {'accepted':True,'replayed':True}
            actions = c.execute('SELECT kind,count(*) AS n FROM d2.actions WHERE operation_id=%s GROUP BY kind',(m['operation_id'],)).fetchall()
            counts = {a['kind']:a['n'] for a in actions}
            if body.get('status') != 'finished' or body.get('check_count') != 1 or counts.get('check') != 1 or counts.get('start') != 1 or counts.get('probe',0) != body.get('probe_count') or not body.get('cleanup',{}).get('confirmed'):
                raise D2Error('COMPLETION_FACTS_INCOMPLETE')
            if not body.get('process') or not body.get('started_at') or not body.get('finished_at') or body['request'].get('actually_sent') is not True:
                raise D2Error('EXECUTION_RECEIPT_INCOMPLETE')
            self.validate_receipt_facts(c,body,m)
            c.execute('INSERT INTO d2.receipts(operation_id,envelope,digest) VALUES(%s,%s,%s)',(m['operation_id'],Jsonb(envelope),digest(envelope)))
            attempt = self.get(c,'Attempt',m['attempt_id'],ws,scope,lock=True)
            task = self.get(c,'Task',m['task_id'],ws,scope,lock=True)
            run = self.get(c,'Run',m['run_id'],ws,scope,lock=True)
            fact = {'receipt_digest':digest(envelope),'occurred_at':body['started_at']}
            running=[]
            for kind,obj in [('Attempt',attempt),('Task',task)]:
                running.append((kind,self.update(c,kind,obj,'EXP_running',fact,execution_state='running',**({'started_at':body['started_at']} if kind=='Attempt' else {}))))
            self.assert_children(c,m,'running')
            run = self.update(c,'Run',run,'EXRUN_running',fact,execution_state='running')
            for kind,obj in running:
                self.update(c,kind,obj,'EXR_collect',{'receipt_digest':digest(envelope),'occurred_at':body['finished_at']},execution_state='collecting')
            self.assert_children(c,m,'collecting')
            self.update(c,'Run',run,'EXRUN_collecting',{'unique_task_ids':[m['task_id']]},execution_state='collecting')
            op = self.get(c,'ExecutionOperation',m['operation_id'],ws,scope,lock=True)
            self.update(c,'ExecutionOperation',op,'supervisor_receipt',fact,execution_state='collecting',run_handle=str(body['process']['ownership']['pid']),start_acknowledged_at=body['started_at'],confirmed_ended_at=body['finished_at'],provider_state_raw={'status':'finished','receipt_digest':digest(envelope)})
            return {'accepted':True,'replayed':False}

    def assert_children(self,c,m,state):
        ws,scope=m['workspace_id'],m['scope_id']
        tasks=c.execute("SELECT body FROM d2.entities WHERE kind='Task' AND workspace_id=%s AND scope_id=%s AND body->>'run_id'=%s",(ws,scope,m['run_id'])).fetchall()
        attempts=c.execute("SELECT body FROM d2.entities WHERE kind='Attempt' AND workspace_id=%s AND scope_id=%s AND body->>'task_id'=%s",(ws,scope,m['task_id'])).fetchall()
        if len(tasks)!=1 or len(attempts)!=1 or tasks[0]['body']['task_id']!=m['task_id'] or tasks[0]['body']['active_attempt_id']!=m['attempt_id'] or attempts[0]['body']['attempt_id']!=m['attempt_id'] or any(row['body']['execution_state']!=state for row in tasks+attempts):
            raise D2Error('CHILD_AGGREGATION_FACTS_INVALID')

    # 核原PID创建时间／命令／监听、时序、正文摘要及动作ID集合，不能只信监督者的finished标签。
    def validate_receipt_facts(self,c,body,m):
        import base64
        try:
            owned=body['process']['ownership']; actual=body['process']['started_observation']
            expected=m['recipe']
            if type(owned['pid']) is not int or owned['pid']<=0 or type(owned['create_time']) not in (int,float):
                raise ValueError
            if actual['pid']!=owned['pid'] or actual['create_time']!=owned['create_time'] or actual['argv']!=[expected['interpreter'],'-B',expected['script_path']]:
                raise ValueError
            if Path(actual['exe']).resolve()!=Path(expected['interpreter']).resolve() or Path(actual['cwd']).resolve()!=Path(expected['cwd']).resolve():
                raise ValueError
            ports=body['process']['listener_observation']
            if not ports or any(p['pid']!=owned['pid'] or p['host']!='127.0.0.1' or p['port']!=18761 for p in ports):
                raise ValueError
            times=[datetime.fromisoformat(body[k]) for k in ['started_at','ready_at','finished_at','received_at']]
            if any(t.tzinfo is None for t in times) or times!=sorted(times) or times[-1]>datetime.now(timezone.utc)+timedelta(seconds=2):
                raise ValueError
            attempts=body['cleanup']['attempts']
            if not attempts or attempts[-1]['confirmed'] is not True:
                raise ValueError
            stop=attempts[-1]['observation']
            if stop['pid']!=owned['pid'] or stop['create_time']!=owned['create_time'] or stop.get('original_process_absent') is not True or stop.get('original_listener_absent') is not True:
                raise ValueError
            raw=base64.b64decode(body['response_body_b64'],validate=True)
            health=json.loads(raw)
            if health != {'status':'ready','instance_id':m['instance_id'],'target_ref':m['target_ref'],'pid':owned['pid'],'initialized':True}:
                raise ValueError
            response=body['response']
            if response['status']!=200 or response['body_sha256']!=hashlib.sha256(raw).hexdigest() or response['captured_bytes']!=len(raw) or response['body_complete'] is not True:
                raise ValueError
            recorded=c.execute('SELECT * FROM d2.actions WHERE operation_id=%s',(m['operation_id'],)).fetchall()
            facts=body['actions']
            if len(facts)!=len(recorded) or {(a['kind'],a['ordinal'],a['action_id']) for a in facts}!={(a['kind'],a['ordinal'],str(a['action_id'])) for a in recorded}:
                raise ValueError
            if any(a['allowed'] is not True or a['execute'] is not True for a in facts):
                raise ValueError
        except (KeyError,TypeError,ValueError):
            raise D2Error('SUPERVISOR_FACTS_INVALID') from None

    # outbox事务先提交再远程派发；已有回执可补ACK，但不重新执行业务。
    def deliver(self,fp,run_id):
        with self.connect() as c:
            ws,scope=self.principal(c,fp,'operator')
            self.get(c,'Run',run_id,ws,scope)
            out=c.execute('SELECT * FROM d2.outbox WHERE run_id=%s FOR UPDATE',(run_id,)).fetchone()
            if out['acknowledged']:
                return {'ok':True,'acknowledged':True,'replayed':True}
            if c.execute('SELECT 1 FROM d2.receipts WHERE operation_id=%s',(out['payload']['manifest']['operation_id'],)).fetchone():
                c.execute('UPDATE d2.outbox SET acknowledged=true WHERE event_id=%s',(out['event_id'],))
                return {'ok':True,'acknowledged':True,'replayed':True,'recovered_from_committed_receipt':True}
            c.execute('UPDATE d2.outbox SET deliveries=deliveries+1 WHERE event_id=%s',(out['event_id'],))
            payload=out['payload']
        # External dispatch is after producer/claim transaction commits.
        result=mtls_post(self.settings['supervisor_url'],'/dispatch',payload,self.settings['cert'],self.settings['key'],self.settings['ca'])
        with self.connect() as c:
            receipt=c.execute('SELECT 1 FROM d2.receipts WHERE operation_id=%s',(payload['manifest']['operation_id'],)).fetchone()
            if not receipt:
                raise D2Error('DISPATCH_RECEIPT_NOT_COMMITTED')
            c.execute('UPDATE d2.outbox SET acknowledged=true WHERE event_id=%s',(out['event_id'],))
        return {'ok':True,'acknowledged':True,'status':result.get('status')}

    # 文件先封存后DB owner提交Artifact／Observation与状态、结算及解锁；失败的暂存／孤立文件继续保留。
    def commit(self,fp,run_id,*,failpoint=None):
        with self.connect() as c:
            ws,scope = self.principal(c,fp,'operator')
            runrow = c.execute('SELECT * FROM d2.runs WHERE run_id=%s AND workspace_id=%s AND scope_id=%s',(run_id,ws,scope)).fetchone()
            if not runrow:
                raise D2Error('RUN_SCOPE_DENIED')
            old = c.execute('SELECT * FROM d2.observation_index WHERE run_id=%s',(run_id,)).fetchone()
            if old:
                return {'observation_id':str(old['observation_id']),'reference':old['reference'],'replayed':True}
            m = runrow['manifest']
            receipt = c.execute('SELECT * FROM d2.receipts WHERE operation_id=%s',(m['operation_id'],)).fetchone()
            if not receipt:
                raise D2Error('TRUSTED_RECEIPT_REQUIRED')
            body = verify(receipt['envelope'],self.settings['receipt_public_key'])
            intake=c.execute('SELECT * FROM d2.intakes WHERE run_id=%s',(run_id,)).fetchone()
        if intake:
            if intake['receipt_digest']!=receipt['digest']:
                raise D2Error('INTAKE_RECEIPT_MISMATCH')
            staged=intake['reference']
            if self.store.verify(staged)['available']:
                reference={k:v for k,v in staged.items() if k!='stage_path'}
            else:
                reference=self.store.finish(staged)
        else:
            staged=self.store.stage(body)
            if failpoint=='after_stage':
                raise D2Error('INJECTED_AFTER_STAGE')
            with self.connect() as c:
                self.principal(c,fp,'operator',scope=scope)
                c.execute('INSERT INTO d2.intakes VALUES(%s,%s,%s)',(run_id,receipt['digest'],Jsonb(staged)))
            reference=self.store.finish(staged)
        with self.connect() as c:
            self.principal(c,fp,'operator',scope=scope)
            run = self.get(c,'Run',run_id,ws,scope,lock=True)
            if c.execute('SELECT 1 FROM d2.observation_index WHERE run_id=%s',(run_id,)).fetchone():
                raise D2Error('CONCURRENT_COMMIT_ALREADY_RECORDED')
            for field,kind in [('attempt_id','Attempt'),('task_id','Task'),('target_snapshot_id','TargetSnapshot'),('identity_ref','IdentityBindingKey'),('provenance_ref','ProvenanceKey'),('source_assurance_ref','SourceAssuranceKey')]:
                self.get(c,kind,body[field],ws,scope)
            if failpoint == 'after_move':
                raise D2Error('INJECTED_AFTER_MOVE_BEFORE_DB_COMMIT')
            f = self.meta(c,'fixture')
            artifact_ids = []
            for item,artifact_id in zip(reference['files'],reference['artifact_ids']):
                version = self.support(c,'ObjectVersionKey',ws,scope,{'relative_path':reference['final_relative_path']+'/'+item['path'],'sha256':item['sha256'],'size_bytes':item['size_bytes']},owner='evidence_service')
                upload = self.support(c,'UploadSessionKey',ws,scope,{'run_id':run_id,'verified':True},owner='evidence_service')
                artifact = self.insert(c,'Artifact','evidence_service',ws,scope,artifact_id=artifact_id,artifact_state='committed',object_version_ref=version,upload_session_ref=upload,sha256=item['sha256'],size_bytes=item['size_bytes'],media_type='application/json' if item['path'].endswith('.json') else 'text/plain',provenance_ref=body['provenance_ref'],retention_policy_ref=f['revisions']['retention']['id'],committed_at=utcnow())
                artifact_ids.append(artifact['artifact_id'])
            artifact_set = self.support(c,'ArtifactSetKey',ws,scope,{'artifact_ids':artifact_ids,'reference':reference},owner='evidence_service')
            completion = self.support(c,'CompletionManifestKey',ws,scope,{'attempt_id':m['attempt_id'],'operation_id':m['operation_id'],'receipt_digest':receipt['digest'],'required_artifact_ids':artifact_ids,'cleanup':body['cleanup'],'reference':reference},owner='evidence_service')
            observation = self.insert(c,'Observation','evidence_service',ws,scope,origin_kind='platform_execution',attempt_id=m['attempt_id'],related_task_id=m['task_id'],target_snapshot_id=m['target_snapshot_id'],observed_by_ref=f['supervisor_id'],occurred_at=body.get('received_at'),committed_at=utcnow(),observation_schema_ref=f['revisions']['observation_schema']['id'],payload={'check_key':'controlled_health_observation','response':body['response'],'request':body['request'],'probe_count':body['probe_count'],'check_count':body['check_count'],'cleanup':body['cleanup'],'formal_verdict':None},artifact_set_ref=artifact_set,provenance_ref=m['provenance_ref'],source_assurance_ref=m['source_assurance_ref'])
            c.execute('INSERT INTO d2.observation_index(run_id,observation_id,reference) VALUES(%s,%s,%s)',(run_id,observation['observation_id'],Jsonb(reference)))
            if not self.store.verify(reference)['available']:
                raise D2Error('COMMITTED_BYTES_UNAVAILABLE')
            for kind,id in [('Attempt',m['attempt_id']),('Task',m['task_id']),('Run',run_id)]:
                obj = self.get(c,kind,id,ws,scope,lock=True)
                if obj['execution_state']!='collecting':
                    raise D2Error('COMPLETION_STATE_INVALID')
                extra = {'completion_manifest_ref':completion} if kind=='Attempt' else {}
                if kind=='Run':
                    self.assert_children(c,m,'completed')
                obj=self.update(c,kind,obj,'CL_done',{'cleanup_receipt_digest':receipt['digest'],'completion_manifest_ref':completion},cleanup_state='cleaned')
                self.update(c,kind,obj,'EXC_complete',{'committed_observation_id':observation['observation_id'],'completion_manifest_ref':completion,'unique_child_ids':[m['task_id']] if kind=='Run' else [m['attempt_id']]},execution_state='completed',ended_at=utcnow(),**extra)
            op=self.get(c,'ExecutionOperation',m['operation_id'],ws,scope,lock=True)
            self.update(c,'ExecutionOperation',op,'supervisor_receipt',{'derived_from_attempt':m['attempt_id'],'committed_observation_id':observation['observation_id']},execution_state='completed')
            c.execute('INSERT INTO d2.entity_links VALUES(%s,%s,%s,%s,%s,%s,%s)',('Attempt',m['attempt_id'],'completion_manifest_ref','CompletionManifestKey',completion,ws,scope))
            for r in c.execute('SELECT * FROM d2.reservations WHERE run_id=%s ORDER BY level,unit FOR UPDATE',(run_id,)).fetchall():
                c.execute('UPDATE d2.accounts SET reserved=reserved-%s WHERE workspace_id=%s AND scope_id=%s AND level=%s AND account_id=%s AND unit=%s',(r['amount']-r['used'],ws,scope,r['level'],r['account_id'],r['unit']))
            c.execute('UPDATE d2.reservations SET settled=true WHERE run_id=%s',(run_id,))
            c.execute('DELETE FROM d2.target_locks WHERE run_id=%s',(run_id,))
            return {'observation_id':observation['observation_id'],'reference':reference,'replayed':False}

    def report(self,fp,run_id):
        with self.connect() as c:
            ws,scope = self.principal(c,fp,'operator')
            run = self.get(c,'Run',run_id,ws,scope)
            row = c.execute('SELECT manifest FROM d2.runs WHERE run_id=%s',(run_id,)).fetchone()
            m = row['manifest']
            index = c.execute('SELECT * FROM d2.observation_index WHERE run_id=%s',(run_id,)).fetchone()
            observation = self.get(c,'Observation',str(index['observation_id']),ws,scope) if index else None
            verification = self.store.verify(index['reference']) if index else {'available':False,'reason':'NO_COMMITTED_OBSERVATION'}
            context=self.report_context(c,m,run,observation,verification)
            view = {**run,'task_id':m['task_id'],'attempt_id':m['attempt_id'],'operation_id':m['operation_id'],'check_key':'controlled_health_observation','cleanup':observation['payload']['cleanup'] if observation else {'attempts':[],'confirmed':False},'report_context':context}
            return {'run':view,'observation':observation,'verification':verification,'markdown':render_report(view,observation,verification)}

    # 报告从本Run历史不可变输入及监督签名跨度取事实，不用当前配置或目标时钟倒填历史。
    def report_context(self,c,m,run,observation,verification):
        """Resolve a read projection from this Run's immutable historical inputs.

        Current settings, a target's clock, and the test matrix timestamps are
        never substituted for the historical snapshot or signed execution span.
        """
        import base64
        ws,scope=m['workspace_id'],m['scope_id']
        snapshot=self.get(c,'TargetSnapshot',m['target_snapshot_id'],ws,scope)
        target=self.get(c,'TargetKey',snapshot['target_id'],ws,scope)
        task=self.get(c,'Task',m['task_id'],ws,scope)
        attempt=self.get(c,'Attempt',m['attempt_id'],ws,scope)
        check=self.get(c,'CheckSpec',task['check_spec_id'],ws,scope)
        if (task['run_id']!=run['run_id'] or task['plan_spec_id']!=run['plan_spec_id']
                or check['plan_spec_id']!=run['plan_spec_id'] or attempt['task_id']!=task['task_id']
                or snapshot['snapshot_body']!=m['recipe'] or target['recipe']!=m['recipe']):
            raise D2Error('REPORT_PARENT_OR_TARGET_BINDING_MISMATCH')
        body=check['check_body']
        expected={}
        if check['expected_source_ref'] is not None:
            source=self.get(c,'ExpectedSourceKey',check['expected_source_ref'],ws,scope)
            if (source['source_ref']!=snapshot['source_ref'] or source['sha256']!=m['recipe']['script_sha256']
                    or body.get('expected_source')!='reviewed-health-protocol'
                    or body.get('method')!='GET' or body.get('path')!='/health'):
                raise D2Error('REPORT_EXPECTED_SOURCE_BINDING_MISMATCH')
            expected={'method':body['method'],'path':body['path'],'status':body.get('expected_status'),
                      'initialized':True,'source_ref':check['expected_source_ref'],
                      'source_description':'reviewed health protocol and frozen check specification'}
        context={'target_name':target.get('name') or Path(snapshot['snapshot_body']['cwd']).name,
                 'target_ref':snapshot['snapshot_body']['target_ref'],
                 'target_snapshot_id':snapshot['target_snapshot_id'],'target_snapshot_at':snapshot['created_at'],
                 'target_revision_digest':snapshot['snapshot_body']['script_sha256'],
                 'profile':m['profile'],'identity_ref':m['identity_ref'],
                 'execution_platform_version':m.get('execution_platform_version'),
                 'execution_platform_baseline_sha256':m.get('execution_platform_baseline_sha256'),
                 'coverage':{'implemented_check_count':1,'scope':'当前已实现 HTTP 检查能力',
                             'source_ref':check['driver_revision_ref']},
                 'expected':expected,'actual':{},'started_at':None,'finished_at':None,
                 'retest':{'baseline_run_id':None,'reason':'本次为独立运行，无已绑定对比对象'}}
        identity=self.get(c,'IdentityBindingKey',m['identity_ref'],ws,scope)
        if identity['target_snapshot_id']!=m['target_snapshot_id']:
            raise D2Error('REPORT_IDENTITY_BINDING_MISMATCH')
        if observation is None or not verification.get('available'):
            return context
        if (observation['attempt_id']!=m['attempt_id'] or observation['related_task_id']!=m['task_id']
                or observation['target_snapshot_id']!=m['target_snapshot_id']):
            raise D2Error('REPORT_OBSERVATION_BINDING_MISMATCH')
        row=c.execute('SELECT envelope,digest FROM d2.receipts WHERE operation_id=%s',(m['operation_id'],)).fetchone()
        if not row or row['digest']!=digest(row['envelope']):
            raise D2Error('REPORT_TRUSTED_RECEIPT_REQUIRED')
        signed=verify(row['envelope'],self.settings['receipt_public_key'])
        for field in ['workspace_id','scope_id','run_id','task_id','attempt_id','operation_id',
                      'target_snapshot_id','instance_id','target_ref','identity_ref','driver_revision',
                      'provenance_ref','source_assurance_ref']:
            if signed.get(field)!=m[field]:
                raise D2Error('REPORT_RECEIPT_BINDING_MISMATCH')
        if signed.get('manifest_digest')!=digest(m):
            raise D2Error('REPORT_RECEIPT_BINDING_MISMATCH')
        try:
            raw=base64.b64decode(signed['response_body_b64'],validate=True)
            health=json.loads(raw)
            response=signed['response']
            if (not isinstance(health,dict) or len(raw)>4096 or type(health.get('initialized')) is not bool
                    or response['body_sha256']!=hashlib.sha256(raw).hexdigest()
                    or response['body_sha256']!=observation['payload']['response']['body_sha256']
                    or response['captured_bytes']!=len(raw)):
                raise ValueError
            started,finished=signed['started_at'],signed['finished_at']
            a,b=datetime.fromisoformat(started),datetime.fromisoformat(finished)
            if a.utcoffset() is None or b.utcoffset() is None or b<a:
                raise ValueError
            context.update(started_at=started,finished_at=finished,
                actual={'status':response['status'],'initialized':health['initialized'],
                        'instance_matches':health.get('instance_id')==m['instance_id']
                            and health.get('target_ref')==m['target_ref']
                            and type(health.get('pid')) is int and health['pid']==signed['process']['ownership']['pid'],
                        'capture_complete':response['body_complete'] is True and response['body_available'] is True,
                        'received':response['received'],'actually_sent':signed['request']['actually_sent']})
        except (KeyError,TypeError,ValueError):
            raise D2Error('REPORT_CAPTURE_OR_TIME_INVALID') from None
        return context


# mTLS指纹交仓储鉴别角色与Scope；HTTP接口不提供任意对象变更。
def create_app(settings):
    repo = Repository(settings)
    app = FastAPI(docs_url=None,redoc_url=None,openapi_url=None)

    @app.exception_handler(D2Error)
    async def failure(_request,exc):
        return JSONResponse({'ok':False,'error':exc.code},status_code=403)

    @app.post('/run')
    async def run(request:Request):
        return repo.admit(request.scope['tls_fingerprint'],await request.json())

    @app.post('/supervisor/register')
    async def register(request:Request):
        return repo.register(request.scope['tls_fingerprint'],await request.json())

    @app.post('/dispatch')
    async def dispatch(request:Request):
        import asyncio
        return await asyncio.to_thread(repo.deliver,request.scope['tls_fingerprint'],(await request.json())['run_id'])

    @app.post('/supervisor/action')
    async def action(request:Request):
        return repo.action(request.scope['tls_fingerprint'],await request.json())

    @app.post('/supervisor/receipt')
    async def receipt(request:Request):
        return repo.receipt(request.scope['tls_fingerprint'],(await request.json())['envelope'])

    @app.post('/commit')
    async def commit(request:Request):
        payload = await request.json()
        if set(payload) != {'run_id'}:
            raise D2Error('COMMIT_COMMAND_INVALID')
        return repo.commit(request.scope['tls_fingerprint'],payload['run_id'])

    @app.post('/report')
    async def report(request:Request):
        return repo.report(request.scope['tls_fingerprint'],(await request.json())['run_id'])

    @app.post('/shutdown')
    async def shutdown(request:Request):
        with repo.connect() as c:
            repo.principal(c,request.scope['tls_fingerprint'],'operator')
        app.state.shutdown_callback()
        return {'ok':True}
    return app


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--settings',type=Path,required=True);args=parser.parse_args()
    settings=json.loads(args.settings.read_text(encoding='utf-8'))
    verify_release(Path(settings['platform_root']),Path(settings['baseline_path']))
    serve_mtls(create_app(settings),settings['host'],settings['port'],settings['cert'],settings['key'],settings['ca'],settings['allowed_fingerprints'])


if __name__=='__main__':
    main()
