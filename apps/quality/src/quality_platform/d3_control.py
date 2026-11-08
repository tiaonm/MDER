# D3控制端以服务持久序号裁决完成／取消竞争；期限、停止和终态提交分开，不以ACK代替实际结束。
"""Narrow D3 coordinator: trusted deadlines, cancellation and terminal closeout."""
from __future__ import annotations

import argparse
import base64
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
import threading

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from psycopg.types.json import Jsonb

from . import __version__
from .d2_common import D2Error, fingerprint, mtls_post, serve_mtls, sha, sign, utcnow, verify
from .d2_contract import OBJECTS, uid, validate
from .d2_control import Repository, digest
from .d2_evidence import _capture, render_report
from .d3_contract import assert_transition
from .recipe import _decode
from .release import regular_path, verify_release

PROFILE = 'd3-local-windows-v1'
SCENARIOS = {
    'normal': ('/health', 18761, 6, 10),
    'deadline': ('/slow', 18761, 6, 2),
    'manual_cancel': ('/slow', 18761, 6, 10),
    'connection_failure': ('/health', 18762, 1, 10),
    'http_timeout': ('/slow', 18761, 1, 10),
}
TERMINALS = {'completed', 'error', 'cancelled'}
BINDINGS = ('workspace_id','scope_id','run_id','task_id','attempt_id','operation_id',
            'target_snapshot_id','instance_id','target_ref','driver_revision',
            'provenance_ref','source_assurance_ref','identity_ref','generation')


def aware(value):
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.utcoffset() is None:
            raise ValueError
        return parsed
    except (ValueError, TypeError):
        raise D2Error('D3_TRUSTED_TIME_INVALID') from None


class D3Repository(Repository):
    def meta(self, c, key):
        return super().meta(c, {'fixture':'d3_fixture','generation':'d3_generation'}.get(key,key))

    # 五种场景、配方及三文件摘要严格固定；本入口不是可自由组合的故障注入器。
    def config(self):
        if self.settings.get('profile') != PROFILE:
            raise D2Error('D3_PROFILE_DENIED')
        folder = regular_path(Path(self.settings['project_config']), directory=True)
        if {p.name for p in folder.iterdir()} != {'startup.yaml','business_rules.yaml','identity_data.yaml'}:
            raise D2Error('PROJECT_CONFIG_FILE_SET_INVALID')
        configs = {name:_decode(regular_path(folder/(name+'.yaml')).read_bytes())
                   for name in ['startup','business_rules','identity_data']}
        if {name:sha(folder/(name+'.yaml')) for name in configs} != self.settings['config_digests']:
            raise D2Error('FROZEN_PROJECT_CONFIG_CHANGED')
        if configs['startup'] != {'schema':'startup/v1','profile':PROFILE,'recipe':self.settings['recipe']}:
            raise D2Error('STARTUP_RECIPE_INVALID')
        if configs['business_rules'] != self.settings['business_rules'] or configs['identity_data'] != self.settings['identity_data']:
            raise D2Error('RULES_OR_IDENTITY_BINDING_INVALID')
        scenarios = configs['business_rules'].get('scenarios', {})
        if set(scenarios) != set(SCENARIOS):
            raise D2Error('D3_SCENARIO_SET_INVALID')
        for name, (path,port,timeout,deadline) in SCENARIOS.items():
            if scenarios[name] != {'check':{'method':'GET','path':path,'port':port,
                    'request_timeout_seconds':timeout},'run_deadline_seconds':deadline}:
                raise D2Error('D3_SCENARIO_PARAMETERS_INVALID')
        if sha(regular_path(Path(self.settings['recipe']['script_path']))) != self.settings['recipe']['script_sha256']:
            raise D2Error('TARGET_SOURCE_CHANGED')
        return configs

    def bootstrap(self):
        self.config()
        with self.connect() as c:
            old = c.execute("SELECT value FROM d2.meta WHERE key='d3_fixture'").fetchone()
            if old:
                f = old['value']
                snapshot = self.get(c,'TargetSnapshot',f['target_snapshot_id'],f['workspace_id'],f['scope_id'])
                if snapshot['snapshot_body'] != self.settings['recipe'] or f['config_digests'] != self.settings['config_digests']:
                    raise D2Error('D3_FROZEN_PLANNING_INPUT_CHANGED')
                return f
            ws,scope=uid(),uid()
            self.support(c,'WorkspaceKey',ws,scope,{'name':'D3 controlled workspace'},id=ws,owner='scope_service')
            project=self.support(c,'ProjectKey',ws,scope,{'name':'D3 controlled HTTP fixture'},owner='scope_service')
            revisions={}
            for name in ['policy','driver','check','observation_schema','retention']:
                id=self.support(c,'RegisteredRevisionKey',ws,scope,{'definition_kind':name,'namespace':'d3/v1',
                    'definition':{'profile':PROFILE,'type':name}},owner='revision_registry')
                revisions[name]={'id':id,'digest':self.get(c,'RegisteredRevisionKey',id,ws,scope)['digest']}
            self.insert(c,'Scope','scope_service',ws,scope,scope_id=scope,scope_kind='project',project_id=project,policy_revision_ref=revisions['policy']['id'])
            provenance=self.support(c,'ProvenanceKey',ws,scope,{'origin':'signed_supervisor_capture',
                'receipt_public_key_sha256':sha(self.settings['receipt_public_key'])},owner='evidence_service')
            assurance=self.support(c,'SourceAssuranceKey',ws,scope,{'profile':'trusted_local_supervisor',
                'limitations':['same Windows host','no independent reviewer','no untrusted code isolation']},owner='evidence_service')
            source=self.support(c,'IntakeRecordKey',ws,scope,{'config_digests':self.settings['config_digests']},owner='intake_service')
            target=self.support(c,'TargetKey',ws,scope,{'resource_key':'loopback-tcp:18761','recipe':self.settings['recipe']},owner='target_service')
            snapshot=self.insert(c,'TargetSnapshot','target_service',ws,scope,target_id=target,snapshot_kind='controlled_source',
                source_ref=source,snapshot_body=self.settings['recipe'],provenance_ref=provenance)
            targets=self.support(c,'TargetSetKey',ws,scope,{'snapshot_ids':[snapshot['target_snapshot_id']]},owner='target_service')
            assessment=self.insert(c,'Assessment','assessment_service',ws,scope,assessment_kind='quality',purpose='D3 bounded execution closeout',
                initial_target_set_ref=targets,idempotency_key='D3-fixed-assessment')
            budget=self.support(c,'BudgetEnvelopeKey',ws,scope,{'start_unit':1,'http_request_unit':6,
                'levels':['Task','Run','Assessment','Scope','Workspace']},owner='budget_service')
            requirement=self.support(c,'EvidenceRequirementKey',ws,scope,{'namespace':'d3/v1','definition_kind':'http_four_files',
                'required':['request.json','response.json','body.sha256','meta.json'],'execution_receipt':True},owner='evidence_service')
            expected=self.support(c,'ExpectedSourceKey',ws,scope,{'source_ref':source,'sha256':self.settings['recipe']['script_sha256'],
                'meaning':'reviewed controlled health protocol, not a business quality assertion'},owner='plan_service')
            scenarios={}
            for name, definition in self.settings['business_rules']['scenarios'].items():
                check_body={**definition['check'],'expected_status':200,'expected_source':'reviewed-health-protocol'}
                plan=self.insert(c,'PlanSpec','plan_service',ws,scope,assessment_id=assessment['assessment_id'],kind='quality',
                    spec_body={'scenario':name,**definition},policy_revision_ref=revisions['policy']['id'],
                    budget_envelope_ref=budget,idempotency_key='D3-fixed-plan:'+name)
                check=self.insert(c,'CheckSpec','plan_service',ws,scope,plan_spec_id=plan['plan_spec_id'],check_key='controlled_http_observation',
                    check_definition_ref=revisions['check']['id'],evidence_profile_ref=requirement,expected_source_ref=expected,
                    driver_revision_ref=revisions['driver']['id'],check_body=check_body)
                scenarios[name]={'plan_spec_id':plan['plan_spec_id'],'check_spec_id':check['check_spec_id'],**definition}
            supervisor=self.support(c,'PrincipalRef',ws,scope,{'fingerprint':self.settings['supervisor_fingerprint'],'role':'supervisor'},owner='identity_service')
            for role,fp in [('operator',self.settings['operator_fingerprint']),('supervisor',self.settings['supervisor_fingerprint'])]:
                c.execute('INSERT INTO d2.principals VALUES(%s,%s,%s,%s,true)',(fp,role,ws,scope))
            fixture={'workspace_id':ws,'scope_id':scope,'assessment_id':assessment['assessment_id'],
                'target_snapshot_id':snapshot['target_snapshot_id'],'target_ref':self.settings['recipe']['target_ref'],
                'provenance_ref':provenance,'source_assurance_ref':assurance,'supervisor_id':supervisor,
                'revisions':revisions,'resource_key':'loopback-tcp:18761','config_digests':self.settings['config_digests'],'scenarios':scenarios}
            c.execute('INSERT INTO d2.meta VALUES(%s,%s)',('d3_fixture',Jsonb(fixture)))
            c.execute('INSERT INTO d2.meta VALUES(%s,%s)',('d3_generation',Jsonb(1)))
            return fixture

    # D3状态边与operation镜像先核，再做row_version CAS及事件追加；不据此宣称写层运行期fencing。
    def update(self,c,kind,body,edge,fact,**changes):
        assert_transition(kind,body,edge,changes)
        if kind=='ExecutionOperation':
            attempt=self.get(c,'Attempt',body['attempt_id'],body['workspace_id'],body['scope_id'])
            if changes.get('execution_state',body['execution_state']) != attempt['execution_state']:
                raise D2Error('OPERATION_MIRROR_MISMATCH')
        previous=body['row_version'];after={**body,**changes,'row_version':previous+1}
        validate(kind,after,'supervisor' if kind=='ExecutionOperation' else 'orchestrator')
        result=c.execute('UPDATE d2.entities SET body=%s,version=%s WHERE kind=%s AND id=%s AND version=%s',
            (Jsonb(after),previous+1,kind,body[OBJECTS[kind]['primary_key'][0]],previous))
        if result.rowcount != 1:raise D2Error('CAS_MISMATCH')
        c.execute('INSERT INTO d2.events(event_id,kind,id,version,edge,fact) VALUES(%s,%s,%s,%s,%s,%s)',
            (uid(),kind,body[OBJECTS[kind]['primary_key'][0]],previous+1,edge,Jsonb(fact)))
        return after

    # 期限取控制端UTC，准入事务预建未领取operation、授权和预算，外部派发在其后。
    def admit(self,fp,payload):
        required={'idempotency_key','plan_spec_id','scope_id','center','scenario'}
        if (not isinstance(payload,dict) or set(payload)!=required or payload['center']!='quality'
                or payload['scenario'] not in SCENARIOS or not isinstance(payload['idempotency_key'],str)
                or not 1<=len(payload['idempotency_key'])<=128):
            raise D2Error('RUN_COMMAND_INVALID')
        self.config();release=verify_release(Path(self.settings['platform_root']),Path(self.settings['baseline_path']))
        with self.connect() as c:
            ws,scope=self.principal(c,fp,'operator',scope=payload['scope_id'])
            scope_body=self.get(c,'Scope',scope,ws,scope,lock=True)
            if scope_body['disabled_at'] is not None:raise D2Error('SCOPE_DISABLED')
            old=c.execute('SELECT * FROM d2.commands WHERE fingerprint=%s AND idempotency_key=%s',(fp,payload['idempotency_key'])).fetchone()
            if old:
                if old['digest']!=digest(payload):raise D2Error('IDEMPOTENCY_PAYLOAD_MISMATCH')
                return old['result']
            f=self.meta(c,'fixture');case=f['scenarios'][payload['scenario']]
            plan=self.get(c,'PlanSpec',payload['plan_spec_id'],ws,scope)
            check=self.get(c,'CheckSpec',case['check_spec_id'],ws,scope)
            if (plan['plan_spec_id']!=case['plan_spec_id'] or plan['assessment_id']!=f['assessment_id']
                    or check['plan_spec_id']!=plan['plan_spec_id'] or check['check_body']!={**case['check'],'expected_status':200,'expected_source':'reviewed-health-protocol'}):
                raise D2Error('PLAN_OR_CHECK_BINDING_MISMATCH')
            for name,ref in f['revisions'].items():
                revision=self.get(c,'RegisteredRevisionKey',ref['id'],ws,scope)
                if revision['namespace']!='d3/v1' or revision['definition_kind']!=name or revision['digest']!=ref['digest']:
                    raise D2Error('REVISION_TYPE_OR_DIGEST_MISMATCH')
            if c.execute('SELECT 1 FROM d2.target_locks WHERE resource_key=%s',(f['resource_key'],)).fetchone():raise D2Error('TARGET_CONFLICT')
            run_id,task_id,attempt_id,operation_id=uid(),uid(),uid(),uid()
            now=datetime.now(timezone.utc);deadline=(now+timedelta(seconds=case['run_deadline_seconds'])).isoformat()
            generation=self.meta(c,'generation')
            identity=self.support(c,'IdentityBindingKey',ws,scope,{'identity':'anonymous','credential_source':None,
                'target_snapshot_id':f['target_snapshot_id'],'auth_context':{'kind':'anonymous','state':'active',
                'expires_at':(now+timedelta(seconds=90)).isoformat()}},owner='grant_service')
            env=self.support(c,'EnvironmentBindingKey',ws,scope,{'profile':PROFILE,'interpreter':self.settings['recipe']['interpreter'],
                'config_digests':self.settings['config_digests']},owner='supervisor')
            backend=self.support(c,'ExecutionBackendKey',ws,scope,{'profile':PROFILE,'holder_ref':f['supervisor_id']},owner='supervisor')
            compiled=self.support(c,'CompiledPlanKey',ws,scope,{'plan_spec_id':plan['plan_spec_id'],'plan_digest':plan['content_digest'],
                'nodes':[{'key':'http','check_spec_id':check['check_spec_id']}],'edges':[]},owner='compiler')
            binding=self.support(c,'RunBindingSetKey',ws,scope,{'plan_spec_id':plan['plan_spec_id'],'compiled_plan_ref':compiled,
                'target_snapshot_id':f['target_snapshot_id'],'identity_ref':identity,'environment_ref':env,'data_refs':[]},owner='orchestrator')
            run=self.insert(c,'Run','orchestrator',ws,scope,run_id=run_id,assessment_id=f['assessment_id'],plan_spec_id=plan['plan_spec_id'],
                compiled_plan_ref=compiled,binding_set_ref=binding,idempotency_key=payload['idempotency_key'],deadline_at=deadline)
            task=self.insert(c,'Task','orchestrator',ws,scope,task_id=task_id,run_id=run_id,plan_spec_id=plan['plan_spec_id'],
                check_spec_id=check['check_spec_id'],graph_node_key='http',deadline_at=deadline)
            attempt=self.insert(c,'Attempt','orchestrator',ws,scope,attempt_id=attempt_id,task_id=task_id,attempt_no=1,operation_id=operation_id,deadline_at=deadline)
            m={k:f[k] for k in ['workspace_id','scope_id','target_snapshot_id','target_ref','provenance_ref','source_assurance_ref']}
            m.update(profile=PROFILE,scenario=payload['scenario'],check=case['check'],deadline_at=deadline,
                execution_platform_version=__version__,execution_baseline_sha256=release['baseline_sha256'],
                run_id=run_id,task_id=task_id,attempt_id=attempt_id,operation_id=operation_id,instance_id=uid(),generation=generation,
                recipe=self.settings['recipe'],driver_revision=f['revisions']['driver']['id'],identity_ref=identity,
                compiled_plan_ref=compiled,binding_set_ref=binding,backend_binding_ref=backend)
            manifest_id=self.support(c,'ExecutionManifestKey',ws,scope,{'manifest':m,'manifest_digest':digest(m)},owner='compiler')
            proxy=self.support(c,'ProxyPolicyBindingKey',ws,scope,{'manifest_ref':manifest_id,'host':'127.0.0.1',
                **case['check'],'redirects':False},owner='compiler')
            quota=self.support(c,'QuotaKey',ws,scope,{'attempt_id':attempt_id,'start':1,'probe':5,'check':1},owner='grant_service')
            reservation=self.support(c,'BudgetReservationKey',ws,scope,{'run_id':run_id,'units':{'start_unit':1,'http_request_unit':6}},owner='budget_service')
            lease=self.support(c,'JobLeaseKey',ws,scope,{'attempt_id':attempt_id,'holder_ref':f['supervisor_id'],'generation':generation,
                'expires_at':(now+timedelta(seconds=90)).isoformat(),'state':'active'},owner='orchestrator')
            grant=self.insert(c,'ExecutionGrant','grant_service',ws,scope,attempt_id=attempt_id,manifest_ref=manifest_id,
                manifest_digest=digest(m),proxy_policy_binding_id=proxy,holder_ref=f['supervisor_id'],control_generation=generation,
                not_before=now.isoformat(),expires_at=(now+timedelta(seconds=60)).isoformat(),quota_ref=quota,
                budget_reservation_ref=reservation,idempotency_key=operation_id)
            token_body={k:m[k] for k in ['workspace_id','scope_id','run_id','attempt_id','operation_id','generation']}
            token_body.update(grant_id=grant['grant_id'],manifest_digest=digest(m),holder_fingerprint=self.settings['supervisor_fingerprint'],
                audience='d2-supervisor',not_before=grant['not_before'],expires_at=grant['expires_at'])
            token=sign(token_body,self.settings['grant_private_key'])
            c.execute('INSERT INTO d2.runs(run_id,workspace_id,scope_id,manifest,token,resource_key) VALUES(%s,%s,%s,%s,%s,%s)',
                (run_id,ws,scope,Jsonb(m),Jsonb(token),f['resource_key']))
            c.execute('INSERT INTO d2.target_locks VALUES(%s,%s,false)',(f['resource_key'],run_id))
            for level,account in sorted([('Task',task_id),('Run',run_id),('Assessment',f['assessment_id']),('Scope',scope),('Workspace',ws)]):
                for unit,amount in [('http_request_unit',6),('start_unit',1)]:
                    ceiling=amount if level in ['Task','Run'] else 10000
                    c.execute('INSERT INTO d2.accounts(workspace_id,scope_id,level,account_id,unit,ceiling) VALUES(%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING',
                        (ws,scope,level,account,unit,ceiling))
                    row=c.execute('SELECT * FROM d2.accounts WHERE workspace_id=%s AND scope_id=%s AND level=%s AND account_id=%s AND unit=%s FOR UPDATE',
                        (ws,scope,level,account,unit)).fetchone()
                    if row['reserved']+row['consumed']+amount>row['ceiling']:raise D2Error('BUDGET_EXHAUSTED:'+level+':'+unit)
                    c.execute('UPDATE d2.accounts SET reserved=reserved+%s WHERE workspace_id=%s AND scope_id=%s AND level=%s AND account_id=%s AND unit=%s',
                        (amount,ws,scope,level,account,unit))
                    c.execute('INSERT INTO d2.reservations(run_id,workspace_id,scope_id,level,account_id,unit,amount) VALUES(%s,%s,%s,%s,%s,%s,%s)',
                        (run_id,ws,scope,level,account,unit,amount))
            attempt=self.update(c,'Attempt',attempt,'EXQ_preparing',{'grant_id':grant['grant_id'],'lease_ref':lease},
                execution_state='preparing',active_grant_id=grant['grant_id'],job_lease_ref=lease)
            task=self.update(c,'Task',task,'EXQ_preparing',{'active_attempt_id':attempt_id},execution_state='preparing',active_attempt_id=attempt_id)
            run=self.update(c,'Run',run,'EXRUN_preparing',{'unique_task_ids':[task_id]},execution_state='preparing')
            for kind,obj in [('Attempt',attempt),('Task',task),('Run',run)]:self.update(c,kind,obj,'CL_need',{'resource_manifest':manifest_id},cleanup_state='pending')
            for kind,id,field,targetkind,targetid in [('Attempt',attempt_id,'active_grant_id','ExecutionGrant',grant['grant_id']),
                    ('Attempt',attempt_id,'job_lease_ref','JobLeaseKey',lease),('Task',task_id,'active_attempt_id','Attempt',attempt_id)]:
                c.execute('INSERT INTO d2.entity_links VALUES(%s,%s,%s,%s,%s,%s,%s)',(kind,id,field,targetkind,targetid,ws,scope))
            # A durable operation exists before dispatch; claim remains false.
            c.execute('INSERT INTO d2.operations(operation_id,run_id,attempt_id,manifest_digest,claimed) VALUES(%s,%s,%s,%s,false)',
                (operation_id,run_id,attempt_id,digest(m)))
            self.insert(c,'ExecutionOperation','supervisor',ws,scope,operation_id=operation_id,attempt_id=attempt_id,
                backend_binding_ref=backend,manifest_ref=manifest_id,manifest_digest=digest(m),execution_state='preparing',start_requested_at=utcnow())
            event_id=uid();c.execute('INSERT INTO d2.outbox(event_id,run_id,payload) VALUES(%s,%s,%s)',(event_id,run_id,Jsonb({'manifest':m,'token':token})))
            result={'ok':True,'run_id':run_id,'task_id':task_id,'attempt_id':attempt_id,'operation_id':operation_id,'event_id':event_id}
            c.execute('INSERT INTO d2.commands VALUES(%s,%s,%s,%s)',(fp,payload['idempotency_key'],digest(payload),Jsonb(result)))
            return result

    # 新动作除旧签名绑定外，还必须未过期、未锁存取消、无可信结束事实且世代有效。
    def authorized_operation(self,c,fp,token,operation_id,*,active=True):
        row,m,attempt,grant=super().authorized_operation(c,fp,token,operation_id,active=False)
        if m.get('profile')!=PROFILE:raise D2Error('D3_PROFILE_DENIED')
        if active:
            now=datetime.now(timezone.utc)
            if grant['grant_state']!='active' or not aware(grant['not_before'])<=now<aware(grant['expires_at']):raise D2Error('GRANT_INACTIVE')
            lease=self.get(c,'JobLeaseKey',attempt['job_lease_ref'],m['workspace_id'],m['scope_id'])
            if lease['state']!='active' or now>=aware(lease['expires_at']):raise D2Error('LEASE_INACTIVE')
            identity=self.get(c,'IdentityBindingKey',m['identity_ref'],m['workspace_id'],m['scope_id'])
            auth=identity.get('auth_context',{})
            if identity.get('identity')!='anonymous' or identity['target_snapshot_id']!=m['target_snapshot_id'] or auth.get('state')!='active' or now>=aware(auth.get('expires_at')):
                raise D2Error('AUTH_CONTEXT_INACTIVE')
            quota=self.get(c,'QuotaKey',grant['quota_ref'],m['workspace_id'],m['scope_id'])
            if quota.get('attempt_id')!=m['attempt_id'] or {k:quota.get(k) for k in ['start','probe','check']}!={'start':1,'probe':5,'check':1}:raise D2Error('QUOTA_BINDING_INVALID')
            if self.meta(c,'generation')!=m['generation']:raise D2Error('CONTROL_GENERATION_MISMATCH')
            # Nonterminal state can mean evidence closeout is still pending.
            # A trusted end fact nevertheless closes all new business actions.
            if (c.execute('SELECT 1 FROM d2.receipts WHERE operation_id=%s',(operation_id,)).fetchone()
                    or c.execute("SELECT 1 FROM d2.d3_progress WHERE operation_id=%s AND kind='ended'",(operation_id,)).fetchone()):
                raise D2Error('OPERATION_ALREADY_ENDED')
            if c.execute('SELECT 1 FROM d2.d3_cancellations WHERE operation_id=%s',(operation_id,)).fetchone():raise D2Error('CANCELLATION_LATCHED')
            if now>=aware(m['deadline_at']):raise D2Error('RUN_DEADLINE_EXCEEDED')
            if attempt['execution_state'] not in {'preparing','running'}:raise D2Error('ATTEMPT_NOT_EXECUTABLE')
        return row,m,attempt,grant

    def register(self,fp,payload):
        if not isinstance(payload,dict) or set(payload)!={'token','manifest'}:raise D2Error('REGISTER_COMMAND_INVALID')
        with self.connect() as c:
            row,m,attempt,grant=self.authorized_operation(c,fp,payload['token'],payload['manifest']['operation_id'])
            if payload['manifest']!=m:raise D2Error('MANIFEST_PAYLOAD_MISMATCH')
            op=c.execute('SELECT * FROM d2.operations WHERE operation_id=%s FOR UPDATE',(m['operation_id'],)).fetchone()
            if not op or op['manifest_digest']!=digest(m):raise D2Error('STABLE_OPERATION_REQUIRED')
            if op['claimed']:return {'operation_id':m['operation_id'],'claim':False}
            c.execute('UPDATE d2.operations SET claimed=true WHERE operation_id=%s AND claimed=false',(m['operation_id'],))
            return {'operation_id':m['operation_id'],'claim':True}

    def action(self,fp,payload):
        if not isinstance(payload,dict) or set(payload)!={'operation_id','token','kind','action_key'}:raise D2Error('ACTION_COMMAND_INVALID')
        return super().action(fp,payload)

    def subjects(self,c,m):
        return [(kind,self.get(c,kind,m[field],m['workspace_id'],m['scope_id'],lock=True))
                for kind,field in [('Attempt','attempt_id'),('Task','task_id'),('Run','run_id')]]

    def mirror(self,c,m,fact,**metadata):
        attempt=self.get(c,'Attempt',m['attempt_id'],m['workspace_id'],m['scope_id'])
        op=self.get(c,'ExecutionOperation',m['operation_id'],m['workspace_id'],m['scope_id'],lock=True)
        changes={'execution_state':attempt['execution_state'],**metadata}
        if all(op.get(k)==v for k,v in changes.items()):return op
        return self.update(c,'ExecutionOperation',op,'supervisor_receipt',fact,**changes)

    def move(self,c,m,edge,state,fact,*,attempt_extra=None):
        for kind,obj in self.subjects(c,m):
            if kind=='Run':self.assert_children(c,m,state)
            extra=attempt_extra or {} if kind=='Attempt' else {}
            self.update(c,kind,obj,edge,fact,execution_state=state,**extra)
        self.mirror(c,m,fact)

    def locked_run(self,c,run_id,ws,scope):
        self.get(c,'Run',run_id,ws,scope)
        row=c.execute('SELECT * FROM d2.runs WHERE run_id=%s AND workspace_id=%s AND scope_id=%s FOR UPDATE',(run_id,ws,scope)).fetchone()
        if not row or row['manifest'].get('profile')!=PROFILE:raise D2Error('RUN_SCOPE_DENIED')
        return row,row['manifest']

    # 取消先耐久锁存；完成若已有可信结束序号则取消不生效，期限标记也不直接变成结束。
    def latch(self,c,m,actor,expected_version,reason):
        run=self.get(c,'Run',m['run_id'],m['workspace_id'],m['scope_id'],lock=True)
        old=c.execute('SELECT * FROM d2.d3_cancellations WHERE operation_id=%s',(m['operation_id'],)).fetchone()
        if old:return old
        if run['row_version']!=expected_version:raise D2Error('CAS_MISMATCH')
        ended=c.execute("SELECT * FROM d2.d3_progress WHERE operation_id=%s AND kind='ended'",(m['operation_id'],)).fetchone()
        completion_first=bool(ended and ended['envelope']['body']['status']=='finished')
        if run['execution_state'] in TERMINALS or (ended and not completion_first):raise D2Error('CANCEL_AFTER_EXECUTION_ENDED')
        if reason=='deadline_exceeded':
            if ended:return None
            now=utcnow()
            if aware(now)<aware(m['deadline_at']):raise D2Error('DEADLINE_NOT_REACHED')
            for kind,obj in self.subjects(c,m):
                if obj['deadline_at']!=m['deadline_at']:raise D2Error('DEADLINE_BINDING_MISMATCH')
                if obj['deadline_exceeded_at'] is None:self.update(c,kind,obj,'DL_mark',{'time_source':'control_service_utc','deadline_at':m['deadline_at']},deadline_exceeded_at=now)
        cancel_id=uid()
        result=c.execute('INSERT INTO d2.d3_cancellations(operation_id,run_id,cancel_id,reason,actor_fingerprint,expected_version,completion_first) VALUES(%s,%s,%s,%s,%s,%s,%s) RETURNING *',
            (m['operation_id'],m['run_id'],cancel_id,reason,actor,expected_version,completion_first)).fetchone()
        fact={'cancel_id':cancel_id,'cancellation_seq':result['seq'],'reason':reason,'new_actions_allowed':False,
              'stop_authority':'authenticated_supervisor_management_for_original_operation'}
        self.move(c,m,'EX_cancel_request','cancel_requested',fact)
        if completion_first:
            # G12 is resolved only from an already committed signed final fact.
            if ended['seq']>=result['seq']:raise D2Error('CANCEL_RACE_ORDER_INVALID')
            self.move(c,m,'EX_cancel_completed','collecting',{**fact,'ended_seq':ended['seq'],'cancel_outcome':'not_effective_completion_first'})
        return result

    def cancel(self,fp,payload):
        if (not isinstance(payload,dict) or set(payload)!={'run_id','idempotency_key','expected_version','reason'}
                or payload['reason']!='user_cancel' or type(payload['expected_version']) is not int or payload['expected_version']<1
                or not isinstance(payload['idempotency_key'],str) or not 1<=len(payload['idempotency_key'])<=128):
            raise D2Error('CANCEL_COMMAND_INVALID')
        with self.connect() as c:
            ws,scope=self.principal(c,fp,'operator')
            row,m=self.locked_run(c,payload['run_id'],ws,scope)
            old=c.execute('SELECT * FROM d2.commands WHERE fingerprint=%s AND idempotency_key=%s',(fp,payload['idempotency_key'])).fetchone()
            if old:
                if old['digest']!=digest(payload):raise D2Error('IDEMPOTENCY_PAYLOAD_MISMATCH')
                return old['result']
            run=self.get(c,'Run',m['run_id'],ws,scope)
            if run['row_version']!=payload['expected_version']:raise D2Error('CAS_MISMATCH')
            latched=self.latch(c,m,fp,payload['expected_version'],'user_cancel')
            current=self.get(c,'Run',m['run_id'],ws,scope)
            result={'ok':True,'cancel_id':str(latched['cancel_id']),'latched':True,'completion_first':latched['completion_first'],
                    'effective':not latched['completion_first'],'execution_state':current['execution_state'],'row_version':current['row_version']}
            c.execute('INSERT INTO d2.commands VALUES(%s,%s,%s,%s)',(fp,payload['idempotency_key'],digest(payload),Jsonb(result)))
            return result

    # 仅扫描当前profile且未终结、未取消、无结束事实的到期Run，重锁后再核，避免将旧事实重复到期。
    def expire_due(self):
        # This is private service work; the public API cannot claim a deadline.
        with self.connect() as c:
            rows=c.execute("""SELECT r.run_id FROM d2.runs r
                JOIN d2.entities e ON e.kind='Run' AND e.id=r.run_id
                    AND e.workspace_id=r.workspace_id AND e.scope_id=r.scope_id
                WHERE r.manifest->>'profile'=%s
                    AND e.body->>'execution_state' NOT IN ('completed','error','cancelled')
                    AND (r.manifest->>'deadline_at')::timestamptz<=clock_timestamp()
                    AND NOT EXISTS (SELECT 1 FROM d2.d3_cancellations c
                        WHERE c.operation_id=(r.manifest->>'operation_id')::uuid)
                    AND NOT EXISTS (SELECT 1 FROM d2.d3_progress p
                        WHERE p.operation_id=(r.manifest->>'operation_id')::uuid AND p.kind='ended')
                """,(PROFILE,)).fetchall()
        for item in rows:
            with self.connect() as c:
                row=c.execute('SELECT * FROM d2.runs WHERE run_id=%s FOR UPDATE',(item['run_id'],)).fetchone();m=row['manifest']
                run=self.get(c,'Run',m['run_id'],m['workspace_id'],m['scope_id'])
                if run['execution_state'] in TERMINALS:continue
                if c.execute('SELECT 1 FROM d2.d3_cancellations WHERE operation_id=%s',(m['operation_id'],)).fetchone():continue
                if c.execute("SELECT 1 FROM d2.d3_progress WHERE operation_id=%s AND kind='ended'",(m['operation_id'],)).fetchone():continue
                self.latch(c,m,'control_service_deadline',run['row_version'],'deadline_exceeded')

    # 轮询允许取得原操作停止决策，不因活动Grant过期失去安全收尾通道。
    def poll(self,fp,payload):
        if not isinstance(payload,dict) or set(payload)!={'operation_id','token'}:raise D2Error('POLL_COMMAND_INVALID')
        self.expire_due()
        with self.connect() as c:
            row,m,attempt,grant=self.authorized_operation(c,fp,payload['token'],payload['operation_id'],active=False)
            cancellation=c.execute('SELECT * FROM d2.d3_cancellations WHERE operation_id=%s',(m['operation_id'],)).fetchone()
            run=self.get(c,'Run',m['run_id'],m['workspace_id'],m['scope_id'])
            return {'ok':True,'operation_id':m['operation_id'],'stop':bool(cancellation and not cancellation['completion_first']),
                    'cancel_id':str(cancellation['cancel_id']) if cancellation else None,
                    'cancellation_seq':cancellation['seq'] if cancellation else None,
                    'reason':cancellation['reason'] if cancellation else None,'deadline_exceeded_at':run['deadline_exceeded_at']}

    # 只请求原unknown操作的追加停止复核，不启动／重试业务；接受后仍须按原证据契约提交。
    def reconcile(self,fp,run_id):
        """Request a fresh stop inspection of the same operation, never start it."""
        with self.connect() as c:
            ws,scope=self.principal(c,fp,'operator')
            row,m=self.locked_run(c,run_id,ws,scope)
            old=c.execute('SELECT * FROM d2.receipts WHERE operation_id=%s',(m['operation_id'],)).fetchone()
            if old:
                if old['digest']!=digest(old['envelope']):raise D2Error('RESOLUTION_RECEIPT_DIGEST_INVALID')
                accepted=verify(old['envelope'],self.settings['receipt_public_key'])
                self.bound_body(accepted,m)
                if accepted.get('kind')!='stop_resolution' or not isinstance(accepted.get('resolution'),dict):
                    raise D2Error('ORIGINAL_UNKNOWN_REQUIRED')
                return {'ok':True,'operation_id':m['operation_id'],'resolved':True,'replayed':True}
            operation=self.get(c,'ExecutionOperation',m['operation_id'],ws,scope)
            prior=operation.get('provider_state_raw') or {}
            if (operation['execution_state']!='execution_unknown' or prior.get('status')!='unknown'
                    or not isinstance(prior.get('envelope'),dict)
                    or prior.get('receipt_digest')!=digest(prior['envelope'])):
                raise D2Error('ORIGINAL_UNKNOWN_REQUIRED')
            original=verify(prior['envelope'],self.settings['receipt_public_key'])
            self.bound_body(original,m)
            if original.get('status')!='unknown':raise D2Error('ORIGINAL_UNKNOWN_REQUIRED')
            payload={'manifest':m,'token':row['token']}
        result=mtls_post(self.settings['supervisor_url'],'/reconcile',payload,
            self.settings['cert'],self.settings['key'],self.settings['ca'])
        with self.connect() as c:
            self.principal(c,fp,'operator',scope=scope)
            self.locked_run(c,run_id,ws,scope)
            accepted=c.execute('SELECT * FROM d2.receipts WHERE operation_id=%s',(m['operation_id'],)).fetchone()
            if not accepted:raise D2Error('STOP_RESOLUTION_NOT_COMMITTED')
            if accepted['digest']!=digest(accepted['envelope']):raise D2Error('RESOLUTION_RECEIPT_DIGEST_INVALID')
            body=verify(accepted['envelope'],self.settings['receipt_public_key'])
            self.bound_body(body,m)
            if body.get('kind')!='stop_resolution':raise D2Error('STOP_RESOLUTION_NOT_COMMITTED')
        return {'ok':True,'operation_id':m['operation_id'],'resolved':True,'replayed':False,
                'status':result.get('status')}

    # 原unknown签名、原停止事实与新取消绑定均须闭合；只准追加一次复核，旧捕获／动作原样保留。
    def validate_stop_resolution(self,c,body,m,prior):
        """Resolve only a new signed reinspection, preserving the old unknown."""
        if prior.get('status')!='unknown' or not isinstance(prior.get('envelope'),dict):
            raise D2Error('ORIGINAL_UNKNOWN_REQUIRED')
        original_envelope=prior['envelope']
        original_digest=digest(original_envelope)
        if prior.get('receipt_digest')!=original_digest:raise D2Error('ORIGINAL_UNKNOWN_DIGEST_INVALID')
        original=verify(original_envelope,self.settings['receipt_public_key'])
        self.bound_body(original,m)
        if original.get('status')!='unknown' or original.get('kind') is not None or 'resolution' in original:
            raise D2Error('ORIGINAL_UNKNOWN_REQUIRED')
        if self.validate_final(c,original,m) is not False:
            raise D2Error('ORIGINAL_UNKNOWN_REQUIRED')
        owned=self.process_facts(original,m,require_listener=True)
        original_cleanup=original.get('cleanup',{})
        if not owned or original_cleanup.get('confirmed') is not True:
            raise D2Error('ORIGINAL_CONFIRMED_STOP_REQUIRED')
        resolution=body.get('resolution')
        required={'schema','original_unknown_digest','original_finished_at','observed_at','cancel_id',
            'cancellation_seq','original_status','source','producer_version','new_business_actions'}
        if (body.get('kind')!='stop_resolution' or body.get('status')!='failed'
                or not isinstance(resolution,dict) or set(resolution)!=required
                or resolution['schema']!='d3-stop-resolution/v1'
                or resolution['source']!='supervisor_original_operation_reinspection'
                or resolution['producer_version']!='0.3.0rc3'
                or resolution['original_status']!='unknown'
                or resolution['original_unknown_digest']!=original_digest
                or resolution['original_finished_at']!=original['finished_at']
                or type(resolution['new_business_actions']) is not int or resolution['new_business_actions']!=0
                or type(resolution['cancellation_seq']) is not int or resolution['cancellation_seq']<1):
            raise D2Error('STOP_RESOLUTION_BINDING_INVALID')
        cancel=c.execute('SELECT * FROM d2.d3_cancellations WHERE operation_id=%s',(m['operation_id'],)).fetchone()
        if (not cancel or cancel['completion_first'] or str(cancel['cancel_id'])!=resolution['cancel_id']
                or cancel['seq']!=resolution['cancellation_seq']):raise D2Error('STOP_COMMAND_BINDING_INVALID')
        observed=aware(resolution['observed_at'])
        cancel_time=cancel['recorded_at']
        cancel_time=cancel_time if isinstance(cancel_time,datetime) else aware(cancel_time)
        if (cancel_time.utcoffset() is None or observed<aware(original['finished_at'])
                or observed<cancel_time or observed>datetime.now(timezone.utc)+timedelta(seconds=2)):
            raise D2Error('D3_TRUSTED_TIME_INVALID')
        cleanup=body.get('cleanup')
        attempts=cleanup.get('attempts') if isinstance(cleanup,dict) else None
        old_attempts=original_cleanup['attempts']
        if (not isinstance(attempts,list) or len(attempts)!=len(old_attempts)+1
                or attempts[:-1]!=old_attempts or cleanup.get('confirmed') is not True
                or set(cleanup)!=set(original_cleanup)):
            raise D2Error('STOP_RESOLUTION_CLEANUP_HISTORY_INVALID')
        fresh=attempts[-1]
        if (not isinstance(fresh,dict) or fresh.get('action')!='reinspect_owned_process'
                or fresh.get('source')!='supervisor_os_observation' or fresh.get('resource')!='target'
                or fresh.get('at')!=resolution['observed_at'] or fresh.get('confirmed') is not True):
            raise D2Error('STOP_RESOLUTION_INSPECTION_REQUIRED')
        proof=fresh.get('observation',{})
        if (not isinstance(proof,dict) or proof.get('pid')!=owned['pid']
                or proof.get('create_time')!=owned['create_time']
                or proof.get('original_process_absent') is not True
                or proof.get('original_listener_absent') is not True):
            raise D2Error('STOP_PROOF_REQUIRED')
        expected=deepcopy(original)
        expected.update(status='failed',cleanup=cleanup,kind='stop_resolution',resolution=resolution)
        if digest(body)!=digest(expected):raise D2Error('STOP_RESOLUTION_ORIGINAL_FACT_REWRITE_DENIED')
        return resolution

    def bound_body(self,body,m):
        if any(body.get(k)!=m[k] for k in BINDINGS) or body.get('manifest_digest')!=digest(m):raise D2Error('RECEIPT_PARENT_OR_SOURCE_MISMATCH')
        for field in ['profile','scenario','deadline_at','check','execution_platform_version','execution_baseline_sha256']:
            if body.get(field)!=m[field]:raise D2Error('RECEIPT_FROZEN_PROFILE_MISMATCH')

    def process_facts(self,body,m,*,require_listener=False):
        process=body.get('process',{})
        if not isinstance(process,dict):raise D2Error('SUPERVISOR_PROCESS_BINDING_INVALID')
        owned=process.get('ownership')
        if not isinstance(owned,dict):
            if require_listener:raise D2Error('SUPERVISOR_STARTED_FACT_REQUIRED')
            return None
        recipe=m['recipe'];actual=process.get('started_observation')
        if (type(owned.get('pid')) is not int or owned['pid']<=0 or type(owned.get('create_time')) not in (int,float)
                or owned.get('instance_id')!=m['instance_id']
                or any(owned.get(k)!=v for k,v in recipe.items())):raise D2Error('SUPERVISOR_PROCESS_BINDING_INVALID')
        if actual is not None:
            if (actual.get('pid')!=owned['pid'] or actual.get('create_time')!=owned['create_time']
                    or actual.get('argv')!=[recipe['interpreter'],'-B',recipe['script_path']]
                    or Path(actual.get('exe','')).resolve()!=Path(recipe['interpreter']).resolve()
                    or Path(actual.get('cwd','')).resolve()!=Path(recipe['cwd']).resolve()):raise D2Error('SUPERVISOR_PROCESS_BINDING_INVALID')
        elif require_listener:raise D2Error('SUPERVISOR_STARTED_FACT_REQUIRED')
        ports=process.get('listener_observation')
        if require_listener and (not isinstance(ports,list) or not ports or any(x.get('pid')!=owned['pid'] or x.get('host')!='127.0.0.1' or x.get('port')!=18761 for x in ports)):
            raise D2Error('SUPERVISOR_LISTENER_BINDING_INVALID')
        return owned

    # running须绑定实际启动记账，stop_accepted须绑定原取消；停止已接收仅推进pending，不提前释放。
    def progress(self,fp,envelope):
        body=verify(envelope,self.settings['receipt_public_key'])
        if body.get('kind') not in {'running','stop_accepted'}:raise D2Error('PROGRESS_KIND_DENIED')
        with self.connect() as c:
            ws,scope=self.principal(c,fp,'supervisor')
            row,m=self.locked_run(c,body.get('run_id'),ws,scope);self.bound_body(body,m)
            old=c.execute('SELECT * FROM d2.d3_progress WHERE operation_id=%s AND kind=%s',(m['operation_id'],body['kind'])).fetchone()
            if old:
                if old['digest']!=digest(envelope):raise D2Error('PROGRESS_REPLAY_PAYLOAD_MISMATCH')
                return {'accepted':True,'replayed':True,'seq':old['seq']}
            if aware(body.get('started_at'))>datetime.now(timezone.utc)+timedelta(seconds=2):raise D2Error('D3_TRUSTED_TIME_INVALID')
            self.process_facts(body,m,require_listener=body['kind']=='running')
            if body['kind']=='running':
                op=c.execute('SELECT * FROM d2.operations WHERE operation_id=%s',(m['operation_id'],)).fetchone()
                start=c.execute("SELECT * FROM d2.actions WHERE operation_id=%s AND kind='start' AND ordinal=1",(m['operation_id'],)).fetchone()
                if not op or not op['claimed'] or not start or aware(body['started_at'])<start['created_at']:
                    raise D2Error('TRUSTED_START_ACTION_REQUIRED')
            if body['kind']=='stop_accepted':
                cancel=c.execute('SELECT * FROM d2.d3_cancellations WHERE operation_id=%s',(m['operation_id'],)).fetchone()
                if not cancel or str(cancel['cancel_id'])!=body.get('cancel_id') or cancel['completion_first']:raise D2Error('STOP_COMMAND_BINDING_INVALID')
            recorded=c.execute('INSERT INTO d2.d3_progress(operation_id,kind,envelope,digest) VALUES(%s,%s,%s,%s) RETURNING *',
                (m['operation_id'],body['kind'],Jsonb(envelope),digest(envelope))).fetchone()
            fact={'progress_digest':digest(envelope),'progress_seq':recorded['seq'],'trusted_service':True}
            run=self.get(c,'Run',m['run_id'],ws,scope)
            if body['kind']=='running' and run['execution_state']=='preparing':
                for kind,obj in self.subjects(c,m):
                    edge='EXRUN_running' if kind=='Run' else 'EXP_running'
                    if kind=='Run':self.assert_children(c,m,'running')
                    self.update(c,kind,obj,edge,fact,execution_state='running',**({'started_at':body['started_at']} if kind=='Attempt' else {}))
                self.mirror(c,m,fact,run_handle=str(body['process']['ownership']['pid']),start_acknowledged_at=body['started_at'])
            elif body['kind']=='stop_accepted' and run['execution_state']=='cancel_requested':
                self.move(c,m,'EX_cancel_sent','cancel_pending',{**fact,'cancel_id':body['cancel_id']})
            return {'accepted':True,'replayed':False,'seq':recorded['seq']}

    # 动作计数／捕获／原PID及停止证明独立核；unknown即使含cleanup也不能直接视为可终结。
    def validate_final(self,c,body,m):
        self.bound_body(body,m)
        if body.get('status') not in {'finished','failed','unknown'}:raise D2Error('RECEIPT_STATUS_INVALID')
        error=body.get('error')
        if ((body['status']=='finished' and error is not None)
                or (body['status']=='failed' and (not isinstance(error,str) or not re.fullmatch(r'[A-Z][A-Z0-9_]{0,127}',error)))):
            raise D2Error('RECEIPT_ERROR_FACT_INVALID')
        finished=aware(body.get('finished_at'))
        if finished>datetime.now(timezone.utc)+timedelta(seconds=2) or aware(body.get('received_at'))!=finished:raise D2Error('D3_TRUSTED_TIME_INVALID')
        started=body.get('started_at')
        if started is not None and aware(started)>finished:raise D2Error('D3_TRUSTED_TIME_INVALID')
        _capture(body)  # Verify real/absent bytes, digest, URL and frozen check.
        counts={}
        recorded=c.execute('SELECT * FROM d2.actions WHERE operation_id=%s',(m['operation_id'],)).fetchall()
        for action in recorded:counts[action['kind']]=counts.get(action['kind'],0)+1
        if (type(body.get('check_count')) is not int or body['check_count'] not in (0,1)
                or type(body.get('probe_count')) is not int or not 0<=body['probe_count']<=5
                or counts.get('check',0)!=body['check_count'] or counts.get('probe',0)!=body['probe_count']):raise D2Error('ACTION_CAPTURE_COUNT_MISMATCH')
        actions=body.get('actions',[])
        if (len(actions)!=len(recorded) or {(x.get('kind'),x.get('ordinal'),x.get('action_id')) for x in actions}
                !={(x['kind'],x['ordinal'],str(x['action_id'])) for x in recorded}
                or any(x.get('allowed') is not True or x.get('execute') is not True for x in actions)):
            raise D2Error('RECEIPT_ACTION_FACTS_INVALID')
        owned=self.process_facts(body,m,require_listener=body['check_count']==1)
        if owned:
            if counts.get('start')!=1 or started is None:raise D2Error('TRUSTED_START_ACTION_REQUIRED')
            if body['check_count']==1:
                times=[aware(body.get(k)) for k in ['started_at','ready_at','check_started_at','finished_at']]
                if times!=sorted(times):raise D2Error('D3_TRUSTED_TIME_INVALID')
                running=c.execute("SELECT envelope FROM d2.d3_progress WHERE operation_id=%s AND kind='running'",(m['operation_id'],)).fetchone()
                if (not running or running['envelope']['body']['started_at']!=body['started_at'] or any(
                            running['envelope']['body']['process'].get(k)!=body['process'].get(k)
                            for k in ['ownership','started_observation','listener_observation'])):
                    raise D2Error('RUNNING_RECEIPT_BINDING_MISMATCH')
        cleanup=body.get('cleanup',{})
        if type(cleanup.get('confirmed')) is not bool or not isinstance(cleanup.get('attempts'),list):raise D2Error('CLEANUP_FACTS_INVALID')
        if cleanup['confirmed']:
            if not cleanup['attempts'] or cleanup['attempts'][-1].get('confirmed') is not True:raise D2Error('STOP_PROOF_REQUIRED')
            last=cleanup['attempts'][-1];proof=last.get('observation',{})
            if owned:
                if (proof.get('pid')!=owned['pid'] or proof.get('create_time')!=owned['create_time']
                        or proof.get('original_process_absent') is not True or proof.get('original_listener_absent') is not True
                        or type(body['process'].get('exit_code')) is not int):raise D2Error('STOP_PROOF_REQUIRED')
            elif (last.get('source')!='supervisor_journal' or proof.get('process_created') is not False
                    or body['check_count']!=0):raise D2Error('NEVER_STARTED_PROOF_REQUIRED')
        if body['status']=='finished':
            try:
                raw=base64.b64decode(body['response_body_b64'],validate=True);health=json.loads(raw)
                if (not owned or body['check_count']!=1 or body['request']['actually_sent'] is not True
                        or body['response']['status']!=200 or body['response']['body_complete'] is not True
                        or health!={'status':'ready','instance_id':m['instance_id'],'target_ref':m['target_ref'],
                                    'pid':owned['pid'],'initialized':True}):raise ValueError
            except (KeyError,ValueError,TypeError):raise D2Error('NORMAL_COMPLETION_FACTS_INVALID') from None
        return cleanup['confirmed'] is True and body['status']!='unknown'

    # 未知回执保留原封套并隔离目标锁；已核停止后追加可信ended序号，原unknown不改写。
    def receipt(self,fp,envelope):
        body=verify(envelope,self.settings['receipt_public_key'])
        with self.connect() as c:
            ws,scope=self.principal(c,fp,'supervisor')
            row,m=self.locked_run(c,body.get('run_id'),ws,scope)
            old=c.execute('SELECT * FROM d2.receipts WHERE operation_id=%s',(m['operation_id'],)).fetchone()
            if old:
                if old['digest']!=digest(envelope):raise D2Error('RECEIPT_REPLAY_PAYLOAD_MISMATCH')
                return {'accepted':True,'replayed':True}
            operation=self.get(c,'ExecutionOperation',m['operation_id'],ws,scope)
            prior=operation.get('provider_state_raw') or {}
            if prior.get('status')=='unknown' and prior.get('receipt_digest')==digest(envelope):
                return {'accepted':True,'replayed':True,'resolved':False,'responsibility_retained':True}
            resolution=None
            if body.get('kind')=='stop_resolution' or 'resolution' in body:
                if operation['execution_state']!='execution_unknown':raise D2Error('ORIGINAL_UNKNOWN_REQUIRED')
                resolution=self.validate_stop_resolution(c,body,m,prior)
            elif prior.get('status')=='unknown' and body.get('status')!='unknown':
                raise D2Error('STOP_RESOLUTION_REQUIRED')
            resolved=self.validate_final(c,body,m)
            fact={'receipt_digest':digest(envelope),'occurred_at':body['finished_at']}
            if resolution is not None:fact['stop_resolution']=resolution
            run=self.get(c,'Run',m['run_id'],ws,scope)
            if not resolved:
                if run['execution_state']!='execution_unknown':self.move(c,m,'EX_unknown','execution_unknown',fact)
                for kind,obj in self.subjects(c,m):
                    if obj['cleanup_state']=='pending' and body['cleanup']['confirmed'] is not True:
                        self.update(c,kind,obj,'CL_fail',fact,cleanup_state='cleanup_failed')
                self.mirror(c,m,fact,provider_state_raw={'status':'unknown','envelope':envelope,'receipt_digest':digest(envelope)},last_queried_at=utcnow())
                c.execute('UPDATE d2.target_locks SET quarantined=true WHERE run_id=%s',(m['run_id'],))
                return {'accepted':True,'replayed':False,'resolved':False,'responsibility_retained':True}
            c.execute('INSERT INTO d2.receipts(operation_id,envelope,digest) VALUES(%s,%s,%s)',(m['operation_id'],Jsonb(envelope),digest(envelope)))
            ended=c.execute("INSERT INTO d2.d3_progress(operation_id,kind,envelope,digest) VALUES(%s,'ended',%s,%s) RETURNING *",
                (m['operation_id'],Jsonb(envelope),digest(envelope))).fetchone()
            fact['ended_seq']=ended['seq']
            cancel=c.execute('SELECT * FROM d2.d3_cancellations WHERE operation_id=%s',(m['operation_id'],)).fetchone()
            if body['status']=='finished' and not cancel:
                if run['execution_state']=='running':self.move(c,m,'EXR_collect','collecting',fact)
                elif run['execution_state']=='execution_unknown':self.move(c,m,'EXU_collect','collecting',fact)
                else:raise D2Error('NORMAL_COMPLETION_STATE_INVALID')
            self.mirror(c,m,fact,confirmed_ended_at=body['finished_at'],provider_state_raw={'status':body['status'],
                'error':body.get('error'),'receipt_digest':digest(envelope),'ended_seq':ended['seq'],
                **({'stop_resolution':resolution} if resolution is not None else {})},last_queried_at=utcnow())
            return {'accepted':True,'replayed':False,'resolved':True,'ended_seq':ended['seq']}

    # 证据封存后在同事务按取消／结束序号裁决终态，提交观察、结算和解锁；缺停止事实保持阻断。
    def commit(self,fp,run_id):
        with self.connect() as c:
            ws,scope=self.principal(c,fp,'operator');row,m=self.locked_run(c,run_id,ws,scope)
            old=c.execute('SELECT * FROM d2.observation_index WHERE run_id=%s',(run_id,)).fetchone()
            if old:return {'observation_id':str(old['observation_id']),'reference':old['reference'],'replayed':True}
            receipt=c.execute('SELECT * FROM d2.receipts WHERE operation_id=%s',(m['operation_id'],)).fetchone()
            if not receipt:raise D2Error('TRUSTED_RESOLVED_RECEIPT_REQUIRED')
            body=verify(receipt['envelope'],self.settings['receipt_public_key'])
            if not self.validate_final(c,body,m):raise D2Error('STOP_AND_EXECUTION_RESOLUTION_REQUIRED')
            intake=c.execute('SELECT * FROM d2.intakes WHERE run_id=%s',(run_id,)).fetchone()
        if intake:
            if intake['receipt_digest']!=receipt['digest']:raise D2Error('INTAKE_RECEIPT_MISMATCH')
            staged=intake['reference']
            reference={k:v for k,v in staged.items() if k!='stage_path'} if self.store.verify(staged)['available'] else self.store.finish(staged)
        else:
            staged=self.store.stage(body)
            with self.connect() as c:
                self.principal(c,fp,'operator',scope=scope)
                c.execute('INSERT INTO d2.intakes VALUES(%s,%s,%s)',(run_id,receipt['digest'],Jsonb(staged)))
            reference=self.store.finish(staged)
        with self.connect() as c:
            self.principal(c,fp,'operator',scope=scope);row,m=self.locked_run(c,run_id,ws,scope)
            if c.execute('SELECT 1 FROM d2.observation_index WHERE run_id=%s',(run_id,)).fetchone():raise D2Error('CONCURRENT_COMMIT_ALREADY_RECORDED')
            if not self.store.verify(reference)['available']:raise D2Error('COMMITTED_BYTES_UNAVAILABLE')
            f=self.meta(c,'fixture')
            for field,kind in [('attempt_id','Attempt'),('task_id','Task'),('target_snapshot_id','TargetSnapshot'),
                    ('identity_ref','IdentityBindingKey'),('provenance_ref','ProvenanceKey'),('source_assurance_ref','SourceAssuranceKey')]:self.get(c,kind,body[field],ws,scope)
            artifact_ids=[]
            for item,artifact_id in zip(reference['files'],reference['artifact_ids']):
                version=self.support(c,'ObjectVersionKey',ws,scope,{'relative_path':reference['final_relative_path']+'/'+item['path'],
                    'sha256':item['sha256'],'size_bytes':item['size_bytes']},owner='evidence_service')
                upload=self.support(c,'UploadSessionKey',ws,scope,{'run_id':run_id,'verified':True},owner='evidence_service')
                artifact=self.insert(c,'Artifact','evidence_service',ws,scope,artifact_id=artifact_id,artifact_state='committed',
                    object_version_ref=version,upload_session_ref=upload,sha256=item['sha256'],size_bytes=item['size_bytes'],
                    media_type='application/json' if item['path'].endswith('.json') else 'text/plain',provenance_ref=body['provenance_ref'],
                    retention_policy_ref=f['revisions']['retention']['id'],committed_at=utcnow())
                artifact_ids.append(artifact['artifact_id'])
            artifact_set=self.support(c,'ArtifactSetKey',ws,scope,{'artifact_ids':artifact_ids,'reference':reference},owner='evidence_service')
            completion=self.support(c,'CompletionManifestKey',ws,scope,{'attempt_id':m['attempt_id'],'operation_id':m['operation_id'],
                'receipt_digest':receipt['digest'],'required_artifact_ids':artifact_ids,'cleanup':body['cleanup'],'reference':reference},owner='evidence_service')
            cancellation=c.execute('SELECT * FROM d2.d3_cancellations WHERE operation_id=%s',(m['operation_id'],)).fetchone()
            ended=c.execute("SELECT * FROM d2.d3_progress WHERE operation_id=%s AND kind='ended'",(m['operation_id'],)).fetchone()
            if not ended or ended['digest']!=receipt['digest']:raise D2Error('TRUSTED_END_ORDER_REQUIRED')
            if cancellation:
                if cancellation['completion_first']:
                    if ended['seq']>=cancellation['seq'] or body['status']!='finished':raise D2Error('CANCEL_RACE_ORDER_INVALID')
                    outcome='completed'
                else:
                    if cancellation['seq']>=ended['seq']:raise D2Error('CANCEL_RACE_ORDER_INVALID')
                    outcome='cancelled'
            else:outcome='completed' if body['status']=='finished' else 'error'
            observation=self.insert(c,'Observation','evidence_service',ws,scope,origin_kind='platform_execution',attempt_id=m['attempt_id'],
                related_task_id=m['task_id'],target_snapshot_id=m['target_snapshot_id'],observed_by_ref=f['supervisor_id'],occurred_at=body['received_at'],
                committed_at=utcnow(),observation_schema_ref=f['revisions']['observation_schema']['id'],
                payload={'check_key':'controlled_http_observation','response':body['response'],'request':body['request'],
                    'probe_count':body['probe_count'],'check_count':body['check_count'],'cleanup':body['cleanup'],'error':body.get('error'),
                    'execution_outcome':outcome,'cancel_reason':cancellation['reason'] if cancellation else None,'formal_verdict':None},
                artifact_set_ref=artifact_set,provenance_ref=m['provenance_ref'],source_assurance_ref=m['source_assurance_ref'])
            c.execute('INSERT INTO d2.observation_index(run_id,observation_id,reference) VALUES(%s,%s,%s)',(run_id,observation['observation_id'],Jsonb(reference)))
            fact={'receipt_digest':receipt['digest'],'committed_observation_id':observation['observation_id'],
                'completion_manifest_ref':completion,'ended_seq':ended['seq'],
                'cancel_seq':cancellation['seq'] if cancellation else None,'execution_outcome':outcome}
            # All three subjects have real closeout; move children before Run.
            for kind,obj in self.subjects(c,m):
                if obj['cleanup_state']!='cleaned':self.update(c,kind,obj,'CL_done',fact,cleanup_state='cleaned')
            run=self.get(c,'Run',run_id,ws,scope)
            state=run['execution_state']
            if outcome=='completed':
                if state!='collecting':raise D2Error('COMPLETION_STATE_INVALID')
                edge='EXC_complete'
            elif outcome=='cancelled':
                edge='EXU_cancelled' if state=='execution_unknown' else 'EX_cancel_stopped'
            else:
                edge={'preparing':'EXP_error','running':'EXR_error','execution_unknown':'EXU_error'}.get(state)
                if edge is None:raise D2Error('ERROR_STATE_INVALID')
            for kind,obj in self.subjects(c,m):
                if kind=='Run':self.assert_children(c,m,outcome)
                extra={'completion_manifest_ref':completion} if kind=='Attempt' else {}
                self.update(c,kind,obj,edge,fact,execution_state=outcome,ended_at=body['finished_at'],**extra)
            self.mirror(c,m,fact)
            c.execute('INSERT INTO d2.entity_links VALUES(%s,%s,%s,%s,%s,%s,%s)',('Attempt',m['attempt_id'],'completion_manifest_ref','CompletionManifestKey',completion,ws,scope))
            for r in c.execute('SELECT * FROM d2.reservations WHERE run_id=%s ORDER BY level,unit FOR UPDATE',(run_id,)).fetchall():
                if r['settled']:raise D2Error('DUPLICATE_BUDGET_SETTLEMENT')
                c.execute('UPDATE d2.accounts SET reserved=reserved-%s WHERE workspace_id=%s AND scope_id=%s AND level=%s AND account_id=%s AND unit=%s',
                    (r['amount']-r['used'],ws,scope,r['level'],r['account_id'],r['unit']))
            c.execute('UPDATE d2.reservations SET settled=true WHERE run_id=%s',(run_id,))
            c.execute('DELETE FROM d2.target_locks WHERE run_id=%s',(run_id,))
            return {'observation_id':observation['observation_id'],'reference':reference,'replayed':False,'execution_outcome':outcome}

    # 正面保留期限、取消先后及停止复核来源；捕获不完整时不补造响应字段。
    def report_context(self,c,m,run,observation,verification):
        ws,scope=m['workspace_id'],m['scope_id']
        snapshot=self.get(c,'TargetSnapshot',m['target_snapshot_id'],ws,scope)
        target=self.get(c,'TargetKey',snapshot['target_id'],ws,scope)
        task=self.get(c,'Task',m['task_id'],ws,scope)
        check=self.get(c,'CheckSpec',task['check_spec_id'],ws,scope)
        source=self.get(c,'ExpectedSourceKey',check['expected_source_ref'],ws,scope)
        identity=self.get(c,'IdentityBindingKey',m['identity_ref'],ws,scope)
        if (snapshot['snapshot_body']!=m['recipe'] or target['recipe']!=m['recipe'] or task['run_id']!=run['run_id']
                or task['plan_spec_id']!=run['plan_spec_id'] or check['plan_spec_id']!=run['plan_spec_id']
                or source['source_ref']!=snapshot['source_ref'] or source['sha256']!=m['recipe']['script_sha256']
                or identity['target_snapshot_id']!=m['target_snapshot_id']
                or check['check_body']!={**m['check'],'expected_status':200,'expected_source':'reviewed-health-protocol'}):
            raise D2Error('REPORT_PARENT_OR_EXPECTED_SOURCE_BINDING_MISMATCH')
        cancellation=c.execute('SELECT * FROM d2.d3_cancellations WHERE operation_id=%s',(m['operation_id'],)).fetchone()
        ended=c.execute("SELECT * FROM d2.d3_progress WHERE operation_id=%s AND kind='ended'",(m['operation_id'],)).fetchone()
        details={'display_reason':'deadline_exceeded' if run['deadline_exceeded_at'] else run['execution_state']}
        if cancellation:details.update(cancel_reason=cancellation['reason'],cancel_outcome='not_effective_completion_first' if cancellation['completion_first'] else 'cancellation_latched',
            cancel_sequence=cancellation['seq'],ended_sequence=ended['seq'] if ended else '尚未确认')
        context={'target_name':Path(m['recipe']['cwd']).name,'target_ref':m['target_ref'],'target_snapshot_id':m['target_snapshot_id'],
            'target_snapshot_at':snapshot['created_at'],'target_revision_digest':m['recipe']['script_sha256'],'profile':PROFILE,'identity_ref':m['identity_ref'],
            'execution_platform_version':m['execution_platform_version'],
            'execution_platform_version_source':'冻结执行 manifest / 基线 '+m['execution_baseline_sha256'],
            'coverage':{'implemented_check_count':1,'scope':'当前已实现 HTTP 检查能力','source_ref':check['driver_revision_ref']},
            'check_name':m['scenario'],'expected':{'method':'GET','path':m['check']['path'],'status':200,'initialized':True,'source_ref':check['expected_source_ref']},
            'actual':{},'started_at':None,'finished_at':None,'execution_details':details,
            'gaps':{'unexecuted':['本 Run 只含所列一个 HTTP 检查；其他场景见独立运行记录','pytest、OpenAPI 与安全方法检查'],
                    'not_covered':['业务质量或安全结论、Linux 隔离、任意客户代码、第二项目适配、正式独立复核']},
            'retest':{'baseline_run_id':None,'reason':'本次为独立运行，无已绑定对比对象'}}
        if observation is None or not verification.get('available'):return context
        if observation['attempt_id']!=m['attempt_id'] or observation['related_task_id']!=m['task_id'] or observation['target_snapshot_id']!=m['target_snapshot_id']:
            raise D2Error('REPORT_OBSERVATION_BINDING_MISMATCH')
        row=c.execute('SELECT envelope,digest FROM d2.receipts WHERE operation_id=%s',(m['operation_id'],)).fetchone()
        if not row or row['digest']!=digest(row['envelope']):raise D2Error('REPORT_TRUSTED_RECEIPT_REQUIRED')
        body=verify(row['envelope'],self.settings['receipt_public_key']);self.bound_body(body,m)
        if body.get('kind')=='stop_resolution':
            resolution=body['resolution']
            context['execution_details'].update(resolution_producer_version=resolution['producer_version'],
                resolution_observed_at=resolution['observed_at'],original_unknown_digest=resolution['original_unknown_digest'],
                resolution_source=resolution['source'])
            original_stop=('原监督因控制不可达自行停止' if body.get('error')=='SUPERVISOR_CONTROL_MONITOR_UNAVAILABLE'
                else '原监督已留存未知结论与停止事实')
            context['gaps']['unexecuted'].append(original_stop+'；本次为原 operation 追加停止复核，未新增业务检查')
        if body['response']!=observation['payload']['response'] or body['request']!=observation['payload']['request']:raise D2Error('REPORT_CAPTURE_BINDING_MISMATCH')
        raw=base64.b64decode(body['response_body_b64'],validate=True) if body.get('response_body_b64') is not None else None
        try:
            health=json.loads(raw) if raw is not None else {}
            if not isinstance(health,dict):health={}
        except (ValueError,UnicodeError):
            # Keep the captured bytes/digest; partial JSON is an observation
            # failure, not a reason to invent fields or lose the whole report.
            health={}
        owned=body['process'].get('ownership') or {}
        cancelled=bool(cancellation and not cancellation['completion_first'])
        context.update(started_at=body.get('started_at'),finished_at=body['finished_at'],actual={
            'status':body['response']['status'],'initialized':health.get('initialized'),
            'instance_matches':health.get('instance_id')==m['instance_id'] and health.get('target_ref')==m['target_ref'] and health.get('pid')==owned.get('pid'),
            'capture_complete':body['response']['body_complete'],'actually_sent':body['request']['actually_sent'],'received':body['response']['received'],
            'check_started':body['check_count']==1,'check_failure':'CANCELLED_BEFORE_COMPLETION' if cancelled else body.get('error')})
        return context

    def report(self,fp,run_id):
        result=super().report(fp,run_id)
        result['run']['check_key']='controlled_http_observation'
        return result


def create_app(settings):
    repo=D3Repository(settings);app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)
    stop=threading.Event();app.state.deadline_stop=stop;app.state.deadline_last_error=None

    def deadlines():
        while not stop.wait(.1):
            try:repo.expire_due();app.state.deadline_last_error=None
            except Exception as exc:app.state.deadline_last_error=getattr(exc,'code',type(exc).__name__)
    thread=threading.Thread(target=deadlines,daemon=True);thread.start()

    @app.exception_handler(D2Error)
    async def failure(_request,exc):return JSONResponse({'ok':False,'error':exc.code},status_code=403)

    @app.post('/run')
    async def run(request:Request):return repo.admit(request.scope['tls_fingerprint'],await request.json())

    @app.post('/cancel')
    async def cancel(request:Request):return repo.cancel(request.scope['tls_fingerprint'],await request.json())

    @app.post('/reconcile')
    async def reconcile(request:Request):
        import asyncio
        payload=await request.json()
        if not isinstance(payload,dict) or set(payload)!={'run_id'}:raise D2Error('RECONCILE_COMMAND_INVALID')
        return await asyncio.to_thread(repo.reconcile,request.scope['tls_fingerprint'],payload['run_id'])

    @app.post('/supervisor/register')
    async def register(request:Request):return repo.register(request.scope['tls_fingerprint'],await request.json())

    @app.post('/supervisor/action')
    async def action(request:Request):return repo.action(request.scope['tls_fingerprint'],await request.json())

    @app.post('/supervisor/poll')
    async def poll(request:Request):return repo.poll(request.scope['tls_fingerprint'],await request.json())

    @app.post('/supervisor/progress')
    async def progress(request:Request):return repo.progress(request.scope['tls_fingerprint'],(await request.json())['envelope'])

    @app.post('/supervisor/receipt')
    async def receipt(request:Request):return repo.receipt(request.scope['tls_fingerprint'],(await request.json())['envelope'])

    @app.post('/dispatch')
    async def dispatch(request:Request):
        import asyncio
        return await asyncio.to_thread(repo.deliver,request.scope['tls_fingerprint'],(await request.json())['run_id'])

    @app.post('/commit')
    async def commit(request:Request):return repo.commit(request.scope['tls_fingerprint'],(await request.json())['run_id'])

    @app.post('/report')
    async def report(request:Request):return repo.report(request.scope['tls_fingerprint'],(await request.json())['run_id'])

    @app.post('/shutdown')
    async def shutdown(request:Request):
        with repo.connect() as c:
            ws,scope=repo.principal(c,request.scope['tls_fingerprint'],'operator')
            active=c.execute("SELECT 1 FROM d2.runs r JOIN d2.entities e ON e.kind='Run' AND e.id=r.run_id WHERE r.scope_id=%s AND e.body->>'execution_state' NOT IN ('completed','error','cancelled')",(scope,)).fetchone()
            if active:raise D2Error('D3_UNRESOLVED_RUNS')
        stop.set();thread.join(timeout=2);app.state.shutdown_callback()
        return {'ok':True}
    return app
