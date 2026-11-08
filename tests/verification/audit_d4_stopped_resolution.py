"""SELECT-only before/after audit of the registered RC4 stopped/removed case.

Default is inert. No API, Docker, signal, business retry or mutating SQL exists.
The before snapshot contains only hashes and accounting/CAS summaries, never
database rows, tokens, passwords or keys. Historical proof is not a fresh OS
observation and cannot repair missing original stop diagnostics or checks.
"""
from __future__ import annotations

import argparse
from datetime import date, datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import time
from uuid import UUID, uuid4

ROOT = Path('/srv/quality-platform-d4-6a76cca0b89a')
RUN = 'a4cb226f-6fd3-4360-aa84-12cfee1edca3'
OP = '71417056-0b45-4911-96a0-e35dd8e46a38'
WS = '2c6be9b1-ffcd-487c-a005-ed3f92cd8efb'
SCOPE = 'c4d4bbf2-3854-475f-b146-a2bef2002e47'
SOURCE_SHA = '9bd30e2f7e981ae06c33d2b789362f221705212b99743dfce9f07a5e42b6c390'
MANIFEST_DIGEST = '8d57965b5ae51ad4e79b34014b98d134cbe094f065ee61b569dfbebfb2cdba28'
UNKNOWN_DIGEST = 'cf5164b0b0903f0116bbbc3662e2b09e9caf87639becfde576cbb985026a29cb'
ORIGINAL_SHA = {'manifest':'92f6b09094a7dfacec7b21b81fa4a196a310a6f86f86fb514d1f9c358e6a7645',
    'unknown':'79c1c4320b75548518e4fdc967c474f84c524b61c109212fdb4161c7c627b885',
    'journal':'c01b3ab2bd67f808692c2b7678aa0022a0ff0f97aa9cd077e81d00d585036ba1'}
MODE = 'd4-stopped-removed-management/v1'
PROFILE = ROOT/'management-recovery/stopped-removed-rc5-v1'
HEX = re.compile(r'[0-9a-f]{64}\Z')
CORE = (('Run','run_id'),('Task','task_id'),('Attempt','attempt_id'),('ExecutionOperation','operation_id'))
LEVELS = {'Task','Run','Assessment','Scope','Workspace'}
UNITS = {'start_unit','http_request_unit'}


class AuditError(ValueError):
    def __init__(self, code): self.code=code;super().__init__(code)

def require(value, code):
    if not value: raise AuditError(code)

def utcnow(): return datetime.now(timezone.utc).isoformat()
def compatible(value):
    if isinstance(value,(date,datetime)): return value.isoformat()
    if isinstance(value,UUID): return str(value)
    raise TypeError(type(value).__name__)
def normalized(value): return json.loads(json.dumps(value,default=compatible,allow_nan=False))
def canonical(value): return json.dumps(normalized(value),sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()
def sha(raw): return hashlib.sha256(raw).hexdigest()
def digest(value): return sha(canonical(value))
def safe_code(error):
    code=getattr(error,'code',None)
    return code if type(code) is str and re.fullmatch(r'[A-Z][A-Z0-9_:.-]{0,159}',code) else type(error).__name__
def decode(raw):
    def pairs(items):
        result={}
        for key,value in items:
            require(key not in result,'AUDIT_DUPLICATE_JSON_KEY');result[key]=value
        return result
    result=json.loads(raw.decode('utf-8'),object_pairs_hook=pairs,
        parse_constant=lambda _:(_ for _ in ()).throw(AuditError('AUDIT_NONFINITE_JSON')))
    canonical(result);return result
def regular(path, *, directory=False):
    path=Path(path).absolute()
    require(path.is_relative_to(ROOT) and '..' not in path.parts,'AUDIT_OWNED_PATH_REQUIRED')
    for part in (*reversed(path.parents),path):
        info=part.lstat()
        require(not stat.S_ISLNK(info.st_mode) and not getattr(info,'st_file_attributes',0)&0x400,'AUDIT_LINK_DENIED')
    require(path.is_dir() if directory else path.is_file() and path.stat().st_nlink==1,'AUDIT_REGULAR_PATH_REQUIRED')
    return path
def read(path, expected=None):
    path=regular(path);require(path.stat().st_size<=2*1024*1024,'AUDIT_INPUT_LIMIT')
    raw=path.read_bytes();require(len(raw)<=2*1024*1024 and (expected is None or sha(raw)==expected),'AUDIT_BYTES_CHANGED');return raw
def put(path, value):
    with path.open('xb') as stream:
        if hasattr(os,'fchmod'):os.fchmod(stream.fileno(),0o600)
        stream.write(json.dumps(value,ensure_ascii=False,indent=2,allow_nan=False,default=compatible).encode()+b'\n')
        stream.flush();os.fsync(stream.fileno())
def hashes(rows): return sorted(digest(row) for row in rows)
def row_key(row): return row['level']+'|'+str(row['account_id'])+'|'+row['unit']


def validate_original_report(report):
    pytest={'errors':None,'failures':None,'records':None,'skipped':None}
    require(report['checks']==[] and report['coverage']['nodes']['started']==1 and report['coverage']['pytest']==pytest,
        'AUDIT_ORIGINAL_CHECKS_OR_COVERAGE_INVENTED')
    return {'original_started_nodes':1,'original_formal_checks':0,'original_pytest_coverage':report['coverage']['pytest'],'xml_reparsed':False}


def summarize(rows):
    """Only whitelisted scalars and hashes can leave the in-memory DB snapshot."""
    return {'schema':'d4-stopped-before-snapshot/v1','run_id':RUN,'operation_id':OP,'workspace_id':WS,'scope_id':SCOPE,
        'source_execution_baseline_sha256':SOURCE_SHA,'manifest_digest':digest(rows['manifest']),
        'unknown_digests':[row['digest'] for row in rows['unknowns']],
        'row_hashes':{name:hashes(rows[name]) for name in ('unknowns','actions','progress','normal_receipts','legacy_actions','cancellations')},
        'events':[{'kind':row['kind'],'version':row['version'],'sha256':digest(row)} for row in rows['events']],
        'core':{row['kind']:{'version':row['version'],'execution_state':row['body']['execution_state'],
            'cleanup_state':row['body'].get('cleanup_state')} for row in rows['core']},
        'reservations':{row_key(row):{'without_settled_sha256':digest({k:v for k,v in row.items() if k!='settled'}),
            'settled':row['settled'],'amount':row['amount'],'used':row['used']} for row in rows['reservations']},
        'accounts':{row_key(row):{'without_reserved_sha256':digest({k:v for k,v in row.items() if k!='reserved'}),
            'reserved':row['reserved'],'consumed':row['consumed']} for row in rows['accounts']},
        'cardinality':{name:len(rows[name]) for name in ('resolutions','observations','index','intakes','locks')}}


def validate_prefix(before, rows):
    require(before['schema']=='d4-stopped-before-snapshot/v1' and before['run_id']==RUN and before['operation_id']==OP
        and before['workspace_id']==WS and before['scope_id']==SCOPE and before['manifest_digest']==MANIFEST_DIGEST
        and before['source_execution_baseline_sha256']==SOURCE_SHA,'AUDIT_BEFORE_BINDING_INVALID')
    for name in ('unknowns','actions','progress','normal_receipts','legacy_actions','cancellations'):
        require(hashes(rows[name])==before['row_hashes'][name],'AUDIT_ORIGINAL_'+name.upper()+'_CHANGED')
    current={(row['kind'],row['version']):digest(row) for row in rows['events']}
    require(len(current)==len(rows['events']) and all(current.get((row['kind'],row['version']))==row['sha256'] for row in before['events']),
        'AUDIT_ORIGINAL_EVENT_PREFIX_CHANGED')
    return {'original_events_preserved':len(before['events']),'immutable_fact_groups_preserved':6}


def validate_ledger(before, rows):
    current=summarize(rows)
    require(len(rows['reservations'])==10 and len(current['reservations'])==10
        and set(current['reservations'])==set(before['reservations']),'AUDIT_TEN_RESERVATIONS_REQUIRED')
    require({(row['level'],row['unit']) for row in rows['reservations']}=={(level,unit) for level in LEVELS for unit in UNITS},'AUDIT_FIVE_LEVEL_BINDING_INVALID')
    for key,row in current['reservations'].items():
        old=before['reservations'][key]
        require(row['without_settled_sha256']==old['without_settled_sha256'] and old['settled'] is False and row['settled'] is True
            and row['used']==(1 if key.endswith('|start_unit') else 0),'AUDIT_RESERVATION_CHANGED_OR_UNSETTLED')
    require(set(current['accounts'])==set(before['accounts']) and len(current['accounts'])==10,'AUDIT_TEN_ACCOUNTS_REQUIRED')
    for key,row in current['accounts'].items():
        old=before['accounts'][key];released=before['reservations'][key]['amount']-before['reservations'][key]['used']
        require(row['without_reserved_sha256']==old['without_reserved_sha256'] and row['reserved']==old['reserved']-released
            and row['reserved']==0 and row['consumed']==(1 if key.endswith('|start_unit') else 0),'AUDIT_ACCOUNT_CONSUMPTION_REFUNDED_OR_REWRITTEN')
    return {'reservations_settled':10,'levels':5,'original_start_consumption_each_level':1,'http_consumption_each_level':0,'refund':False}


def validate_core(rows, before, unknown_digest):
    require(len(rows['cancellations'])==len(rows['resolutions'])==1,'AUDIT_CANCEL_AND_RESOLUTION_REQUIRED')
    cancel,resolution=rows['cancellations'][0],rows['resolutions'][0]
    require(cancel['reason']=='deadline_exceeded' and cancel['completion_first'] is False and cancel['seq']<resolution['seq'],'AUDIT_CANCEL_SERVICE_ORDER_INVALID')
    facts=[]
    for core in rows['core']:
        kind=core['kind'];body=core['body'];events=sorted([row for row in rows['events'] if row['kind']==kind],key=lambda row:row['version'])
        require(core['version']==body['row_version'] and body['execution_state']=='cancelled'
            and (kind=='ExecutionOperation' or body['cleanup_state']=='cleaned'),'AUDIT_CORE_OR_OPERATION_MIRROR_INVALID')
        require([row['version'] for row in events]==list(range(2 if kind=='ExecutionOperation' else 1,core['version']+1)),'AUDIT_CAS_EVENT_GAP')
        if kind=='ExecutionOperation':
            raw=body['provider_state_raw']
            require(raw['original_status']=='unknown' and raw['receipt_digest']==unknown_digest and raw['management_resolution_digest']==resolution['digest']
                and raw['resolution_seq']==resolution['seq'] and body['confirmed_ended_at']==resolution['envelope']['body']['observed_at'],'AUDIT_OPERATION_MIRROR_FACT_INVALID')
            continue
        initial=before['core'][kind]['version'];tail=[row for row in events if row['version']>initial]
        require([row['edge'] for row in tail]==['CL_done','EX_cancel_stopped'] and [row['version'] for row in tail]==[initial+1,initial+2],
            'AUDIT_CLOSEOUT_CAS_TAIL_INVALID')
        request=[row for row in events if row['edge']=='EX_cancel_request']
        require(len(request)==1 and request[0]['fact']['cancellation_seq']==cancel['seq'] and request[0]['version']<tail[0]['version'],'AUDIT_CANCEL_EVENT_INVALID')
        for row in tail:
            fact=row['fact'];require(fact['cancel_seq']==cancel['seq'] and fact['resolution_seq']==resolution['seq'] and fact['resolution_digest']==resolution['digest']
                and fact['receipt_digest']==unknown_digest and fact['execution_outcome']=='cancelled' and fact['supervisor_cancel_acknowledged'] is False
                and fact['initial_expected_version']==initial and fact['commit_expected_version']==initial and fact['cancel_event_versions']==[],
                'AUDIT_CLOSEOUT_FACT_INVALID')
        facts.append({'kind':kind,'initial_version':initial,'cleanup_version':tail[0]['version'],'final_version':tail[1]['version']})
    require({row['kind'] for row in rows['core']}=={kind for kind,_ in CORE},'AUDIT_CORE_SET_INVALID')
    return {'actual_cancel_seq':cancel['seq'],'actual_resolution_seq':resolution['seq'],'execution_outcome':'cancelled','continuous_closeout_cas':facts}


class Audit:
    def __init__(self,args):
        self.args=args;self.checks=[];self.directory=None;self.started=utcnow();self.tick=time.monotonic();self.error=None
    def check(self,name,fn):
        try:self.checks.append({'name':name,'status':'passed','detail':fn(),'at':utcnow()})
        except Exception as error:self.checks.append({'name':name,'status':'failed','error':safe_code(error),'at':utcnow()})
    def all(self,sql,values=()):return self.connection.execute(sql,values).fetchall()
    def one(self,sql,values=()):
        rows=self.all(sql,values);require(len(rows)==1,'AUDIT_EXACT_ONE_ROW_REQUIRED');return rows[0]
    def entity(self,kind,identifier):
        return self.one('SELECT kind,id,workspace_id,scope_id,body,version FROM d2.entities WHERE kind=%s AND id=%s AND workspace_id=%s AND scope_id=%s',
            (kind,identifier,WS,SCOPE))
    def prepare(self):
        require(sys.platform=='linux' and self.args.root.absolute()==ROOT,'AUDIT_FIXED_LINUX_ROOT_REQUIRED')
        regular(ROOT,directory=True)
        if self.args.phase=='before':
            db_path=self.args.db_file or ROOT/'control-secrets/rc4/db.json'
            require(Path(db_path)==ROOT/'control-secrets/rc4/db.json','AUDIT_ORIGINAL_DB_FILE_REQUIRED')
        else:
            require(type(self.args.management_baseline_sha256) is str and HEX.fullmatch(self.args.management_baseline_sha256),'AUDIT_EXPLICIT_RC5_BASELINE_REQUIRED')
            self.settings=decode(read(self.args.control_settings or PROFILE/'control-settings.json'))
            require(Path(self.args.control_settings or PROFILE/'control-settings.json')==PROFILE/'control-settings.json'
                and self.settings['mode']==MODE,'AUDIT_FIXED_MANAGEMENT_PROFILE_REQUIRED')
            self.case=decode(read(self.settings['case_path'],self.settings['case_sha256']))
            require(self.case['schema']=='d4-stopped-removed-case/v1' and self.case['proof_kind']=='stopped_removed'
                and self.case['bindings']['run_id']==RUN and self.case['bindings']['operation_id']==OP
                and self.case['bindings']['workspace_id']==WS and self.case['bindings']['scope_id']==SCOPE,'AUDIT_FIXED_CASE_REQUIRED')
            self.raw_originals={name:read(row['path'],ORIGINAL_SHA[name]) for name,row in self.case['original'].items()}
            self.manifest=decode(self.raw_originals['manifest']);self.unknown=decode(self.raw_originals['unknown'])
            require(digest(self.manifest)==MANIFEST_DIGEST and digest(self.unknown)==UNKNOWN_DIGEST,'AUDIT_ORIGINAL_DIGEST_CHANGED')
            self.before=decode(read(self.args.before_snapshot,self.args.before_sha256))
            require(type(self.args.before_sha256) is str and HEX.fullmatch(self.args.before_sha256),'AUDIT_BEFORE_RAW_SHA_REQUIRED')
            self.management_release=self.release('0.4.0rc5',self.args.management_baseline_sha256)
            self.source_release=self.release('0.4.0rc4',SOURCE_SHA)
            require(self.source_release['files']==45,'AUDIT_ORIGINAL_RC4_FILE_SET_CHANGED')
            platform=Path(self.settings['platform_root'])
            require(platform==ROOT/'releases/platform-0.4.0rc5' and Path(self.settings['baseline_path'])==ROOT/'baselines/platform-0.4.0rc5.json','AUDIT_RC5_IMPORT_PATH_REQUIRED')
            sys.path.insert(0,str(platform/'src'))
            from quality_platform import __version__
            import quality_platform
            from quality_platform.d2_common import verify
            from quality_platform.d4_control import BINDINGS,evidence_subject,check_reservations
            from quality_platform.d4_evidence import D4EvidenceStore
            from quality_platform.d4_stopped_removed_proof import PROOF_FILES
            from quality_platform.d4_stopped_removed_proof import original_resource,rebuild_binding
            require(__version__=='0.4.0rc5' and Path(quality_platform.__file__).parent.parent==platform/'src','AUDIT_RC5_IMPORT_VERSION_REQUIRED')
            self.common_bindings=BINDINGS
            self.verify,self.subject,self.check_reservations,self.proof_files=verify,evidence_subject,check_reservations,PROOF_FILES
            self.original=verify(self.unknown,self.settings['receipt_public_key'])
            require(self.original['status']=='unknown' and self.original['error']=='DOCKER_STOP_UNCONFIRMED' and self.original['cleanup']['confirmed'] is True,'AUDIT_ORIGINAL_UNKNOWN_CHANGED')
            resource=original_resource(self.case,self.manifest,decode(self.raw_originals['journal']),self.original)
            rebuild_binding(self.case,self.manifest,resource)
            self.store_root=regular(self.settings['evidence_root'],directory=True);self.store=D4EvidenceStore(self.store_root)
            db_path=self.settings['db_file']
        self.db=decode(read(db_path))['control']
        require({key:self.db.get(key) for key in ('host','port','dbname','user')}=={'host':'127.0.0.1','port':15442,'dbname':'quality_d4_rc4','user':'d2_control'},'AUDIT_DATABASE_DENIED')
        output=Path(self.args.output_root or ROOT/'stopped-resolution-audits').absolute()
        require(output==ROOT/'stopped-resolution-audits','AUDIT_FIXED_OUTPUT_ROOT_REQUIRED')
        regular(output.parent,directory=True);output.mkdir(mode=0o700,exist_ok=True);regular(output,directory=True)
        self.directory=output/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-')+self.args.phase+'-'+uuid4().hex[:8]);self.directory.mkdir(mode=0o700)
    def release(self,version,expected_sha):
        folder=regular(ROOT/'releases'/('platform-'+version),directory=True);baseline=ROOT/'baselines'/('platform-'+version+'.json')
        raw=read(baseline,expected_sha);expected=decode(raw)
        actual={p.relative_to(folder).as_posix():sha(read(p)) for p in folder.rglob('*') if p.is_file()}
        require(expected['schema']=='project-portability-baseline/v1' and expected['files']==actual,'AUDIT_RELEASE_MAP_CHANGED')
        return {'version':version,'baseline_sha256':sha(raw),'files':len(actual)}
    def collect(self):
        m=self.one('SELECT run_id,workspace_id,scope_id,manifest FROM d2.runs WHERE run_id=%s AND workspace_id=%s AND scope_id=%s',(RUN,WS,SCOPE))['manifest']
        require(digest(m)==MANIFEST_DIGEST and m['operation_id']==OP and m['execution_baseline_sha256']==SOURCE_SHA,'AUDIT_DB_MANIFEST_CHANGED')
        rows={'manifest':m}
        for name,table in (('unknowns','d4_unknowns'),('resolutions','d4_resolutions'),('cancellations','d3_cancellations'),('normal_receipts','receipts'),('progress','d3_progress'),('actions','d4_actions'),('legacy_actions','actions')):
            rows[name]=self.all('SELECT * FROM d2.'+table+' WHERE operation_id=%s',(OP,))
        for name,table in (('index','observation_index'),('intakes','intakes'),('reservations','reservations')):
            rows[name]=self.all('SELECT * FROM d2.'+table+' WHERE run_id=%s',(RUN,))
        rows['locks']=self.all('SELECT * FROM d2.target_locks WHERE run_id=%s OR resource_key=%s',(RUN,'d4-instance:'+m['instance_id']))
        rows['core']=[self.entity(kind,m[key]) for kind,key in CORE]
        rows['events']=[]
        for row in rows['core']:rows['events']+=self.all('SELECT * FROM d2.events WHERE kind=%s AND id=%s ORDER BY version',(row['kind'],row['id']))
        rows['observations']=self.all("SELECT id,body FROM d2.entities WHERE kind='Observation' AND workspace_id=%s AND scope_id=%s AND body->>'attempt_id'=%s",(WS,SCOPE,m['attempt_id']))
        rows['accounts']=[]
        for reservation in rows['reservations']:
            rows['accounts'].append(self.one('SELECT * FROM d2.accounts WHERE workspace_id=%s AND scope_id=%s AND level=%s AND account_id=%s AND unit=%s',
                (WS,SCOPE,reservation['level'],reservation['account_id'],reservation['unit'])))
        require(all(str(row.get('workspace_id',WS))==WS and str(row.get('scope_id',SCOPE))==SCOPE for name in ('core','reservations','accounts') for row in rows[name]),'AUDIT_SCOPE_CHANGED')
        return rows
    def transaction(self):
        row=self.one("SELECT current_setting('transaction_read_only') AS read_only,current_setting('transaction_isolation') AS isolation,current_database() AS db,current_user AS role")
        require(row=={'read_only':'on','isolation':'repeatable read','db':'quality_d4_rc4','role':'d2_control'},'AUDIT_TRANSACTION_INVALID');return row
    def before_ready(self):
        rows=self.rows;require(len(rows['unknowns'])==len(rows['actions'])==1 and rows['unknowns'][0]['digest']==UNKNOWN_DIGEST
            and not rows['normal_receipts'] and not rows['legacy_actions'] and not rows['resolutions'] and not rows['observations'] and not rows['index']
            and len(rows['locks'])==1 and len(rows['reservations'])==10 and all(not row['settled'] for row in rows['reservations']),
            'AUDIT_BEFORE_UNRESOLVED_ORIGINAL_REQUIRED')
        require(len(rows['cancellations'])==1 and rows['cancellations'][0]['reason']=='deadline_exceeded'
            and all(row['body']['execution_state']=='cancel_requested' for row in rows['core']),'AUDIT_ORIGINAL_CANCEL_LATCH_REQUIRED')
        require(rows['locks'][0]['resource_key']=='d4-instance:'+rows['manifest']['instance_id']
            and str(rows['locks'][0]['run_id'])==RUN and rows['locks'][0]['quarantined'] is True,'AUDIT_ORIGINAL_QUARANTINE_REQUIRED')
        return {'unknowns':1,'business_actions':1,'resolutions':0,'observations':0,'locks_retained':1,'reservations_unsettled':10}
    def original_bindings(self):
        require(self.rows['manifest']==self.manifest and len(self.rows['unknowns'])==1 and self.rows['unknowns'][0]['envelope']==self.unknown
            and self.rows['unknowns'][0]['digest']==UNKNOWN_DIGEST,'AUDIT_ORIGINAL_INPUT_CHANGED')
        return {'manifest_digest':MANIFEST_DIGEST,'unknown_digest':UNKNOWN_DIGEST}
    def cardinality(self):
        require(all(len(self.rows[name])==1 for name in ('resolutions','observations','index','intakes','actions')) and not self.rows['normal_receipts'] and not self.rows['legacy_actions'],
            'AUDIT_ONE_CLOSEOUT_NO_NEW_EXECUTION_REQUIRED')
        return {'resolutions':1,'observations':1,'index':1,'intakes':1,'business_actions':1,'normal_receipts':0}
    def ledger(self):
        run=next(row['body'] for row in self.rows['core'] if row['kind']=='Run')
        self.check_reservations([{**row,'settled':False} for row in self.rows['reservations']],self.manifest,run)
        return validate_ledger(self.before,self.rows)
    def signature(self):
        resolution=self.rows['resolutions'][0];proof=self.verify(resolution['envelope'],self.settings['receipt_public_key']);self.proof=proof
        require(resolution['digest']==digest(resolution['envelope']) and proof['schema']=='d4-stopped-removed-proof/v1' and proof['proof_kind']=='stopped_removed'
            and proof['status']=='resolved' and proof['cleanup']['confirmed'] is True and proof['source_execution_platform_version']=='0.4.0rc4'
            and proof['source_execution_baseline_sha256']==SOURCE_SHA and proof['management_platform_version']=='0.4.0rc5'
            and proof['management_baseline_sha256']==self.args.management_baseline_sha256 and proof['unknown_digest']==UNKNOWN_DIGEST
            and proof['manifest_digest']==MANIFEST_DIGEST and proof['case_sha256']==self.settings['case_sha256'] and proof['new_business_actions']==0,
            'AUDIT_MANAGEMENT_SIGNATURE_BINDING_INVALID')
        require(proof['management_baseline_sha256']!=SOURCE_SHA and proof['original_received_at']==self.original['received_at'],
            'AUDIT_MANAGEMENT_SOURCE_NOT_SEPARATE')
        require(all(proof[key]==value for key,value in (('run_id',RUN),('operation_id',OP),('action_id',self.case['bindings']['action_id'])))
            and proof['container']==self.case['container'] and proof['approval_sha256']==self.case['approval']['sha256']
            and proof['subject']=={key:self.manifest[key] for key in self.common_bindings}, 'AUDIT_MANAGEMENT_SUBJECT_CHANGED')
        require(proof['stopped_removed']['first_stop_diagnostics']=='not_recorded_in_original'
            and proof['stopped_removed']['journal_sha256']==ORIGINAL_SHA['journal'] and proof['stopped_removed']['original_receipt_sha256']==ORIGINAL_SHA['unknown'],
            'AUDIT_ORIGINAL_STOP_DIAGNOSTIC_INVENTED')
        return {'source_execution':'0.4.0rc4','management':'0.4.0rc5','resolution_digest':resolution['digest'],'missing_first_stop_diagnostics_preserved':True}
    def evidence(self):
        reference=self.rows['index'][0]['reference'];checked=self.store.verify(reference,expected_subject=self.subject(self.original))
        require(checked['available'] is True and checked['files']==self.original['intake']['files'] and len(checked['files'])==5
            and self.rows['intakes'][0]['receipt_digest']==UNKNOWN_DIGEST,'AUDIT_ORIGINAL_FIVE_EVIDENCE_CHANGED')
        base=self.store_root/'evidence'/RUN;self.original_report=decode(read(base/self.manifest['task_id']/'observation.json'))
        report_summary=validate_original_report(self.original_report)
        for item in checked['files']:
            relative=PurePosixPath(item['path']);require(not relative.is_absolute() and '..' not in relative.parts,'AUDIT_EVIDENCE_PATH_INVALID')
            raw=read(base.joinpath(*relative.parts),item['sha256']);require(len(raw)==item['size_bytes'],'AUDIT_EVIDENCE_SIZE_CHANGED')
            original=read(Path(self.case['original_intake_root']).joinpath(*relative.parts),item['sha256'])
            require(raw==original,'AUDIT_INTAKE_COMMITTED_BYTES_DIFFER')
        self.verification=checked;return {'original_files':5,**report_summary}
    def artifacts(self):
        observation=self.rows['observations'][0]['body'];aset=self.entity('ArtifactSetKey',observation['artifact_set_ref'])['body'];found={}
        require(aset['reference']==self.rows['index'][0]['reference'] and len(aset['artifact_ids'])==len(set(aset['artifact_ids']))==5,'AUDIT_ARTIFACT_SET_INVALID')
        for identifier in aset['artifact_ids']:
            artifact=self.entity('Artifact',identifier)['body'];version=self.entity('ObjectVersionKey',artifact['object_version_ref'])['body'];upload=self.entity('UploadSessionKey',artifact['upload_session_ref'])['body']
            require(artifact['artifact_state']=='committed' and artifact['sha256']==version['sha256'] and artifact['size_bytes']==version['size_bytes']
                and artifact['provenance_ref']==self.manifest['provenance_ref'] and upload['run_id']==RUN and upload['receipt_digest']==UNKNOWN_DIGEST
                and version['relative_path'] not in found,'AUDIT_ARTIFACT_VERSION_BINDING_INVALID')
            found[version['relative_path']]=(artifact['sha256'],artifact['size_bytes'])
        require(found=={'evidence/'+RUN+'/'+row['path']:(row['sha256'],row['size_bytes']) for row in self.verification['files']},'AUDIT_ARTIFACT_FIVE_DIGESTS_DIFFER')
        return {'committed_artifacts':5,'independent_object_versions':5,'original_byte_digests_preserved':True}
    def management_evidence(self):
        row=self.rows['resolutions'][0];reference=row['proof_reference'];folder=Path(self.settings['management_proof_root'])/OP
        require(reference['manifest_ref']==OP+'/proof-manifest.json','AUDIT_PROOF_REFERENCE_INVALID')
        manifest=decode(read(Path(self.settings['management_proof_root'])/reference['manifest_ref'],reference['manifest_sha256']))
        require(manifest=={'schema':'d4-management-proof-manifest/v1','operation_id':OP,'envelope_digest':row['digest'],'files':self.proof['files']}
            and len(manifest['files'])==len(self.proof_files) and {item['path'] for item in manifest['files']}==self.proof_files,'AUDIT_PROOF_MANIFEST_INVALID')
        for item in manifest['files']:
            require(item['path'] in self.proof_files and len(read(folder/'proof'/item['path'],item['sha256']))==item['size_bytes'],'AUDIT_PROOF_BYTES_CHANGED')
        require(decode(read(folder/'proof/proof-envelope.json'))==row['envelope'],'AUDIT_PROOF_ENVELOPE_CHANGED')
        request=decode(read(folder/'proof/request.json'));require(digest(request)==row['request_digest']==self.proof['request_digest'],'AUDIT_PROOF_REQUEST_CHANGED')
        return {'management_proof_files':len(manifest['files']),'source_intake_separate':True}
    def observation(self):
        row=self.rows['observations'][0];body=row['body'];index=self.rows['index'][0]
        require(str(row['id'])==str(index['observation_id']) and body['occurred_at']==self.original['received_at']
            and body['payload']['report']==self.original_report and body['payload']['cleanup']==self.original['cleanup']
            and body['payload']['error']=='DOCKER_STOP_UNCONFIRMED' and body['payload']['formal_verdict'] is None
            and body['payload']['execution_outcome']=='cancelled','AUDIT_OBSERVATION_HISTORY_CHANGED')
        attempt=next(row['body'] for row in self.rows['core'] if row['kind']=='Attempt');completion=self.entity('CompletionManifestKey',attempt['completion_manifest_ref'])['body']
        resolution=self.rows['resolutions'][0]
        require(completion['receipt_digest']==UNKNOWN_DIGEST and completion['reference']==index['reference'] and completion['original_cleanup']==self.original['cleanup']
            and completion['cleanup']==self.proof['cleanup'] and completion['management_resolution']['resolution_digest']==resolution['digest']
            and completion['management_resolution']['proof_reference']==resolution['proof_reference'],'AUDIT_COMPLETION_BINDING_INVALID')
        return {'observation_id':str(row['id']),'original_error':'DOCKER_STOP_UNCONFIRMED','original_cleanup_confirmed':True,'formal_verdict':None}
    def unchanged(self):
        for name,row in self.case['original'].items():require(read(row['path'],ORIGINAL_SHA[name])==self.raw_originals[name],'AUDIT_ORIGINAL_CHANGED_DURING_AUDIT')
        return ORIGINAL_SHA
    def execute(self):
        import psycopg
        from psycopg.rows import dict_row
        with psycopg.connect(**(self.db|{'connect_timeout':5}),row_factory=dict_row) as connection:
            self.connection=connection
            connection.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
            connection.execute("SET LOCAL statement_timeout='10000ms'");connection.execute("SET LOCAL lock_timeout='5000ms'")
            self.check('actual_repeatable_read_read_only_original_runtime_role',self.transaction)
            self.rows=self.collect()
            if self.args.phase=='before':
                self.check('original_unknown_cancel_latch_and_liability_exist_before_resolution',self.before_ready)
                require(all(row['status']=='passed' for row in self.checks),'AUDIT_BEFORE_NOT_READY')
                snapshot=summarize(self.rows);put(self.directory/'before-snapshot.json',snapshot)
                self.before_reference={'path':str(self.directory/'before-snapshot.json'),'sha256':sha(read(self.directory/'before-snapshot.json'))};return
            self.check('original_manifest_and_signed_unknown_unchanged',self.original_bindings)
            self.check('one_resolution_observation_index_intake_and_original_action',self.cardinality)
            self.check('original_event_prefix_actions_progress_receipts_and_cancel_unchanged',lambda:validate_prefix(self.before,self.rows))
            self.check('real_cancel_order_contiguous_three_core_cas_and_operation_mirror',lambda:validate_core(self.rows,self.before,UNKNOWN_DIGEST))
            self.check('ten_reservations_five_level_accounts_no_start_refund',self.ledger)
            self.check('original_quarantined_target_lock_absent',lambda:require(not self.rows['locks'],'AUDIT_TARGET_LOCK_RETAINED') or {'locks':0})
            self.check('management_signature_source_rc4_and_rc5_baselines_distinct',self.signature)
            self.check('original_five_intake_bytes_and_missing_checks_preserved',self.evidence)
            self.check('five_committed_artifacts_object_versions_and_byte_digests',self.artifacts)
            self.check('separate_twelve_file_management_proof_bundle_hashes',self.management_evidence)
            self.check('observation_completion_preserve_original_error_cleanup_and_null_verdict',self.observation)
            self.check('original_manifest_unknown_journal_raw_sha_unchanged',self.unchanged)
            self.check('source45_and_management_actual_release_file_maps_match',lambda:{'source':self.release('0.4.0rc4',SOURCE_SHA),'management':self.release('0.4.0rc5',self.args.management_baseline_sha256)})
            put(self.directory/'after-summary.json',summarize(self.rows))
    def run(self):
        try:self.prepare();self.execute()
        except Exception as error:self.error=safe_code(error)
        counts={name:sum(row['status']==name for row in self.checks) for name in ('passed','failed')}
        result={'schema':'d4-stopped-resolution-audit/v1','phase':self.args.phase,'started_at':self.started,'finished_at':utcnow(),
            'elapsed_seconds':round(time.monotonic()-self.tick,6),'run_id':RUN,'operation_id':OP,
            'source_execution_platform_version':'0.4.0rc4','source_execution_baseline_sha256':SOURCE_SHA,
            'management_platform_version':'0.4.0rc5','management_baseline_sha256':self.args.management_baseline_sha256,
            'checks':self.checks,'summary':counts,'fatal_error':self.error,'exit_satisfied':bool(self.checks) and counts['failed']==0 and self.error is None,
            'before_snapshot':getattr(self,'before_reference',None),'human_hours':None,
            'limits':['SELECT-only one-Scope historical audit; no fresh Docker/OS/listener observation or business execution.',
                'Original failed stop detail was absent and is not invented; original formal checks and coverage remain unchanged.',
                'No token, private key, credential value, raw database row, mutation or independent quality/security verdict is exported.']}
        if self.directory:put(self.directory/'result.json',result)
        print(json.dumps({'result':str(self.directory/'result.json') if self.directory else None,'summary':counts,'exit_satisfied':result['exit_satisfied'],
            'before_snapshot':result['before_snapshot'],'error':self.error}));return 0 if result['exit_satisfied'] else 1


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',type=Path,default=ROOT)
    p.add_argument('--phase',choices=('before','after'),default='after');p.add_argument('--control-settings',type=Path)
    p.add_argument('--db-file',type=Path);p.add_argument('--before-snapshot',type=Path);p.add_argument('--before-sha256')
    p.add_argument('--management-baseline-sha256');p.add_argument('--output-root',type=Path);p.add_argument('--execute',action='store_true');args=p.parse_args(argv)
    if not args.execute:
        print(json.dumps({'prepared_only':True,'task_reads':0,'task_writes':0,'network_requests':0,'database_mutations':0,
            'requires':'fixed original RC4 case; capture before first RC5 resolve; explicit final RC5 SHA for after audit'}));return 0
    return Audit(args).run()
if __name__=='__main__':raise SystemExit(main())
