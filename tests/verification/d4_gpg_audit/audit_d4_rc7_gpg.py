"""Fixed first-project (4/1) or both-projects (7/2) RC7 read-only audit.

Reuse the unchanged database auditor through a normal module import. No API,
Docker, service operation, source execution, project import or repair exists.
Selection is a byte-bound operator file, not a remote caller's selector.
"""
from __future__ import annotations
import argparse
from datetime import datetime,timezone
import hashlib
import json
import os
from pathlib import Path,PurePosixPath
import re
import stat
import sys
import time
from uuid import UUID,uuid4

sys.path.insert(0,str(Path(__file__).resolve().parent))
import bindings as gpg

ROOT=Path('/srv/quality-platform-d4-6a76cca0b89a')
VERSION='0.4.0rc7'
BASELINE='8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53'
EXPECTED_FILES=46
BASE_AUDIT_SHA='73c5ed5579ca739e0bb5c8358e8ae200628ee8eb2e2556242dbb6d0c2fd3d504'
TOOLS=ROOT/'operator/gpg-audit-v1'
OUTPUT=ROOT/'database-audits/rc7-gpg-v1'
INPUT_BASELINE=ROOT/'input-baselines/rc7-gpg-v1.json'
INPUT_BASELINE_SHA=gpg.INPUT_SHA
APPROVAL=ROOT/'approvals/paperless-gpg-v1/confirmation.json'
SCHEMA_APPROVAL=ROOT/'approvals/schema-document4mib-v1/confirmation.json'
SCHEMA_APPROVAL_SHA='8c1c7921b819624cd86526b1d2c5d7fee436f02e75cc03550352eeab556c0fd2'
SCHEMA_SPEC=ROOT/'approvals/schema-document4mib-v1/specification-proposed.md'
SCHEMA_SPEC_SHA='0fd770dc6b827adfffe181ee5c02068950555d6888c51bb7346eed6d9418ee9d'
APPROVAL_SHA=gpg.APPROVAL_SHA
ENVIRONMENT_BINDING=None  # Set only from the explicit byte-bound preparation file.
SUPPORT_HASHES={'bindings.py':'85e991e17b5d71fb0f73486dcc52a7bc43c97cbfcbf992e70075b6cec08f7616'}
SOURCE={
 'inventree':{'folder':'inventree-b9793b0a1fb8','files':2314,'tree_sha256':'3c170b5f91bec5fe519a7d473da68c192568422500a62636859ea37683f73c7c',
              'initial_inventory_sha256':'c59d506fc20bf2817c97993a3f0ee44f43947b643ac7a86cbd9e8bc79d9a4310'},
 'paperless':{'folder':'paperless-c5bb5b237baf','files':1440,'tree_sha256':'3df4981acd89332c721e372f0fc0fe1a305749f7e922ddfb1795b4a7937c5f56',
              'initial_inventory_sha256':'17140aae236f30b451a180fb54292abca44905ace454b16ce4da3553befb06d7'}}
HEX=re.compile('[0-9a-f]{64}\\Z')

class AuditError(ValueError):
 def __init__(self,code):self.code=code;super().__init__(code)
def require(value,code):
 if not value:raise AuditError(code)

def require_frozen():
 require(type(BASELINE) is str and HEX.fullmatch(BASELINE) and type(EXPECTED_FILES) is int
  and 1 <= EXPECTED_FILES <= 128,'FINAL_RC7_BASELINE_NOT_FROZEN')
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(value):return json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def decode(raw):
 def pairs(items):
  value={}
  for k,v in items:require(k not in value,'FINAL_DUPLICATE_JSON_KEY');value[k]=v
  return value
 return json.loads(raw.decode('utf-8'),object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(AuditError('FINAL_NONFINITE_JSON')))
def uuid(value):
 require(type(value) is str and str(UUID(value))==value,'FINAL_CANONICAL_UUID_REQUIRED');return value
def regular(path,*,directory=False):
 path=Path(path).absolute();require(path.is_relative_to(ROOT) and '..' not in path.parts,'FINAL_OWNED_PATH_REQUIRED')
 for part in (*reversed(path.parents),path):
  info=part.lstat();require(not stat.S_ISLNK(info.st_mode) and not getattr(info,'st_file_attributes',0)&0x400,'FINAL_LINK_DENIED')
 require(path.is_dir() if directory else path.is_file() and path.stat().st_nlink==1,'FINAL_ORDINARY_PATH_REQUIRED');return path
def read(path,*,maximum=2*1024*1024,expected=None):
 path=regular(path);require(path.stat().st_size<=maximum,'FINAL_INPUT_LIMIT');raw=path.read_bytes()
 require(len(raw)<=maximum and (expected is None or sha(raw)==expected),'FINAL_INPUT_BYTES_CHANGED');return raw

def preparation_read(path):
 # Large original Debian Packages indexes are external preparation evidence,
 # never a Run payload or a relaxation of the frozen platform/report bounds.
 path=Path(path)
 limit=128*1024*1024 if path.is_relative_to(ROOT/'system-dependencies/paperless-gpg-v1') else 2*1024*1024
 return read(path,maximum=limit)
def write(path,value):
 with path.open('xb') as stream:
  if hasattr(os,'fchmod'):os.fchmod(stream.fileno(),0o600)
  stream.write(json.dumps(value,ensure_ascii=False,indent=2,allow_nan=False).encode()+b'\n');stream.flush();os.fsync(stream.fileno())

def validate_selection(value):
 require_frozen()
 require(type(value) is dict and set(value)=={'schema','phase','platform_version','baseline_sha256','projects'}
  and value['schema']=='d4-rc7-gpg-final-selection/v1' and value['platform_version']==VERSION and value['baseline_sha256']==BASELINE
  and value['phase'] in {'first-project','both-projects'} and type(value['projects']) is dict,'FINAL_FIXED_SELECTION_REQUIRED')
 projects={'inventree'} if value['phase']=='first-project' else set(SOURCE)
 require(set(value['projects'])==projects,'FINAL_FIXED_PROJECT_PHASE_REQUIRED')
 run_ids=[];identities=[];by_run={}
 for project,p in value['projects'].items():
  require(type(p) is dict and set(p)=={'workspace_id','scope_id','runs'} and type(p['runs']) is list,'FINAL_PROJECT_SELECTION_INVALID')
  identities.append((uuid(p['workspace_id']),uuid(p['scope_id'])))
  expected=['pytest','openapi','flow','flow'] if project=='inventree' else ['pytest','openapi','flow']
  require([r.get('entry') for r in p['runs']]==expected,'FINAL_SEVEN_ORDERED_RUNS_REQUIRED')
  for number,row in enumerate(p['runs']):
   require(type(row) is dict and set(row)=={'run_id','entry','baseline_run_id'},'FINAL_RUN_SELECTION_INVALID')
   run=uuid(row['run_id']);run_ids.append(run);by_run[run]={'project_ref':project,**p,**row}
   baseline=p['runs'][2]['run_id'] if project=='inventree' and number==3 else None
   require(row['baseline_run_id']==baseline,'FINAL_ONLY_ORIGINAL_FLOW_BASELINE_ALLOWED')
 require(len(set(run_ids))==(4 if value['phase']=='first-project' else 7)
  and len({i[0] for i in identities})==len({i[1] for i in identities})==len(projects),'FINAL_DISTINCT_RUNS_AND_SCOPES_REQUIRED')
 return by_run

def release_check():
 platform=regular(ROOT/'releases/platform-0.4.0rc7',directory=True)
 baseline=ROOT/'baselines/platform-0.4.0rc7.json';expected=decode(read(baseline,expected=BASELINE))
 actual={p.relative_to(platform).as_posix():sha(read(p,maximum=4*1024*1024)) for p in platform.rglob('*') if p.is_file()}
 require(expected['schema']=='project-portability-baseline/v1' and expected['files']==actual and len(actual)==EXPECTED_FILES,'FINAL_FULL_FROZEN_RC7_CHANGED')
 return {'version':VERSION,'baseline_sha256':BASELINE,'files':EXPECTED_FILES}

def approved_inputs():
 require(ENVIRONMENT_BINDING is not None,'GPG_PREPARED_ENVIRONMENT_NOT_BOUND')
 checked=gpg.validate_binding(ENVIRONMENT_BINDING,preparation_read)
 inherited=decode(read(SCHEMA_APPROVAL,expected=SCHEMA_APPROVAL_SHA))
 require(inherited.get('schema')=='d4-design-confirmation/v1' and inherited.get('state')=='confirmed'
  and inherited.get('section')==9 and inherited.get('specification_sha256')==SCHEMA_SPEC_SHA,
  'FINAL_SCHEMA_LIMIT_APPROVAL_CHAIN_CHANGED')
 read(SCHEMA_SPEC,expected=SCHEMA_SPEC_SHA)
 return checked['baseline']

def approved_config(project,raws,baseline):
 return gpg.validate_config(project,raws,baseline)

def source_check(settings,selection):
 approved=approved_inputs()
 registry=decode(read(settings['registry_path'],expected=settings['registry_sha256']));facts={}
 require(set(registry['projects'])==set(SOURCE),'FINAL_TWO_REGISTERED_PROJECTS_REQUIRED')
 for project,initial in SOURCE.items():
  row=registry['projects'][project]
  source=Path(row['source_root']);require(source==ROOT/'runtime/d4/projects'/initial['folder']/'source','FINAL_ORIGINAL_SOURCE_PATH_REQUIRED')
  require(row['source_tree_sha256']==initial['tree_sha256'],'FINAL_INITIAL_SOURCE_BINDING_CHANGED')
  actual={}
  for p in regular(source,directory=True).rglob('*'):
   regular(p,directory=p.is_dir())
   if p.is_file():actual[p.relative_to(source).as_posix()]=sha(read(p,maximum=32*1024*1024))
  require(len(actual)==initial['files'] and sha(canonical(actual))==initial['tree_sha256'],'FINAL_ORIGINAL_THIRD_PARTY_SOURCE_CHANGED')
  config=regular(row['config_dir'],directory=True);expected=row['config_sha256']
  require(set(expected)=={'startup.yaml','business_rules.yaml','identity_data.yaml'},'FINAL_THREE_YAML_REQUIRED')
  require({p.name for p in config.iterdir()}==set(expected),'FINAL_EXTRA_CONFIGURATION_INPUT')
  raws={name:read(config/name) for name in expected}
  require(all(sha(raws[name])==digest for name,digest in expected.items()),'FINAL_ORIGINAL_THREE_YAML_CHANGED')
  require(approved_config(project,raws,approved)==expected,'FINAL_APPROVED_REGISTRY_INPUT_DIGESTS_DIFFER')
  facts[project]={'source_tree_sha256':initial['tree_sha256'],'files':len(actual),'config_sha256':expected,
   'initial_source_inventory_sha256':initial['initial_inventory_sha256'],
   'approved_input_baseline_sha256':INPUT_BASELINE_SHA,'user_approval_sha256':APPROVAL_SHA,
   'origin':'original static source_binding.json; approved readiness baseline and one Paperless environment_ref change; no source execution'}
 return facts,registry

def make_audit(base,selection,registry):
 by_run=validate_selection(selection)
 class FixedAudit(base.Audit):
  def transaction(self):
   super().transaction()
   actual=self.c.execute('SELECT current_database() AS db,current_user AS role,inet_server_port() AS port').fetchone()
   require(actual=={'db':'quality_d4_rc7_gpg_v1','role':'d2_control','port':15442},'FINAL_ACTUAL_DATABASE_IDENTITY_INVALID');return actual
  def selection(self):
   super().selection();require(set(self.rows)==set(by_run),'FINAL_EXTRA_OR_MISSING_RUN_IN_TWO_SCOPES')
   for run,row in self.rows.items():
    expected=by_run[run];m=row['manifest']
    core=self.repo.get(self.c,'Run',run,str(row['workspace_id']),str(row['scope_id']))
    require(core.get('execution_state')=='completed' and core.get('cleanup_state')=='cleaned','GPG_NORMAL_COMPLETED_CLEANED_EXIT_REQUIRED')
    require(str(row['workspace_id'])==expected['workspace_id'] and str(row['scope_id'])==expected['scope_id']
     and m['project_ref']==expected['project_ref'] and m['entry']==expected['entry'] and m['baseline_run_id']==expected['baseline_run_id']
     and m['execution_platform_version']==VERSION and m['execution_baseline_sha256']==BASELINE
     and m['source_tree_sha256']==SOURCE[m['project_ref']]['tree_sha256']
     and m['config_digests']==registry['projects'][m['project_ref']]['config_sha256']
     and m['environment']==registry['projects'][m['project_ref']]['environment'],'FINAL_RUN_SOURCE_BASELINE_OR_RETEST_BINDING_INVALID')
   return {'explicit_runs':len(by_run),'scopes':len(selection['projects']),'original_rc4_runs_included':False,'source_execution_baseline_sha256':BASELINE}
  def audit_run(self,run_id,row):
   super().audit_run(run_id,row)
   self.check('normal_rc7_unique_original_receipt_intake_observation_and_no_management_resolution',lambda:self.uniqueness(row),run_id=run_id)
   self.check('normal_rc7_original_private_intake_and_raw_supervisor_receipt_journal_match_committed_facts',lambda:self.originals(row),run_id=run_id)
   self.check('normal_rc7_flow_retest_uses_single_same_scope_source_and_original_observation',lambda:self.retest(row),run_id=run_id)
   self.check('normal_rc7_gpg_original_pytest_node_really_passes_without_junit_errors_or_skips',lambda:self.pytest_oracle(row),run_id=run_id)
  def pytest_oracle(self,row):
   m=row['manifest']
   if m['entry']!='pytest':return {'entry':m['entry'],'applicable':False}
   from quality_platform.d4_control import strict_json
   from quality_platform.d4_junit import observe_pytest
   directory=self.repo.store.final/m['run_id']/m['task_id']
   execution=strict_json(read(directory/'pytest/execution.json'))
   xml=read(directory/'pytest/junit.xml');report=strict_json(read(directory/'observation.json'))
   return gpg.validate_pytest_oracle(m['project_ref'],execution,xml,report,observe_pytest)
  def uniqueness(self,row):
   m=row['manifest'];ws,scope=str(row['workspace_id']),str(row['scope_id']);op=m['operation_id']
   facts={}
   for name,table,key,value in [('receipt','receipts','operation_id',op),('intake','intakes','run_id',m['run_id']),('index','observation_index','run_id',m['run_id']),('management_resolution','d4_resolutions','operation_id',op),('unknown','d4_unknowns','operation_id',op)]:
    facts[name]=self.c.execute('SELECT count(*) AS n FROM d2.'+table+' WHERE '+key+'=%s',(value,)).fetchone()['n']
   facts['observation']=self.c.execute("SELECT count(*) AS n FROM d2.entities WHERE kind='Observation' AND workspace_id=%s AND scope_id=%s AND body->>'attempt_id'=%s",(ws,scope,m['attempt_id'])).fetchone()['n']
   require(facts=={'receipt':1,'intake':1,'index':1,'management_resolution':0,'unknown':0,'observation':1},'FINAL_NORMAL_COMMIT_CARDINALITY_INVALID');return facts
  def originals(self,row):
   from quality_platform.d4_control import evidence_subject
   from quality_platform.d4_evidence import evidence_file_limit
   from quality_platform.d2_common import verify
   from quality_platform.d4_control import digest
   m=row['manifest'];receipt=self.c.execute('SELECT envelope,digest FROM d2.receipts WHERE operation_id=%s',(m['operation_id'],)).fetchone()
   require(receipt and receipt['digest']==digest(receipt['envelope']),'FINAL_ORIGINAL_SIGNED_RECEIPT_REQUIRED')
   body=verify(receipt['envelope'],self.settings['receipt_public_key'])
   directory=ROOT/'supervisor/rc7-gpg-v1'/m['project_ref']/m['operation_id'];raw_receipt=read(directory/'receipt.json');raw_journal=read(directory/'journal.json')
   journal=decode(raw_journal)
   require(decode(raw_receipt)==receipt['envelope'] and journal['phase']=='receipted' and journal['operation_id']==m['operation_id']
    and journal['manifest_digest']==digest(m) and journal['actions']==body['actions'],'FINAL_SUPERVISOR_RAW_FACTS_DIFFER')
   intake=ROOT/'intake/rc7-gpg-v1'/m['scope_id']/m['run_id']/m['operation_id'];count=0
   for item in body['intake']['files']:
    path=PurePosixPath(item['path']);require(not path.is_absolute() and '..' not in path.parts,'FINAL_INTAKE_RELATIVE_PATH_REQUIRED')
    value=read(intake.joinpath(*path.parts),maximum=evidence_file_limit(m['entry'],evidence_subject(body),item['path']),expected=item['sha256']);require(len(value)==item['size_bytes'],'FINAL_ORIGINAL_INTAKE_BYTES_CHANGED');count+=1
   return {'original_intake_files':count,'raw_receipt_sha256':sha(raw_receipt),'raw_journal_sha256':sha(raw_journal),'raw_database_rows_exported':False}
  def retest(self,row):
   from quality_platform.d4_control import compare_observations,digest
   m=row['manifest'];expected=by_run[m['run_id']]
   if m['baseline_run_id'] is None:return {'baseline_run_id':None,'bound_retest':False}
   require(expected['project_ref']=='inventree' and m['entry']=='flow','FINAL_ONLY_INVENTREE_FLOW_RETEST')
   old=self.rows[m['baseline_run_id']]['manifest']
   require(all(old[k]==m[k] for k in ('project_ref','entry','workspace_id','scope_id','target_ref','target_snapshot_id','source_tree_sha256','config_digests','execution_platform_version','execution_baseline_sha256')),'FINAL_RETEST_SOURCE_BINDING_CHANGED')
   reports=[]
   for subject in (old,m):
    index=self.c.execute('SELECT observation_id FROM d2.observation_index WHERE run_id=%s',(subject['run_id'],)).fetchone()
    require(index,'FINAL_RETEST_COMMITTED_OBSERVATION_REQUIRED')
    observation=self.repo.get(self.c,'Observation',str(index['observation_id']),subject['workspace_id'],subject['scope_id']);reports.append(observation['payload']['report'])
   comparison=compare_observations(*reports)
   require(comparison and comparison['baseline_records']>0 and comparison['current_records']>0,'FINAL_RETEST_COMPARISON_EMPTY')
   return {'baseline_run_id':m['baseline_run_id'],'current_run_id':m['run_id'],'comparison_sha256':digest(comparison),'comparison':comparison}
 return FixedAudit

def execute(args):
 global ENVIRONMENT_BINDING
 require_frozen()
 require(sys.platform=='linux' and sys.dont_write_bytecode,'FINAL_NATIVE_LINUX_B_REQUIRED')
 own_raw=read(Path(__file__))
 require(Path(gpg.__file__)==TOOLS/'bindings.py','GPG_FIXED_SUPPORT_MODULE_REQUIRED')
 for name,expected in SUPPORT_HASHES.items():read(TOOLS/name,expected=expected)
 binding_path=regular(args.environment_binding)
 require(binding_path.parent.parent==ROOT/'environment-preparations/rc7-gpg-v1'
  and binding_path.name=='environment-binding.json' and HEX.fullmatch(args.environment_binding_sha256 or ''),'GPG_FIXED_ENVIRONMENT_BINDING_PATH_REQUIRED')
 binding_raw=read(binding_path,expected=args.environment_binding_sha256);ENVIRONMENT_BINDING=decode(binding_raw)
 gpg.validate_binding(ENVIRONMENT_BINDING,preparation_read)
 selection_path=regular(args.selection_file)
 require(selection_path.parent==ROOT/'normal-final-selection/rc7-gpg-v1' and HEX.fullmatch(args.selection_sha256 or ''),'FINAL_PROTECTED_SELECTION_REFERENCE_REQUIRED')
 selection_raw=read(selection_path,expected=args.selection_sha256);selection=decode(selection_raw);by_run=validate_selection(selection)
 require(selection['phase']==args.phase,'FINAL_REQUESTED_PHASE_MISMATCH')
 release=release_check();settings_path=ROOT/'control-secrets/rc7-gpg-v1/settings.ready-v1.json';settings_raw=read(settings_path);settings=decode(settings_raw)
 require(settings['platform_root']==str(ROOT/'releases/platform-0.4.0rc7') and settings['baseline_path']==str(ROOT/'baselines/platform-0.4.0rc7.json')
  and settings['db_file']==str(ROOT/'control-secrets/rc7-gpg-v1/db.json') and settings['evidence_root']==str(ROOT/'store/rc7-gpg-v1')
  and settings['intake_root']==str(ROOT/'intake/rc7-gpg-v1') and settings['receipt_public_key']==str(ROOT/'control-secrets/rc7-gpg-v1/receipt-public.pem'),'FINAL_RC7_SETTINGS_PATHS_REQUIRED')
 db=decode(read(settings['db_file']))['control'];require({k:db.get(k) for k in ('host','port','dbname','user')}=={'host':'127.0.0.1','port':15442,'dbname':'quality_d4_rc7_gpg_v1','user':'d2_control'},'FINAL_RC7_DATABASE_ONLY')
 source_before,registry=source_check(settings,selection)
 require(ENVIRONMENT_BINDING['settings']['control']=={'path':str(settings_path),'sha256':sha(settings_raw)}
  and ENVIRONMENT_BINDING['registry']=={'path':settings['registry_path'],'sha256':settings['registry_sha256']},'GPG_ACTIVE_SETTINGS_BINDING_MISMATCH')
 provenance=gpg.validate_provenance(ENVIRONMENT_BINDING,preparation_read)
 require(args.old_failure_record==TOOLS/'prior-failure-retention.json' and args.old_failure_sha256==gpg.OLD_RETENTION_SHA,'GPG_FIXED_OLD_FAILURE_RECORD_REQUIRED')
 old_failure=gpg.validate_old_failure(read(args.old_failure_record,expected=args.old_failure_sha256),lambda path:read(path,maximum=16*1024*1024))
 audit_file=TOOLS/'audit_d4_database.py';read(audit_file,expected=BASE_AUDIT_SHA)
 sys.path[:0]=[str(TOOLS),str(ROOT/'releases/platform-0.4.0rc7/src')]
 import audit_d4_database as base
 require(Path(base.__file__)==audit_file,'FINAL_PINNED_AUDITOR_IMPORT_REQUIRED')
 import quality_platform
 require(quality_platform.__version__==VERSION and Path(quality_platform.__file__).parent.parent==ROOT/'releases/platform-0.4.0rc7/src','FINAL_FROZEN_IMPORT_REQUIRED')
 cls=make_audit(base,selection,registry);scopes=[p['scope_id'] for p in selection['projects'].values()]
 audit=cls(settings,scopes,list(by_run))
 import psycopg
 from psycopg.rows import dict_row
 audit.repo.connect=lambda:psycopg.connect(**db,row_factory=dict_row,connect_timeout=5,options='-c lock_timeout=5s -c statement_timeout=10s')
 regular(ROOT,directory=True);OUTPUT.mkdir(mode=0o700,parents=True,exist_ok=True);regular(OUTPUT,directory=True)
 parent=OUTPUT/args.phase;parent.mkdir(mode=0o700,exist_ok=True);regular(parent,directory=True)
 output=parent/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-')+uuid4().hex[:8]);output.mkdir(mode=0o700)
 started=datetime.now(timezone.utc).isoformat();begin=time.monotonic();error=None
 try:
  audit.execute()
  audit.check('approved_gpg_environment_official_debs_and_original_python_files_bound',lambda:gpg.validate_provenance(ENVIRONMENT_BINDING,preparation_read))
  audit.check('prior_paperless_failures_retained_without_counting_them_in_new_exit',lambda:gpg.validate_old_failure(read(args.old_failure_record,expected=args.old_failure_sha256),lambda path:read(path,maximum=16*1024*1024)))
  audit.check('both_original_third_party_sources_and_three_yaml_unchanged_before_after',lambda:require(source_check(settings,selection)[0]==source_before,'FINAL_SOURCE_OR_YAML_CHANGED_DURING_AUDIT') or source_before)
  audit.check('full46_frozen_platform_map_unchanged_after_audit',release_check)
  audit.check('selection_settings_and_auditor_original_bytes_unchanged',lambda:require(read(selection_path)==selection_raw and read(settings_path)==settings_raw and sha(read(audit_file))==BASE_AUDIT_SHA and read(Path(__file__))==own_raw and read(binding_path)==binding_raw and all(sha(read(TOOLS/name))==expected for name,expected in SUPPORT_HASHES.items()),'FINAL_OPERATOR_INPUT_CHANGED') or True)
 except Exception as exc:error=base.safe_code(exc)
 finally:db.clear()
 counts={'passed':sum(r['status']=='passed' for r in audit.checks),'failed':sum(r['status']!='passed' for r in audit.checks)}
 result={'schema':'d4-rc7-gpg-final-database-audit/v1','phase':args.phase,'started_at':started,'finished_at':datetime.now(timezone.utc).isoformat(),
  'machine_elapsed_seconds':round(time.monotonic()-begin,6),'platform_version':VERSION,'baseline_sha256':BASELINE,'platform_files':EXPECTED_FILES,
  'selection_sha256':args.selection_sha256,'auditor_sha256':sha(own_raw),'base_auditor_sha256':BASE_AUDIT_SHA,
  'environment_revision':gpg.VARIANT,'environment_binding':{'path':str(binding_path),'sha256':args.environment_binding_sha256},
  'support_sha256':SUPPORT_HASHES,
  'environment_provenance':provenance,'prior_failure_retention':old_failure,
  'checks':audit.checks,'summary':counts,'runs':audit.runs,'scope_ids':scopes,'run_ids':list(by_run),'source_originals':source_before,
  'fatal_error':error,'exit_satisfied':bool(audit.checks) and counts['failed']==0 and error is None,'human_hours':None,
  'limitations':['READ ONLY repeatable-read DB audit and bound original bytes, not a fresh live process/listener observation.',
   'Only the selected fixed RC7 phase (first-project 4 Runs/1 Scope or both-projects 7 Runs/2 Scopes) counts; old RC4 recovery is excluded.',
   'No target request, business retry, mutation, token/raw DB row export or independent quality/security review.']}
 write(output/'result.json',result);print(json.dumps({'result_path':str(output/'result.json'),'exit_satisfied':result['exit_satisfied'],'summary':counts}));return 0 if result['exit_satisfied'] else 1

def main(argv=None):
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--phase',choices=('first-project','both-projects'),default='both-projects');p.add_argument('--selection-file',type=Path);p.add_argument('--selection-sha256');p.add_argument('--environment-binding',type=Path);p.add_argument('--environment-binding-sha256');p.add_argument('--old-failure-record',type=Path);p.add_argument('--old-failure-sha256');p.add_argument('--execute',action='store_true');args=p.parse_args(argv)
 if not args.execute:print(json.dumps({'prepared_only':True,'task_reads':0,'task_writes':0,'network_requests':0,'database_mutations':0,'phase':args.phase,'expected_runs':4 if args.phase=='first-project' else 7,'expected_scopes':1 if args.phase=='first-project' else 2}));return 0
 try:return execute(args)
 except Exception as exc:
  code=getattr(exc,'code',None);print(json.dumps({'exit_satisfied':False,'error':code if isinstance(code,str) and re.fullmatch('[A-Z][A-Z0-9_]{0,159}',code) else type(exc).__name__}));return 1
if __name__=='__main__':raise SystemExit(main())
