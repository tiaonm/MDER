"""Export one committed RC7 Paperless initialization failure; no business endpoint exists.

Only two authenticated /report calls are allowed. The original Control renderer
supplies Markdown/context. This is a new projection of existing error/cleaned
facts, never a Run, commit, execution retry or successful acceptance result.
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
from uuid import uuid4
import zipfile
from uuid import UUID

ROOT=Path('/srv/quality-platform-d4-6a76cca0b89a')
BASELINE='8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53'
RUN='b314c105-2b1d-45e6-afa3-e9cd19226a02'
OP='32c22d55-814c-420d-953f-1f61efaeca25'
TASK='dcafb376-230f-4c75-9886-2c1311cc04da'
ATTEMPT='e3156cf3-ef88-4332-8eb6-a1988fed1e9e'
SCOPE='7133684c-76c8-439a-94a8-431a1e5bcee2'
WS='47101d3b-07eb-4b78-82c1-7f56139b7a6b'
CLIENT_SHA='e241f92b84bdfb358a9ee4cffac847644cb3438eec9c3f596e2a17a74352efc9'
CLIENT=ROOT/'client-secrets/rc7/paperless/verifier.json'
OUTPUT=ROOT/'report-exports/rc7/failed-paperless-initialization'
FIRST_READINESS_ERROR='WORKER_CONNECT_FAILED'
CAPTURE_BYTES=2*1024*1024
DECLARED_CONTENT_LENGTH='2379012'
PINS={'workspace_id':WS,'scope_id':SCOPE,'run_id':RUN,'task_id':TASK,'attempt_id':ATTEMPT,'operation_id':OP}

class ExportError(ValueError):
 def __init__(self,code):self.code=code;super().__init__(code)
def require(value,code):
 if not value:raise ExportError(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(value):return json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def decode(raw):
 def pairs(items):
  value={}
  for k,v in items:require(k not in value,'EXPORT_DUPLICATE_JSON_KEY');value[k]=v
  return value
 return json.loads(raw.decode('utf-8'),object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(ExportError('EXPORT_NONFINITE_JSON')))
def regular(path,*,directory=False):
 path=Path(path).absolute();require(path.is_relative_to(ROOT) and '..' not in path.parts,'EXPORT_OWNED_PATH_REQUIRED')
 for part in (*reversed(path.parents),path):
  info=part.lstat();require(not stat.S_ISLNK(info.st_mode) and not getattr(info,'st_file_attributes',0)&0x400,'EXPORT_LINK_DENIED')
 require(path.is_dir() if directory else path.is_file() and path.stat().st_nlink==1,'EXPORT_ORDINARY_PATH_REQUIRED');return path
def read(path,maximum=2*1024*1024):
 path=regular(path);require(path.stat().st_size<=maximum,'EXPORT_INPUT_LIMIT');raw=path.read_bytes();require(len(raw)<=maximum,'EXPORT_INPUT_LIMIT');return raw
def put(path,raw):
 with path.open('xb') as stream:
  if hasattr(os,'fchmod'):os.fchmod(stream.fileno(),0o600)
  stream.write(raw);stream.flush();os.fsync(stream.fileno())
def release_check():
 platform=regular(ROOT/'releases/platform-0.4.0rc7',directory=True);baseline=read(ROOT/'baselines/platform-0.4.0rc7.json')
 require(sha(baseline)==BASELINE,'EXPORT_ORIGINAL_BASELINE_CHANGED')
 expected=decode(baseline);actual={p.relative_to(platform).as_posix():sha(read(p,4*1024*1024)) for p in platform.rglob('*') if p.is_file()}
 require(expected['schema']=='project-portability-baseline/v1' and expected['files']==actual and len(actual)==46,'EXPORT_FULL46_RELEASE_CHANGED')
 return platform

def validate_bindings():
 require(type(CLIENT_SHA) is str and re.fullmatch('[0-9a-f]{64}',CLIENT_SHA) is not None
  and type(FIRST_READINESS_ERROR) is str and re.fullmatch('WORKER_[A-Z0-9_]+',FIRST_READINESS_ERROR) is not None,
  'EXPORT_EXACT_ORIGINAL_BINDINGS_REQUIRED_BEFORE_IO')
 require(all(type(v) is str and str(UUID(v))==v for v in PINS.values()),'EXPORT_EXACT_ORIGINAL_IDENTIFIERS_REQUIRED_BEFORE_IO')


def closed_report(report):
 run,observation,context,verification=(report[key] for key in ('run','observation','context','verification'))
 require(type(observation) is dict and all(run.get(k)==v for k,v in PINS.items()) and run['execution_state']=='error'
  and run['cleanup_state']=='cleaned' and run['execution_platform_version']=='0.4.0rc7'
  and BASELINE in run['execution_version_source'] and run['cleanup']['confirmed'] is True,'EXPORT_FIXED_ERROR_CLEANED_RUN_REQUIRED')
 require(context['run']==run and context['observation']['verified'] is True and verification['available'] is True
  and observation['committed_at'] and observation['workspace_id']==WS and observation['scope_id']==SCOPE
  and observation['attempt_id']==ATTEMPT and observation['related_task_id']==TASK
  and observation['payload']['error']=='SUPERVISOR_INITIALIZATION_FAILED' and observation['payload']['formal_verdict'] is None
  and observation['payload']['entry']=='openapi','EXPORT_COMMITTED_ORIGINAL_OBSERVATION_REQUIRED')
 subject=verification['manifest']['subject']
 require(verification['manifest']['kind']=='openapi' and all(subject[k]==v for k,v in PINS.items())
  and subject['execution_platform_version']=='0.4.0rc7' and subject['received_at']==observation['occurred_at']
  and all(subject[k]==observation[k] for k in ('target_snapshot_id','provenance_ref','source_assurance_ref'))
  and subject['target_snapshot_id']==context['target']['snapshot_id'] and subject['identity_ref']==context['target']['identity_ref'],
  'EXPORT_MANIFEST_OBSERVATION_SUBJECT_MISMATCH')
 require(observation['payload']['report']['checks']==[] and context['checks']==[]
  and observation['payload']['report']['coverage']['oas']['executed']==0,'EXPORT_ORIGINAL_UNEXECUTED_CHECKS_REQUIRED')
 return subject

def initialization_failure_files(files,report):
 require(set(files)=={TASK+'/observation.json'},'EXPORT_ORIGINAL_SINGLE_OBSERVATION_REQUIRED')
 captured=decode(files[TASK+'/observation.json'])
 require(captured==report['observation']['payload']['report'] and captured['operation_id']==OP
  and captured['error']=='SUPERVISOR_INITIALIZATION_FAILED' and captured['checks']==[]
  and captured['coverage']['oas']['executed']==0,'EXPORT_ORIGINAL_INITIALIZATION_FAILURE_CHANGED')
 return {'formal_checks':0,'contract_executed':0,'target_http_requests':0,
  'original_error':'SUPERVISOR_INITIALIZATION_FAILED','original_initialization_command':'manage.py migrate --noinput',
  'failure_diagnosis_separate_from_committed_observation':True,'raw_schema_in_signed_intake':False}


def unchanged_report(before,after):
 require(all(before[k]==after[k] for k in ('run','observation','verification','context')),'EXPORT_CORE_OR_ORIGINAL_OBSERVATION_CHANGED')
 return True

def execute():
 validate_bindings()
 require(sys.platform=='linux' and sys.dont_write_bytecode,'EXPORT_DESIGNATED_LINUX_B_REQUIRED')
 platform=release_check();own=read(Path(__file__));client_raw=read(CLIENT);require(sha(client_raw)==CLIENT_SHA,'EXPORT_ORIGINAL_OPERATOR_PROFILE_CHANGED')
 client=decode(client_raw)
 require(set(client)=={'url','cert','key','ca','project_ref','scope_id'} and client['url']=='https://127.0.0.1:18553'
  and client['project_ref']=='paperless' and client['scope_id']==SCOPE,'EXPORT_FIXED_OPERATOR_REQUIRED')
 for key,name in (('cert','service.pem'),('key','service.key.pem'),('ca','ca.pem')):
  require(Path(client[key])==CLIENT.parent/name,'EXPORT_EXACT_OPERATOR_TLS_REFERENCE_REQUIRED');regular(client[key])
 sys.path.insert(0,str(platform/'src'))
 import quality_platform
 from quality_platform.d2_common import mtls_post
 from quality_platform.d4_evidence import D4EvidenceStore
 from quality_platform.d4_report import report_template_metadata
 require(quality_platform.__version__=='0.4.0rc7' and Path(quality_platform.__file__).parent.parent==platform/'src','EXPORT_FROZEN_IMPORT_REQUIRED')
 def report():return mtls_post(client['url'],'/report',{'run_id':RUN},client['cert'],client['key'],client['ca'])
 before=report();subject=closed_report(before);store=D4EvidenceStore(regular(ROOT/'store/rc7',directory=True))
 reference=before['context']['evidence']['manifest'];require(reference['path']=='evidence/'+RUN+'/manifest.json','EXPORT_OWN_RUN_MANIFEST_REQUIRED')
 ref={'manifest_ref':reference['path'],'manifest_sha256':reference['sha256']}
 verification=store.verify(ref,expected_subject=subject)
 require(verification['available'] is True and verification['manifest']==before['verification']['manifest'],'EXPORT_LOCAL_COMMITTED_BYTES_UNAVAILABLE')
 manifest=read(store.final/RUN/'manifest.json');require(sha(manifest)==ref['manifest_sha256'],'EXPORT_ORIGINAL_MANIFEST_CHANGED')
 files={}
 for item in verification['files']:
  path=PurePosixPath(item['path']);require(not path.is_absolute() and '..' not in path.parts,'EXPORT_RELATIVE_EVIDENCE_REQUIRED')
  raw=read(store.final/RUN/Path(*path.parts));require(len(raw)==item['size_bytes'] and sha(raw)==item['sha256'],'EXPORT_ORIGINAL_BYTES_CHANGED');files[item['path']]=raw
 summary=initialization_failure_files(files,before);template=report_template_metadata();markdown=before['markdown'].encode('utf-8');context=canonical(before['context'])+b'\n'
 require('只记录观察，不做质量/安全判定' in before['markdown'] and template['sha256'] in before['markdown']
  and '## 4 缺口' in before['markdown'],'EXPORT_ORIGINAL_RENDERER_METADATA_REQUIRED')
 regular(ROOT,directory=True);OUTPUT.mkdir(mode=0o700,parents=True,exist_ok=True);regular(OUTPUT,directory=True)
 folder=OUTPUT/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-')+uuid4().hex[:8]);folder.mkdir(mode=0o700)
 put(folder/'report-before.json',canonical(before)+b'\n');put(folder/'report.md',markdown);put(folder/'report_context.json',context)
 package=folder/('openapi-'+RUN+'.zip');members={'report.md':markdown,'report_context.json':context,'evidence/'+RUN+'/manifest.json':manifest}
 members.update({'evidence/'+RUN+'/'+name:raw for name,raw in files.items()})
 with zipfile.ZipFile(package,'x',compression=zipfile.ZIP_DEFLATED) as bundle:
  for name,raw in members.items():bundle.writestr(name,raw)
 with zipfile.ZipFile(package) as bundle:
  require(len(bundle.namelist())==len(members) and set(bundle.namelist())==set(members)
   and all(bundle.read(name)==raw for name,raw in members.items()),'EXPORT_ZIP_ORIGINAL_BYTES_DIFFER')
 for link in re.findall(r'\]\(([^)]+)\)',before['markdown']):
  if link.startswith('#') or link.startswith(('https://','http://')):continue
  require(link.startswith('./') and link[2:] in members,'EXPORT_REPORT_RELATIVE_LINK_MISSING')
 after=report();closed_report(after);unchanged_report(before,after);put(folder/'report-after.json',canonical(after)+b'\n')
 checked=store.verify(ref,expected_subject=subject)
 require(checked['available'] is True and checked['files']==verification['files'] and read(store.final/RUN/'manifest.json')==manifest,'EXPORT_EVIDENCE_CHANGED_AFTER_PROJECTION')
 require(all(read(store.final/RUN/Path(*PurePosixPath(name).parts))==raw for name,raw in files.items()),'EXPORT_ORIGINAL_BYTES_CHANGED_AFTER_PROJECTION')
 release_check();require(read(CLIENT)==client_raw and read(Path(__file__))==own,'EXPORT_OPERATOR_INPUT_CHANGED')
 result={'schema':'d4-fixed-failed-paperless-initialization-report-export/v1','run_id':RUN,'operation_id':OP,'workspace_id':WS,'scope_id':SCOPE,
  'platform_version':'0.4.0rc7','baseline_sha256':BASELINE,'platform_files':46,'projection_only':True,'exported':True,
  'original_core_state':'error','original_cleanup_state':'cleaned','formal_run_accepted_as_completed':False,
  'report_calls':2,'business_actions':0,'database_mutations':0,'original_files_unchanged':True,'original_observation_unchanged':True,
  'd4_complete':False,'original_manifest_sha256':sha(manifest),'renderer_template':template,'exporter_sha256':sha(own),'originals_summary':summary,
  'package':{'path':package.name,'sha256':sha(package.read_bytes()),'report_sha256':sha(markdown)},
  'source_serialization':'report-before/after.json are canonical decoded authenticated API objects plus LF, not captured HTTP wire bytes',
  'limitations':['Only an additional report projection; the original failed acceptance result and core error remain unchanged.',
   'The original initialization failure contains no formal check or schema source. No admit, register, dispatch, commit, retry or target HTTP request.',
   'Authenticated Control owns commit/signature validation; export is not a new independent quality/security review.'],'human_hours':None}
 put(folder/'export-result.json',canonical(result)+b'\n');print(json.dumps({'export_result':str(folder/'export-result.json'),'package_sha256':result['package']['sha256'],'projection_only':True,'business_actions':0}));return 0

def main(argv=None):
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute',action='store_true');args=p.parse_args(argv)
 if not args.execute:print(json.dumps({'prepared_only':True,'task_reads':0,'task_writes':0,'network_requests':0,'business_actions':0}));return 0
 try:return execute()
 except Exception as error:
  code=getattr(error,'code',None);print(json.dumps({'exported':False,'business_actions':0,'error':code if isinstance(code,str) and re.fullmatch('[A-Z][A-Z0-9_]{0,159}',code) else type(error).__name__}));return 1
if __name__=='__main__':raise SystemExit(main())
