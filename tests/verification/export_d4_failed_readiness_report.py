"""Export one committed RC5 readiness failure; no business endpoint exists.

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

ROOT=Path('/srv/quality-platform-d4-6a76cca0b89a')
BASELINE='693d28f0584d76791b518d0632a72aadf33074328d8ae955a560140703054b1e'
RUN='4ae11fc3-b555-4632-bddb-282470c84f29'
OP='72993109-ffa0-4426-9b9d-5b729c61b821'
TASK='f3ff2154-da15-4b11-a699-7e45463dda9d'
ATTEMPT='b2612324-1994-49aa-b1bd-d470b300e902'
SCOPE='0cbf3696-a216-4dce-bd98-6b7c4977858a'
WS='3787d92f-5c8f-478a-a160-6c3ea9f58d0e'
CLIENT_SHA='21458a090e6286a4f5a26e55fac61a6e1778e22d429304c5eed62936bfa1cf98'
CLIENT=ROOT/'client-secrets/rc5/inventree/verifier.json'
OUTPUT=ROOT/'report-exports/rc5/failed-readiness'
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
 platform=regular(ROOT/'releases/platform-0.4.0rc5',directory=True);baseline=read(ROOT/'baselines/platform-0.4.0rc5.json')
 require(sha(baseline)==BASELINE,'EXPORT_ORIGINAL_BASELINE_CHANGED')
 expected=decode(baseline);actual={p.relative_to(platform).as_posix():sha(read(p,4*1024*1024)) for p in platform.rglob('*') if p.is_file()}
 require(expected['schema']=='project-portability-baseline/v1' and expected['files']==actual and len(actual)==46,'EXPORT_FULL46_RELEASE_CHANGED')
 return platform

def closed_report(report):
 run,observation,context,verification=(report[key] for key in ('run','observation','context','verification'))
 require(type(observation) is dict and all(run.get(k)==v for k,v in PINS.items()) and run['execution_state']=='error'
  and run['cleanup_state']=='cleaned' and run['execution_platform_version']=='0.4.0rc5'
  and BASELINE in run['execution_version_source'] and run['cleanup']['confirmed'] is True,'EXPORT_FIXED_ERROR_CLEANED_RUN_REQUIRED')
 require(context['run']==run and context['observation']['verified'] is True and verification['available'] is True
  and observation['committed_at'] and observation['workspace_id']==WS and observation['scope_id']==SCOPE
  and observation['attempt_id']==ATTEMPT and observation['related_task_id']==TASK
  and observation['payload']['error']=='SUPERVISOR_READINESS_FAILED' and observation['payload']['formal_verdict'] is None
  and observation['payload']['entry']=='openapi','EXPORT_COMMITTED_ORIGINAL_OBSERVATION_REQUIRED')
 subject=verification['manifest']['subject']
 require(verification['manifest']['kind']=='openapi' and all(subject[k]==v for k,v in PINS.items())
  and subject['execution_platform_version']=='0.4.0rc5' and subject['received_at']==observation['occurred_at']
  and all(subject[k]==observation[k] for k in ('target_snapshot_id','provenance_ref','source_assurance_ref'))
  and subject['target_snapshot_id']==context['target']['snapshot_id'] and subject['identity_ref']==context['target']['identity_ref'],
  'EXPORT_MANIFEST_OBSERVATION_SUBJECT_MISMATCH')
 require(observation['payload']['report']['checks']==[] and context['checks']==[]
  and observation['payload']['report']['coverage']['oas']['executed']==0,'EXPORT_ORIGINAL_UNEXECUTED_CHECKS_REQUIRED')
 return subject

def readiness_files(files,report):
 expected={TASK+'/observation.json'}
 for number in range(1,6):expected|={TASK+'/readiness-'+str(number).zfill(2)+'/'+name for name in ('request.json','response.json','body.sha256','meta.json')}
 require(set(files)==expected,'EXPORT_ORIGINAL_21_READINESS_FILES_REQUIRED')
 captured=decode(files[TASK+'/observation.json'])
 require(captured==report['observation']['payload']['report'] and captured['operation_id']==OP and captured['error']=='SUPERVISOR_READINESS_FAILED',
  'EXPORT_ORIGINAL_REPORT_PAYLOAD_CHANGED')
 for number in range(1,6):
  prefix=TASK+'/readiness-'+str(number).zfill(2)+'/'
  request,response,meta=(decode(files[prefix+name]) for name in ('request.json','response.json','meta.json'))
  require(request['actually_sent'] is False and request['method']=='GET' and request['host']=='127.0.0.1'
   and response['received'] is False and response['status'] is None and response['missing_reason']=='WORKER_CONNECT_FAILED'
   and meta['operation_id']==OP and meta['error']=='WORKER_CONNECT_FAILED' and files[prefix+'body.sha256']==b'',
   'EXPORT_READINESS_FAILURE_FACT_CHANGED')
 return {'readiness_observations':5,'formal_checks':0,'contract_executed':0,'original_error':'SUPERVISOR_READINESS_FAILED'}

def unchanged_report(before,after):
 require(all(before[k]==after[k] for k in ('run','observation','verification','context')),'EXPORT_CORE_OR_ORIGINAL_OBSERVATION_CHANGED')
 return True

def execute():
 require(sys.platform=='linux' and sys.dont_write_bytecode,'EXPORT_DESIGNATED_LINUX_B_REQUIRED')
 platform=release_check();own=read(Path(__file__));client_raw=read(CLIENT);require(sha(client_raw)==CLIENT_SHA,'EXPORT_ORIGINAL_OPERATOR_PROFILE_CHANGED')
 client=decode(client_raw)
 require(set(client)=={'url','cert','key','ca','project_ref','scope_id'} and client['url']=='https://127.0.0.1:18553'
  and client['project_ref']=='inventree' and client['scope_id']==SCOPE,'EXPORT_FIXED_OPERATOR_REQUIRED')
 for key,name in (('cert','service.pem'),('key','service.key.pem'),('ca','ca.pem')):
  require(Path(client[key])==CLIENT.parent/name,'EXPORT_EXACT_OPERATOR_TLS_REFERENCE_REQUIRED');regular(client[key])
 sys.path.insert(0,str(platform/'src'))
 import quality_platform
 from quality_platform.d2_common import mtls_post
 from quality_platform.d4_evidence import D4EvidenceStore
 from quality_platform.d4_report import report_template_metadata
 require(quality_platform.__version__=='0.4.0rc5' and Path(quality_platform.__file__).parent.parent==platform/'src','EXPORT_FROZEN_IMPORT_REQUIRED')
 def report():return mtls_post(client['url'],'/report',{'run_id':RUN},client['cert'],client['key'],client['ca'])
 before=report();subject=closed_report(before);store=D4EvidenceStore(regular(ROOT/'store/rc5',directory=True))
 reference=before['context']['evidence']['manifest'];require(reference['path']=='evidence/'+RUN+'/manifest.json','EXPORT_OWN_RUN_MANIFEST_REQUIRED')
 ref={'manifest_ref':reference['path'],'manifest_sha256':reference['sha256']}
 verification=store.verify(ref,expected_subject=subject)
 require(verification['available'] is True and verification['manifest']==before['verification']['manifest'],'EXPORT_LOCAL_COMMITTED_BYTES_UNAVAILABLE')
 manifest=read(store.final/RUN/'manifest.json');require(sha(manifest)==ref['manifest_sha256'],'EXPORT_ORIGINAL_MANIFEST_CHANGED')
 files={}
 for item in verification['files']:
  path=PurePosixPath(item['path']);require(not path.is_absolute() and '..' not in path.parts,'EXPORT_RELATIVE_EVIDENCE_REQUIRED')
  raw=read(store.final/RUN/Path(*path.parts));require(len(raw)==item['size_bytes'] and sha(raw)==item['sha256'],'EXPORT_ORIGINAL_BYTES_CHANGED');files[item['path']]=raw
 summary=readiness_files(files,before);template=report_template_metadata();markdown=before['markdown'].encode('utf-8');context=canonical(before['context'])+b'\n'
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
 result={'schema':'d4-fixed-failed-readiness-report-export/v1','run_id':RUN,'operation_id':OP,'workspace_id':WS,'scope_id':SCOPE,
  'platform_version':'0.4.0rc5','baseline_sha256':BASELINE,'platform_files':46,'projection_only':True,'exported':True,
  'original_core_state':'error','original_cleanup_state':'cleaned','formal_run_accepted_as_completed':False,
  'report_calls':2,'business_actions':0,'database_mutations':0,'original_files_unchanged':True,'original_observation_unchanged':True,
  'original_manifest_sha256':sha(manifest),'renderer_template':template,'exporter_sha256':sha(own),'originals_summary':summary,
  'package':{'path':package.name,'sha256':sha(package.read_bytes()),'report_sha256':sha(markdown)},
  'source_serialization':'report-before/after.json are canonical decoded authenticated API objects plus LF, not captured HTTP wire bytes',
  'limitations':['Only an additional report projection; the original failed acceptance result and core error remain unchanged.',
   'Five readiness observations do not become formal contract checks. No admit, register, dispatch, commit, retry or target HTTP request.',
   'Authenticated Control owns commit/signature validation; export is not a new independent quality/security review.'],'human_hours':None}
 put(folder/'export-result.json',canonical(result)+b'\n');print(json.dumps({'export_result':str(folder/'export-result.json'),'package_sha256':result['package']['sha256'],'projection_only':True,'business_actions':0}));return 0

def main(argv=None):
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute',action='store_true');args=p.parse_args(argv)
 if not args.execute:print(json.dumps({'prepared_only':True,'task_reads':0,'task_writes':0,'network_requests':0,'business_actions':0}));return 0
 try:return execute()
 except Exception as error:
  code=getattr(error,'code',None);print(json.dumps({'exported':False,'business_actions':0,'error':code if isinstance(code,str) and re.fullmatch('[A-Z][A-Z0-9_]{0,159}',code) else type(error).__name__}));return 1
if __name__=='__main__':raise SystemExit(main())
