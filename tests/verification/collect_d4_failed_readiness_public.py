# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Read only the fixed failed RC5 batch, its 33-check audit and new projection.

Separate diagnostic output; it never changes final 4/7 acceptance guards. An
installed fixed guest CLI reads public originals; no Python source is sent for
execution. No DB, Docker, service or target request is made by this collector.
"""
from __future__ import annotations
import argparse
import base64
from datetime import datetime,timezone
import hashlib
import io
import json
from pathlib import Path,PurePosixPath
import re
import shlex
import stat
import subprocess
import sys
import tarfile
from uuid import uuid4

GUEST='/srv/quality-platform-d4-6a76cca0b89a'
INSTALLED=GUEST+'/operator/normal-audit-rc5-v1/collect_d4_failed_readiness_public.py'
PUBLIC_SHA='10a7a1fa2afd9497ba709b5f66c9ffcda4002bbff0295dcdfe865efd085e5f30'
BASELINE='693d28f0584d76791b518d0632a72aadf33074328d8ae955a560140703054b1e'
VERIFIER='ce788650a80910b88ed08af96f1f71f0b9aacfc9c82ef069d08ae76d08624da8'
FAILED='4ae11fc3-b555-4632-bddb-282470c84f29'
OP='72993109-ffa0-4426-9b9d-5b729c61b821'
WS='3787d92f-5c8f-478a-a160-6c3ea9f58d0e'
EXPORTER_SHA='3c0b6090804542ff0342a494aff62c498d1f8be0e5d3f5651a7825c4dd56a95d'
PYTEST='a32c74a4-afc8-4651-bf54-8b2ee2d6ca0b'
PYTEST_OP='d55befc2-e8b9-4609-8646-3f6211fce805'
SCOPE='0cbf3696-a216-4dce-bd98-6b7c4977858a'
ACCEPTANCE=PurePosixPath(GUEST)/'acceptance/rc5/inventree/20261023T074605Z-d0d9c390'
AUDIT=PurePosixPath(GUEST)/'database-audits/rc5/readiness-failure/20261023T075613Z-6d43d1ff305e/result.json'
AUDIT_SHA='955e62ae4426685ce465be1feff861208d352a46d1b2f19467cf63e7ab5f8aea'
PYTEST_ZIP_SHA='f83e6385db323008fea776003969975ec288d30b5be80878eb22c297fa02f81d'

def require(value,message):
 if not value:raise ValueError(message)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def encoded(value):return (json.dumps(value,ensure_ascii=False,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
def public_module():
 sys.path.insert(0,str(Path(__file__).resolve().parent))
 import collect_d4_rc5_public as public
 require(Path(public.__file__).parent==Path(__file__).resolve().parent and sha(Path(public.__file__).read_bytes())==PUBLIC_SHA,'original public byte/ZIP checker changed')
 return public
def export_path(value):
 require(type(value) is str and '\\' not in value and '..' not in value.split('/') and '//' not in value,'exact POSIX export reference required')
 path=PurePosixPath(value);base=PurePosixPath(GUEST)/'report-exports/rc5/failed-readiness'
 require(path.parent.parent==base and re.fullmatch('[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}',path.parent.name) is not None and path.name=='export-result.json',
  'only fixed failed-readiness export batch allowed');return path
def validate_export(value):
 require(value.get('schema')=='d4-fixed-failed-readiness-report-export/v1' and value.get('run_id')==FAILED
  and value.get('operation_id')==OP and value.get('scope_id')==SCOPE and value.get('workspace_id')==WS and value.get('exporter_sha256')==EXPORTER_SHA
  and value.get('platform_version')=='0.4.0rc5' and value.get('baseline_sha256')==BASELINE and value.get('projection_only') is True
  and value.get('original_core_state')=='error' and value.get('original_cleanup_state')=='cleaned'
  and value.get('formal_run_accepted_as_completed') is False and value.get('business_actions')==0 and value.get('report_calls')==2
  and value.get('original_files_unchanged') is True and value.get('original_observation_unchanged') is True,
  'fixed original failed projection facts required')
 package=value['package'];require(package['path']=='openapi-'+FAILED+'.zip' and re.fullmatch('[0-9a-f]{64}',package.get('sha256','')) is not None,'exact failed Run ZIP reference required')
 return package
def validate_failed_client(value):
 require(value.get('schema')=='d4-real-project-acceptance/v1' and value.get('project_ref')=='inventree'
  and value.get('platform_version')=='0.4.0rc5' and value.get('baseline_sha256')==BASELINE and value.get('successful') is False,
  'original failed RC5 client result required')
 require([(r.get('run_id'),r.get('entry'),r.get('completed')) for r in value['runs']]==[(PYTEST,'pytest',True),(FAILED,'openapi',False)],
  'original two-Run failed batch must remain unchanged')
def validate_audit(value):
 require(value.get('schema')=='d4-database-audit/v1' and value.get('exit_satisfied') is True and value.get('checks_passed')==33
  and value.get('checks_failed')==0 and value.get('scope_ids')==[SCOPE] and set(value.get('run_ids',[]))=={PYTEST,FAILED},
  'original generic 33-check two-Run closeout audit required')
def validate_supervisor(receipt,journal,run,operation):
 body=receipt.get('body',{})
 require(body.get('schema')=='d4-supervisor-receipt/v1' and body.get('workspace_id')==WS and body.get('scope_id')==SCOPE
  and body.get('run_id')==run and body.get('operation_id')==operation and body.get('execution_platform_version')=='0.4.0rc5'
  and body.get('execution_baseline_sha256')==BASELINE and body.get('cleanup',{}).get('confirmed') is True,
  'fixed original closed Supervisor receipt binding required')
 require((body.get('entry'),body.get('status'),body.get('error'))==(('pytest','finished',None) if run==PYTEST else ('openapi','failed','SUPERVISOR_READINESS_FAILED')),
  'original Supervisor execution facts differ')
 require(journal.get('schema')=='d4-supervisor-journal/v1' and journal.get('operation_id')==operation and journal.get('phase')=='receipted'
  and type(body.get('manifest_digest')) is str and re.fullmatch('[0-9a-f]{64}',body['manifest_digest']) is not None
  and journal.get('manifest_digest')==body['manifest_digest'],'fixed receipted original journal required')

def collect_guest(value,own_sha):
 public=public_module();selected=Path(str(export_path(value)));root=Path(GUEST)
 def read(path):
  require(path.is_absolute() and path.is_relative_to(root) and '..' not in path.parts,'fixed owned original required')
  for part in (*reversed(path.parents),path):
   info=part.lstat();require(not stat.S_ISLNK(info.st_mode) and not getattr(info,'st_file_attributes',0)&0x400,'linked original denied')
  info=path.stat();require(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_size<=16*1024*1024,'bounded ordinary original required')
  raw=path.read_bytes();require(len(raw)==info.st_size,'original changed during read');return raw
 require(public.strict_json(read(root/'owner.json')).get('session')=='6a76cca0b89a','designated owner required')
 original_export=read(selected);export=public.strict_json(original_export);package=validate_export(export)
 original_client=read(Path(str(ACCEPTANCE/'result.json')));validate_failed_client(public.strict_json(original_client))
 original_audit=read(Path(str(AUDIT)));require(sha(original_audit)==AUDIT_SHA,'original audit SHA changed');validate_audit(public.strict_json(original_audit))
 wanted=[(Path(str(ACCEPTANCE/'result.json')),None),(Path(str(ACCEPTANCE/'verifier.executed.py')),VERIFIER),
  (Path(str(ACCEPTANCE/'baseline.executed.json')),BASELINE),(Path(str(ACCEPTANCE/('pytest-'+PYTEST+'.zip'))),PYTEST_ZIP_SHA),
  (Path(str(AUDIT)),AUDIT_SHA)]
 wanted.extend((selected.with_name(name),package['sha256'] if name==package['path'] else None)
  for name in ('export-result.json','report.md','report_context.json','report-before.json','report-after.json',package['path']))
 for run,operation in ((PYTEST,PYTEST_OP),(FAILED,OP)):
  folder=root/'supervisor/rc5/inventree'/operation
  receipt,journal=folder/'receipt.json',folder/'journal.json'
  validate_supervisor(public.strict_json(read(receipt)),public.strict_json(read(journal)),run,operation)
  wanted.extend(((receipt,None),(journal,None)))
 included=[];excluded=[];payload={};qa=[]
 for path,expected in wanted:
  raw=read(path);require(expected is None or sha(raw)==expected,'bound original SHA changed')
  name=path.relative_to(root).as_posix();public.portable_name(name)
  row={'archive_path':name,'guest_path':str(path),'size_bytes':len(raw),'sha256':sha(raw)}
  issue=public.public_issue(raw,name)
  if path.suffix=='.zip':
   try:package_qa=public.inspect_package(raw,'normal')
   except Exception:issue='original_zip_public_qa_failed'
  if issue:excluded.append({**row,'reason':issue});continue
  included.append(row);payload[name]=raw
  if path.suffix=='.zip':qa.append({'archive_path':name,**package_qa})
 require(sum(len(v) for v in payload.values())<=32*1024*1024,'diagnostic collection total limit')
 require(read(selected)==original_export and read(Path(str(ACCEPTANCE/'result.json')))==original_client and read(Path(str(AUDIT)))==original_audit,'original input changed during collection')
 for row in included:require(sha(read(Path(row['guest_path'])))==row['sha256'],'original changed before transfer')
 manifest={'schema':public.SCHEMA,'phase':'normal','execution_binding':{'platform_version':'0.4.0rc5','baseline_sha256':BASELINE},
  'diagnostic_only':True,'fixed_failed_run_id':FAILED,'collector_sha256':own_sha,'files':included,'excluded_hash_only':excluded,'zip_qa':qa,
  'database_calls':0,'docker_calls':0,'business_actions':0,'guest_mutations':0,
  'limitations':['Separate failed-batch diagnostic collection; no final 4/7 completion guard is changed or satisfied by this package.',
   'The failed acceptance result, existing pytest ZIP, 33-check historical DB audit, both original receipt/journal pairs and failed-report projection are separate originals.',
   'The two report ZIPs bind their complete original intake; raw Supervisor receipt/journal files are collected separately without reserializing them or claiming collector signature verification.',
   'Collection does not make a new Run, verify live processes or independently establish quality/security.']}
 manifest_raw=encoded(manifest);payload['acquisition.json']=manifest_raw
 memory=io.BytesIO()
 with tarfile.open(fileobj=memory,mode='w:gz') as bundle:
  for name,raw in sorted(payload.items()):
   item=tarfile.TarInfo(name);item.size=len(raw);item.mode=0o600;bundle.addfile(item,io.BytesIO(raw))
 raw=memory.getvalue();return {'schema':'d4-final-public-acquisition-transfer/v1','archive_b64':base64.b64encode(raw).decode(),
  'archive_sha256':sha(raw),'archive_size_bytes':len(raw),'manifest_sha256':sha(manifest_raw)}

def remote_collect(value,own_sha):
 local=Path(__file__).resolve().parents[2];access=local/'runtime/d4/access/session-6a76cca0b89a';config=json.loads((access/'access.json').read_bytes())
 require(config.get('host')=='192.168.199.130' and config.get('username')=='root' and config.get('server_host_key_source')=='user-confirmed guest console output','fixed approved Kali only')
 command=' '.join(shlex.quote(v) for v in ['/usr/bin/python3','-B',INSTALLED,'--guest','--collector-sha256',own_sha,'--export-result',value,'--execute'])
 argv=[r'C:\Windows\System32\OpenSSH\ssh.exe','-T','-F','none','-i',str(access/'id_ed25519'),'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','KexAlgorithms=curve25519-sha256','-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile='+str(access/'known_hosts'),'-o','ConnectTimeout=5','root@192.168.199.130',command]
 output=local/'runtime/d4/environment'/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-')+'collect-fixed-rc5-failure-'+uuid4().hex[:8]);output.mkdir(parents=True)
 try:result=subprocess.run(argv,capture_output=True,timeout=60);stdout,stderr,code,timed=result.stdout,result.stderr,result.returncode,False
 except subprocess.TimeoutExpired as e:stdout,stderr,code,timed=e.stdout or b'',e.stderr or b'',None,True
 (output/'stdout.raw').write_bytes(stdout);(output/'stderr.raw').write_bytes(stderr);(output/'transport.json').write_bytes(encoded({'exit_code':code,'timed_out':timed,'source_text_dispatched':False,'collector_sha256':own_sha}))
 require(code==0 and not timed,'fixed failure collection did not complete; original transport retained');return stdout,output

def main(argv=None):
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--export-result');p.add_argument('--execute',action='store_true');p.add_argument('--guest',action='store_true',help=argparse.SUPPRESS);p.add_argument('--collector-sha256',help=argparse.SUPPRESS);a=p.parse_args(argv)
 if not a.execute:print(json.dumps({'prepared_only':True,'task_reads':0,'task_writes':0,'network_requests':0,'business_actions':0}));return 0
 export_path(a.export_result);own=Path(__file__).read_bytes();own_sha=sha(own)
 if a.guest:
  require(Path(__file__)==Path(INSTALLED) and a.collector_sha256==own_sha,'fixed installed collector SHA differs');print(json.dumps(collect_guest(a.export_result,own_sha)));return 0
 public=public_module();stdout,transport=remote_collect(a.export_result,own_sha);reference=public.strict_json(stdout,maximum=128*1024*1024)
 archive,files,manifest,qa=public.verify_transfer(reference,'normal')
 require(manifest.get('diagnostic_only') is True and manifest.get('fixed_failed_run_id')==FAILED,'diagnostic phase binding differs')
 output=Path(__file__).resolve().parents[2]/'runtime/d4/rc5-readiness-failure-public'/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-')+uuid4().hex[:8])
 for part in (output,*output.parents):
  if part.exists():require(not part.is_symlink() and not getattr(part.lstat(),'st_file_attributes',0)&0x400,'local output link denied')
 output.mkdir(parents=True,exist_ok=False)
 def write(path,raw):
  path.parent.mkdir(parents=True,exist_ok=True)
  with path.open('xb') as stream:stream.write(raw)
 write(output/'public-originals.tar.gz',archive)
 for name,raw in files.items():write(output/'originals'/Path(*public.portable_name(name)),raw)
 write(output/'local-verification.json',encoded({'schema':'d4-fixed-failure-public-local/v1','files_verified':len(manifest['files']),'zip_qa':qa,
  'archive_sha256':reference['archive_sha256'],'collector_sha256':own_sha,'excluded_hash_only':manifest['excluded_hash_only'],'diagnostic_only':True,'transport':str(transport),'originals_rewritten':False}))
 print(json.dumps({'directory':str(output),'files_verified':len(manifest['files']),'zip_packages_verified':len(qa),'diagnostic_only':True,'business_actions':0}));return 0
if __name__=='__main__':raise SystemExit(main())
