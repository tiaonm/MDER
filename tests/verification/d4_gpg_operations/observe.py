"""Read finite public progress fields from the explicitly named RC7 batch."""
import argparse,json,re
try:from .transport import run_python
except ImportError:from transport import run_python

def main(argv=None):
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('project',choices=('inventree','paperless'));p.add_argument('--job',required=True);p.add_argument('--execute',action='store_true');a=p.parse_args(argv)
 assert re.fullmatch('project-checks-rc7-gpg-v1-'+a.project+r'-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}',a.job)
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 script=r'''
from pathlib import Path
import hashlib,json,re
root=Path('/srv/quality-platform-d4-6a76cca0b89a');project=PROJECT;job=root/'operator-jobs'/JOB
assert json.loads((root/'owner.json').read_bytes())['session']=='6a76cca0b89a' and not any(p.is_symlink() for p in (job,*job.parents))
def read(p):
 assert not any(x.is_symlink() for x in (p,*p.parents)) and p.is_relative_to(root) and p.stat().st_size<=2*1024*1024
 return json.loads(p.read_bytes())
def uuid(v):return v if type(v)is str and re.fullmatch('[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',v) else None
codes={None,'SUPERVISOR_CONTRACT_SOURCE_UNAVAILABLE','SUPERVISOR_READINESS_FAILED','WORKER_HTTP_BODY_TRUNCATED','SUPERVISOR_CONTRACT_RESPONSE_UNAVAILABLE','SUPERVISOR_STOP_UNCONFIRMED','DOCKER_STOP_UNCONFIRMED','SUPERVISOR_EXECUTION_OR_COLLECTION_ERROR','OPERATION_NOT_FOUND','SCHEMA_KEYWORD_UNSUPPORTED','DOCUMENT_SIZE_LIMIT','DOCUMENT_NODE_LIMIT','DOCUMENT_DEPTH_LIMIT'}
def code(v):return v if v in codes else {'other_error_sha256':hashlib.sha256(str(v).encode()).hexdigest()}
result={'job':str(job),'operator_result_ready':(job/'result.json').is_file(),'journals':[],'client_results':[]}
if result['operator_result_ready']:
 v=read(job/'result.json');result['operator_successful']=v.get('successful') is True;result['operator_cleanup_confirmed']=v.get('cleanup',{}).get('confirmed') is True
directory=root/'supervisor/rc7-gpg-v1'/project
journals=list(directory.glob('*/journal.json'));assert len(journals)<=4
for path in journals:
 value=read(path);row={'operation_id':uuid(value.get('operation_id')),'phase':value.get('phase') if value.get('phase') in {'claimed','running','receipted','unknown'} else None,'action_count':len(value.get('actions',[])),'action_kinds':{}}
 for action in value.get('actions',[]):
  kind=action.get('kind');assert kind in {'initialize','pytest','start','helper','readiness','schema','contract','step'}
  row['action_kinds'][kind]=row['action_kinds'].get(kind,0)+1
 receipt=path.parent/'receipt.json'
 if receipt.is_file():
  body=read(receipt)['body'];row.update(run_id=uuid(body.get('run_id')),scope_id=uuid(body.get('scope_id')),workspace_id=uuid(body.get('workspace_id')),entry=body.get('entry') if body.get('entry') in {'pytest','openapi','flow'} else None,status=body.get('status') if body.get('status') in {'finished','failed','unknown','cancelled'} else None,error=code(body.get('error')),cleanup_confirmed=body.get('cleanup',{}).get('confirmed') is True)
 result['journals'].append(row)
batches=list((root/'acceptance/rc7-gpg-v1'/project).glob('*/result.json'));assert len(batches)<=2
for path in batches:
 value=read(path);runs=[]
 for row in value.get('runs',[]):
  assert row.get('entry') in {'pytest','openapi','flow'}
  runs.append({'run_id':uuid(row.get('run_id')),'operation_id':uuid(row.get('operation_id')),'entry':row['entry'],'completed':row.get('completed') is True})
 result['client_results'].append({'result_path':str(path),'successful':value.get('successful') is True,'runs':runs,'checks_passed':sum(v.get('status')=='passed' for v in value.get('checks',[])),'checks_total':len(value.get('checks',[]))})
print(json.dumps(result))
'''.replace('PROJECT',repr(a.project)).replace('JOB',repr(a.job))
 r=run_python(script,label='observe-fixed-rc7-gpg-v1-'+a.project,timeout_seconds=30)
 out={k:r[k] for k in ('exit_code','timed_out','diagnostics')}
 if r['exit_code']==0:out['progress']=json.loads(r['stdout'])
 print(json.dumps(out,ensure_ascii=False));return 0 if r['exit_code']==0 else 1

if __name__=='__main__':raise SystemExit(main())
