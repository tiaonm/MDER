"""Read fixed RC6 HTTP metadata; print only finite public diagnostic fields."""
import json
from d4_remote import run_python

SCRIPT = r'''
from pathlib import Path
import hashlib,json,re
root=Path('/srv/quality-platform-d4-6a76cca0b89a')
run='3d1addb1-c9c5-4b93-b59f-7c4c90e00157';op='9631ee6f-155d-4d79-b4c8-848d20ec2ced'
scope='24040ad2-f7c3-43ca-8a6b-a318f085833f'
bases=[root/'intake/rc6'/scope/run/op,root/'runs/rc6/inventree'/run/op/'workspace']
codes={None,'WORKER_HTTP_BODY_TRUNCATED','WORKER_HTTP_BODY_INCOMPLETE','WORKER_HTTP_TIMEOUT','WORKER_CONNECT_TIMEOUT','WORKER_HTTP_INTERRUPTED','WORKER_CONNECT_FAILED'}
def read(p):
 assert p.is_relative_to(root) and not any(x.is_symlink() for x in (p,*p.parents)) and p.stat().st_size<=2*1024*1024
 return p.read_bytes()
def code(v):
 if v in codes:return v
 return {'unrecognized_code_sha256':hashlib.sha256(str(v).encode()).hexdigest()}
def integer(v,lo=0,hi=2**31):return v if type(v) is int and lo<=v<=hi else None
rows=[]
for index,base in enumerate(bases):
 if not base.exists():rows.append({'base':index,'exists':False});continue
 paths=list(base.rglob('response.json'));assert len(paths)<=20
 for p in paths:
  folder=p.parent
  response=json.loads(read(p));request=json.loads(read(folder/'request.json'));meta=json.loads(read(folder/'meta.json'))
  rawpath=request.get('path')
  is_schema=rawpath=='/api/schema/?format=json'
  is_readiness=rawpath=='/api/stock/1234/'
  if not (is_schema or is_readiness):continue
  headers=response.get('headers',{});ct=headers.get('content-type');known_ct={'application/json','application/json; charset=utf-8','application/vnd.oai.openapi+json','application/vnd.oai.openapi+json; charset=utf-8','text/html; charset=utf-8'}
  row={'base':index,'registered_schema_path_matches':is_schema,'registered_readiness_path_matches':is_readiness,'method_get':request.get('method')=='GET',
   'accept_json':request.get('headers',{}).get('Accept')=='application/json','actually_sent':request.get('actually_sent') if request.get('actually_sent') in (None,True,False) else None,
   'received':response.get('received') is True,'status':integer(response.get('status'),100,599),
   'body_available':response.get('body_available') is True,'body_complete':response.get('body_complete') is True,
   'captured_bytes':integer(response.get('captured_bytes')),'missing_reason':code(response.get('missing_reason')),'meta_error':code(meta.get('error')),
   'content_type':ct if ct in known_ct else {'value_sha256':hashlib.sha256(str(ct).encode()).hexdigest()},
   'content_length':int(headers['content-length']) if type(headers.get('content-length')) is str and re.fullmatch(r'[0-9]{1,9}',headers['content-length']) else None,
   'response_file_sha256':hashlib.sha256(read(p)).hexdigest()}
  for k in ('started_at','finished_at'):
   v=meta.get(k);row[k]=v if type(v)is str and re.fullmatch(r'[0-9T:.+Z-]{20,40}',v) else None
  wire=folder/'wire.body'
  if wire.exists():
   body=read(wire);row['wire_bytes']=len(body);row['wire_sha256']=hashlib.sha256(body).hexdigest()
   for literal in (b'Invalid HTTP_HOST header',b'DisallowedHost',b'Traceback',b'Internal Server Error',b'Not Found',b'Could not satisfy the request Accept header',b'NotAcceptable',b'Authentication credentials were not provided',b'Permission denied',b'openapi',b'3.0.3'):
    row['contains_'+literal.decode().replace(' ','_')]=literal in body
  rows.append(row)
print(json.dumps({'schema':'fixed-rc6-schema-capture-diagnostic/v1','run_id':run,'operation_id':op,'captures':rows}))
'''

if __name__ == '__main__':
    result=run_python(SCRIPT,label='read-fixed-rc6-schema-capture',timeout_seconds=30)
    print(json.dumps({k:result[k] for k in ('exit_code','timed_out','diagnostics','stdout')},ensure_ascii=False))
