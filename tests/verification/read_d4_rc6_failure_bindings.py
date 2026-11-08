"""Read finite public RC6 failure bindings and run the existing read-only audit."""
import json
from d4_remote import run_python

SCRIPT=r'''
from pathlib import Path
import hashlib,json,re,subprocess
root=Path('/srv/quality-platform-d4-6a76cca0b89a')
run='3d1addb1-c9c5-4b93-b59f-7c4c90e00157';scope='24040ad2-f7c3-43ca-8a6b-a318f085833f'
pytest='80c0c429-44b8-4434-9a4c-9e4bce1245f5'
def read(p):
 assert p.is_relative_to(root) and not any(x.is_symlink() for x in (p,*p.parents)) and p.stat().st_size<=16*1024*1024
 return p.read_bytes()
def sha(p):return hashlib.sha256(read(p)).hexdigest()
manifest_path=root/'store/rc6/evidence'/run/'manifest.json'
manifest=json.loads(read(manifest_path));subject=manifest['subject'];pins={}
for key in ('workspace_id','scope_id','run_id','task_id','attempt_id','operation_id'):
 value=subject[key];assert type(value)is str and re.fullmatch('[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',value);pins[key]=value
assert pins['run_id']==run and pins['scope_id']==scope
names=[]
for item in manifest['files']:
 name=item['path'];assert re.fullmatch(pins['task_id']+r'/(observation.json|(readiness-0[12]|schema)/(request.json|response.json|body.sha256|meta.json))',name)
 names.append(name)
base=root/'acceptance/rc6/inventree/20261023T082318Z-66854979'
binding={'subject':pins,'manifest_sha256':sha(manifest_path),'manifest_files':names,
 'client_settings_sha256':sha(root/'client-secrets/rc6/inventree/verifier.json'),
 'acceptance_result_sha256':sha(base/'result.json'),'pytest_zip_sha256':sha(base/('pytest-'+pytest+'.zip'))}
tool=root/'operator/normal-runtime-rc6-v2/audit_d4_database.py'
assert sha(tool)=='73c5ed5579ca739e0bb5c8358e8ae200628ee8eb2e2556242dbb6d0c2fd3d504'
out=root/'database-audits/rc6/schema-size-failure';out.mkdir(mode=0o700,parents=True,exist_ok=True)
assert not any(p.is_symlink() for p in (out,*out.parents))
argv=['/usr/bin/python3','-I','-B',str(tool),'--control-settings',str(root/'control-secrets/rc6/settings.ready-v1.json'),
 '--scope-id',scope,'--run-id',pytest,'--run-id',run,'--output-root',str(out),'--execute']
process=subprocess.run(argv,capture_output=True,timeout=60)
binding['audit_exit_code']=process.returncode
if process.returncode==0:
 v=json.loads(process.stdout);p=Path(v['result_path']);assert p.is_relative_to(out) and p.name=='result.json'
 result=json.loads(read(p));assert set(result['run_ids'])=={run,pytest} and result['scope_ids']==[scope]
 binding['audit']={'result_path':str(p),'sha256':sha(p),'exit_satisfied':result['exit_satisfied'],
  'checks_passed':result['checks_passed'],'checks_failed':result['checks_failed'],'unresolved_count':len(result['unresolved_scoped_runs'])}
else:binding['audit_stdout_sha256']=hashlib.sha256(process.stdout).hexdigest();binding['audit_stderr_sha256']=hashlib.sha256(process.stderr).hexdigest()
print(json.dumps(binding))
'''

if __name__=='__main__':
    r=run_python(SCRIPT,label='audit-fixed-rc6-schema-size-failure',timeout_seconds=70)
    print(json.dumps({k:r[k] for k in ('exit_code','timed_out','diagnostics','stdout')},ensure_ascii=False))
