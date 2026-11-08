"""Read finite public RC7 failure bindings and run the existing read-only audit."""
import json
from d4_remote import run_python

SCRIPT=r'''
from pathlib import Path
import hashlib,json,re,subprocess
root=Path('/srv/quality-platform-d4-6a76cca0b89a')
run='b314c105-2b1d-45e6-afa3-e9cd19226a02';scope='7133684c-76c8-439a-94a8-431a1e5bcee2'
pytest='28f094bb-0d90-48ee-a72e-881b70473b71'
def read(p):
 assert p.is_relative_to(root) and not any(x.is_symlink() for x in (p,*p.parents)) and p.stat().st_size<=16*1024*1024
 return p.read_bytes()
def sha(p):return hashlib.sha256(read(p)).hexdigest()
manifest_path=root/'store/rc7/evidence'/run/'manifest.json'
manifest=json.loads(read(manifest_path));subject=manifest['subject'];pins={}
for key in ('workspace_id','scope_id','run_id','task_id','attempt_id','operation_id'):
 value=subject[key];assert type(value)is str and re.fullmatch('[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',value);pins[key]=value
assert pins['run_id']==run and pins['scope_id']==scope
release=root/'releases/platform-0.4.0rc7';baseline=read(root/'baselines/platform-0.4.0rc7.json')
assert hashlib.sha256(baseline).hexdigest()=='8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53'
assert {p.relative_to(release).as_posix():sha(p) for p in release.rglob('*') if p.is_file()}==json.loads(baseline)['files']
names=[]
for item in manifest['files']:
 name=item['path'];assert re.fullmatch(pins['task_id']+r'/observation.json',name)
 names.append(name)
base=root/'acceptance/rc7/paperless/20261024T093947Z-56fd63a4'
binding={'subject':pins,'manifest_sha256':sha(manifest_path),'manifest_files':names,
 'client_settings_sha256':sha(root/'client-secrets/rc7/paperless/verifier.json'),
 'acceptance_result_sha256':sha(base/'result.json'),'pytest_zip_sha256':sha(base/('pytest-'+pytest+'.zip'))}
tool=root/'operator/normal-runtime-rc7-v2/audit_d4_database.py'
assert sha(tool)=='73c5ed5579ca739e0bb5c8358e8ae200628ee8eb2e2556242dbb6d0c2fd3d504'
out=root/'database-audits/rc7/current-six-closed';out.mkdir(mode=0o700,parents=True,exist_ok=True)
assert not any(p.is_symlink() for p in (out,*out.parents))
argv=['/usr/bin/python3','-I','-B',str(tool),'--control-settings',str(root/'control-secrets/rc7/settings.ready-v1.json'),
 '--scope-id',scope,'--run-id',pytest,'--run-id',run,'--output-root',str(out),'--execute']
argv += ['--scope-id','ca42251e-c128-42b6-8c90-7496777ca449']
for oldrun in ['d1a91486-fa88-411b-96be-4b5e1ce34cff','4b8e6892-92a6-4da6-93f4-8c2bffe9eeda','40698012-01bf-4b86-84f5-81dbf74b6fdc','63885d81-3892-4c4b-bb23-b2960605fa5d']:argv += ['--run-id',oldrun]
process=subprocess.run(argv,capture_output=True,timeout=60)
binding['audit_exit_code']=process.returncode
if process.returncode==0:
 v=json.loads(process.stdout);p=Path(v['result_path']);assert p.is_relative_to(out) and p.name=='result.json'
 result=json.loads(read(p));assert set(result['run_ids'])=={run,pytest,'d1a91486-fa88-411b-96be-4b5e1ce34cff','4b8e6892-92a6-4da6-93f4-8c2bffe9eeda','40698012-01bf-4b86-84f5-81dbf74b6fdc','63885d81-3892-4c4b-bb23-b2960605fa5d'} and set(result['scope_ids'])=={scope,'ca42251e-c128-42b6-8c90-7496777ca449'}
 binding['audit']={'result_path':str(p),'sha256':sha(p),'exit_satisfied':result['exit_satisfied'],
  'checks_passed':result['checks_passed'],'checks_failed':result['checks_failed'],'unresolved_count':len(result['unresolved_scoped_runs'])}
else:binding['audit_stdout_sha256']=hashlib.sha256(process.stdout).hexdigest();binding['audit_stderr_sha256']=hashlib.sha256(process.stderr).hexdigest()
print(json.dumps(binding))
'''

if __name__=='__main__':
    r=run_python(SCRIPT,label='audit-fixed-rc7-all-six-closed-runs',timeout_seconds=70)
    out={k:r[k] for k in ('exit_code','timed_out','diagnostics')}
    if r['exit_code']==0:out['result']=json.loads(r['stdout'])
    print(json.dumps(out,ensure_ascii=False))
