"""Fixed RC6 failure preservation and ordinary management shutdown only."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
from d4_remote import run_python

PINS={
 'export_d4_failed_contract_size_report.py':'89de1aa49afb9d637a2843ff88ce394737b61db1ffa1e1075a3c9a3a7f6dc5bb',
 'collect_d4_failed_contract_size_public.py':'f48f06210f3493cbdddb19866baf2b1339881346b40eaa368bd7e42ac644e0d6',
 'retire_d4_schema_failure_rc6.py':'ab91df4f19be4a9c2c665831d2308efd11536c7db65b7a4f62870cfa14528370'}
PREFIX=r'''
from pathlib import Path
from datetime import datetime,timezone
from uuid import uuid4
import base64,hashlib,json,os,re,subprocess
root=Path('/srv/quality-platform-d4-6a76cca0b89a');tools=root/'operator/normal-audit-rc6-v1'
def checked(p):
 assert p.is_relative_to(root) and not any(x.is_symlink() for x in (p,*p.parents));return p
def sha(p):return hashlib.sha256(checked(p).read_bytes()).hexdigest()
assert json.loads(checked(root/'owner.json').read_bytes())['session']=='6a76cca0b89a'
release=checked(root/'releases/platform-0.4.0rc6');baseline=checked(root/'baselines/platform-0.4.0rc6.json')
assert sha(baseline)=='803ee836a8a516f84e70ae044ee1b10d65045ddc7ac4a0abb16797d6c5ab7eb7'
actual={p.relative_to(release).as_posix():sha(p) for p in release.rglob('*') if p.is_file()}
assert actual==json.loads(baseline.read_bytes())['files'] and len(actual)==46
assert sha(tools/'collect_d4_rc6_public.py')=='8b829ab86ad1d30088a59df19c9766e3f163c2551b89991a262ce78099c507c0'
'''

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('deploy','export','retire'));p.add_argument('--execute',action='store_true');a=p.parse_args()
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 script=PREFIX
 if a.action=='deploy':
  files={}
  for name,digest in PINS.items():
   raw=(Path(__file__).parent/name).read_bytes();assert hashlib.sha256(raw).hexdigest()==digest;files[name]=base64.b64encode(raw).decode()
  script+='\nfiles='+repr(files)+'\npins='+repr(PINS)+r'''
for name in files:assert not checked(tools/name).exists()
for name,value in files.items():
 raw=base64.b64decode(value);assert hashlib.sha256(raw).hexdigest()==pins[name]
 with (tools/name).open('xb') as stream:os.fchmod(stream.fileno(),0o444);stream.write(raw);stream.flush();os.fsync(stream.fileno())
 assert sha(tools/name)==pins[name]
print(json.dumps({'deployed_files':len(files),'platform_unchanged':True,'service_actions':0,'database_writes':0}))
'''
 else:
  name='export_d4_failed_contract_size_report.py' if a.action=='export' else 'retire_d4_schema_failure_rc6.py'
  script+='\nname='+repr(name)+'\ndigest='+repr(PINS[name])+'\naction='+repr(a.action)+r'''
assert sha(tools/name)==digest
out=root/'operator-runs/rc6-schema-failure'/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-')+action+'-'+uuid4().hex[:8])
checked(out);out.mkdir(mode=0o700,parents=True,exist_ok=False)
argv=['/usr/bin/python3','-I','-B',str(tools/name),'--execute']
with (out/'command.json').open('xb') as stream:stream.write((json.dumps({'argv':argv,'source_sha256':digest})+'\n').encode())
with (out/'stdout.txt').open('xb') as stdout,(out/'stderr.txt').open('xb') as stderr:
 proc=subprocess.run(argv,stdout=stdout,stderr=stderr,timeout=150)
raw=(out/'stdout.txt').read_bytes();lines=raw.splitlines();summary=None
if lines:
 try:
  value=json.loads(lines[-1]);allowed={'export_result','package_sha256','projection_only','business_actions'} if action=='export' else {'events','cleanup_confirmed','shutdown_requests','signals_sent','error_type'}
  assert type(value)is dict and set(value)<=allowed
  summary=value
 except (ValueError,AssertionError):pass
result={'action':action,'exit_code':proc.returncode,'operator_log':str(out),'stdout_sha256':hashlib.sha256(raw).hexdigest(),'stderr_sha256':sha(out/'stderr.txt'),'summary':summary}
with (out/'result.json').open('xb') as stream:stream.write((json.dumps(result)+'\n').encode())
print(json.dumps(result))
'''
 r=run_python(script,label='rc6-schema-failure-'+a.action,timeout_seconds=160)
 output={k:r[k] for k in ('exit_code','timed_out','diagnostics')}
 if r['exit_code']==0:output['result']=json.loads(r['stdout'])
 else:output['stdout_sha256']=hashlib.sha256(r['stdout'].encode()).hexdigest();output['stderr_sha256']=hashlib.sha256(r['stderr'].encode()).hexdigest()
 print(json.dumps(output,ensure_ascii=False));return 0 if r['exit_code']==0 and not r['timed_out'] and output.get('result',{}).get('exit_code',0)==0 else 1

if __name__=='__main__':raise SystemExit(main())
