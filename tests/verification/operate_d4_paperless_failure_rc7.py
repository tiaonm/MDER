"""Fixed RC7 failure preservation and ordinary management shutdown only."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
from d4_remote import run_python

PINS={
 'export_d4_failed_paperless_initialization.py':'8d5e463cb6f1176f6b02d39ba9d5f2a1d10e1a6189f13b02018f0593db1a4761',
 'collect_d4_failed_paperless_public.py':'e70452a5226487dbb04055c7f204bbb73fd36cf9ff7c866e2a4b32d4994d6a6f',
 'retire_d4_paperless_failure_rc7.py':'3e67613a9ea431b8d9d059b2a8572bbae9a17f9732f1f91c40d776f2bb80681e'}
PREFIX=r'''
from pathlib import Path
from datetime import datetime,timezone
from uuid import uuid4
import base64,hashlib,json,os,re,subprocess
root=Path('/srv/quality-platform-d4-6a76cca0b89a');tools=root/'operator/normal-failure-rc7-v1'
def checked(p):
 assert p.is_relative_to(root) and not any(x.is_symlink() for x in (p,*p.parents));return p
def sha(p):return hashlib.sha256(checked(p).read_bytes()).hexdigest()
assert json.loads(checked(root/'owner.json').read_bytes())['session']=='6a76cca0b89a'
release=checked(root/'releases/platform-0.4.0rc7');baseline=checked(root/'baselines/platform-0.4.0rc7.json')
assert sha(baseline)=='8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53'
actual={p.relative_to(release).as_posix():sha(p) for p in release.rglob('*') if p.is_file()}
assert actual==json.loads(baseline.read_bytes())['files'] and len(actual)==46
assert sha(root/'operator/normal-audit-rc7-v2/collect_d4_rc7_public_v2.py')=='51d200d98715d8c97270d60e3e8e55197aae2469aa5dc94d4d1984c3adf73e84'
tools.mkdir(mode=0o700,parents=True,exist_ok=True);checked(tools)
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
  name='export_d4_failed_paperless_initialization.py' if a.action=='export' else 'retire_d4_paperless_failure_rc7.py'
  script+='\nname='+repr(name)+'\ndigest='+repr(PINS[name])+'\naction='+repr(a.action)+r'''
assert sha(tools/name)==digest
out=root/'operator-runs/rc7-paperless-failure'/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-')+action+'-'+uuid4().hex[:8])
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
 r=run_python(script,label='rc7-paperless-failure-'+a.action,timeout_seconds=160)
 output={k:r[k] for k in ('exit_code','timed_out','diagnostics')}
 if r['exit_code']==0:output['result']=json.loads(r['stdout'])
 else:output['stdout_sha256']=hashlib.sha256(r['stdout'].encode()).hexdigest();output['stderr_sha256']=hashlib.sha256(r['stderr'].encode()).hexdigest()
 print(json.dumps(output,ensure_ascii=False));return 0 if r['exit_code']==0 and not r['timed_out'] and output.get('result',{}).get('exit_code',0)==0 else 1

if __name__=='__main__':raise SystemExit(main())
