"""Publish/run only fixed RC7 normal shutdown helpers; no signal fallback."""
import argparse,base64,hashlib,json
from pathlib import Path
from d4_remote import run_python

PINS={'pending':('retire_d4_pending_rc7_services.py','0e85386c6381efd9681e4e265e55c3271049a4e84d00262ed1d7223ae312da33')}
PINS['first']=('retire_d4_first_rc7_services.py','a97e715c5f21612b31f9996336a69a67ea5ce385e234f69bbb0dc437ad8f36fb')

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('phase',choices=tuple(PINS));p.add_argument('--deploy',action='store_true');p.add_argument('--execute',action='store_true');a=p.parse_args()
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 name,digest=PINS[a.phase]
 if a.deploy:
  raw=(Path(__file__).parent/name).read_bytes();assert hashlib.sha256(raw).hexdigest()==digest
  script=r'''
from pathlib import Path
import base64,hashlib,json,os
root=Path('/srv/quality-platform-d4-6a76cca0b89a');target=root/'operator/normal-shutdown-rc7-v1'/NAME
assert json.loads((root/'owner.json').read_bytes())['session']=='6a76cca0b89a' and not any(p.is_symlink() for p in (target,*target.parents)) and not target.exists()
raw=base64.b64decode(PAYLOAD);assert hashlib.sha256(raw).hexdigest()==DIGEST
target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
with target.open('xb') as stream:os.fchmod(stream.fileno(),0o444);stream.write(raw);stream.flush();os.fsync(stream.fileno())
print(json.dumps({'deployed':True,'sha256':DIGEST,'service_actions':0}))
'''.replace('NAME',repr(name)).replace('DIGEST',repr(digest)).replace('PAYLOAD',repr(base64.b64encode(raw).decode()))
 else:
  script=r'''
from pathlib import Path
from datetime import datetime,timezone
from uuid import uuid4
import hashlib,json,subprocess
root=Path('/srv/quality-platform-d4-6a76cca0b89a');tool=root/'operator/normal-shutdown-rc7-v1'/NAME
assert not any(p.is_symlink() for p in (tool,*tool.parents)) and hashlib.sha256(tool.read_bytes()).hexdigest()==DIGEST
if PHASE=='first':
 prior=json.loads((root/'operator-events/20261024T093311Z-76541adb/unconfirmed.json').read_bytes())
 assert prior['shutdown_dispatch_intents']==[] and prior['completed_roles']==[] and prior['pending_marker_retains_responsibility'] is False
 assert not (root/'service-handles/ready-rc7-first-supervisor-mtls-shutdown.pending.json').exists()
out=root/'operator-runs/rc7-normal-shutdown'/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-')+uuid4().hex[:8]);out.mkdir(mode=0o700,parents=True,exist_ok=False)
argv=['/usr/bin/python3','-I','-B',str(tool),'--execute']
if PHASE=='first':argv+=['--phase','first-supervisor']
if PHASE=='final':argv+=['--phase','final-pair']
with (out/'stdout.txt').open('xb') as stdout,(out/'stderr.txt').open('xb') as stderr:process=subprocess.run(argv,stdout=stdout,stderr=stderr,timeout=150)
lines=(out/'stdout.txt').read_bytes().splitlines();summary=json.loads(lines[-1]) if lines else None
assert summary is None or set(summary)<={'events','cleanup_confirmed','shutdown_requests','signals_sent','error_type'}
print(json.dumps({'exit_code':process.returncode,'operator_log':str(out),'summary':summary,'stderr_sha256':hashlib.sha256((out/'stderr.txt').read_bytes()).hexdigest()}))
'''.replace('NAME',repr(name)).replace('DIGEST',repr(digest)).replace('PHASE',repr(a.phase))
 r=run_python(script,label='rc7-normal-shutdown-'+a.phase+('-deploy' if a.deploy else ''),timeout_seconds=160)
 result={k:r[k] for k in ('exit_code','timed_out','diagnostics')}
 if r['exit_code']==0:result['result']=json.loads(r['stdout'])
 print(json.dumps(result,ensure_ascii=False));return 0 if r['exit_code']==0 and result.get('result',{}).get('exit_code',0)==0 else 1

if __name__=='__main__':raise SystemExit(main())
