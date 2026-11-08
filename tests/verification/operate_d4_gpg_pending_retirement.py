"""Deploy/run only the exact bound gpg-v1 pending normal retirement helper."""
import argparse,base64,hashlib,json
from pathlib import Path
from d4_remote import run_python

SCRIPT=r'''
from pathlib import Path
from datetime import datetime,timezone
from uuid import uuid4
import base64,hashlib,json,os,subprocess
root=Path('/srv/quality-platform-d4-6a76cca0b89a');tools=root/'operator/gpg-operations-v1';target=tools/'retire_pending.py'
assert not any(p.is_symlink() for p in (target,*target.parents)) and not target.exists()
assert json.loads((root/'owner.json').read_bytes())['session']=='6a76cca0b89a'
raw=base64.b64decode(PAYLOAD,validate=True)
assert hashlib.sha256(raw).hexdigest()=='3af40c2daf178314eb6d765f3a3eba5c515baf48c97f3c4102bd5600befcb91f'
tools.mkdir(mode=0o700,parents=True,exist_ok=True)
with target.open('xb') as s:os.fchmod(s.fileno(),0o444);s.write(raw);s.flush();os.fsync(s.fileno())
out=root/'operator-runs/gpg-pending-normal-retirement'/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-')+uuid4().hex[:8]);out.mkdir(mode=0o700,parents=True)
argv=['/usr/bin/python3','-I','-B',str(target),'--execute']
with (out/'command.json').open('x') as s:json.dump({'argv':argv,'source_sha256':hashlib.sha256(raw).hexdigest()},s)
with (out/'stdout.txt').open('xb') as o,(out/'stderr.txt').open('xb') as e:r=subprocess.run(argv,stdout=o,stderr=e,timeout=150)
lines=(out/'stdout.txt').read_bytes().splitlines();summary=json.loads(lines[-1]) if lines else None
assert summary is None or set(summary)<={'events','cleanup_confirmed','shutdown_requests','signals_sent','error_type','operator_sha256'}
print(json.dumps({'exit_code':r.returncode,'operator_log':str(out),'summary':summary,'stderr_sha256':hashlib.sha256((out/'stderr.txt').read_bytes()).hexdigest()}))
'''

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute',action='store_true');a=p.parse_args()
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 raw=(Path(__file__).parent/'d4_gpg_operations/retire_pending.py').read_bytes()
 assert hashlib.sha256(raw).hexdigest()=='3af40c2daf178314eb6d765f3a3eba5c515baf48c97f3c4102bd5600befcb91f'
 r=run_python(SCRIPT.replace('PAYLOAD',repr(base64.b64encode(raw).decode())),label='retire-fixed-gpg-pending-pair',timeout_seconds=160)
 out={k:r[k] for k in ('exit_code','timed_out','diagnostics')}
 if r['exit_code']==0:out['result']=json.loads(r['stdout'])
 print(json.dumps(out,ensure_ascii=False));return 0 if r['exit_code']==0 and out.get('result',{}).get('exit_code',0)==0 else 1

if __name__=='__main__':raise SystemExit(main())
