"""Retire only the naturally exited original RC7 gpg-v1 bootstrap; no stop/signals."""
import argparse,json
from d4_remote import run_python

SCRIPT=r'''
from pathlib import Path
from types import SimpleNamespace
import hashlib,json,sys
root=Path('/srv/quality-platform-d4-6a76cca0b89a');tools=root/'operator/runtime-rc4'
expected={'id':'160f5aede7f534f9c865c25c5c994002001787e90fadaafa679fdcd49af8808e','created':'2026-10-24T11:29:52.141512239Z','image':'sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea','name':'quality-d4-6a76cca0b89a-bootstrap','role':'bootstrap'}
pins={'setup_d4_linux.py':'b746dd8789ce9a4b8787889d71d82d6bb58799c704b8417dd9213034a66b083c','prepare_d4_profile.py':'ea4d757a000b76eccd2c092e63767dd335fe120fa238049052bb8e077dfa188b'}
def read(p):
 assert p.is_relative_to(root) and not any(x.is_symlink() for x in (p,*p.parents)) and p.stat().st_size<=2*1024*1024
 return p.read_bytes()
assert json.loads(read(root/'owner.json'))['session']=='6a76cca0b89a'
for name,digest in pins.items():assert hashlib.sha256(read(tools/name)).hexdigest()==digest
handle=root/'service-handles/bootstrap.json';assert json.loads(read(handle))==expected
job=root/'operator-jobs/normal-rc7-gpg-v1-bootstrap-20261024T112953Z-e9083078'
started=list((job/'setup-events').rglob('bootstrap-started.json'));assert len(started)==1
raw=read(started[0]);assert hashlib.sha256(raw).hexdigest()=='f2ceaf309a433d85e53806874c9bdd48f8b4ca3e230ea0f47676334695cbdefa'
fact=json.loads(raw);assert fact['handle']==expected
original=fact['initial_process'];assert type(original)is dict and type(original['pid'])is int and original['pid']>0 and type(original['starttime'])is int
assert original['pid']==716219 and original['starttime']==4984095
sys.path.insert(0,str(tools))
from setup_d4_linux import Operator,process_identity,require_stopped,save
operator=Operator(SimpleNamespace(root=str(root),role='bootstrap'))
state=require_stopped(operator.owned(expected));assert state['Status']=='exited' and state['ExitCode']==0
current=process_identity(original['pid']);assert current is None or current['starttime']!=original['starttime'] or current['state'] in {'Z','X'}
save(operator.events/'bootstrap-original-process-ended.json',{'handle':expected,'original_started_sha256':hashlib.sha256(raw).hexdigest(),'original':original,'current':current,'confirmed':True,'stop_requests':0,'signals_sent':0})
operator.retire()
assert not handle.exists() and not operator.retirement_path('bootstrap').exists()
print(json.dumps({'retired':True,'role':'bootstrap','container_id':expected['id'],'events':str(operator.events),'stop_requests':0,'signals_sent':0,'force':False}))
'''

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute',action='store_true');a=p.parse_args()
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 r=run_python(SCRIPT,label='retire-exited-original-gpg-bootstrap',timeout_seconds=35)
 result={k:r[k] for k in ('exit_code','timed_out','diagnostics')}
 if r['exit_code']==0:result['summary']=json.loads(r['stdout'].splitlines()[-1])
 print(json.dumps(result,ensure_ascii=False));return 0 if r['exit_code']==0 else 1

if __name__=='__main__':raise SystemExit(main())
