# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Deploy fixed external audit modules or audit one explicit real 4/7 selection."""
import argparse,base64,hashlib,json,re
from pathlib import Path
from d4_remote import run_python

ROOT='/srv/quality-platform-d4-6a76cca0b89a'
PINS={
 'audit_d4_database.py':'73c5ed5579ca739e0bb5c8358e8ae200628ee8eb2e2556242dbb6d0c2fd3d504',
 'audit_d4_rc7_gpg.py':'8c63885105da352d8ef3058a9537b1785d01c63897b84eaa57e19d230b566a05',
 'bindings.py':'85e991e17b5d71fb0f73486dcc52a7bc43c97cbfcbf992e70075b6cec08f7616',
 'collect_d4_rc7_gpg.py':'fc27d0bc6c47272c8fdf7808a5cc410f4b773f58a09e7d1db29dcf7c09c19148',
 'retirement_guard.py':'51326cf040111747474f68e2612ce3a0bf8cdceaf3f863fd4c8cf8acd1052422',
 'prior-failure-retention.json':'b935a33b5ff0f7eeb9d50921cc4dde308a3a5a09ca290dd9f0ff15db2df374a2'}

PREFIX=r'''
from pathlib import Path
from datetime import datetime,timezone
from uuid import uuid4
import base64,hashlib,json,os,re,subprocess
root=Path('/srv/quality-platform-d4-6a76cca0b89a');tools=root/'operator/gpg-audit-v1'
def checked(p):
 assert p.is_relative_to(root) and not any(x.is_symlink() for x in (p,*p.parents));return p
def sha(p):return hashlib.sha256(checked(p).read_bytes()).hexdigest()
assert json.loads(checked(root/'owner.json').read_bytes())['session']=='6a76cca0b89a'
baseline=checked(root/'baselines/platform-0.4.0rc7.json');release=checked(root/'releases/platform-0.4.0rc7')
assert sha(baseline)=='8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53'
assert {p.relative_to(release).as_posix():sha(p) for p in release.rglob('*') if p.is_file()}==json.loads(baseline.read_bytes())['files']
'''

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('deploy','audit'));p.add_argument('--phase',choices=('first-project','both-projects'));p.add_argument('--environment-binding');p.add_argument('--environment-binding-sha256');p.add_argument('--execute',action='store_true');a=p.parse_args()
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 script=PREFIX
 if a.action=='deploy':
  files={}
  for n,digest in PINS.items():
   raw=(Path(__file__).parent/'d4_gpg_audit'/n).read_bytes();assert hashlib.sha256(raw).hexdigest()==digest;files[n]=base64.b64encode(raw).decode()
  script+='\nfiles='+repr(files)+'\npins='+repr(PINS)+r'''
assert not checked(tools).exists();tools.mkdir(mode=0o700,parents=True)
for name,encoded in files.items():
 raw=base64.b64decode(encoded);assert hashlib.sha256(raw).hexdigest()==pins[name]
 with (tools/name).open('xb') as s:os.fchmod(s.fileno(),0o444);s.write(raw);s.flush();os.fsync(s.fileno())
assert all(sha(tools/name)==digest for name,digest in pins.items())
print(json.dumps({'deployed_files':len(files),'source_sha256':pins,'platform_unchanged':True,'database_calls':0,'service_actions':0}))
'''
 else:
  assert a.phase and a.environment_binding and re.fullmatch(re.escape(ROOT)+r'/environment-preparations/rc7-gpg-v1/[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}/environment-binding.json',a.environment_binding)
  assert re.fullmatch('[0-9a-f]{64}',a.environment_binding_sha256 or '')
  local=Path(__file__).resolve().parents[2]/'runtime/d4/final-selections/rc7-gpg-v1'/(a.phase+'.json');raw=local.read_bytes();selection_sha=hashlib.sha256(raw).hexdigest()
  v=json.loads(raw);assert v['schema']=='d4-rc7-gpg-final-selection/v1' and v['phase']==a.phase
  script+='\nphase='+repr(a.phase)+'\nselection_b64='+repr(base64.b64encode(raw).decode())+'\nselection_sha='+repr(selection_sha)+'\nbinding_path='+repr(a.environment_binding)+'\nbinding_sha='+repr(a.environment_binding_sha256)+'\npins='+repr(PINS)+r'''
assert all(sha(tools/name)==digest for name,digest in pins.items())
path=root/'normal-final-selection/rc7-gpg-v1'/(phase+'.json');checked(path);path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
raw=base64.b64decode(selection_b64);assert hashlib.sha256(raw).hexdigest()==selection_sha
if path.exists():assert path.read_bytes()==raw
else:
 with path.open('xb') as s:os.fchmod(s.fileno(),0o444);s.write(raw);s.flush();os.fsync(s.fileno())
assert sha(Path(binding_path))==binding_sha
out=root/'operator-runs/rc7-gpg-audit'/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-')+uuid4().hex[:8]);checked(out);out.mkdir(mode=0o700,parents=True)
argv=['/usr/bin/python3','-I','-B',str(tools/'audit_d4_rc7_gpg.py'),'--phase',phase,'--selection-file',str(path),'--selection-sha256',selection_sha,
 '--environment-binding',binding_path,'--environment-binding-sha256',binding_sha,'--old-failure-record',str(tools/'prior-failure-retention.json'),
 '--old-failure-sha256',pins['prior-failure-retention.json'],'--execute']
with (out/'command.json').open('x') as s:json.dump({'argv':argv,'source_sha256':pins['audit_d4_rc7_gpg.py']},s)
with (out/'stdout.txt').open('xb') as o,(out/'stderr.txt').open('xb') as e:r=subprocess.run(argv,stdout=o,stderr=e,timeout=120)
lines=(out/'stdout.txt').read_bytes().splitlines();summary=json.loads(lines[-1]) if lines else None
assert summary is None or set(summary)<={'result_path','exit_satisfied','summary','error'}
print(json.dumps({'exit_code':r.returncode,'operator_log':str(out),'summary':summary,'stderr_sha256':sha(out/'stderr.txt'),'selection_sha256':selection_sha}))
'''
 r=run_python(script,label='gpg-audit-'+a.action,timeout_seconds=130 if a.action=='audit' else 30)
 out={k:r[k] for k in ('exit_code','timed_out','diagnostics')}
 if r['exit_code']==0:out['result']=json.loads(r['stdout'])
 print(json.dumps(out,ensure_ascii=False));return 0 if r['exit_code']==0 and out.get('result',{}).get('exit_code',0)==0 else 1

if __name__=='__main__':raise SystemExit(main())
