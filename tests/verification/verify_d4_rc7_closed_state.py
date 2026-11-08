"""Read only fixed RC7 release, original container IDs, handles and ports."""
import argparse,json
from d4_remote import run_python

SCRIPT=r'''
from pathlib import Path
import hashlib,json,re,subprocess
root=Path('/srv/quality-platform-d4-6a76cca0b89a')
def raw(p):
 assert p.is_relative_to(root) and not any(v.is_symlink() for v in (p,*p.parents));return p.read_bytes()
baseline=raw(root/'baselines/platform-0.4.0rc7.json');assert hashlib.sha256(baseline).hexdigest()=='8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53'
release=root/'releases/platform-0.4.0rc7';actual={p.relative_to(release).as_posix():hashlib.sha256(raw(p)).hexdigest() for p in release.rglob('*') if p.is_file()}
assert actual==json.loads(baseline)['files'] and len(actual)==46
retired={
 'control':'c441d1bf1bd8fb6991d67e606d85d48e0e869ee6e4901d3cbc82f551c4ea787b',
 'supervisor-inventree':'950681c31ac646199ee1cd69085be8bbfd85d36166b17b1738542e63a5d42c34',
 'supervisor-paperless':'4ad775694721b2ff699c65cdec2b1727f18daef1f21854957824f7c0d163f69c',
 'bootstrap':'554a216718170b795fac2e4956d8d51047cd39577e9e130b3da1e21b2b15e623'}
for role,cid in retired.items():
 result=subprocess.run(['/usr/bin/docker','--host','unix:///var/run/docker.sock','inspect',cid],capture_output=True,timeout=10)
 assert result.returncode==1 and json.loads(result.stdout)==[] and b'No such object: '+cid.encode() in result.stderr
 assert not (root/'service-handles'/(role+'.json')).exists()
for name in ('ready-rc7-first-supervisor-mtls-shutdown.pending.json','normal-rc7-paperless-failure-mtls-shutdown.pending.json'):
 assert not (root/'service-handles'/name).exists()
def inspect(cid):
 r=subprocess.run(['/usr/bin/docker','--host','unix:///var/run/docker.sock','inspect',cid],capture_output=True,timeout=10);assert r.returncode==0
 v=json.loads(r.stdout);assert len(v)==1 and v[0]['Id']==cid;return v[0]
old=inspect('7421444d12f3223e1d2246b3b9b1603a8fea537e6c506a5c3bf9326f831457d7')
assert old['State']['Status']=='exited' and old['State']['Pid']==0
pg=inspect('294ae15887d521f83f048a055883634daa641773876f84ce7d1dcaea615926c1');assert pg['State']['Running'] is True
ports={p:0 for p in (15442,18553,18554)}
for name in ('tcp','tcp6'):
 for line in Path('/proc/1/net',name).read_text().splitlines()[1:]:
  cells=line.split()
  if cells[3]=='0A':
   port=int(cells[1].split(':')[1],16)
   if port in ports:ports[port]+=1
assert ports[15442]>0 and ports[18553]==ports[18554]==0
print(json.dumps({'platform_files':46,'frozen_original_map_unchanged':True,'retired_own_containers':list(retired),
 'handles_and_own_pending_markers_absent':True,'control_supervisor_listeners_absent':True,
 'postgres_retained_running':True,'old_stopped_only_control_retained_untouched':True,'mutations':0,'signals':0}))
'''

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute',action='store_true');a=p.parse_args()
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 r=run_python(SCRIPT,label='verify-fixed-rc7-closed-management-state',timeout_seconds=70)
 out={k:r[k] for k in ('exit_code','timed_out','diagnostics')}
 if r['exit_code']==0:out['observation']=json.loads(r['stdout'])
 print(json.dumps(out,ensure_ascii=False));return 0 if r['exit_code']==0 else 1

if __name__=='__main__':raise SystemExit(main())
