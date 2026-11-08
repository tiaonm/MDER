"""Read fixed existing D4 resources, never start or alter the guest."""
import argparse,json
from d4_remote import run_python

SCRIPT=r'''
from pathlib import Path
import hashlib,json,re,subprocess
root=Path('/srv/quality-platform-d4-6a76cca0b89a')
assert not root.is_symlink() and json.loads((root/'owner.json').read_bytes())['session']=='6a76cca0b89a'
def ordinary(path):
 assert path.is_relative_to(root) and not any(p.is_symlink() for p in (path,*path.parents)) and path.stat().st_size<=2*1024*1024
 return path.read_bytes()
maps={}
for version in ('0.4.0rc2','0.4.0rc3','0.4.0rc4','0.4.0rc5','0.4.0rc6'):
 release=root/'releases'/('platform-'+version);b=root/'baselines'/('platform-'+version+'.json');raw=ordinary(b)
 actual={p.relative_to(release).as_posix():hashlib.sha256(ordinary(p)).hexdigest() for p in release.rglob('*') if p.is_file()}
 assert actual==json.loads(raw)['files'];maps[version]={'files':len(actual),'baseline_sha256':hashlib.sha256(raw).hexdigest()}
ports={str(port):0 for port in (15442,18553,18554,18555,18557,18558)}
for name in ('tcp','tcp6'):
 for line in Path('/proc/1/net',name).read_text().splitlines()[1:]:
  cells=line.split();port=str(int(cells[1].split(':')[1],16))
  if port in ports and cells[3]=='0A':ports[port]+=1
handles={}
for role in ('control','supervisor-inventree','supervisor-paperless','bootstrap'):
 path=root/'service-handles'/(role+'.json')
 if not path.exists():handles[role]={'exists':False};continue
 value=json.loads(ordinary(path));assert set(value)=={'id','created','image','name','role'} and value['role']==role and value['name']=='quality-d4-6a76cca0b89a-'+role
 assert re.fullmatch('[0-9a-f]{64}',value['id']) and value['image']=='sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea'
 records=json.loads(subprocess.run(['/usr/bin/docker','--host','unix:///var/run/docker.sock','container','inspect',value['id']],capture_output=True,check=True,timeout=10).stdout)
 assert len(records)==1;record=records[0];assert record['Id']==value['id'] and record['Created']==value['created'] and record['Image']==value['image']
 handles[role]={'exists':True,'handle':value,'running':record['State']['Running'],'pid':record['State']['Pid'],'status':record['State']['Status'],'exit_code':record['State']['ExitCode']}
print(json.dumps({'schema':'d4-rc7-existing-start-state/v1','release_maps':maps,'fixed_port_listener_counts':ports,'normal_handles':handles,'rc7_release_exists':(root/'releases/platform-0.4.0rc7').exists(),'read_only':True}))
'''

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute',action='store_true');a=p.parse_args()
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 r=run_python(SCRIPT,label='read-fixed-rc7-start-state',timeout_seconds=35)
 print(json.dumps({k:r[k] for k in ('exit_code','timed_out','diagnostics','stdout')},ensure_ascii=False));return 0 if r['exit_code']==0 else 1

if __name__=='__main__':raise SystemExit(main())
