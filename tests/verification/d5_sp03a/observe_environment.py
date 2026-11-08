"""Read only the exact already-owned Kali/PG/images before SP03-a setup."""
import argparse, json
from transport import run_python

SCRIPT=r'''
from pathlib import Path
import hashlib,json,subprocess,shutil
root=Path('/srv/quality-platform-d4-6a76cca0b89a')
assert json.loads((root/'owner.json').read_bytes())['session']=='6a76cca0b89a'
def read(path):
 assert not any(p.is_symlink() for p in (path,*path.parents)) and path.stat().st_size<=4*1024*1024
 return path.read_bytes()
baseline=read(root/'baselines/platform-0.4.0rc7.json')
assert hashlib.sha256(baseline).hexdigest()=='8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53'
release=root/'releases/platform-0.4.0rc7';expected=json.loads(baseline)['files']
assert len(expected)==46 and {p.relative_to(release).as_posix():hashlib.sha256(read(p)).hexdigest() for p in release.rglob('*') if p.is_file()}==expected
docker=['/usr/bin/docker','--host','unix:///var/run/docker.sock']
pg_id='294ae15887d521f83f048a055883634daa641773876f84ce7d1dcaea615926c1'
r=subprocess.run(docker+['inspect',pg_id],capture_output=True,timeout=4)
assert r.returncode==0 and len(r.stdout)<=2*1024*1024
pg=json.loads(r.stdout);assert len(pg)==1 and pg[0]['Id']==pg_id and pg[0]['State']['Running'] is True
assert pg[0]['HostConfig']['PortBindings']['5432/tcp']==[{'HostIp':'127.0.0.1','HostPort':'15442'}]
images={};base_image_labels_absent=None
for value in (
 'sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea',
 'sha256:b80c51b6ece3cea553de217c5ee67f34688205d171dc5893cdbe99c5f3bba1ea',
 'sha256:4d946bac018fe2f58de138133ba5ee7b0f9689fc8a4ea0ea9ac13583cda249a0',
 'sha256:d853e2da72b65e6068e5f58562d93d377b451678e68def3b7e8bb1df3d8a0ce7',
 'sha256:3a1497618e316bebdcdb27ed43059fd286500fa07b7ca069d633648349870a59'):
 reply=subprocess.run(docker+['image','inspect',value],capture_output=True,timeout=4)
 images[value]=reply.returncode==0 and len(reply.stdout)<=2*1024*1024 and json.loads(reply.stdout)[0]['Id']==value
 if value=='sha256:4d946bac018fe2f58de138133ba5ee7b0f9689fc8a4ea0ea9ac13583cda249a0' and images[value]:
  image=json.loads(reply.stdout)[0];labels=image['Config'].get('Labels') or {}
  base_image_labels_absent=not any(k.startswith('quality-platform.') for k in labels)
ports={str(port):False for port in (21553,21554)}
for table in ('tcp','tcp6'):
 lines=Path('/proc/1/net',table).read_text().splitlines();assert len(lines)<65536
 for line in lines[1:]:
  cells=line.split()
  if cells[3]=='0A':
   port=str(int(cells[1].split(':')[1],16))
   if port in ports:ports[port]=True
import psycopg
credential=json.loads(read(root/'preparation-secrets/rc7-gpg-v1/db-admin.json'))
assert {k:credential[k] for k in ('host','port','user')}=={'host':'127.0.0.1','port':15442,'user':'d4_admin'}
credential['dbname']='postgres'
try:
 with psycopg.connect(**credential,connect_timeout=3) as db:
  db.execute('SET TRANSACTION READ ONLY');db.execute("SET LOCAL statement_timeout='3000ms'")
  identity=db.execute('SELECT current_database(),current_user,current_setting(\'transaction_read_only\')').fetchone()
  assert identity==('postgres','d4_admin','on')
  database_exists=db.execute('SELECT count(*) FROM pg_database WHERE datname=%s',('quality_d5_sp03_v1',)).fetchone()[0]
finally:credential.clear()
memory={line.split(':')[0]:int(line.split()[1])*1024 for line in Path('/proc/meminfo').read_text().splitlines() if line.startswith(('MemTotal:','MemAvailable:'))}
print(json.dumps({'original_rc7_full46_unchanged':True,'pg_exact_id_running':True,'pg_loopback_port':15442,
 'existing_images_present':images,'registered_ports_listening':ports,'new_database_exists':bool(database_exists),
 'target_base_reserved_labels_absent':base_image_labels_absent,
 'disk_free_bytes':shutil.disk_usage(root).free,'memory_bytes':memory,
 'database_queries':'maintenance metadata SELECT only; no D4 business reads or writes',
 'guest_writes':0,'database_writes':0,'containers_started':0,'target_or_fault_actions':0}))
'''

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute',action='store_true');a=p.parse_args()
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 result=run_python(SCRIPT,label='observe-exact-sp03a-environment',timeout_seconds=35)
 out={k:result[k] for k in ('exit_code','timed_out','diagnostics')}
 if result['exit_code']==0:out['facts']=json.loads(result['stdout'])
 print(json.dumps(out,ensure_ascii=False));return 0 if result['exit_code']==0 else 1

if __name__=='__main__':raise SystemExit(main())
