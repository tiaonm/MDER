"""Start the existing RC7 ready Control/one Supervisor; no project admission."""
import argparse,json,re
from pathlib import Path
from d4_remote import run_python

SCRIPT=r'''
from pathlib import Path
from types import SimpleNamespace
import hashlib,json,socket,sys
root=Path('/srv/quality-platform-d4-6a76cca0b89a');tools=root/'operator/normal-runtime-rc7-v2'
for name,digest in {'setup_d4_linux.py':'5213ee946e79f74e0e7c5ffceb4de0424f0fdbbf83808ff1d12c6528c3661295','prepare_d4_profile.py':'de415afa5caf79ab44b14e5a892855f8c9aafdada2700ee21e517e27e8300873'}.items():
 p=tools/name;assert not any(x.is_symlink() for x in (p,*p.parents)) and hashlib.sha256(p.read_bytes()).hexdigest()==digest
baseline=root/'baselines/platform-0.4.0rc7.json';release=root/'releases/platform-0.4.0rc7'
assert hashlib.sha256(baseline.read_bytes()).hexdigest()=='8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53'
assert {p.relative_to(release).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in release.rglob('*') if p.is_file()}==json.loads(baseline.read_bytes())['files']
sys.path.insert(0,str(tools))
from setup_d4_linux import Operator,read,process_identity,save
project=PROJECT_VALUE;roles=['control','supervisor-inventree'] if project=='inventree' else ['supervisor-paperless']
if project=='paperless':
 control=read(root/'service-handles/control.json');assert control['id']==CONTROL_ID
 verifier=Operator(SimpleNamespace(root=str(root),role='control'));assert verifier.owned(control)['State']['Running'] is True
for role in roles:
 assert not (root/'service-handles'/(role+'.json')).exists() and not (root/'service-handles'/(role+'.retiring.json')).exists()
 port=18553 if role=='control' else 18554
 for name in ('tcp','tcp6'):
  assert not any(cells[3]=='0A' and int(cells[1].split(':')[1],16)==port for cells in (line.split() for line in Path('/proc/1/net',name).read_text().splitlines()[1:]))
 with socket.socket() as probe:probe.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);probe.bind(('127.0.0.1',port))
rows=[]
for role in roles:
 settings=root/('control-secrets/rc7/settings.ready-v1.json' if role=='control' else 'supervisor-secrets/rc7/'+project+'/settings.ready-v1.json')
 value=read(settings);registry=Path(value['registry_path']);assert registry.name=='registry.ready.json' and registry.parent.parent==root/'environment-preparations-rc7'
 assert hashlib.sha256(registry.read_bytes()).hexdigest()==value['registry_sha256'] and all(item['prepared'] is True for item in read(registry)['projects'].values())
 operator=Operator(SimpleNamespace(root=str(root),role=role,settings=str(settings),platform_image='sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea'))
 operator.start();handle=read(operator.handle_path(role));fact_raw=(operator.events/(role+'-started.json')).read_bytes();fact=json.loads(fact_raw)
 assert fact['handle']==handle and fact['state']['Running'] is True
 process=fact['initial_process'];assert process_identity(process['pid'])['starttime']==process['starttime']
 row={'role':role,'port':18553 if role=='control' else 18554,'process':{k:process[k] for k in ('pid','starttime')},'handle':handle,'settings':str(settings),'settings_sha256':hashlib.sha256(settings.read_bytes()).hexdigest(),'started_sha256':hashlib.sha256(fact_raw).hexdigest(),'events':str(operator.events)}
 rows.append(row)
print(json.dumps({'started':True,'project':project,'service_bindings':rows,'project_executions':0}))
'''

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('project',choices=('inventree','paperless'));p.add_argument('--control-id');p.add_argument('--execute',action='store_true');a=p.parse_args()
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 if a.project=='paperless':assert type(a.control_id)is str and re.fullmatch('[0-9a-f]{64}',a.control_id)
 script=SCRIPT.replace('PROJECT_VALUE',repr(a.project)).replace('CONTROL_ID',repr(a.control_id))
 r=run_python(script,label='start-fixed-rc7-ready-'+a.project,timeout_seconds=50)
 out={k:r[k] for k in ('exit_code','timed_out','diagnostics')}
 if r['exit_code']==0:out['result']=json.loads(r['stdout'].splitlines()[-1])
 print(json.dumps(out,ensure_ascii=False));return 0 if r['exit_code']==0 else 1

if __name__=='__main__':raise SystemExit(main())
