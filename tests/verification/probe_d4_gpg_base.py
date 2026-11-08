"""Inventory only the approved original Paperless image; no application import."""
import argparse,base64,hashlib,json
from datetime import datetime,timezone
from pathlib import Path
from uuid import uuid4
from d4_remote import run_python

WORKER=r'''
import hashlib,json,pathlib,shlex,shutil,subprocess,sys,time
time.sleep(1)
os_release={}
for line in pathlib.Path('/etc/os-release').read_text().splitlines():
 if '=' in line and not line.startswith('#'):
  k,v=line.split('=',1)
  if k in {'ID','VERSION_ID','VERSION_CODENAME'}:os_release[k]=shlex.split(v)[0]
sources={}
for p in [pathlib.Path('/etc/apt/sources.list'),*sorted(pathlib.Path('/etc/apt/sources.list.d').glob('*'))]:
 if p.is_file():sources[str(p)]=p.read_text()
keyring=pathlib.Path('/usr/share/keyrings/debian-archive-keyring.gpg')
args=['/usr/bin/dpkg-query','-W','-f=${binary:Package}\t${Version}\t${Architecture}\t${db:Status-Status}\n']
r=subprocess.run(args,capture_output=True,timeout=10);assert r.returncode==0
packages=[]
for line in r.stdout.decode().splitlines():
 name,version,architecture,state=line.split('\t');assert state=='installed';packages.append({'name':name,'version':version,'architecture':architecture})
v={'schema':'d4-gpg-base-system-inventory/v1','os_release':os_release,'apt_sources':sources,
 'keyring_sha256':hashlib.sha256(keyring.read_bytes()).hexdigest(),'system_packages':packages,
 'python_version':sys.version,'gpg_which':shutil.which('gpg'),'project_executions':0}
pathlib.Path('/out/inventory.json').write_text(json.dumps(v,sort_keys=True))
'''

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute',action='store_true');a=p.parse_args()
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 name='gpg-base-probe-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-')+uuid4().hex[:8]
 base_sha=hashlib.sha256(Path(__file__).with_name('build_d4_builder_image.py').read_bytes()).hexdigest()
 script=r'''
from pathlib import Path
import base64,hashlib,json,os,sys,time
root=Path('/srv/quality-platform-d4-6a76cca0b89a');tools=root/'operator-jobs/application-images-20261022T182531Z-c9a59897-paperless'
tool=tools/'build_d4_builder_image.py';assert not any(v.is_symlink() for v in (tool,*tool.parents)) and hashlib.sha256(tool.read_bytes()).hexdigest()==TOOL_SHA
sys.path.insert(0,str(tools))
from build_d4_builder_image import Job,process_identity,save
job_path=root/'operator-jobs'/JOB;job_path.mkdir(mode=0o700);job=Job(job_path)
job.labels={'quality-platform.preparation.d4.session':'6a76cca0b89a','quality-platform.preparation.d4.gpg-job':JOB}
image='sha256:364480d769f9b8eb1b0cd93d1429c085cdec3047a39215bcecc264054a30c5af'
out=job_path/'out';out.mkdir(mode=0o777);os.chmod(out,0o777)
error=None;inventory=None
try:
 original=json.loads(job.docker(['image','inspect',image]).stdout);assert len(original)==1 and original[0]['Id']==image
 save(job_path/'base-image-inspect.json',original[0])
 argv=['create','--pull','never','--name','d4-'+JOB,'--network','none','--ipc','none','--read-only','--user','10001:10001','--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','32','--memory','256m','--cpus','1','--mount','type=bind,src='+str(out)+',dst=/out','--entrypoint','/usr/local/bin/python']
 for k,v in job.labels.items():argv+=['--label',k+'='+v]
 argv += [image,'-I','-S','-B','-c',WORKER]
 job.creation_attempted=True;cid=job.docker(argv).stdout.decode().strip();i=json.loads(job.docker(['inspect',cid]).stdout)[0]
 job.handle={'id':i['Id'],'created':i['Created'],'image':image,'name':'d4-'+JOB};save(job_path/'handle.json',job.handle)
 job.docker(['start',cid]);state=job.owned()['State'];job.original=process_identity(state['Pid']);assert job.original
 save(job_path/'original-process.json',job.original);end=time.monotonic()+20
 while job.owned()['State']['Running'] and time.monotonic()<end:time.sleep(.1)
 final=job.owned()['State'];assert final['Running'] is False and final['ExitCode']==0
 raw=(out/'inventory.json').read_bytes();assert len(raw)<1024*1024;inventory=json.loads(raw)
 assert inventory['os_release']['ID']=='debian' and inventory['gpg_which'] is None and inventory['project_executions']==0
except Exception as e:error=type(e).__name__
finally:
 job.close();save(job_path/'result.json',{'successful':error is None,'error_type':error,'cleanup':job.cleanup,'project_executions':0})
assert error is None and job.cleanup['confirmed'] is True
print(json.dumps({'job':str(job_path),'cleanup_confirmed':True,'inventory':inventory,'disk_free_bytes':os.statvfs(root).f_bavail*os.statvfs(root).f_frsize}))
'''.replace('TOOL_SHA',repr(base_sha)).replace('JOB',repr(name)).replace('WORKER',repr(WORKER))
 r=run_python(script,label='probe-fixed-original-gpg-system-base',timeout_seconds=45)
 output={k:r[k] for k in ('exit_code','timed_out','diagnostics')}
 if r['exit_code']==0:output['inventory']=json.loads(r['stdout'])
 print(json.dumps(output,ensure_ascii=False));return 0 if r['exit_code']==0 else 1

if __name__=='__main__':raise SystemExit(main())
