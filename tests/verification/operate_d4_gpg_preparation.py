"""Dispatch/observe the one finite §11 environment-preparation job."""
import argparse,base64,hashlib,json,re
from datetime import datetime,timezone
from pathlib import Path
from uuid import uuid4
from d4_remote import run_python

ROOT='/srv/quality-platform-d4-6a76cca0b89a'

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('launch','observe'));p.add_argument('--job');p.add_argument('--execute',action='store_true');a=p.parse_args()
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 if a.action=='launch':
  name='gpg-environment-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-')+uuid4().hex[:8]
  source=Path(__file__).parent;approval=source.parent/'runtime/d4/approvals/paperless-gpg-v1'
  files={n:base64.b64encode((source/n).read_bytes()).decode() for n in ('prepare_d4_gpg_environment.py','build_d4_builder_image.py')}
  approvals={n:base64.b64encode((approval/n).read_bytes()).decode() for n in ('confirmation.json','specification-proposed.md')}
  script=r'''
from pathlib import Path
import base64,hashlib,json,os,subprocess,time
root=Path(ROOT);job=root/'operator-jobs'/JOB;approvals=root/'approvals/paperless-gpg-v1'
assert json.loads((root/'owner.json').read_bytes())['session']=='6a76cca0b89a'
assert not any(p.is_symlink() for p in (job,*job.parents,approvals,*approvals.parents)) and not job.exists()
approvals.mkdir(mode=0o700,parents=True,exist_ok=True)
for name,encoded in APPROVALS.items():
 raw=base64.b64decode(encoded);target=approvals/name
 if target.exists():assert target.read_bytes()==raw
 else:
  with target.open('xb') as s:os.fchmod(s.fileno(),0o444);s.write(raw);s.flush();os.fsync(s.fileno())
job.mkdir(mode=0o700)
sources={}
for name,encoded in FILES.items():
 raw=base64.b64decode(encoded);sources[name]=hashlib.sha256(raw).hexdigest()
 with (job/name).open('xb') as s:os.fchmod(s.fileno(),0o444);s.write(raw);s.flush();os.fsync(s.fileno())
argv=[str(job/'prepare_d4_gpg_environment.py'),'--job',str(job),'--execute']
bootstrap="import runpy,sys;sys.path.insert(0,"+repr(str(job))+");sys.argv="+repr(argv)+";runpy.run_path("+repr(str(job/'prepare_d4_gpg_environment.py'))+",run_name='__main__')"
actual=['/usr/bin/python3','-I','-S','-B','-c',bootstrap]
with (job/'worker.stdout').open('xb') as o,(job/'worker.stderr').open('xb') as e:
 process=subprocess.Popen(actual,stdin=subprocess.DEVNULL,stdout=o,stderr=e,start_new_session=True,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C.UTF-8'})
fields=Path('/proc',str(process.pid),'stat').read_text().rsplit(')',1)[1].split();identity={'pid':process.pid,'starttime':int(fields[19])}
record={'job':str(job),'process':identity,'argv':actual,'source_sha256':sources,'project_executions':0,'scope':'approved section11 only'}
with (job/'launch.json').open('x') as s:json.dump(record,s,indent=2)
print(json.dumps({'job':str(job),'process':identity,'source_sha256':sources,'dispatch_only':True,'project_executions':0}))
'''.replace('ROOT',repr(ROOT)).replace('JOB',repr(name)).replace('APPROVALS',repr(approvals)).replace('FILES',repr(files))
 else:
  assert a.job and re.fullmatch(re.escape(ROOT)+r'/operator-jobs/gpg-environment-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}',a.job)
  script=r'''
from pathlib import Path
import hashlib,json,re,time
root=Path(ROOT);job=Path(JOB);folder=root/'system-dependencies/paperless-gpg-v1'/job.name.removeprefix('gpg-environment-')
assert not any(v.is_symlink() for v in (job,*job.parents,folder,*folder.parents))
result=folder/'result.json';end=time.monotonic()+20
while not result.exists() and time.monotonic()<end:time.sleep(.2)
if not result.exists():
 print(json.dumps({'ready':False,'job':str(job),'worker_stdout_sha256':hashlib.sha256((job/'worker.stdout').read_bytes()).hexdigest(),'worker_stderr_sha256':hashlib.sha256((job/'worker.stderr').read_bytes()).hexdigest()}));raise SystemExit(0)
raw=result.read_bytes();v=json.loads(raw)
out={'ready':True,'job':str(job),'result':str(result),'result_sha256':hashlib.sha256(raw).hexdigest(),'successful':v['successful'],'cleanup_confirmed':v['cleanup']['confirmed'],'image_id':v.get('image_id'),'system_package_count':v.get('system_package_count'),'error':v.get('error')}
if v['successful']:
 manifest=folder/'environment.json';end=time.monotonic()+3
 while not manifest.exists() and time.monotonic()<end:time.sleep(.05)
 b=manifest.read_bytes();out['manifest']={'path':str(manifest),'sha256':hashlib.sha256(b).hexdigest()}
 inputs=json.loads((folder/'package-inputs.json').read_bytes());out['packages']=[{k:p[k] for k in ('name','version','architecture','sha256')} for p in inputs['packages']]
 comparison=json.loads((folder/'python-comparison.json').read_bytes());out['python_comparison']={k:comparison[k] for k in ('locked_distributions_count','site_packages_files_unchanged','interpreter_and_parser_unchanged','existing_system_packages_unchanged','system_packages_added','successful')}
print(json.dumps(out))
'''.replace('ROOT',repr(ROOT)).replace('JOB',repr(a.job))
 r=run_python(script,label='gpg-environment-'+a.action,timeout_seconds=30)
 out={k:r[k] for k in ('exit_code','timed_out','diagnostics')}
 if r['exit_code']==0:out['result']=json.loads(r['stdout'])
 print(json.dumps(out,ensure_ascii=False));return 0 if r['exit_code']==0 else 1

if __name__=='__main__':raise SystemExit(main())
