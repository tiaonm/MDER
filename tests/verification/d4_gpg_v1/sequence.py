# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Sequential existing RC7 preparation phases; never retry a phase or run a project."""
import argparse
from contextlib import redirect_stdout
from datetime import datetime,timezone
import io,json,re,time
from pathlib import Path
from uuid import uuid4
try:from . import operate as normal
except ImportError:import operate as normal
try:from .transport import run_python
except ImportError:from transport import run_python

ROOT='/srv/quality-platform-d4-6a76cca0b89a'

def wait_job(path):
 assert re.fullmatch(re.escape(ROOT)+r'/operator-jobs/normal-rc7-gpg-v1-[a-z-]+-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}',path)
 script=r'''
from pathlib import Path
import hashlib,json,re,time
root=Path(ROOT_VALUE);job=Path(JOB_VALUE);path=job/'result.json';end=time.monotonic()+25
assert job.parent==root/'operator-jobs' and not any(x.is_symlink() for x in (job,*job.parents))
while not path.exists() and time.monotonic()<end:time.sleep(.2)
if not path.exists():print(json.dumps({'ready':False}));raise SystemExit(0)
raw=path.read_bytes();v=json.loads(raw);worker=v.get('worker',{})
out={'ready':True,'job':str(job),'result_sha256':hashlib.sha256(raw).hexdigest(),'successful':v.get('successful') is True,'cleanup_confirmed':v.get('cleanup',{}).get('confirmed') is True,'worker_exit_code':worker.get('actual_exit_code',worker.get('exit_code'))}
artifact=v.get('artifact',{})
for name in ('preflight_result','manifest','profile_manifest'):
 if name in artifact:
  p=Path(artifact[name]);assert p.is_relative_to(root) and not p.is_symlink() and p.is_file()
  out[name]=str(p);out[name+'_sha256']=hashlib.sha256(p.read_bytes()).hexdigest()
if 'environment_binding' in artifact or 'environment_binding' in v.get('metadata',{}):
 ref=artifact.get('environment_binding') or v['metadata']['environment_binding'];p=Path(ref['path'])
 assert p.parent.parent==root/'environment-preparations/rc7-gpg-v1' and p.name=='environment-binding.json' and not p.is_symlink()
 assert hashlib.sha256(p.read_bytes()).hexdigest()==ref['sha256'];out['environment_binding']=ref
if 'pending_registry' in artifact:out['pending_registry']=artifact['pending_registry']
bindings=[]
for service in v.get('normal_service_facts',[]):
 handle=service['handle'];role=handle['role'];assert role in {'bootstrap','control','supervisor-inventree'} and re.fullmatch('[0-9a-f]{64}',handle['id'])
 started=list((job/'setup-events').rglob(role+'-started.json'));assert len(started)==1
 started_raw=started[0].read_bytes();fact=json.loads(started_raw);assert fact['handle']==handle
 process=fact['initial_process'];assert type(process['pid'])is int and type(process['starttime'])is int
 settings=root/('supervisor-secrets/rc7-gpg-v1/inventree/settings.json' if role=='supervisor-inventree' else 'control-secrets/rc7-gpg-v1/settings.json')
 bindings.append({'role':role,'port':18554 if role=='supervisor-inventree' else 18553 if role=='control' else None,
  'process':{'pid':process['pid'],'starttime':process['starttime']},'handle':handle,'events':str(started[0].parent),'started_sha256':hashlib.sha256(started_raw).hexdigest(),'settings':str(settings),'settings_sha256':hashlib.sha256(settings.read_bytes()).hexdigest()})
out['service_bindings']=bindings
error=v.get('error_type');out['error_type']=error if type(error)is str and re.fullmatch('[A-Za-z][A-Za-z0-9_]{0,63}',error) else None
print(json.dumps(out))
'''.replace('ROOT_VALUE',repr(ROOT)).replace('JOB_VALUE',repr(path))
 begin=time.monotonic()
 while time.monotonic()-begin<420:
  r=run_python(script,label='wait-fixed-rc7-preparation',timeout_seconds=32)
  assert r['exit_code']==0 and not r['timed_out'],'preparation observation failed; do not repeat phase'
  value=json.loads(r['stdout'])
  if value['ready']:
   value['transport']=r['diagnostics'];return value
 raise RuntimeError('preparation still unresolved; no retry')

def main(argv=None):
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('stage',choices=('foundation','ready'),nargs='?',default='foundation');p.add_argument('--preflight-result');p.add_argument('--gpg-image-input');p.add_argument('--gpg-image-input-sha256');p.add_argument('--execute',action='store_true');a=p.parse_args(argv)
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 normal.require_frozen_inputs()
 if a.stage=='ready':
  assert type(a.gpg_image_input) is str and re.fullmatch(re.escape(ROOT)+r'/system-dependencies/paperless-gpg-v1/[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}/environment.json',a.gpg_image_input),'real gpg environment reference required before IO'
  assert type(a.gpg_image_input_sha256) is str and re.fullmatch('[0-9a-f]{64}',a.gpg_image_input_sha256) and a.preflight_result is not None,'real gpg/preflight bindings required before IO'
 directory=Path(__file__).resolve().parents[3]/'runtime/d4/normal-sequence'/('rc7-gpg-v1-'+a.stage+'-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-')+uuid4().hex[:8]);directory.mkdir(parents=True,exist_ok=False)
 phases=('prepare-inputs','prepare-profile','create-fresh-db','migrate','bootstrap','start-pending','preflight') if a.stage=='foundation' else ('prepare-ready','publish-ready')
 preparation=None
 for phase in phases:
  argv=[phase,'--baseline-sha256',normal.BASELINE,'--execute']
  if phase=='prepare-ready':
   assert a.preflight_result is not None;argv+=['--preflight-result',a.preflight_result]
  if phase in ('prepare-ready','publish-ready'):
   assert a.gpg_image_input is not None and a.gpg_image_input_sha256 is not None;argv+=['--gpg-image-input',a.gpg_image_input,'--gpg-image-input-sha256',a.gpg_image_input_sha256]
  if phase=='publish-ready':
   assert preparation is not None;argv+=['--preparation-job',Path(preparation).name]
  stdout=io.StringIO()
  with redirect_stdout(stdout):code=normal.main(argv)
  launch=json.loads(stdout.getvalue());(directory/(phase+'-dispatch.json')).write_text(json.dumps(launch,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
  assert code==0 and launch['dispatch_only'] is True,'dispatch failed; no phase retry'
  observed=wait_job(launch['dispatch']['job'])
  (directory/(phase+'-result.json')).write_text(json.dumps(observed,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
  print(json.dumps({'phase':phase,**observed,'local_record':str(directory/(phase+'-result.json'))},ensure_ascii=False),flush=True)
  if not observed['successful'] or not observed['cleanup_confirmed']:return 1
  if phase=='prepare-ready':preparation=observed['job']
 return 0

if __name__=='__main__':raise SystemExit(main())
