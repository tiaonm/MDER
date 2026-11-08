"""Fixed task-only recovery operator batches, no I/O without --execute."""
from pathlib import Path
import argparse
import json
from d4_remote import run_python

GUEST = r"""import datetime,hashlib,json,os,pathlib,subprocess,sys,time,uuid
root=pathlib.Path('/srv/quality-platform-d4-6a76cca0b89a');phase=PHASE
assert json.loads((root/'owner.json').read_bytes())['session']=='6a76cca0b89a'
image='sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea'
profile=root/'management-recovery/rc3-v1';tools=root/'operator/runtime-rc3';release=root/'releases/platform-0.4.0rc3';baseline=root/'baselines/platform-0.4.0rc3.json'
job=root/'operator-jobs'/('recovery-'+phase+'-'+datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ-')+uuid.uuid4().hex[:8]);job.mkdir(mode=0o700)
runtime=job/'runtime';runtime.mkdir(mode=0o700)
mounts={}
def mount(p,rw=False):
 p=pathlib.Path(p);assert p.is_absolute() and p.exists() and not p.is_symlink()
 assert p not in mounts or mounts[p]==rw
 mounts[p]=rw
for p in (root/'owner.json',tools,release,baseline,root/'releases/platform-0.4.0rc2',root/'baselines/platform-0.4.0rc2.json'):mount(p)
if phase=='prepare':
 for p in (root/'unknown-observations/20261022T183342Z-6b9d1541/output/database-snapshot.json',root/'supervisor/rc2/inventree/0108da8f-7908-45fb-b21a-4b1845ab1124/receipt.json',root/'supervisor/rc2/inventree/0108da8f-7908-45fb-b21a-4b1845ab1124/journal.json',root/'control-secrets/rc2/settings.ready-v1.json',root/'supervisor-secrets/rc2/inventree/settings.ready-v1.json',root/'client-secrets/rc2/inventree/verifier.json'):mount(p)
 mount(profile,True);mount(profile/'approval')
 command=['/usr/local/bin/python3.12','-B',str(tools/'prepare_d4_recovery_profile.py'),'--root',str(root),'--platform-root',str(release),'--baseline-path',str(baseline),'--execute']
 network='none'
else:
 c=json.loads((profile/'control-settings.json').read_bytes());s=json.loads((profile/'supervisor-settings.json').read_bytes());case=json.loads((profile/'case.json').read_bytes())
 for p in (profile/'preparation-manifest.json',profile/'case.json',profile/'control-settings.json',profile/'supervisor-settings.json',profile/'approval'):mount(p)
 for v in case['original'].values():mount(v['path'])
 mount(c['registry_path']);network='host'
 if phase in ('migrate','start'):
  mount(root/'operator-events',True)
  command=['/usr/local/bin/python3.12','-B',str(tools/'setup_d4_recovery.py'),'migrate-source' if phase=='migrate' else 'start','--root',str(root),'--control-settings',str(profile/'control-settings.json'),'--service-image',image,'--execute']
  mount(c['db_file'])
  if phase=='migrate':
   mount(root/'preparation-secrets/rc2/db-admin.json');command+=['--admin-file',str(root/'preparation-secrets/rc2/db-admin.json')]
  else:
   command+=['--supervisor-settings',str(profile/'supervisor-settings.json')]
   mount(root/'service-handles',True)
   for p in (c['receipt_public_key'],c['grant_public_key'],c['cert'],c['key'],c['ca'],s['cert'],s['key'],s['ca'],s['receipt_private_key']):mount(p)
   for p in case['original_supervisor'].values():mount(p)
   for p in (s['proof_root'],s['docker_config_dir'],c['evidence_root'],c['management_proof_root']):mount(p)
   mount(c['intake_root']);mount('/usr/bin/docker');mount('/var/run/docker.sock',True)
 elif phase=='recover':
  tools=root/'operator/recovery-client-rc3-v2';mount(tools)
  client=json.loads((profile/'operator-client.json').read_bytes())
  for p in (profile/'operator-client.json',client['cert'],client['key'],client['ca'],c['receipt_public_key'],c['evidence_root'],c['management_proof_root']):mount(p)
  output=root/'acceptance/recovery-rc3';output.mkdir(parents=True,mode=0o700,exist_ok=True);mount(output,True)
  command=['/usr/local/bin/python3.12','-B',str(tools/'run_d4_recovery.py'),'--client-settings',str(profile/'operator-client.json'),'--platform-root',str(release),'--baseline-path',str(baseline),'--case-path',str(profile/'case.json'),'--receipt-public-key',c['receipt_public_key'],'--store-root',c['evidence_root'],'--management-proof-root',c['management_proof_root'],'--output-root',str(output),'--execute']
 elif phase=='unissued-audit':
  tools=root/'operator/recovery-client-rc3-v2';mount(tools);mount(c['receipt_public_key']);mount(profile/'supervisor-proof');mount(profile/'control-proof'/'0108da8f-7908-45fb-b21a-4b1845ab1124'/'request.json')
  network='none'
  command=['/usr/local/bin/python3.12','-B',str(tools/'verify_d4_unissued_management_attempt.py'),'--case-path',str(profile/'case.json'),'--proof-root',str(profile/'supervisor-proof'/'0108da8f-7908-45fb-b21a-4b1845ab1124'),'--command-path',str(profile/'control-proof'/'0108da8f-7908-45fb-b21a-4b1845ab1124'/'request.json'),'--public-key',c['receipt_public_key'],'--platform-root',str(release),'--baseline-path',str(baseline),'--execute']
 else:raise ValueError('fixed phase required')
nonce=uuid.uuid4().hex
worker=r'''import json,os,pathlib,subprocess,sys,time
out=pathlib.Path('/operator-runtime');nonce=sys.argv[1]
def wait(name):
 end=time.monotonic()+30
 while not (out/name).exists():
  if time.monotonic()>end:raise RuntimeError('bounded operator gate expired')
  time.sleep(.05)
 assert json.loads((out/name).read_bytes())=={'nonce':nonce}
wait('start.json')
try:
 r=subprocess.run(json.loads(sys.argv[2]),stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=150)
 (out/'stdout').write_bytes(r.stdout);(out/'stderr').write_bytes(r.stderr)
 result={'exit_code':r.returncode}
except Exception as exc:result={'exit_code':-1,'error_type':type(exc).__name__}
(out/'worker-result.json').write_text(json.dumps(result));wait('exit.json')
raise SystemExit(0 if result['exit_code']==0 else 1)
'''
def write(p,v):p.write_text(json.dumps(v,ensure_ascii=False,indent=2)+'\n')
write(job/'plan.json',{'phase':phase,'command':command,'mounts':{str(p):rw for p,rw in mounts.items()},'image':image,'nonce':nonce})
driver=r'''import datetime,json,os,pathlib,subprocess,sys,time
job=pathlib.Path(sys.argv[1]);plan=json.loads((job/'plan.json').read_bytes());runtime=job/'runtime';root=job.parent.parent
env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C.UTF-8','HOME':str(job),'DOCKER_CONFIG':str(job/'docker-config')};(job/'docker-config').mkdir()
seq=0
def save(p,v):p.write_text(json.dumps(v,ensure_ascii=False,indent=2)+'\n')
def docker(args,allow=False):
 global seq
 seq+=1;argv=['/usr/bin/docker','--host','unix:///var/run/docker.sock',*args];r=subprocess.run(argv,env=env,capture_output=True,timeout=20)
 (job/(str(seq)+'.stdout')).write_bytes(r.stdout);(job/(str(seq)+'.stderr')).write_bytes(r.stderr);save(job/(str(seq)+'.json'),{'argv':argv,'exit_code':r.returncode})
 if r.returncode and not allow:raise RuntimeError('owned operator daemon command failed')
 return r
def inspect(cid):
 v=json.loads(docker(['inspect',cid]).stdout);assert len(v)==1;return v[0]
def process(pid):
 try:
  f=pathlib.Path('/proc',str(pid),'stat').read_text().rsplit(')',1)[1].split();return {'pid':pid,'starttime':int(f[19]),'state':f[0]}
 except FileNotFoundError:return None
result={'phase':plan['phase'],'cleanup':{'attempts':[],'confirmed':False}};handle=None;original=None
try:
 name='d4-'+job.name;argv=['create','--pull','never','--name',name,'--label','quality-platform.preparation.d4.session=6a76cca0b89a','--label','quality-platform.preparation.d4.operator-job='+job.name,'--network',NETWORK,'--ipc','none','--read-only','--user','0:0','--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','128','--memory','512m','--cpus','1','--entrypoint','/usr/local/bin/python3.12']
 if plan['phase']=='start':argv+=['--pid','host','--cgroupns','host']
 for p,rw in plan['mounts'].items():argv+=['--mount','type=bind,src='+p+',dst='+p+('' if rw else ',readonly')]
 argv+=['--mount','type=bind,src='+str(runtime)+',dst=/operator-runtime',plan['image'],'-B','-c',WORKER,plan['nonce'],json.dumps(plan['command'])]
 cid=docker(argv).stdout.decode().strip();v=inspect(cid);handle={'id':cid,'created':v['Created'],'name':name,'image':plan['image']};save(job/'handle.json',handle)
 def owned():
  v=inspect(cid);assert v['Id']==cid and v['Created']==handle['created'] and v['Image']==handle['image'] and v['Name']=='/'+name and v['Config']['Labels']['quality-platform.preparation.d4.operator-job']==job.name;return v
 docker(['start',cid]);state=owned()['State'];assert state['Running'] and state['Pid']>0
 original=process(state['Pid']);assert original;save(job/'original-process.json',original);save(runtime/'start.json',{'nonce':plan['nonce']})
 end=time.monotonic()+160
 while not (runtime/'worker-result.json').exists():
  if time.monotonic()>end:raise RuntimeError('bounded operator result expired')
  time.sleep(.1)
 result['worker']=json.loads((runtime/'worker-result.json').read_bytes());save(runtime/'exit.json',{'nonce':plan['nonce']})
except Exception as e:result.update(error_type=type(e).__name__,error_message=str(e))
finally:
 try:
  if handle:
   if not (runtime/'exit.json').exists():save(runtime/'exit.json',{'nonce':plan['nonce']})
   end=time.monotonic()+15
   while True:
    v=owned();current=process(original['pid']) if original else None;ended=original is not None and (current is None or current['starttime']!=original['starttime'] or current['state'] in ('Z','X'))
    stopped=v['State']['Running'] is False and v['State']['Pid']==0 and ended
    result['cleanup']['attempts'].append({'state':v['State'],'original':original,'current':current,'confirmed':stopped})
    if stopped or time.monotonic()>end:break
    time.sleep(.1)
   assert stopped,'no signal or force fallback'
   docker(['rm',handle['id']])
   for identifier in (handle['id'],handle['name']):
    missing=docker(['container','inspect',identifier],True)
    assert missing.returncode==1 and missing.stdout.strip()==b'[]' and missing.stderr.decode().strip()=='Error response from daemon: No such container: '+identifier
   result['cleanup'].update(confirmed=True,signal_sent=False,force=False,volumes_removed=False)
 except Exception as e:result['cleanup']['attempts'].append({'error_type':type(e).__name__,'error_message':str(e)})
 result['successful']=result.get('worker',{}).get('exit_code')==0 and 'error_type' not in result and result['cleanup']['confirmed'];save(job/'result.json',result)
'''.replace('NETWORK',repr(network)).replace('WORKER',repr(worker))
(job/'driver.py').write_text(driver)
with (job/'driver.stdout').open('xb') as out,(job/'driver.stderr').open('xb') as err:
 p=subprocess.Popen(['/usr/bin/python3','-B',str(job/'driver.py'),str(job)],stdout=out,stderr=err,start_new_session=True)
print(json.dumps({'launched':True,'phase':phase,'job':str(job),'driver_pid':p.pid,'mount_count':len(mounts),'network':network,'cap_add':[],'whole_root_mounted':False}))
"""

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('phase', choices=('prepare','migrate','start','recover','unissued-audit'))
    p.add_argument('--execute',action='store_true');a=p.parse_args()
    if not a.execute:
        print(json.dumps({'prepared_only':True,'phase':a.phase,'side_effects':'none'}));return
    result=run_python(GUEST.replace('PHASE',repr(a.phase)),label='approved-recovery-'+a.phase,timeout_seconds=30)
    print(json.dumps(result,ensure_ascii=False))
    raise SystemExit(0 if result['exit_code']==0 else 1)

if __name__=='__main__':main()
