# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Snapshot the current RC7 D4 code and run owned isolated Linux components.

No project sources, credentials, services, database connection, Docker socket
or network enter the component container. Exact old public snapshots are data
for a read-only shape check, never instructions to the daemon.
"""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
import argparse
import base64
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import tarfile
from uuid import uuid4

from d4_remote import run_python


ROOT = Path(__file__).resolve().parents[2]
GUEST = "/srv/quality-platform-d4-6a76cca0b89a"
IMAGE = "sha256:b80c51b6ece3cea553de217c5ee67f34688205d171dc5893cdbe99c5f3bba1ea"
MODULES = ["junit", "openapi", "flow", "evidence", "report", "project", "docker", "linux_boundary",
           "control", "supervisor", "recovery_proof", "recovery_control", "stop_deadlines", "worker_lifecycle", "stopped_removed_proof", "worker_streaming", "schema_document_limits", "schema_evidence_limits", "schema_supervisor_limits"]
TOOLS = ["run_d4_components.py", "check_d4_linux_boundary.py", "test_setup_d4_linux.py", "test_d4_rc3_operator.py",
         "test_d4_rc4_operator.py", "test_d4_rc5_operator.py", "test_d4_rc6_operator.py", "test_d4_rc7_operator.py", "prepare_d4_profile.py", "prepare_d4_environments.py", "setup_d4_linux.py", "retire_d4_approved_supervisor.py",
         "run_d4_linux_components_rc7.py", "collect_d4_linux_components_rc7.py",
         "operate_d4_normal_rc7.py", "operate_d4_project_checks_rc7.py", "operate_d4_normal_rc5.py",
         "operate_d4_normal_rc6.py", "operate_d4_project_checks_rc6.py",
         "test_d4_rc7_final_audit.py", "test_d4_rc7_collector_limits.py", "audit_d4_rc7_final.py", "collect_d4_rc7_public.py",
         "test_collect_d4_final_public.py", "collect_d4_final_public.py",
         "operate_d4_recovery.py", "operate_d4_recovery_rc4.py", "d4_remote.py"]


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


OPERATOR_WORKER = r'''import io,json,pathlib,sys,time,unittest
root=pathlib.Path('/work');sys.path[:0]=[str(root/'platform/src'),str(root/'verification')]
from run_d4_components import RecordingResult,now
modules=['test_setup_d4_linux','test_d4_rc3_operator','test_d4_rc4_operator','test_d4_rc5_operator','test_d4_rc6_operator','test_d4_rc7_operator','test_d4_rc7_final_audit','test_d4_rc7_collector_limits']
out=root/'runtime/operator-components';out.mkdir(exist_ok=False)
started=now();tick=time.monotonic();stream=io.StringIO()
suite=unittest.TestLoader().loadTestsFromNames(modules)
result=unittest.TextTestRunner(stream=stream,verbosity=2,resultclass=RecordingResult).run(suite)
counts={status:sum(item['status']==status for item in result.checks) for status in ('passed','failed','error','skipped','expected_failure','unexpected_success')}
body={'schema':'d4-operator-component-checks/v1','started_at':started,'finished_at':now(),'elapsed_seconds':time.monotonic()-tick,'modules':modules,'checks':result.checks,'tests_run':result.testsRun,'counts':counts,'successful':result.wasSuccessful(),'scope':'local temporary component fixtures only; no guest services/PG or project executions'}
(out/'transcript.txt').write_text(stream.getvalue(),encoding='utf-8')
(out/'result.json').write_text(json.dumps(body,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
print(json.dumps({'result':str(out/'result.json'),'tests_run':result.testsRun,'counts':counts,'successful':result.wasSuccessful()}))
raise SystemExit(0 if result.wasSuccessful() and result.testsRun>0 and not counts['skipped'] else 1)
'''


WORKER = r'''import base64,hashlib,json,os,pathlib,subprocess,sys,time,traceback
root=pathlib.Path('/work');out=root/'runtime';nonce=sys.argv[1]
def save(name,value):
 raw=(json.dumps(value,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode()
 pending=out/(name+'.pending')
 with pending.open('xb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
 os.rename(pending,out/name)
def gate(name,seconds):
 end=time.monotonic()+seconds
 while not (out/name).exists():
  if time.monotonic()>=end:raise RuntimeError('bounded component gate expired')
  time.sleep(.05)
 if json.loads((out/name).read_text())!={'nonce':nonce}:raise RuntimeError('owned component gate mismatch')
def actual_map(folder):
 return {p.relative_to(folder).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(folder.rglob('*')) if p.is_file()}
save('worker-ready.json',{'internal_pid':os.getpid(),'python':sys.version,'nonce':nonce})
gate('start-gate.json',30)
initial=json.loads((root/'tested-platform-map.json').read_text())
result={'schema':'d4-linux-component-worker/v1','platform_version':'0.4.0rc7','python':sys.version,'project_executions':0,'services_started':False,'shape':None,'mount_order_shape':None,'components':None,'operator_components':[]}
try:
 if len(initial)<45 or actual_map(root/'platform')!=initial:raise RuntimeError('staged complete platform map differs before checks')
 sys.path[:0]=[str(root/'platform/src'),str(root/'verification')]
 from quality_platform import __version__
 if __version__!='0.4.0rc7':raise RuntimeError('selected staged platform is not RC7')
 from quality_platform.d4_recovery_proof import rebuild_binding,verify_created,same_original_inspect
 m=json.loads((root/'inputs/original-manifest.json').read_bytes())
 journal=json.loads((root/'inputs/original-journal.json').read_bytes())
 old=json.loads((root/'inputs/original-container-inspect.json').read_bytes())
 image=json.loads((root/'inputs/original-image-inspect.json').read_bytes())
 if len(old)!=1 or len(image)!=1:raise RuntimeError('original standard inspect shape differs')
 case=json.loads((root/'inputs/static-case.json').read_bytes())
 binding=rebuild_binding(case,m,journal,old[0]);handle=verify_created(case,binding,image[0],old[0])
 result['shape']={'successful':True,'container_id':handle['container_id'],'spec_sha256':handle['spec_sha256'],'scope':'read-only actual original bytes; no Docker/PG/source import or project execution'}
 save('actual-original-shape.json',result['shape'])
 def actual_inspect(filename):
  raw=(root/'inputs'/filename).read_bytes();record=json.loads(raw)
  if record.get('schema')!='d4-management-cli/v1' or record.get('returncode')!=0 or any(record.get(k) is not False for k in ('capture_error','timed_out','truncated')):raise RuntimeError('actual recorded inspect was not complete')
  if record.get('stderr_b64')!='':raise RuntimeError('actual recorded inspect stderr differs')
  records=json.loads(base64.b64decode(record['stdout_b64'],validate=True))
  if type(records) is not list or len(records)!=1:raise RuntimeError('actual recorded standard inspect shape differs')
  return records[0],hashlib.sha256(raw).hexdigest()
 before,before_sha=actual_inspect('management-container-before-id.json')
 named,named_sha=actual_inspect('management-container-before-name.json')
 actual_binding=rebuild_binding(case,m,journal,before)
 handles=[verify_created(case,actual_binding,image[0],payload) for payload in (before,named)]
 if before==named or not same_original_inspect(before,named):raise RuntimeError('actual Mounts-order-only regression input did not satisfy the narrow comparison')
 result['mount_order_shape']={'successful':True,'raw_objects_equal':False,'narrow_comparison_equal':True,'both_full_spec_verified':True,'mounts_counts':[len(before['Mounts']),len(named['Mounts'])],'source_wrapper_sha256':{'id':before_sha,'name':named_sha},'container_id':handles[0]['container_id'],'spec_sha256':[item['spec_sha256'] for item in handles],'docker_calls':0,'database_calls':0,'old_resources_mutated':False,'scope':'Actual RC3 failure inspect originals read only; no live recovery or remove dispatch.'}
 save('actual-mount-order-shape.json',result['mount_order_shape'])
 environment={'PATH':'/usr/local/bin:/usr/bin:/bin','LANG':'C.UTF-8','HOME':str(out/'home'),'TMPDIR':str(out/'tmp'),'PYTHONUTF8':'1','PYTHONDONTWRITEBYTECODE':'1'}
 commands=[('components',[sys.executable,'-I','-B',str(root/'verification/run_d4_components.py')],180),
           ('operator-components',[sys.executable,'-I','-B',str(root/'operator-component-runner.py')],60)]
 for label,argv,timeout in commands:
  tick=time.monotonic()
  try:r=subprocess.run(argv,env=environment,cwd=root,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,check=False)
  except subprocess.TimeoutExpired as error:
   (out/(label+'.stdout')).write_bytes(error.stdout or b'');(out/(label+'.stderr')).write_bytes(error.stderr or b'');raise RuntimeError(label+' exceeded component bound') from None
  (out/(label+'.stdout')).write_bytes(r.stdout);(out/(label+'.stderr')).write_bytes(r.stderr)
  row={'label':label,'argv':argv,'exit_code':r.returncode,'elapsed_seconds':time.monotonic()-tick}
  save(label+'-execution.json',row)
  response=json.loads(r.stdout);source=pathlib.Path(response['result'])
  if not source.is_relative_to(out):raise RuntimeError('component result escaped owned output')
  facts=json.loads(source.read_text());row.update(result=str(source),counts=facts['counts'],tests_run=facts['tests_run'],modules=facts['modules'])
  if label=='components':
   row['proof_tests_run']=sum(item['name'].startswith('test_d4_recovery_proof.') for item in facts['checks'])
   result['components']=row
   if row['proof_tests_run']<24:raise RuntimeError('expected current 24 proof component cases were not all included')
  else:
   result['operator_components'].append(row)
   if row['tests_run']<27:raise RuntimeError('expected operator module coverage missing')
  if r.returncode or not facts['successful'] or facts['counts']['skipped'] or any(facts['counts'][key] for key in ('failed','error','expected_failure','unexpected_success')):raise RuntimeError(label+' did not satisfy zero-skip exit')
 result['platform_map_unchanged']=actual_map(root/'platform')==initial
 if not result['platform_map_unchanged']:raise RuntimeError('platform bytes changed during components')
 result['successful']=True
except Exception as error:
 result.update(successful=False,error_type=type(error).__name__,error_message=str(error),traceback=traceback.format_exc())
finally:
 save('worker-result.json',result)
 try:gate('exit-gate.json',30)
 except Exception:pass
raise SystemExit(0 if result['successful'] else 1)
'''


DRIVER = r'''import datetime,hashlib,json,os,pathlib,signal,sys,time
from build_d4_builder_image import Job,save,write,process_identity
directory=pathlib.Path(sys.argv[1]);image=sys.argv[2];nonce=sys.argv[3]
job=Job(directory);job.labels={'quality-platform.preparation.d4.session':'6a76cca0b89a','quality-platform.preparation.d4.component-job':directory.name}
out=directory/'runtime';code=directory/'code'
for path in (out,out/'tmp',out/'home'):path.mkdir(mode=0o777);os.chmod(path,0o777)
(code/'runtime').mkdir()
result={'schema':'d4-owned-linux-component-batch/v1','started_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'image_id':image,'project_executions':0,'services_started':False,'cleanup':{'attempts':[],'confirmed':False}}
begin=time.monotonic();original=None;handle=None
signal.signal(signal.SIGALRM,lambda *_:(_ for _ in ()).throw(TimeoutError('bounded Linux component batch expired')));signal.alarm(360)
try:
 inspected=json.loads(job.docker(['image','inspect',image]).stdout)
 if len(inspected)!=1 or inspected[0]['Id']!=image:raise RuntimeError('exact pre-existing trusted component image required')
 save(directory/'runtime-image-inspect.json',inspected)
 name='d4-'+directory.name
 argv=['create','--pull','never','--name',name,'--network','none','--ipc','none','--read-only','--user','10001:10001','--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','128','--memory','768m','--cpus','1',
       '--mount','type=bind,src='+str(code)+',dst=/work,readonly','--mount','type=bind,src='+str(out)+',dst=/work/runtime','--entrypoint','/usr/local/bin/python']
 for key,value in job.labels.items():argv.extend(['--label',key+'='+value])
 argv.extend([image,'-I','-B','/work/component-worker.py',nonce])
 save(directory/'create-dispatch.json',{'argv':argv,'labels':job.labels,'network':'none','source_or_secret_mounts':False})
 job.creation_attempted=True
 identifier=job.docker(argv).stdout.decode().strip()
 inspected=json.loads(job.docker(['inspect',identifier]).stdout)[0]
 handle={'id':identifier,'created':inspected['Created'],'image':image,'name':name};job.handle=handle;save(directory/'handle.json',handle)
 job.owned();job.docker(['start',identifier]);state=job.owned()['State']
 original=process_identity(state['Pid']) if state['Running'] and state['Pid']>0 else None
 if original is None:raise RuntimeError('original component host PID was not captured')
 save(directory/'original-process.json',original)
 save(out/'start-gate.json',{'nonce':nonce})
 end=time.monotonic()+260
 while not (out/'worker-result.json').exists():
  if time.monotonic()>=end:raise RuntimeError('bounded component output expired')
  time.sleep(.1)
 worker=json.loads((out/'worker-result.json').read_bytes());result['worker']=worker
 save(out/'exit-gate.json',{'nonce':nonce})
except Exception as error:
 result.update(error_type=type(error).__name__,error_message=str(error))
finally:
 signal.alarm(0)
 try:
  if handle is None:
   result['cleanup']={'attempts':[{'create_dispatch_unresolved':job.creation_attempted}],'confirmed':not job.creation_attempted}
  else:
   if not (out/'exit-gate.json').exists():save(out/'exit-gate.json',{'nonce':nonce})
   end=time.monotonic()+15;attempts=[]
   while True:
    inspected=job.owned();state=inspected['State'];current=process_identity(original['pid']) if original else None
    ended=original is not None and (current is None or current['starttime']!=original['starttime'] or current['state'] in ('Z','X'))
    stopped=state['Running'] is False and state['Pid']==0 and ended
    attempts.append({'at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'handle':handle,'state':state,'original':original,'current':current,'confirmed':stopped})
    if stopped or time.monotonic()>=end:break
    time.sleep(.1)
   if not stopped:raise RuntimeError('component did not exit normally; no signal/force fallback')
   job.docker(['rm',handle['id']])
   missing=job.docker(['inspect',handle['id']],allowed_failure=True)
   removed=missing.returncode==1 and missing.stdout.strip()==b'[]' and missing.stderr.decode().strip()=='Error: No such object: '+handle['id']
   attempts.append({'exact_id_absence_confirmed':removed,'force':False,'volumes_removed':False,'signal_sent':False})
   result['cleanup']={'attempts':attempts,'confirmed':removed}
 except Exception as error:
  result['cleanup']['attempts'].append({'error_type':type(error).__name__,'error_message':str(error),'confirmed':False,'force_fallback':False})
 result['finished_at']=datetime.datetime.now(datetime.timezone.utc).isoformat();result['machine_elapsed_seconds']=time.monotonic()-begin
 result['successful']=result.get('worker',{}).get('successful') is True and 'error_type' not in result and result['cleanup']['confirmed']
 save(directory/'result.json',result)
print(json.dumps({'directory':str(directory),'successful':result['successful'],'cleanup_confirmed':result['cleanup']['confirmed']}))
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()
    if not args.execute:
        print(json.dumps({"action": "prepare-only", "image": IMAGE, "modules": MODULES, "network_requests": 0}))
        return 0
    name = "component-rc7-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8]
    local = ROOT / "runtime/d4/components" / name
    local.mkdir(parents=True, exist_ok=False)
    files = {}
    for path in sorted((working_path(ROOT, 'platform')).rglob("*")):
        if path.is_symlink():
            raise ValueError("platform source contains a link")
        if path.is_file():
            files[path.relative_to(ROOT).as_posix()] = path.read_bytes()
    platform_map = {key.removeprefix("platform/"): sha(raw) for key, raw in files.items()}
    if len(platform_map) < 45:
        raise ValueError("the complete selected RC7 platform must contain the complete registered platform file set")
    for relative in ["verification/" + name for name in TOOLS] + ["verification/test_d4_" + name + ".py" for name in MODULES]:
        files[relative] = (ROOT / relative).read_bytes()
    for path in sorted((working_path(ROOT, 'verification/fixtures')).glob("d4_stopped*.json")):
        files[path.relative_to(ROOT).as_posix()] = path.read_bytes()
    for path in sorted((working_path(ROOT, 'verification/projects/d4')).glob("*/*.yaml")):
        files[path.relative_to(ROOT).as_posix()] = path.read_bytes()
    for path in sorted((working_path(ROOT, 'verification/projects/d4-readiness15')).glob("*/*.yaml")):
        files[path.relative_to(ROOT).as_posix()] = path.read_bytes()
    files["inputs/readiness15-v1.json"] = (ROOT / "runtime/d4/input-baselines/readiness15-v1.json").read_bytes()
    files["inputs/readiness-approval.json"] = (ROOT / "runtime/d4/approvals/readiness-v2/confirmation.json").read_bytes()
    old = ROOT / "runtime/d4/rc2-unknown/unknown-acquisition-20261022T183143Z-5757db75/originals"
    db_snapshot = ROOT / "runtime/d4/unknown-observations/20261022T183342Z-6b9d1541/output/database-snapshot.json"
    snapshot_raw = db_snapshot.read_bytes()
    manifest = json.loads(snapshot_raw)["run_input_without_token"]["manifest"]
    compact = json.dumps(manifest, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    if sha(compact) != "956ec53ed1fb79fdeb6081fb464bc71e5ad29a8b7f381daf07c79462852c908e":
        raise ValueError("exact original public manifest digest required")
    files["inputs/original-manifest.json"] = compact + b"\n"
    originals = {"original-journal.json": old / "original-journal/journal.json",
                 "original-container-inspect.json": old / "original-create-observation/inspect.stdout.json",
                 "original-image-inspect.json": ROOT / "runtime/d4/application-images/delivery-20261022T180831Z-fc4719b9/originals/inventree-success/application-image-inspect.json"}
    for key, path in originals.items():
        files["inputs/" + key] = path.read_bytes()
    case = {"bindings": {key: manifest[key] for key in ("workspace_id", "scope_id", "run_id", "operation_id")} | {"action_id": "d1a27371-e58d-4187-9ddc-1c9807d4203f"},
            "source_release": {"platform_root": GUEST + "/releases/platform-0.4.0rc2"},
            "original_supervisor": {"runs_root": GUEST + "/runs/rc2/inventree", "source_root": manifest["source_root"]},
            "container": {"container_id": "03c50f51a5fa0eb80e1126b2d3839a0c6e81ac8596d3cbcbeb84c0e084d434f1", "name": "d4-66bbec13e1292680055cb2be25784cee0f4605c1",
                "created_at": "2026-10-22T18:18:19.602013995Z", "image_id": "sha256:879c27efc1188ee598d2438b9cbfade9847ee0c5eb2d0c674cab7c9c8096b930"}}
    failure = ROOT / "runtime/d4/management-failures/rc3-20261022T191647Z-4cd2b8f9/supervisor-proof"
    original_failure = {
        "management-container-before-id.json": (failure / "container-before-id.json", "038b83e81bdc081ac4d7bcf60dffe53bf0772e69d505c4050480c99c4e23dffd"),
        "management-container-before-name.json": (failure / "container-before-name.json", "6b2e16619628166d84c1ad16d9c9a7d0e171f1630fa5cac6221676e7962c94dd"),
    }
    failure_bindings = {}
    for failure_name, (path, expected_sha) in original_failure.items():
        content = path.read_bytes()
        if sha(content) != expected_sha:
            raise ValueError("the actual original management-failure wrapper bytes differ")
        files["inputs/" + failure_name] = content
        failure_bindings[failure_name] = {"path": str(path), "sha256": expected_sha}
    files["inputs/actual-mount-order-bindings.json"] = encoded(failure_bindings)
    files["inputs/static-case.json"] = encoded(case)
    files["inputs/source-bindings.json"] = encoded({"public_database_snapshot": str(db_snapshot), "sha256": sha(snapshot_raw),
        "manifest_derivation": "Exact existing manifest projection without token; static shape input only, no new business manifest/admission.",
        "original_files": {key: {"path": str(path), "sha256": sha(path.read_bytes())} for key, path in originals.items()}})
    files["component-worker.py"] = WORKER.encode()
    files["operator-component-runner.py"] = OPERATOR_WORKER.encode()
    files["tested-platform-map.json"] = encoded(platform_map)
    input_map = {key: sha(raw) for key, raw in sorted(files.items())}
    files["tested-input-map.json"] = encoded(input_map)
    (local / "tested-platform-map.json").write_bytes(files["tested-platform-map.json"])
    (local / "tested-input-map.json").write_bytes(files["tested-input-map.json"])
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as bundle:
        for relative, raw in sorted(files.items()):
            info = tarfile.TarInfo("code/" + relative); info.size = len(raw); info.mode = 0o444
            bundle.addfile(info, io.BytesIO(raw))
    raw = buffer.getvalue()
    (local / "input.tar.gz").write_bytes(raw)
    helper = (working_path(ROOT, 'verification/build_d4_builder_image.py')).read_bytes()
    script = r'''import base64,hashlib,io,json,os,pathlib,subprocess,tarfile
root=pathlib.Path(GUEST_ROOT)
if root.is_symlink() or json.loads((root/'owner.json').read_text())['session']!='6a76cca0b89a':raise RuntimeError('owned root required')
job=root/'operator-jobs'/JOB_NAME;job.mkdir(mode=0o700,exist_ok=False)
raw=base64.b64decode(ARCHIVE)
if hashlib.sha256(raw).hexdigest()!=ARCHIVE_SHA:raise RuntimeError('input archive transfer differs')
with (job/'input.tar.gz').open('xb') as stream:stream.write(raw)
with tarfile.open(fileobj=io.BytesIO(raw),mode='r:gz') as bundle:
 names=set()
 for member in bundle.getmembers():
  p=pathlib.PurePosixPath(member.name)
  if not member.isfile() or not p.parts or p.parts[0]!='code' or p.is_absolute() or '..' in p.parts or '\\' in member.name or member.name in names:raise RuntimeError('unsafe component input')
  names.add(member.name);target=job.joinpath(*p.parts);target.parent.mkdir(mode=0o755,parents=True,exist_ok=True)
  with target.open('xb') as stream:stream.write(bundle.extractfile(member).read())
  os.chmod(target,0o444)
mapping=json.loads((job/'code/tested-input-map.json').read_bytes())
for name,expected in mapping.items():
 if hashlib.sha256((job/'code'/name).read_bytes()).hexdigest()!=expected:raise RuntimeError('tested input transfer differs')
for filename,encoded in {'operator.py':DRIVER,'build_d4_builder_image.py':HELPER}.items():
 with (job/filename).open('xb') as stream:stream.write(base64.b64decode(encoded))
bootstrap="import runpy,sys;sys.path.insert(0,"+repr(str(job))+");sys.argv="+repr([str(job/'operator.py'),str(job),IMAGE_ID,NONCE])+";runpy.run_path("+repr(str(job/'operator.py'))+",run_name='__main__')"
argv=['/usr/bin/python3','-I','-S','-B','-c',bootstrap]
with (job/'operator.stdout').open('xb') as out,(job/'operator.stderr').open('xb') as err:
 process=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=out,stderr=err,start_new_session=True,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C.UTF-8'})
launch={'directory':str(job),'pid':process.pid,'argv':argv,'input_archive_sha256':ARCHIVE_SHA,'platform_files':len(json.loads((job/'code/tested-platform-map.json').read_bytes()))}
with (job/'launch.json').open('x') as stream:json.dump(launch,stream,indent=2)
print(json.dumps({key:launch[key] for key in ('directory','pid','input_archive_sha256','platform_files')}))
'''.replace("GUEST_ROOT", repr(GUEST)).replace("JOB_NAME", repr(name)).replace("ARCHIVE_SHA", repr(sha(raw))).replace("ARCHIVE", repr(base64.b64encode(raw).decode())).replace("DRIVER", repr(base64.b64encode(DRIVER.encode()).decode())).replace("HELPER", repr(base64.b64encode(helper).decode())).replace("IMAGE_ID", repr(IMAGE)).replace("NONCE", repr(uuid4().hex))
    transferred = run_python(script, label="launch-owned-rc7-linux-components", timeout_seconds=30)
    with (local / "launch-transport.json").open("x", encoding="utf-8") as stream:
        json.dump(transferred, stream, ensure_ascii=False, indent=2)
    if transferred["exit_code"] != 0 or transferred["timed_out"]:
        raise RuntimeError("component staging/launch failed; originals retained at " + str(local))
    current = {p.relative_to(working_path(ROOT, 'platform')).as_posix(): sha(p.read_bytes()) for p in sorted((working_path(ROOT, 'platform')).rglob("*")) if p.is_file()}
    if current != platform_map:
        raise RuntimeError("local platform changed during staging; this batch cannot authorize freeze")
    print(json.dumps({"local_directory": str(local), "guest": json.loads(transferred["stdout"]), "source_platform_map_sha256": sha(files["tested-platform-map.json"]), "diagnostics": transferred["diagnostics"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


