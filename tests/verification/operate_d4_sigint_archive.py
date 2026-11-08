"""Fixed SIGINT archive producer/host-finalizer wrapper; inert by default.

Producer signals remain confined to its approved named module. Resume accepts
only an original owned job name and never starts that producer again.
"""
from __future__ import annotations

import argparse
import ast
import json
import re

import operate_d4_sigint_followup as previous
from d4_remote import run_python

ROOT = previous.ROOT
TOOLS = "operator/sigint-archive-v4"
PINS = {
    "continue_d4_sigint_archive.py": "2a554cd15508bf993ca8df5bdaa65e971f9e639d4ad23a926b26a24d6927b5bf",
    "finalize_d4_sigint_archive.py": "7441e04d9676ce239740a979e28233763b3a7e5b955fd481963164531238ec3a",
}
JOB_PATTERN = r"sigint-archive-v4-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}"


def require(value, code):
    if not value:
        raise ValueError(code)


def checked_pins(pins=None):
    pins = PINS if pins is None else pins
    require(type(pins) is dict and set(pins) == set(PINS) and all(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) for value in pins.values()),
            "FINAL_V4_TOOL_SHA256_REQUIRED_BEFORE_IO")
    return pins


def original_job(name):
    require(type(name) is str and re.fullmatch(JOB_PATTERN, name), "EXACT_ORIGINAL_ARCHIVE_JOB_REQUIRED")
    return ROOT + "/operator-jobs/" + name


def build_producer(phase, start_result=None, *, pins=None):
    pins = checked_pins(pins)
    start_result = previous.fixed_start_result(phase, start_result)
    script = previous.build_script(phase, start_result)
    script = previous.replace_once(script, "'sigint-followup-v3-'+phase+'-'", "'sigint-archive-v4-'")
    old_command = "command=['/usr/local/bin/python3.12','-B',str(newtools/'followup_d4_temporary_sigint.py'),'--root',str(root),'--phase',phase,'--execute']"
    new_setup = r'''archive_tools=root/V4_TOOLS
archive_pins=V4_PINS
for filename,expected in archive_pins.items():
 path=archive_tools/filename
 assert path.is_file() and not path.is_symlink() and path.stat().st_size<=262144
 assert hashlib.sha256(path.read_bytes()).hexdigest()==expected
mount(archive_tools)
mount(root/'operator-events/20261023T042905Z-sigint-followup-9d73d375')
mount(root/'operator-jobs/sigint-followup-v3-old-managers-20261023T042904Z-be6dd851/result.json')
pythonpath=str(archive_tools)+':'+pythonpath
pins={str(newtools/name):digest for name,digest in pins.items()}|{str(archive_tools/name):digest for name,digest in archive_pins.items()}
command=['/usr/local/bin/python3.12','-B',str(archive_tools/'continue_d4_sigint_archive.py'),'--phase',phase,'--execute']'''
    new_setup = new_setup.replace("V4_TOOLS", repr(TOOLS)).replace("V4_PINS", repr(pins))
    script = previous.replace_once(script, old_command, new_setup)
    script = previous.replace_once(script, "nonce=uuid.uuid4().hex\n", "nonce=uuid.uuid4().hex\ncommand+=['--operator-job',str(job),'--operator-nonce',nonce]\n")
    # A trusted host reference is durable before releasing the worker exit gate.
    old_result = "result['worker']=json.loads((runtime/'worker-result.json').read_bytes());save(runtime/'exit.json',{'nonce':plan['nonce']})"
    new_result = r'''result['worker']=json.loads((runtime/'worker-result.json').read_bytes())
 if result['worker'].get('exit_code')==0:
  response=json.loads((runtime/'stdout').read_bytes())
  assert set(response)=={'archive_plan','archive_plan_sha256'}
  reference={'archive_plan':response['archive_plan'],'archive_plan_sha256':response['archive_plan_sha256']}
  with (job/'archive-reference.json').open('xb') as stream:
   stream.write((json.dumps(reference,ensure_ascii=False,indent=2)+'\n').encode('utf-8'));stream.flush();os.fsync(stream.fileno())
  fd=os.open(job,os.O_RDONLY|os.O_DIRECTORY)
  try:os.fsync(fd)
  finally:os.close(fd)
  result['archive_reference']=reference
 save(runtime/'exit.json',{'nonce':plan['nonce']})'''
    script = previous.replace_once(script, old_result, new_result)
    old_finish = "result['successful']=result.get('worker',{}).get('exit_code')==0 and 'error_type' not in result and result['cleanup']['confirmed'];save(job/'result.json',result)"
    new_finish = r'''result['successful']=result.get('worker',{}).get('exit_code')==0 and 'error_type' not in result and result['cleanup']['confirmed']
 if result['successful']:
  try:
   import hashlib
   def exclusive(p,value):
    with p.open('xb') as stream:
     stream.write((json.dumps(value,ensure_ascii=False,indent=2)+'\n').encode('utf-8'));stream.flush();os.fsync(stream.fileno())
    fd=os.open(p.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
   exclusive(job/'producer-result.json',result)
   reference=json.loads((job/'archive-reference.json').read_bytes())
   completed={'schema':'d4-sigint-producer-completed/v1','operator_job':str(job),'operator_nonce':plan['nonce'],'producer_exit_code':0,
     'archive_reference':reference,'tool_sha256':plan['tool_sha256'],'operator_handle':handle,'operator_original_process':original,
     'operator_cleanup':result['cleanup'],'producer_stdout_sha256':hashlib.sha256((runtime/'stdout').read_bytes()).hexdigest()}
   exclusive(job/'producer-completed.json',completed)
   argv=['/usr/bin/python3','-I','-S','-B',str(pathlib.Path(V4_TOOLS_ABS)/'finalize_d4_sigint_archive.py'),
     '--plan',reference['archive_plan'],'--plan-sha256',reference['archive_plan_sha256'],'--operator-job',str(job),'--operator-nonce',plan['nonce'],'--execute']
   exclusive(job/'host-finalizer-invocation.json',{'argv':argv,'producer_container_cleanup_confirmed':True})
   final=subprocess.run(argv,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C.UTF-8'},capture_output=True,timeout=90)
   (job/'host-finalizer.stdout').write_bytes(final.stdout);(job/'host-finalizer.stderr').write_bytes(final.stderr)
   result['host_finalizer']={'argv':argv,'exit_code':final.returncode};result['successful']=final.returncode==0
   if final.returncode:result['resume_same_plan_only']=True
  except Exception as error:
   if isinstance(error,subprocess.TimeoutExpired):
    (job/'host-finalizer.stdout').write_bytes(error.stdout or b'');(job/'host-finalizer.stderr').write_bytes(error.stderr or b'')
   result.update(successful=False,host_finalizer_error_type=type(error).__name__,resume_same_plan_only=True)
 save(job/'result.json',result)'''
    new_finish = new_finish.replace("V4_TOOLS_ABS", repr(ROOT + "/" + TOOLS))
    script = previous.replace_once(script, old_finish, new_finish)
    ast.parse(script)
    return script


def build_resume(name, *, pins=None):
    pins = checked_pins(pins)
    path = original_job(name)
    script = r"""import datetime,hashlib,json,pathlib,subprocess,uuid
root=pathlib.Path(ROOT_VALUE);job=pathlib.Path(ORIGINAL_JOB)
assert json.loads((root/'owner.json').read_bytes())['session']=='6a76cca0b89a'
assert job.parent==root/'operator-jobs' and not any(p.is_symlink() for p in (job,*job.parents))
completed=json.loads((job/'producer-completed.json').read_bytes());reference=json.loads((job/'archive-reference.json').read_bytes());plan=json.loads((job/'plan.json').read_bytes())
producer=json.loads((job/'producer-result.json').read_bytes())
assert completed['operator_job']==str(job) and completed['operator_nonce']==plan['nonce'] and completed['producer_exit_code']==0
assert completed['operator_cleanup']['confirmed'] is True and completed['archive_reference']==reference
assert producer['successful'] is True and producer['worker']['exit_code']==0 and producer['cleanup']==completed['operator_cleanup']
tools=root/TOOLS_VALUE
for filename,expected in TOOL_PINS.items():
 assert completed['tool_sha256'][str(tools/filename)]==expected
 assert hashlib.sha256((tools/filename).read_bytes()).hexdigest()==expected
assert hashlib.sha256((job/'runtime/stdout').read_bytes()).hexdigest()==completed['producer_stdout_sha256']
out=root/'operator-jobs'/('sigint-archive-resume-'+datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ-')+uuid.uuid4().hex[:8]);out.mkdir(mode=0o700)
argv=['/usr/bin/python3','-I','-S','-B',str(tools/'finalize_d4_sigint_archive.py'),'--plan',reference['archive_plan'],'--plan-sha256',reference['archive_plan_sha256'],'--operator-job',str(job),'--operator-nonce',completed['operator_nonce'],'--execute']
with (out/'invocation.json').open('x') as stream:json.dump({'argv':argv,'original_job':str(job),'producer_reexecuted':False},stream,indent=2)
worker=r'''import json,pathlib,subprocess,sys,time
out=pathlib.Path(sys.argv[1]);argv=json.loads(sys.argv[2]);tick=time.monotonic()
result={'successful':False,'producer_reexecuted':False,'signals_sent_by_resume':0,'resume_same_plan_only':True}
try:
 r=subprocess.run(argv,capture_output=True,timeout=90)
 (out/'stdout').write_bytes(r.stdout);(out/'stderr').write_bytes(r.stderr)
 result.update(exit_code=r.returncode,successful=r.returncode==0)
except Exception as error:
 result['error_type']=type(error).__name__
 if isinstance(error,subprocess.TimeoutExpired):
  (out/'stdout').write_bytes(error.stdout or b'');(out/'stderr').write_bytes(error.stderr or b'')
finally:
 result['elapsed_seconds']=time.monotonic()-tick
 with (out/'result.json').open('x') as stream:json.dump(result,stream,indent=2)
'''
with (out/'driver.stdout').open('xb') as stdout,(out/'driver.stderr').open('xb') as stderr:
 process=subprocess.Popen(['/usr/bin/python3','-I','-S','-B','-c',worker,str(out),json.dumps(argv)],stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,start_new_session=True,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C.UTF-8'})
print(json.dumps({'launched':True,'resume_directory':str(out),'driver_pid':process.pid,'original_job':str(job),'producer_reexecuted':False,'signals_sent_by_resume':0}))
"""
    for token, value in {"ROOT_VALUE": ROOT, "ORIGINAL_JOB": path, "TOOLS_VALUE": TOOLS, "TOOL_PINS": pins}.items():script = script.replace(token, repr(value))
    ast.parse(script)
    return script


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=(*previous.PHASES, "resume"))
    parser.add_argument("--rc4-start-result")
    parser.add_argument("--job", help="resume: exact original owned archive job name, never a plan path or CID")
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args(argv)
    if not args.execute:
        print(json.dumps({"prepared_only": True, "phase": args.phase, "task_reads": 0, "task_writes": 0, "network_requests": 0, "signals_sent": 0}));return 0
    if args.phase == "resume":
        require(args.rc4_start_result is None, "RESUME_ACCEPTS_ONLY_ORIGINAL_JOB")
        script = build_resume(args.job)
    else:
        require(args.job is None, "PRODUCER_ACCEPTS_NO_JOB_REPLACEMENT")
        script = build_producer(args.phase, args.rc4_start_result)
    result = run_python(script, label="sigint-archive-v4-" + args.phase, timeout_seconds=30)
    print(json.dumps({"dispatch_only": True, "phase_completed": False, "exit_code": result["exit_code"], "timed_out": result["timed_out"],
        "diagnostics": result["diagnostics"], "launch": json.loads(result["stdout"]) if result["exit_code"] == 0 and not result["timed_out"] else None}, ensure_ascii=False))
    return 0 if result["exit_code"] == 0 and not result["timed_out"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
