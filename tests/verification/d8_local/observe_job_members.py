# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Zero-credential/no-network component check of a private Windows Job."""
import json,subprocess,sys,uuid
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3];sys.path.insert(0,str(ROOT/'tools/d8_local'))
import windows_facts as w
out=ROOT/'runtime/d8/local-stage1/20261025T121134Z-b31bb1f3/job-observation.json'
if out.exists():raise RuntimeError('refuse overwrite')
job=w.Job('Local\\d8-'+uuid.uuid4().hex[:24]);facts={'schema':'d8-job-component-observation/v1','credentials_used':False,'target_requests':0,'d8_business_retries':0,'job_empty_before':job.members()==[] and job.active()==0}
proc=subprocess.Popen([sys.executable,'-B','-c','import sys; print("ready",flush=True); sys.stdin.buffer.readline()'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,creationflags=subprocess.DETACHED_PROCESS)
try:
    identity=w.process_identity(proc.pid);job.assign(proc._handle);facts['assigned_exact_pid']=job.members()==[proc.pid] and job.active()==1
    facts['ready']=proc.stdout.readline().strip()==b'ready'
finally:
    proc.stdin.close();proc.wait(timeout=15);proc.stdout.close();proc.stderr.close()
    facts.update(exit_code=proc.returncode,original_process_gone=w.original_gone(identity),job_empty_after=job.members()==[] and job.active()==0)
    job.close()
    with out.open('x',encoding='utf-8') as h:json.dump(facts,h,indent=2)
print(json.dumps(facts))
