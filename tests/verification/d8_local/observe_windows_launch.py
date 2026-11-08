# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""No-credential, no-network OS plumbing test; does not retry a D8 operation."""
import ctypes
from ctypes import wintypes as w
import json
import os
from pathlib import Path
import subprocess
import sys
import time
ROOT=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT/'releases/d8-local-0.1.0rc1'))
import windows_facts as f
import local_runner
detached='--detached' in sys.argv
output=ROOT/'runtime/d8/local-stage1/20261025T121134Z-b31bb1f3'/('launch-detached-observation.json' if detached else 'launch-observation.json')
if output.exists():raise RuntimeError('refuse observation overwrite')
env=local_runner.clean_env(output.parent)
args=[sys.executable,'-X','utf8','-B','-c','import sys; print("ready", flush=True); sys.stdin.buffer.readline()']
proc=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,cwd=output.parent,creationflags=subprocess.DETACHED_PROCESS if detached else subprocess.CREATE_NO_WINDOW)
facts={'schema':'d8-windows-launch-observation/v1','d8_business_retries':0,'target_requests':0,'credentials_used':False,'creation_flags':'DETACHED_PROCESS' if detached else 'CREATE_NO_WINDOW','pid':proc.pid,'descendants':[]}
try:
    identity=f.process_identity(proc.pid);facts['start_token']=identity['start_token'];facts['ready']=proc.stdout.readline()==b'ready\r\n' or False
    for pid in f.descendants(proc.pid):
        k=f.kernel();h=k.OpenProcess(0x1000,False,pid)
        item={'pid':pid,'queryable':bool(h)}
        if h:
            try:
                times=[w.FILETIME() for _ in range(4)];k.GetProcessTimes(h,*[ctypes.byref(x) for x in times]);item['start_token']=str((times[0].dwHighDateTime<<32)|times[0].dwLowDateTime)
                buf=ctypes.create_unicode_buffer(32768);size=w.DWORD(32768)
                if k.QueryFullProcessImageNameW(h,0,buf,ctypes.byref(size)):item['image_name']=Path(buf.value).name
            finally:k.CloseHandle(h)
        facts['descendants'].append(item)
finally:
    proc.stdin.close()
    try:proc.wait(timeout=15)
    except subprocess.TimeoutExpired:facts['exit']='unknown'
    if proc.poll() is not None:
        facts.update(exit_code=proc.returncode,original_process_gone=f.original_gone(identity),remaining_descendants=f.descendants(proc.pid))
        proc.stdout.close();proc.stderr.close()
    with output.open('x',encoding='utf-8') as h:json.dump(facts,h,ensure_ascii=False,indent=2)
print(json.dumps(facts,ensure_ascii=False))
