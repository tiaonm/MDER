# 监督本任务DeepSeek子进程：先挂到专属Windows Job再resume，避免未归属子进程先跑。
# 本地退出与供应商远端取消是独立事实，回执不把后者自动置真。
"""Owned DeepSeek worker. Cancelling kills only this Job, never shared apps."""
import os
from pathlib import Path
import subprocess
import threading
import time
import uuid
import psutil
from ...local_projects import save_new
from ...store import timestamp
from ..windows_job import WindowsJob,AI_PROFILE
from ..contracts import encoded
from .contracts import strict

# 以最小环境启动挂起的解释器，持久owner并回调Broker后恢复运行；密钥不进入命令行。
# 双线程有界保存stdout/stderr，超额仍排空管道以避免子进程因满缓冲卡住。
# 取消/超时/异常的finally只回收本Job成员并记录实际活动数和采集线程退出，不作用于共享应用。
def run(root,directory,context,settings,cancel,on_spawn):
    root=Path(root);directory=Path(directory)
    save_new(directory/'worker-settings.json',encoded({**settings,'root':str(root)}))
    name='Local\\SecurityAI-'+uuid.uuid4().hex;job=WindowsJob(name,profile=AI_PROFILE);process=None;threads=[]
    receipt={'job_name':None,'profile':AI_PROFILE,'local_exit_confirmed':False,'provider_remote_cancel_confirmed':False,'started_at':timestamp()}
    receipt['job_name']=name
    try:
        args=[str(root/'env/d2/Scripts/python.exe'),'-I','-B','-X','utf8',str(Path(__file__).with_name('worker.py')),str(root),str(directory)]
        allowed={'SYSTEMROOT','WINDIR','SYSTEMDRIVE','USERPROFILE','APPDATA','LOCALAPPDATA','TEMP','TMP','PATH'}
        env={k:v for k,v in os.environ.items()if k.upper()in allowed}
        process=subprocess.Popen(args,cwd=directory,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            shell=False,creationflags=subprocess.CREATE_NO_WINDOW|0x00000004)
        tracked=psutil.Process(process.pid);receipt.update(pid=process.pid,create_time=tracked.create_time());job.assign(process)
        save_new(directory/'owner.json',encoded(receipt));on_spawn(dict(receipt))
        overflow=threading.Event()
        # 每条流最多落盘1MiB；溢出置事件并继续读取，主监督循环据此停止本任务。
        def capture(pipe,name):
            with (directory/name).open('xb')as out:
                total=0
                while block:=pipe.read(4096):
                    total+=len(block)
                    if total>1024*1024:overflow.set();continue
                    out.write(block)
            pipe.close()
        for pipe,name in ((process.stdout,'worker.stdout'),(process.stderr,'worker.stderr')):
            thread=threading.Thread(target=capture,args=(pipe,name),daemon=True);threads.append(thread);thread.start()
        tracked.resume();deadline=time.monotonic()+context['budget']['timeout_seconds']
        while process.poll()is None:
            if cancel.is_set():raise InterruptedError('AI_CANCELLED')
            if time.monotonic()>=deadline:raise TimeoutError('AI_PROVIDER_TIMEOUT')
            if overflow.is_set():raise RuntimeError('AI_WORKER_OUTPUT_LIMIT')
            time.sleep(.05)
        if process.returncode:raise RuntimeError('AI_DEEPSEEK_WORKER_FAILED')
        return strict((directory/'provider.json').read_bytes())
    finally:
        if process and process.poll()is None:job.terminate();process.wait(timeout=10)
        active=job.active()
        if active:job.terminate();active=job.active()
        for t in threads:t.join(timeout=5)
        receipt.update(exit_code=process.returncode if process else None,active_processes=active,capture_threads_exited=all(not t.is_alive()for t in threads),
            local_exit_confirmed=(active==0 and all(not t.is_alive()for t in threads)),finished_at=timestamp())
        job.close();save_new(directory/'process-receipt.json',encoded(receipt))
