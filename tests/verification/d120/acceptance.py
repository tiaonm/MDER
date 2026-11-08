"""唯一入口的I2接续；资源不足不派发，已过原件精确复用，不自动重试同一失败。"""
from pathlib import Path
import argparse,json,os,subprocess,sys,time,uuid
ROOT=Path(__file__).resolve().parents[3]
for part in ('src','tests','tests/verification'):sys.path.insert(0,str(ROOT/part))
import psutil
from product_console.security import contracts as c,task_records
from verification.d120.prepare import HOME
BINDING=ROOT/'releases/platform-engine-source-0.32.0rc1-verifier2/manifest.json'
PYTHON=ROOT/'env/d2/Scripts/python.exe'
def put(p,v):
    p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('xb') as f:f.write(c.encoded(v))
def check_binding():
    raw=BINDING.read_bytes();body=json.loads(raw)
    for row in body['files']+body['external_inputs']:
        p=ROOT/row['path']
        if not p.resolve().is_relative_to(ROOT) or p.is_symlink():raise ValueError('BINDING_PATH')
        if p.stat().st_size!=row['bytes'] or c.digest(p.read_bytes())!=row['sha256']:raise ValueError('BINDING_CHANGED:'+row['path'])
    return c.digest(raw)
def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--agent',action='store_true');args=parser.parse_args()
    binding=check_binding();out=HOME/('run-all-'+time.strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:6]);out.mkdir()
    result={'schema':'d120-I2-completion/1','passed':False,'binding_sha256':binding,'steps':[],
            'source_execution':False,'model_calls':0,'image_builds':0}
    try:
        # 只等待资源自然恢复/用户正常退出窗口；不终止应用，不改变4GiB判据。
        samples=[];deadline=time.monotonic()+(90 if args.agent else 900)
        while True:
            free=psutil.virtual_memory().available;samples.append({'time':time.time(),'available_bytes':free})
            if free>=4294967296:break
            if time.monotonic()>=deadline:
                result['status']='blocked_resource';put(out/'memory-wait.json',{'minimum_bytes':4294967296,'samples':samples});raise RuntimeError('WINDOWS_MEMORY_BELOW_4GIB_NO_DISPATCH')
            if not args.agent:print('Waiting for original 4GiB gate; close unused Codex windows normally. No program is closed for you.',flush=True)
            time.sleep(3)
        put(out/'memory-wait.json',{'minimum_bytes':4294967296,'samples':samples})
        if task_records.has_retained_responsibility(ROOT):raise RuntimeError('PREEXISTING_TASK_RESPONSIBILITY')
        for name,module,extra in [('native','verification.d120.native',['--reuse-passed']),('platform','verification.d120.platform',[])]:
            check_binding()
            command=[str(PYTHON),'-I','-B','-X','utf8','-m',module,*extra]
            with (out/(name+'.stdout')).open('xb') as stdout,(out/(name+'.stderr')).open('xb') as stderr:
                started=time.monotonic();completed=subprocess.run(command,cwd=ROOT,stdout=stdout,stderr=stderr,timeout=3600,creationflags=subprocess.CREATE_NO_WINDOW)
            row={'name':name,'command':command,'exit_code':completed.returncode,'seconds':round(time.monotonic()-started,3)}
            # 子组需保存passed原件，不能只看启动器退出0；缺失/断连保留失败。
            lines=(out/(name+'.stdout')).read_text('utf8').splitlines()
            final=json.loads(next(line for line in reversed(lines) if line.startswith('{') and '"result"' in line))
            p=Path(final['result'])
            if not p.resolve().is_relative_to(HOME):raise ValueError('CHILD_RESULT_SCOPE')
            child=json.loads(p.read_bytes());row.update(result=p.relative_to(ROOT).as_posix(),result_sha256=c.digest(p.read_bytes()),passed=child.get('passed') is True)
            result['steps'].append(row)
            if completed.returncode or not row['passed']:
                result['status']=child.get('status','failed');raise RuntimeError('D120_CHILD_NOT_PASSED:'+name)
        check_binding();result.update(passed=True,status='passed')
    except Exception as exc:
        import traceback
        result['error']=type(exc).__name__+':'+str(exc);put(out/'failure.json',{'traceback':traceback.format_exc()})
    put(out/'result.json',result)
    print(json.dumps({'passed':result['passed'],'status':result.get('status','failed'),'result':str(out/'result.json')},ensure_ascii=False))
    return 0 if result['passed'] else 1
if __name__=='__main__':raise SystemExit(main())
