"""I2平台收尾协调：原生15仅重核原件，Python只读复用，JS稳定幂等接续。"""
from pathlib import Path
import argparse,contextlib,json,msvcrt,os,sys,time,traceback,uuid
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[3]
for name in ('src','tests','tests/verification'):sys.path.insert(0,str(ROOT/name))
from verification.d122 import acceptance as previous
from verification.d123.evidence import save_json
from verification.d123 import platform as remainder

native=previous.native;HOME=ROOT/'runtime/d123';BINDING=HOME/'actual-binding.json'
_previous_total=previous.docker_call_total

def cli_total():
    # 不改D122.HOME；旧健康/原生/平台统计仍在，再加本轮独立健康意图。
    return _previous_total()+len(list(HOME.glob('run-*/health/management/*.intent.json')))

def check_scope():
    body=native.strict_json(native.read(BINDING))
    previous.require(body.get('schema')=='d123-platform-remainder-binding/1','D123_BINDING')
    for ref in body['files']+body['inputs']:previous.check_ref(ROOT,ref)
    old=native.strict_json(native.read(ROOT/'runtime/d122/actual-binding.json'))
    backup=next(r for r in body['inputs']if r['path']=='runtime/d123/before/Run-Semantic-Acceptance.cmd')
    for row in old['files']:
        if row['path']=='Run-Semantic-Acceptance.cmd':
            previous.require(row['sha256']==backup['sha256'] and row['bytes']==backup['bytes'],'D122_LAUNCHER_BACKUP')
        else:previous.check_ref(ROOT,row)
    parent=native.strict_json(native.read(previous.ORIGINAL))
    launcher=next(r for r in body['files']if r['path']=='Run-Semantic-Acceptance.cmd')
    previous.check_parent(ROOT,parent,launcher)
    return body

def revalidate_native():
    path=ROOT/'runtime/d120/i2-source-20261105-v1/run-native-20261105-172023-447fa7/result.json'
    batch=native.strict_json(native.read(path));frozen,cases,install,*_=native.frozen_inputs()
    previous.require(batch.get('passed')is True and batch.get('passed_cases')==15,'NATIVE_ALREADY_ACCEPTED')
    checked=[]
    for case in cases:
        row=next(r for r in batch['cases']if r['id']==case['id']);grade_path=native.verify_ref(row['grade'])
        grade=native.strict_json(native.read(grade_path));previous.require(grade['identity']==native.identity(case,frozen,install),'NATIVE_IDENTITY')
        for artifact in grade['artifacts']:native.verify_ref(artifact)
        result,*_=native.validate_case(grade_path.parent,case,frozen,install)
        previous.require(result['ok']is True,'NATIVE_ACCEPTED_ORIGINAL_CHANGED')
        checked.append({'id':case['id'],'grade':row['grade'],'new_execution':False})
    return {'schema':'d123-native-readback/1','original_batch':native.ref(path),'passed':True,'cases':checked,'new_native_runs':0}

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--agent',action='store_true');parser.add_argument('--i2',action='store_true')
    args=parser.parse_args()
    if args.agent and not args.i2:parser.error('本入口为I2平台收尾；助手调用须 --agent --i2，不重复旧工程或原生组。')
    out=HOME/('run-'+time.strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:6]);out.mkdir(parents=True)
    result={'schema':'d123-i2-completion/1','passed':False,'status':'not_started','steps':[],
            'source_execution':False,'target_applications_started':False,'model_calls':0,'image_builds':0,'new_native_cases':0}
    lock=None
    try:
        lock=(ROOT/'runtime/d122/acceptance.lock').open('a+b')
        if not lock.tell():lock.write(b'0');lock.flush()
        lock.seek(0);msvcrt.locking(lock.fileno(),msvcrt.LK_NBLCK,1)
        check_scope();result['binding']=native.ref(BINDING)
        for old in HOME.glob('run-*/result.json'):
            saved=native.strict_json(native.read(old))
            if saved.get('passed')is True and saved.get('binding')==result['binding']:
                result.update(passed=True,status='already_complete',previous_result=native.ref(old));return 0
        previous.prior_resources_closed()
        for intent in HOME.glob('run-*/health/management/*.intent.json'):
            done=intent.with_name(intent.name.replace('.intent.json','.json'))
            previous.require(done.is_file(),'D123_OLD_HEALTH_UNKNOWN')
            ended=native.strict_json(native.read(done))
            previous.require(ended.get('helper_exit_confirmed')is True and ended.get('job_active_processes')==0,'D123_OLD_HEALTH_UNKNOWN')
        previous.require(not previous.task_records.has_retained_responsibility(ROOT),'RETAINED_RESOURCE_RESPONSIBILITY')
        proof=revalidate_native();save_json(out/'native-originals.json',proof)
        result['steps'].append({'name':'retained_fifteen_native_readback','passed':True,'new_executions':0,'result':native.ref(out/'native-originals.json')})
        print('Original native 15/15 verified; no native case will be executed again.',flush=True)
        deadline=time.monotonic()+(90 if args.agent else 900);samples=[]
        while native.psutil.virtual_memory().available<4294967296:
            samples.append({'time':time.time(),'available_bytes':native.psutil.virtual_memory().available})
            if time.monotonic()>=deadline:
                result['status']='blocked_resource';raise RuntimeError('原4GiB内存门未达到，尚未启动平台或JS任务。')
            print('Available %.2f GiB; waiting for original 4GiB. Keep Docker/proxy running; close unused Codex normally.'%(samples[-1]['available_bytes']/1073741824),flush=True)
            time.sleep(3)
        save_json(out/'memory-gate.json',{'minimum_bytes':4294967296,'samples':samples,'ready_available_bytes':native.psutil.virtual_memory().available})
        previous.require('dockerDesktopLinuxEngine'in os.listdir('\\\\.\\pipe\\'),'LINUX_ENGINE_NOT_RUNNING')
        previous.require(cli_total()+80<=500,'PLATFORM_CLI_RESERVE')
        _,_,install,*_=native.frozen_inputs()
        health=native.DockerCommands(ROOT,out/'health',expected_executable_sha=install['docker_sha256'])
        observed=health.require(health.command(['info','--format','{{json .OSType}}']))
        previous.require(json.loads(observed['out'])=='linux','LINUX_ENGINE_NOT_READY')
        print('Resuming platform: read retained Python result, execute JS once, then verify both pages.',flush=True)
        with (out/'platform.stdout').open('x',encoding='utf8')as stdout,(out/'platform.stderr').open('x',encoding='utf8')as stderr:
            with contextlib.redirect_stdout(stdout),contextlib.redirect_stderr(stderr),patch.object(previous,'docker_call_total',cli_total),\
                    patch.object(native.native_container,'DockerCommands',previous.RecoveryDocker):
                code=remainder.run()
        lines=(out/'platform.stdout').read_text('utf8').splitlines()
        last=json.loads(next(line for line in reversed(lines)if line.startswith('{')and '"result"'in line))
        path=Path(last['result']);previous.require(path.resolve().is_relative_to(native.HOME.resolve()),'RESULT_SCOPE')
        child=native.strict_json(native.read(path));result['steps'].append({'name':'platform_remainder','passed':child['passed'],'result':native.ref(path),'exit_code':code})
        if not child['passed']:result['status']=child.get('status','failed')
        previous.require(code==0 and child['passed']is True,'PLATFORM_REMAINDER_NOT_PASSED')
        check_scope();previous.require(cli_total()<=500,'TOTAL_CLI_LIMIT');result.update(passed=True,status='passed')
    except Exception as error:
        if result['status']=='not_started':result['status']='failed'
        result['error']=type(error).__name__+':'+str(error);save_json(out/'failure.json',{'traceback':traceback.format_exc()})
    finally:
        if lock:
            try:lock.seek(0);msvcrt.locking(lock.fileno(),msvcrt.LK_UNLCK,1)
            except OSError:pass
            lock.close()
        result['docker_commands_cumulative']=cli_total();save_json(out/'result.json',result)
        print(json.dumps({'passed':result['passed'],'status':result['status'],'result':str(out/'result.json')},ensure_ascii=False),flush=True)
    return 0 if result['passed']else 1
if __name__=='__main__':raise SystemExit(main())
