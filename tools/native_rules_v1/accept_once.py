"""One bounded continuation of the rule/platform acceptance, outside Codex if needed."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
import traceback
import uuid

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
import psutil
from product_console.security import contracts as c,task_records as records
from product_console.local_projects import save_new
HOME=ROOT/'runtime/d108/rules-platform-20261103-v1'


def verify_ref(ref):
    path=(ROOT/ref['path']).resolve()
    if not path.is_relative_to(ROOT) or path.stat().st_size!=ref['bytes'] or c.digest(path.read_bytes())!=ref['sha256']:raise ValueError('BINDING_FILE_CHANGED:'+ref['path'])
    return path


def docker_count():
    count=sum(1 for p in HOME.rglob('*.intent.json')if p.parent.name=='management')
    for folder in records.base(ROOT).glob('st-*'):
        try:
            request=json.loads((folder/'request.json').read_bytes())
            if request.get('schema')=='security-native-task-request/v1' and request.get('workspace')==hashlib.sha256(str(HOME/'platform-workspace').casefold().encode()).hexdigest():
                count+=sum(1 for p in (folder/'management').glob('*.intent.json'))
        except (OSError,ValueError):continue
    return count


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--binding-file',required=True);parser.add_argument('--binding',required=True)
    parser.add_argument('--agent',action='store_true',help='Do not wait for Codex exit; still obey exact memory gate.')
    args=parser.parse_args()
    path=(ROOT/args.binding_file).resolve()
    if path.parent!=HOME or c.digest(path.read_bytes())!=args.binding:raise ValueError('EXACT_BINDING_REQUIRED')
    binding=json.loads(path.read_bytes())
    for ref in binding['files']:verify_ref(ref)
    composition_manifest=verify_ref(binding['composition_manifest'])
    for ref in json.loads(composition_manifest.read_bytes())['files']:
        src=composition_manifest.parent/ref['path']
        if not src.resolve().is_relative_to(composition_manifest.parent.resolve()) or src.stat().st_size!=ref['bytes'] or c.digest(src.read_bytes())!=ref['sha256']:raise ValueError('COMPOSITION_CHANGED')
    resume=None
    if binding.get('continuation'):
        resume=json.loads(verify_ref(binding['continuation']).read_bytes())
        prior_binding=json.loads(verify_ref(resume['previous_binding']).read_bytes())
        prior_result=json.loads(verify_ref(resume['previous_result']).read_bytes())
        if prior_binding['composition_manifest']!=binding['composition_manifest'] or prior_result['binding']!=resume['previous_binding']['sha256']:raise ValueError('RESUME_SOURCE_IDENTITY')
        for ref in resume['evidence']:verify_ref(ref)
        previous_files={r['path']:r for r in prior_binding['files']}
        # Current protocol/rule/engine/application bytes must be exactly the
        # ones used by credited stages. Controller/waiter changes are separate.
        for ref in binding['files']:
            if ref['path'].startswith(('security_engine/','engine_protocol/','product_console/','rules/','frontend/')) and previous_files.get(ref['path'])!=ref:raise ValueError('RESUME_IMPLEMENTATION_CHANGED')
        for ref in resume['stages'].values():
            if json.loads(verify_ref(ref).read_bytes()).get('exit_code')!=0:raise ValueError('RESUME_UNPASSED_STAGE')
        native=json.loads(verify_ref(resume['native_comparison']).read_bytes())
        if not native['cases']or not all(r['ok']for r in native['cases']):raise ValueError('RESUME_NATIVE_NOT_PASSED')
        if resume.get('resource_mode')=='before_admission':
            failure=verify_ref(resume['resource_failure']).read_text(encoding='utf8')
            platform_result=json.loads(verify_ref(resume['platform_result']).read_bytes())
            if 'RuntimeError: RESOURCE_DEFERRED_BEFORE_ADMISSION'not in failure or records.has_retained_responsibility(ROOT):raise ValueError('RESUME_NOT_RESOURCE_ONLY')
            if not all(row['ok']for row in platform_result['checks']):raise ValueError('RESUME_HAS_FAILED_ENGINE_OR_API_CHECK')
            for tid in platform_result['tasks']:
                directory=records.folder(ROOT,tid);state,_,_=records.load(directory)
                if not records.released(directory,state):raise ValueError('RESUME_TASK_RESPONSIBILITY_RETAINED')
        else:
            failed=json.loads(verify_ref(resume['resource_failure']).read_bytes())['details']
            if failed['error']!='ValueError:WINDOWS_MEMORY_BELOW_4GIB' or failed['launch_intent']is not False or failed['container']is not None or failed['exit_confirmed']is not True:raise ValueError('RESUME_NOT_RESOURCE_ONLY')
    # A second entry may never dispatch alongside this one. Stale lock bytes
    # remain evidence and require explicit readback, not automatic replacement.
    lock=HOME/'acceptance-owner.json'
    if lock.exists():
        previous=json.loads(lock.read_bytes());alive=False
        try:alive=abs(psutil.Process(previous['pid']).create_time()-previous['create_time'])<.01
        except psutil.NoSuchProcess:pass
        prior_path=Path(previous['result']).resolve()
        if alive or not prior_path.is_relative_to(HOME/'acceptance') or not prior_path.is_file():raise ValueError('EXISTING_ACCEPTANCE_OWNER_READ_RESULTS_FIRST')
        prior=json.loads(prior_path.read_bytes())
        resource_only=prior['status']=='resource_blocked'and not prior['steps']and previous['binding']==args.binding
        approved_resume=resume is not None and previous['binding']==resume['previous_binding']['sha256']
        approved_repair=(binding.get('previous_attempt')is not None and previous['binding']!=args.binding
            and verify_ref(binding['previous_attempt'])==prior_path and prior['status']=='failed'
            and not records.has_retained_responsibility(ROOT))
        if not(resource_only or approved_resume or approved_repair):raise ValueError('EXISTING_ACCEPTANCE_RESULT_READ_FIRST')
        retired=HOME/'retired-leases';retired.mkdir(exist_ok=True)
        lock.rename(retired/(uuid.uuid4().hex+'.json'))
    runs=HOME/'acceptance';runs.mkdir(exist_ok=True)
    out=runs/('run-'+time.strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:6]);out.mkdir(exist_ok=False)
    owner={'pid':os.getpid(),'create_time':psutil.Process().create_time(),'binding':args.binding,'result':str(out/'result.json')}
    save_new(lock,c.encoded(owner))
    result={'schema':'d108.acceptance-result/1','binding':args.binding,'status':'running','steps':[],
        'results':str(out),'target_apps_started':False,'source_executed':False,'model_calls':0,'docker_before':docker_count()}
    save_new(out/'owner.json',c.encoded(owner))
    started=time.monotonic(); poll=[]
    stage_files={name:ROOT/ref['path']for name,ref in resume['stages'].items()}if resume else {}
    result['credited_prior_stages']=resume['stages']if resume else {}
    try:
        if docker_count()+100>binding['limits']['docker_total']:raise ValueError('DOCKER_BUDGET_REMAINDER_INSUFFICIENT')
        deadline=time.monotonic()+(120 if args.agent else 1200)
        while True:
            free=psutil.virtual_memory().available
            codex=[]
            if not args.agent:
                for process in psutil.process_iter(['name']):
                    if (process.info['name']or'').casefold()=='codex.exe':codex.append(process.pid)
            poll.append({'time':time.time(),'available_bytes':free,'codex_pids':codex})
            if free>=binding['limits']['windows_min_bytes'] and not codex:break
            if time.monotonic()>=deadline:
                result['status']='resource_blocked';return 2
            if len(poll)==1:print('等待正常退出Codex、可用内存达到4GiB；不关闭任何程序。',flush=True)
            time.sleep(2)
        save_new(out/'resource-preflight.json',c.encoded(poll))
        env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1','PYTHONUTF8':'1'}
        def command(name,arguments,timeout):
            if time.monotonic()-started>=binding['limits']['active_minutes']*60:raise ValueError('ACTIVE_TIME_BUDGET')
            if docker_count()+25>binding['limits']['docker_total']:raise ValueError('DOCKER_BUDGET')
            before=docker_count();begin=time.time()
            call=subprocess.run(arguments,cwd=ROOT,env=env,capture_output=True,timeout=timeout,creationflags=subprocess.CREATE_NO_WINDOW)
            save_new(out/(name+'.stdout.log'),call.stdout);save_new(out/(name+'.stderr.log'),call.stderr)
            row={'name':name,'started_at':begin,'elapsed_seconds':time.time()-begin,'exit_code':call.returncode,'docker_delta':docker_count()-before}
            result['steps'].append(row);save_new(out/(name+'.json'),c.encoded(row))
            stage_files[name]=out/(name+'.json')
            print(name+': exit '+str(call.returncode),flush=True)
            if call.returncode!=0:raise ValueError('STEP_FAILED:'+name)
        py=str(ROOT/'env/d2/Scripts/python.exe')
        token=out.name
        if not resume:command('engineering',[py,'-X','utf8','-B','verification/d108_engineering.py',str(out/'engineering')],120)
        composition_label=composition_manifest.parent.name
        if not resume:
            command('python-algorithm-units',[py,'-X','utf8','-B','verification/d108_python_units.py',token+'-algorithm',composition_label],120)
            command('native-controls',[py,'-X','utf8','-B','verification/d108_native.py',token+'-native',composition_label,'suite'],1200)
        from product_console.environment import Environment
        environment=Environment(ROOT);prior=environment.status();owned_database=prior['state']=='stopped'
        if owned_database:environment.start()
        try:
            command('platform-and-real-sources',[py,'-X','utf8','-B','verification/d108_platform.py',token+'-platform','--browser',*(['--reuse-completed']if resume else [])],2400)
        finally:
            if owned_database:
                save_new(out/'database-stop.json',c.encoded(environment.stop()))
        # Only exact completed engineering evidence admits the immutable pack.
        pointer=ROOT/'runtime/security/native-engine/v1/installation.json'
        old=pointer.read_bytes();current=json.loads(old)
        if any(current.get(k)!=v for k,v in binding['installation'].items()):raise ValueError('INSTALLATION_POINTER_CHANGED')
        save_new(out/'engineering-installation.original.json',old)
        evidence=[]
        native_comparison=ROOT/resume['native_comparison']['path']if resume else HOME/(token+'-native')/'case-comparison.json'
        for source in (stage_files['engineering'],stage_files['python-algorithm-units'],stage_files['native-controls'],
                       stage_files['platform-and-real-sources'],native_comparison,
                       HOME/(token+'-platform')/'result.json',HOME/(token+'-platform')/'browser-result.json'):
            body=source.read_bytes();evidence.append({'path':source.relative_to(ROOT).as_posix(),'bytes':len(body),'sha256':c.digest(body)})
        accepted={'schema':'security-native-acceptance/v1','status':'passed','binding_sha256':args.binding,
            **{k:current[k]for k in ('composition_sha256','rule_pack_sha256','model_pack_sha256','image_id')},
            'source_execution':False,'evidence':evidence}
        accepted_raw=c.encoded(accepted)
        admitted_path=ROOT/'runtime/security/native-engine/v1/acceptances'/(c.digest(accepted_raw)+'.json')
        save_new(admitted_path,accepted_raw)
        current.update(admission='evaluated',acceptance_binding=args.binding,acceptance_result=str((out/'result.json').relative_to(ROOT)),
            acceptance_receipt={'path':admitted_path.relative_to(ROOT).as_posix(),'bytes':len(accepted_raw),'sha256':c.digest(accepted_raw)},
            notice='当前具名规则、固定来源、平台与生命周期验收完成；不代表任意项目/全部API覆盖或漏洞确认。')
        pointer.write_bytes(c.encoded(current))
        result['status']='passed'
        return 0
    except Exception:
        result['status']='failed';save_new(out/'failure.log',traceback.format_exc().encode('utf8'));return 1
    finally:
        result['elapsed_seconds']=time.monotonic()-started;result['docker_after']=docker_count()
        if not(out/'resource-preflight.json').exists():save_new(out/'resource-preflight.json',c.encoded(poll))
        save_new(out/'result.json',c.encoded(result));save_new(out/'SUMMARY.txt',('D108 '+result['status']+'\n'+str(out/'result.json')+'\n').encode('utf8'))
        # Retain the unique launch lease as a consumed evidence marker. A new
        # repair/readback explicitly retires it, never an automatic retry.
        print('D108结果：'+result['status']+'\n'+str(out/'result.json')+'\n保留Docker、代理和旧结果；不要再次双击。',flush=True)


if __name__=='__main__':raise SystemExit(main())
