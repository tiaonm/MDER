"""D122环境恢复协调层：复用原I2判定器，只放行具名未派发环境失败的一次接续。"""
from pathlib import Path
import argparse,contextlib,json,msvcrt,os,re,subprocess,sys,time,traceback,uuid
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[3]
for name in ('src','tests','tests/verification'):sys.path.insert(0,str(ROOT/name))
from verification.d120 import native as native
from product_console.security import task_records

HOME=ROOT/'runtime/d122'
BINDING=HOME/'actual-binding.json'
ORIGINAL=ROOT/'releases/platform-engine-source-0.32.0rc1-verifier2/manifest.json'
PIPE='npipe:////./pipe/dockerDesktopLinuxEngine'
_active_managed_directories=set()

def require(ok,reason):
    if not ok:raise ValueError('D122_'+reason)

def native_status(code,observed):
    """整组未完成不自动等于效果失败，保留原子结果的资源/预算阻断分类。"""
    if code==0 and observed.get('passed')is True and observed.get('passed_cases')==15:return 'passed'
    return observed['status']if observed.get('status')in ('blocked_resource','blocked_budget')else 'failed'

def validate_recovery(grade,identity,cleanup,index,expected_sha,actual_sha,image_id):
    """只承认原始字节匹配、从未创建资源的单次管道缺失，不放行算法或真实执行失败。"""
    require(type(expected_sha)is str and re.fullmatch('[0-9a-f]{64}',expected_sha)
            and expected_sha==actual_sha,'GRADE_CHANGED')
    require(grade.get('schema')=='d120-native-case-grade/1' and grade.get('identity')==identity
            and grade.get('state')=='failed' and grade.get('ok')is False
            and grade.get('source_execution')is False and type(grade.get('model_calls'))is int
            and grade['model_calls']==0,'NOT_SAME_UNEXECUTED_CASE')
    require(cleanup.get('schema')=='security-native-container-receipt/v1'
            and cleanup.get('create_intent')is False and cleanup.get('container')is None
            and cleanup.get('container_exit_observed')is False and cleanup.get('container_removed')is False
            and cleanup.get('exit_code')is None and cleanup.get('helpers_exit_confirmed')is True
            and cleanup.get('exit_confirmed')is True,'RESOURCE_NOT_CONFIRMED_UNCREATED')
    error=cleanup.get('error','')
    require(type(error)is str and all(s.lower()in error.lower()for s in
            ('DOCKER_COMMAND_UNCONFIRMED','dockerDesktopLinuxEngine','cannot find the file specified')),'NOT_MISSING_LINUX_PIPE')
    require(index.get('unknown_helper')is False and type(index.get('commands'))is list
            and len(index['commands'])==1,'MANAGEMENT_NOT_SINGLE_INSPECT')
    command=index['commands'][0]
    require(command.get('arguments')==['image','inspect',image_id] and command.get('endpoint')==PIPE
            and type(command.get('exit_code'))is int and command['exit_code']==1
            and command.get('helper_exit_confirmed')is True and command.get('capture_complete')is True
            and type(command.get('job_active_processes'))is int and command['job_active_processes']==0
            and command.get('output_truncated')is False and command.get('error')is None
            and command.get('interrupted')is None,'MANAGEMENT_NOT_CLOSED_PIPE_FAILURE')

def reference(path):return native.ref(path)

def check_ref(root,row):
    require(type(row)is dict and set(row)=={'path','bytes','sha256'},'REFERENCE')
    path=native.ordinary(Path(root)/native.c.relative_path(row['path']))
    require(path.resolve().is_relative_to(Path(root).resolve()),'REFERENCE_OUTSIDE')
    raw=path.read_bytes()
    require(type(row['bytes'])is int and len(raw)==row['bytes'] and native.c.digest(raw)==row['sha256'],'REFERENCE_CHANGED')
    return path

def check_parent(root,binding,current_launcher_ref):
    """只替换原CMD这一项身份，其余产品/规则/原生驱动原件全部按D120冻结值核对。"""
    require(current_launcher_ref['path']=='Run-Semantic-Acceptance.cmd','LAUNCHER_PATH')
    rows=binding['files']+binding['external_inputs']
    require(sum(row['path']=='Run-Semantic-Acceptance.cmd'for row in rows)==1,'PARENT_LAUNCHER')
    for row in rows:check_ref(root,current_launcher_ref if row['path']=='Run-Semantic-Acceptance.cmd'else row)

def check_scope():
    body=native.strict_json(native.read(BINDING,2*1024*1024))
    require(body.get('schema')=='d122-environment-resume-binding/1','BINDING')
    for row in body['files']+[body['parent_binding'],body['old_launcher']]:check_ref(ROOT,row)
    require(body['parent_binding']['path']==ORIGINAL.relative_to(ROOT).as_posix(),'PARENT_BINDING')
    parent=native.strict_json(native.read(ORIGINAL))
    old=next(r for r in parent['files']if r['path']=='Run-Semantic-Acceptance.cmd')
    require(body['old_launcher']['sha256']==old['sha256'] and body['old_launcher']['bytes']==old['bytes'],'OLD_LAUNCHER_BYTES')
    current=next(r for r in body['files']if r['path']=='Run-Semantic-Acceptance.cmd')
    check_parent(ROOT,parent,current)
    approval=native.strict_json(native.read(check_ref(ROOT,body['approval']),2*1024*1024))
    require(approval.get('schema')=='d122-environment-resume-approval/1'
            and approval['automatic_retries']==0 and approval['case_limit']==15
            and approval['budget']==native.LIMITS,'APPROVAL_SCOPE')
    check_ref(ROOT,approval['failed_batch']);check_ref(ROOT,approval['docker_started'])
    started=native.strict_json(native.read(ROOT/approval['docker_started']['path']))
    require(started.get('accepted')is True and started.get('linux_engine')=='running_observed','DOCKER_START_NOT_ACCEPTED')
    frozen,cases,install,*_=native.frozen_inputs()
    require(len(approval['cases'])==15 and {r['id']for r in approval['cases']}=={r['id']for r in cases},'FIFTEEN_IDS')
    for row in approval['cases']:
        case=next(c for c in cases if c['id']==row['id']);path=check_ref(ROOT,row['grade'])
        grade=native.strict_json(native.read(path))
        for artifact in grade['artifacts']:native.verify_ref(artifact)
        cleanup=native.strict_json(native.read(path.parent/'container-receipt.json'))
        index=native.strict_json(native.read(path.parent/'management-index.json'))
        validate_recovery(grade,native.identity(case,frozen,install),cleanup,index,
                          row['grade']['sha256'],reference(path)['sha256'],install['image_id'])
    return body,approval

def docker_call_total():
    """统一计原生、独立健康与平台任务；只计意图，不调用Docker来盘点自身。"""
    dirs=set(_active_managed_directories)
    for result in native.HOME.glob('run-platform-*/result.json'):
        for task_id in native.strict_json(native.read(result)).get('task_ids',[]):
            dirs.update(p.parent for p in task_records.folder(ROOT,task_id).rglob('management'))
    platform_calls=sum(len(list((p/'management').glob('*.intent.json')))for p in dirs
                       if not p.resolve().is_relative_to(native.HOME.resolve()))
    health_calls=len(list(HOME.glob('run-*/health/management/*.intent.json')))
    # 本次宿主启动的六条只读命令也列入总账，不把native子计数冒充整组总数。
    start=native.strict_json(native.read(ROOT/'runtime/d64/start-20261105-d122-01/result.json'))
    return native.docker_commands()+platform_calls+health_calls+start['native_Docker_health_inventory_calls']

def prior_resources_closed():
    """独立窗口被中断时不把未收尾当成空闲；只核本协调层创建的准确责任。"""
    for intent in HOME.glob('run-*/health/management/*.intent.json'):
        done=intent.with_name(intent.name.replace('.intent.json','.json'))
        require(done.is_file(),'PRIOR_HEALTH_EXIT_UNKNOWN')
        row=native.strict_json(native.read(done))
        require(row.get('helper_exit_confirmed')is True and row.get('job_active_processes')==0,'PRIOR_HEALTH_EXIT_UNKNOWN')
    for claim in (HOME/'case-claims').glob('*/*.json'):
        item=native.strict_json(native.read(claim))
        directory=ROOT/native.c.relative_path(item['run_directory'])
        cleanup=directory/'container-receipt.json'
        require(cleanup.is_file(),'PRIOR_NATIVE_RESOURCE_UNKNOWN')
        row=native.strict_json(native.read(cleanup))
        require(row.get('exit_confirmed')is True and row.get('helpers_exit_confirmed')is True
                and (row.get('create_intent')is False or row.get('container_removed')is True),'PRIOR_NATIVE_RESOURCE_UNKNOWN')

class RecoveryDocker(native.CountedDocker):
    """沿原helper/隔离/退出回执，另对本次整组500条计量并预留20条收尾。"""
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        _active_managed_directories.add(self.directory)
    def command(self,args,**kwargs):
        total=docker_call_total()
        require(total<500,'TOTAL_DOCKER_BUDGET')
        if total>=480:
            self.cleanup_only=True
            require(list(args[:2])in (['container','inspect'],['container','stop'],['container','rm'],['container','ls']),
                    'TOTAL_DOCKER_CLEANUP_RESERVE')
        return super().command(args,**kwargs)

def recover_native(out,approval):
    """暂改测试协调器的派发决策，不改原生算法、结果验证或旧驱动源码。"""
    approved={r['id']:r['grade']for r in approval['cases']}
    claims=HOME/'case-claims'/native.c.digest(native.c.encoded(approval));claims.mkdir(parents=True,exist_ok=True)
    original_prior=native.prior_grade;original_run=native.run_case
    pending={}
    def prior(case,frozen,install,*,passed):
        found=original_prior(case,frozen,install,passed=passed)
        if passed or found is None:return found
        path,grade=found;row=approved.get(case['id'])
        # 新的真实失败或已消费接续机会仍保持原锁存，不因旧许可无限重跑。
        if row is None or (claims/(case['id']+'.json')).exists():return found
        if reference(path)!=row:
            # 资源门前停止没有消费本次许可；只接受确无管理/容器工件的阻断，不覆盖真实失败。
            if grade.get('state')not in ('blocked_resource','blocked_budget'):
                return found
            if (path.parent/'container-receipt.json').exists() or (path.parent/'management').exists():
                return found
            for artifact in grade['artifacts']:native.verify_ref(artifact)
            path=native.verify_ref(row);grade=native.strict_json(native.read(path))
        cleanup=native.strict_json(native.read(path.parent/'container-receipt.json'))
        index=native.strict_json(native.read(path.parent/'management-index.json'))
        for artifact in grade['artifacts']:native.verify_ref(artifact)
        validate_recovery(grade,native.identity(case,frozen,install),cleanup,index,
                          row['sha256'],reference(path)['sha256'],install['image_id'])
        pending[case['id']]=row
        return None
    def run(directory,case,*args):
        original_gate=native.preflight
        def admit():
            # 原run_case先准备小型输入再作这一项实际准入；不要在更早一次预检消耗许可。
            check_scope()
            gate=original_gate()
            if gate['state']=='ready':
                require(case['id']in pending,'NO_EXPLICIT_ENVIRONMENT_RECOVERY')
                native.put(claims/(case['id']+'.json'),{'schema':'d122-case-recovery-claim/1','old_grade':pending[case['id']],
                    'run_directory':directory.relative_to(ROOT).as_posix(),'time':time.time(),'pid':os.getpid()})
            return gate
        # 主日志仍原样落盘，同时让独立窗口能看到逐单元进度，避免长时间空白。
        print('I2 native: '+case['id']+' ...',file=sys.__stdout__,flush=True)
        with patch.object(native,'preflight',admit):observed=original_run(directory,case,*args)
        print('I2 native: '+case['id']+' -> '+observed['state'],file=sys.__stdout__,flush=True)
        return observed
    with (out/'native.stdout').open('x',encoding='utf8')as stdout,(out/'native.stderr').open('x',encoding='utf8')as stderr:
        with contextlib.redirect_stdout(stdout),contextlib.redirect_stderr(stderr),patch.object(native,'prior_grade',prior),patch.object(native,'run_case',run),patch.object(native,'CountedDocker',RecoveryDocker):
            code=native.main(['--reuse-passed'])
    lines=(out/'native.stdout').read_text('utf8').splitlines()
    final=json.loads(next(s for s in reversed(lines)if s.startswith('{')and '"result"'in s))
    path=Path(final['result']);require(path.resolve().is_relative_to(native.HOME.resolve()),'NATIVE_RESULT_SCOPE')
    result=native.strict_json(native.read(path))
    return code,path,result

def platform(out,approval):
    marker=HOME/('platform-once-'+native.c.digest(native.c.encoded(approval))+'.json')
    require(not marker.exists(),'PLATFORM_ALREADY_DISPATCHED_READ_EXISTING_RESULT')
    require(docker_call_total()+100<=500,'PLATFORM_BUDGET_RESERVE')
    native.put(marker,{'schema':'d122-platform-dispatch/1','output':out.relative_to(ROOT).as_posix(),'time':time.time()})
    from verification.d120 import platform as original_platform
    # 同进程调用未改的原平台用例，才能让其工作线程也使用同一具名CLI预算监督。
    with (out/'platform.stdout').open('x',encoding='utf8')as stdout,(out/'platform.stderr').open('x',encoding='utf8')as stderr:
        with contextlib.redirect_stdout(stdout),contextlib.redirect_stderr(stderr),patch.object(native.native_container,'DockerCommands',RecoveryDocker):
            code=original_platform.run()
    lines=(out/'platform.stdout').read_text('utf8').splitlines()
    final=json.loads(next(s for s in reversed(lines)if s.startswith('{')and '"result"'in s))
    path=Path(final['result']);require(path.resolve().is_relative_to(native.HOME.resolve()),'PLATFORM_RESULT_SCOPE')
    result=native.strict_json(native.read(path));return code,path,result

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--agent',action='store_true');parser.add_argument('--i2',action='store_true')
    args=parser.parse_args()
    if args.agent and not args.i2:parser.error('--agent单独仍不是I2；旧工程已完成，本批助手接续请用 --agent --i2。')
    out=HOME/('run-'+time.strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:6]);out.mkdir(parents=True)
    result={'schema':'d122-i2-resume/1','passed':False,'status':'not_started','steps':[],
            'source_execution':False,'target_applications_started':False,'model_calls':0,'image_builds':0,'automatic_retries':0}
    lock=None
    try:
        lock=(HOME/'acceptance.lock').open('a+b')
        if not lock.tell():lock.write(b'0');lock.flush()
        lock.seek(0);msvcrt.locking(lock.fileno(),msvcrt.LK_NBLCK,1)
        body,approval=check_scope();result['binding']=reference(BINDING)
        for old in HOME.glob('run-*/result.json'):
            previous=native.strict_json(native.read(old))
            if previous.get('passed')is True and previous.get('binding')==reference(BINDING):
                result.update(passed=True,status='already_complete',previous_result=reference(old));return 0
        require(not task_records.has_retained_responsibility(ROOT),'EXISTING_RESOURCE_RESPONSIBILITY')
        prior_resources_closed()
        # 只等自然恢复/用户正常关闭不用的窗口，绝不替用户关闭程序或降低资源判据。
        deadline=time.monotonic()+(90 if args.agent else 900);samples=[]
        while native.psutil.virtual_memory().available<4294967296:
            samples.append({'time':time.time(),'available_bytes':native.psutil.virtual_memory().available})
            if time.monotonic()>=deadline:
                native.put(out/'memory-gate.json',{'minimum_bytes':4294967296,'samples':samples,'ready':False})
                result['status']='blocked_resource';raise RuntimeError('原4GiB内存门尚未达到，未派发、未消耗接续许可。')
            print('Available %.2f GiB; waiting for original 4GiB. Keep Docker/proxy open; close unused Codex windows normally.'%
                  (samples[-1]['available_bytes']/1073741824),flush=True)
            time.sleep(3)
        native.put(out/'memory-gate.json',{'minimum_bytes':4294967296,'samples':samples,'ready_available_bytes':native.psutil.virtual_memory().available})
        require('dockerDesktopLinuxEngine'in os.listdir('\\\\.\\pipe\\'),'LINUX_ENGINE_PIPE_ABSENT_NO_DISPATCH')
        # 恢复后先作一条具名只读健康确认；失联时不进入15项重复失败循环。
        frozen,_,install,*_=native.frozen_inputs();health=native.DockerCommands(ROOT,out/'health',expected_executable_sha=install['docker_sha256'])
        observed=health.require(health.command(['info','--format','{{json .OSType}}']))
        require(json.loads(observed['out'])=='linux','LINUX_ENGINE_NOT_READY')
        native.put(out/'environment-ready.json',{'linux':True,'read_only_health_calls':1,'helper_exited':observed['helper_exit_confirmed']})
        code,path,observed=recover_native(out,approval);result['steps'].append({'name':'original_fifteen_native','result':reference(path),'exit_code':code,'passed':observed['passed']})
        state=native_status(code,observed)
        if state!='passed':result['status']=state
        require(state=='passed','NATIVE_NOT_PASSED')
        print('I2 original native cases: 15/15 passed. Preparing two original platform source tasks.',flush=True)
        if native.psutil.virtual_memory().available<4294967296:
            result['status']='blocked_resource';raise RuntimeError('原生已完成，平台任务前内存不足；保留通过原件，下次只复核复用。')
        check_scope();code,path,observed=platform(out,approval)
        result['steps'].append({'name':'original_two_platform_sources','result':reference(path),'exit_code':code,'passed':observed['passed']})
        require(code==0 and observed['passed']is True,'PLATFORM_NOT_PASSED')
        check_scope();require(docker_call_total()<=500,'TOTAL_DOCKER_BUDGET');result.update(passed=True,status='passed')
    except Exception as error:
        if result['status']=='not_started':result['status']='failed'
        result['error']=type(error).__name__+':'+str(error)
        native.put(out/'failure.txt',traceback.format_exc().encode('utf8'))
    finally:
        if lock:
            try:lock.seek(0);msvcrt.locking(lock.fileno(),msvcrt.LK_UNLCK,1)
            except OSError:pass
            lock.close()
        result['docker_accounting']={'native_original_cumulative':native.docker_commands(),'total_including_start_health_platform':docker_call_total()}
        native.put(out/'result.json',result)
        print(json.dumps({'passed':result['passed'],'status':result['status'],'result':str(out/'result.json')},ensure_ascii=False),flush=True)
    return 0 if result['passed'] else 1
if __name__=='__main__':raise SystemExit(main())
