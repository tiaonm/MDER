"""只读闭合I2本组：修复历史清单读者，不覆盖旧失败或重新执行已通过组件。"""
from pathlib import Path
import argparse,json,msvcrt,sys,time,uuid
ROOT=Path(__file__).resolve().parents[3]
for name in ('src','tests','tests/verification'):sys.path.insert(0,str(ROOT/name))
from verification.d123 import acceptance as prior
from verification.d123.evidence import save_json,write_junit
from verification.d123.reuse import validate_retained
from verification.d124.history import verify_originals

n=prior.native;HOME=ROOT/'runtime/d124';BINDING=HOME/'actual-binding.json'
RUNTIME=ROOT/'runtime/d120/i2-source-20261105-v1/run-platform-d123-20261105-180650-bfa612'
PY_ID='st-96a71ffc4be8540a931f1acdf2efbb65'
JS_ID='st-658ba44a4bdb517a89bc4d7979385ef4'
CASES=('py-sql-wrapper','js-outbound-object-wrapper')

def require(ok,reason):
    if not ok:raise ValueError('I2_CLOSEOUT_'+reason)

def platform_names():
    names={'original_host_4GiB_gate','reuse_original_Python_no_new_task',
           'admission_memory_js-outbound-object-wrapper','same_request_no_redispatch_js-outbound-object-wrapper',
           'actual_browser_source_evidence','browser_no_new_task','normal_history_unchanged',
           'all_AI_records_unchanged','old_default_installation_bytes_unchanged'}
    for case in CASES:
        names.update(prefix+case for prefix in ('default_D112_','explicit_I2_ready_','GET_selection_no_dispatch_',
                     'native_completed_','new_pack_identity_','same_frozen_expected_','map_bridge_exact_I2_','evidence_exact_original_'))
        names.update('reject_'+case+'_'+code for code in ('INVALID_JSON','SECURITY_NATIVE_REVISION'))
    return names

def validate_execution_evidence(platform,browser):
    """只认这次固定运行的完整成功组件，不能用passed标签掩盖缺项或其他异常。"""
    rows=platform.get('checks',[]);names=[r['name']for r in rows]
    require(len(names)==len(set(names)) and set(names)==platform_names() and all(r.get('ok')is True for r in rows),'PLATFORM_CHECKS')
    errors=platform.get('errors');require(type(errors)is list and len(errors)==1
        and errors[0].get('type')=='KeyError' and errors[0].get('message')=="'bytes'",'ONLY_LEGACY_MANIFEST_FAILURE')
    require(platform.get('passed')is False and platform.get('source_execution')is False and platform.get('model_calls')==0,'ORIGINAL_SCOPE')
    expected={'only_explicit_selection_posts','no_new_task_AI_or_publish','narrow_no_overflow','no_browser_exception'}
    expected.update(prefix+case for case in CASES for prefix in ('default_version_','new_package_visible_',
        'explicit_confirmation_required_','exact_static_evidence_','actual_source_fragment_'))
    rows=browser.get('checks',[]);names=[r['name']for r in rows]
    require(browser.get('ok')is True and browser.get('errors')==[] and len(names)==len(set(names))
        and set(names)==expected and all(r.get('ok')is True for r in rows),'BROWSER_CHECKS')
    require(len(browser.get('posts',[]))==2 and all(p.endswith('/native-selection')for p in browser['posts']),'BROWSER_NO_EXECUTION')
    cleanup=platform['cleanup'];require(cleanup.get('native_threads_exited')is True,'NATIVE_THREADS')
    require(all(cleanup['platform'].get(k)is True for k in ('platform_thread_exited','ai_threads_exited','listener_closed','requests_drained'))
        and cleanup['platform'].get('ai_active')is False,'PLATFORM_EXIT')
    require(cleanup['database'].get('state')=='stopped' and cleanup['database'].get('ok')is True
        and cleanup['database'].get('data_preserved')is True,'DATABASE_EXIT')

def scope():
    body=n.strict_json(n.read(BINDING));require(body.get('schema')=='i2-history-closeout-binding/1','BINDING')
    for row in body['files']+body['inputs']:prior.previous.check_ref(ROOT,row)
    old=n.strict_json(n.read(ROOT/'runtime/d123/actual-binding.json'))
    backup=next(r for r in body['inputs']if r['path']=='runtime/d124/before/Run-Semantic-Acceptance.cmd')
    for row in old['files']:
        if row['path']=='Run-Semantic-Acceptance.cmd':require(row['sha256']==backup['sha256'] and row['bytes']==backup['bytes'],'OLD_LAUNCHER')
        else:prior.previous.check_ref(ROOT,row)
    parent=n.strict_json(n.read(prior.previous.ORIGINAL));launcher=next(r for r in body['files']if r['path']=='Run-Semantic-Acceptance.cmd')
    prior.previous.check_parent(ROOT,parent,launcher)
    return body

def retained_sources():
    _,cases,install,*_=n.frozen_inputs();proof=[]
    for case_id,tid in zip(CASES,(PY_ID,JS_ID)):
        case=next(r for r in cases if r['id']==case_id);directory=prior.previous.task_records.folder(ROOT,tid)
        state=n.strict_json(n.read(RUNTIME/(case_id+'-state.json')))
        for name,row in state['artifacts'].items():
            raw=n.read(directory/n.c.relative_path(name));require(len(raw)==row['bytes'] and n.c.digest(raw)==row['sha256'],'TASK_ARTIFACT')
        request=n.strict_json(n.read(directory/'request.json'));result=n.strict_json(n.read(directory/'result.json'))
        spec=request['specification'];require(all(spec[k]==install[k]for k in ('composition_sha256','rule_pack_sha256','model_pack_sha256','image_id')),'TASK_PACKAGE')
        _,inputs=n.source_rows(case)
        parsed=n.NativeAdapter().parse({'stdout':n.read(directory/'stdout.json'),'request':request,
            'reader':lambda e:n.read(directory/'job/source'/n.c.relative_path(e['path']))})
        validate_retained(request,result,state,spec,request['snapshot'],inputs,parsed)
        require(sorted({r['rule_id']for r in result['observations']})==case['expected_rules'],'FIXED_EXPECTED_RULES')
        cleanup=n.strict_json(n.read(directory/'container-receipt.json'))
        require(all(cleanup.get(k)is True for k in ('container_exit_observed','container_removed','helpers_exit_confirmed','exit_confirmed'))
            and cleanup.get('exit_code')==0 and cleanup.get('error')is None,'TASK_CLEANUP')
        proof.append({'case_id':case_id,'task_id':tid,'state':n.ref(RUNTIME/(case_id+'-state.json')),
                      'result':n.ref(directory/'result.json'),'new_execution':False})
    return proof

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--agent',action='store_true');parser.add_argument('--i2',action='store_true');parser.parse_args()
    out=HOME/('run-'+time.strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:6]);out.mkdir(parents=True)
    result={'schema':'i2-evidence-closeout/1','verifier_version':'i2-history-closeout/0.1.0','passed':False,
        'source_execution':False,'new_native_runs':0,'new_platform_tasks':0,'new_browser_runs':0,'new_Docker_calls':0,'model_calls':0}
    errors=[];checks=[];lock=None
    try:
        lock=(ROOT/'runtime/d122/acceptance.lock').open('a+b')
        if not lock.tell():lock.write(b'0');lock.flush()
        lock.seek(0);msvcrt.locking(lock.fileno(),msvcrt.LK_NBLCK,1)
        scope();result['binding']=n.ref(BINDING)
        platform=n.strict_json(n.read(RUNTIME/'result.json'));browser=n.strict_json(n.read(RUNTIME/'browser-result.json'))
        validate_execution_evidence(platform,browser)
        failure=n.strict_json(n.read(RUNTIME/'failure.json'))
        require('old_originals_unchanged'in failure['traceback'] and "KeyError: 'bytes'"in failure['traceback'],'ACTUAL_FAILURE_POINT')
        require(platform['task_ids']==[PY_ID,JS_ID] and platform['new_task_ids']==[JS_ID] and platform['reused_task_ids']==[PY_ID],'TASKS')
        native=prior.revalidate_native();save_json(out/'native-originals.json',native)
        sources=retained_sources();save_json(out/'source-tasks.json',sources)
        originals=n.strict_json(n.read(ROOT/'runtime/d117/stage3-completion-20261105-v1/old-originals.json'))
        history=verify_originals(ROOT,originals);save_json(out/'history-verification.json',history)
        checks=platform['checks']+[{'name':'old_originals_unchanged','ok':True,'detail':{'files':history['files'],'legacy_sha_only':history['legacy_sha_only']}}]
        scope();result.update(passed=True,status='passed',native_cases=15,platform_checks=len(checks),browser_subchecks=14,
            historical_originals=history['files'],history_proof=n.ref(out/'history-verification.json'),
            native_proof=n.ref(out/'native-originals.json'),source_task_proof=n.ref(out/'source-tasks.json'),
            reused_runtime_result=n.ref(RUNTIME/'result.json'),reused_browser_result=n.ref(RUNTIME/'browser-result.json'),
            original_failure_preserved=n.ref(RUNTIME/'failure.json'),cleanup=platform['cleanup'],production_admission=False,
            notice='同一固定I2范围按实际运行组件及修订后的只读历史读者闭合；旧failed原件不改，不宣称新执行或独立泛化。')
    except Exception as error:
        import traceback
        result.update(status='failed',error=type(error).__name__+':'+str(error));save_json(out/'failure.json',{'traceback':traceback.format_exc()})
        errors.append({'phase':'readonly_closeout','type':type(error).__name__,'message':str(error)})
    finally:
        if lock:
            try:lock.seek(0);msvcrt.locking(lock.fileno(),msvcrt.LK_UNLCK,1)
            except OSError:pass
            lock.close()
        save_json(out/'result.json',result);write_junit(out/'junit.xml',checks,errors)
    print(json.dumps({'passed':result['passed'],'status':result.get('status'),'result':str(out/'result.json'),
        'new_native_runs':0,'new_platform_tasks':0,'new_browser_runs':0},ensure_ascii=False))
    return 0 if result['passed']else 1
if __name__=='__main__':raise SystemExit(main())
