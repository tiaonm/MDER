"""D117真实实验生命周期和外部参考资料接入；不启动目标、不调用模型或正式发布。"""
from pathlib import Path
import getpass,json,sys,time,uuid,traceback,subprocess
ROOT=Path(__file__).resolve().parents[3]
for n in ['src','tests','tests/verification']:sys.path.insert(0,str(ROOT/n))
import psutil
from product_console.environment import Environment
from product_console.store import Store
from product_console.security import contracts as c
from product_console.security.ai.routes import manager_for as ai_for
from product_console.security.ai.rule_dataset_prepare import prepare
from verification.d108_platform import WORKSPACE,old_identity
from verification.d115.acceptance import start_server,stop_server,ai_identity,states
from verification.d116.acceptance import put
HOME=ROOT/'runtime/d117/stage3-completion-20261105-v1'
PYGOAT='ss-e0706f54959a5ced806fbd53df68145c'
EXPERIENCE='aix-b11e547a3e085ef3929b93a157b645a5:2'


def run():
    """每批独立幂等键，失败保原件；只清理由本批拥有的实验通道，不碰用户发布。"""
    out=HOME/('run-'+time.strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:6]);out.mkdir()
    prefix=out.name;env=Environment(ROOT);started=False;server=thread=None;okay=False;checks=[];owned=[]
    log=(out/'service.stderr.log').open('x',encoding='utf-8');old_stderr=sys.stderr;cleanup={}
    def check(name,ok,detail=None):
        row={'name':name,'ok':bool(ok),'detail':detail};checks.append(row);put(out/('check-%03d.json'%len(checks)),row)
        if not ok:raise AssertionError(name)
    def post(path,body,label):return client.call('/ai/rules'+path,body,key=prefix+'-'+label)
    def negative(path,body,label,code):
        # 真实HTTP反例必须读回受控错误码，不能仅凭一次非200就写通过。
        try:post(path,body,label);check(label,False)
        except __import__('urllib.error',fromlist=['HTTPError']).HTTPError as exc:
            value=json.loads(exc.read());put(out/(label+'.json'),{'status':exc.code,'body':value})
            check(label,exc.code==409 and code in json.dumps(value))
    try:
        sys.stderr=log
        check('host_memory_gate',psutil.virtual_memory().available>=1610612736)
        if env.status()['state']!='running':put(out/'database-start.json',env.start());started=True
        root_store=Store.from_root(ROOT,getpass.getuser());normal=old_identity(root_store)
        store=Store(root_store.connection,WORKSPACE,getpass.getuser());ai_before=ai_identity(store)
        put(out/'dataset-prepare.json',prepare(ROOT))
        server,thread,client=start_server(store);broker=ai_for(server);events_before=states(broker)
        initial=client.call('/ai/rules');put(out/'view-before.json',initial)
        check('no_unowned_active_channel',not initial['channels']['experimental']or not initial['channels']['experimental']['release_id'])
        check('production_channel_not_active',not initial['channels']['production'])
        # A沿D116准确已验输入，B另建草稿/评估身份；两者算法相同，不伪称修复效果。
        a=next(r for r in initial['drafts']if r['experience_version']==EXPERIENCE)
        ea=next(r for r in initial['evaluations']if r['draft_id']==a['id']and r['passed']and not r.get('dataset_version'))
        def publish(draft,evaluation,label):
            before=client.call('/ai/rules')['channels']['experimental']
            body={'evaluation_id':evaluation['id'],'expected_draft_sha256':draft['sha256'],'channel':'experimental',
                'expected_channel_id':before['id']if before else None,'confirm_publication':True}
            result=post('/drafts/'+draft['id']+'/publish',body,label);owned.append(result['id'])
            check(label+'_replay',post('/drafts/'+draft['id']+'/publish',body,label)==result)
            return result
        ra=publish(a,ea,'publish-a');put(out/'release-a.json',ra)
        pointer_a=client.call('/ai/rules')['channels']['experimental']
        def released_run(release,label):
            pointer=client.call('/ai/rules')['channels']['experimental']
            result=post('/releases/'+release['id']+'/run',{'snapshot_id':PYGOAT,'channel':'experimental',
                'expected_channel_id':pointer['id']},label)
            check(label,len(result['candidates'])==2 and result['model_calls']==0 and not result['trial_only'])
            put(out/(label+'.json'),result);return result
        run_a=released_run(ra,'run-a')
        disabled=post('/channels/experimental',{'release_id':None,'expected_channel_id':pointer_a['id'],'confirm_change':True},'disable-a')
        check('disable_sets_empty_pointer',disabled['release_id']is None)
        negative('/releases/'+ra['id']+'/run',{'snapshot_id':PYGOAT,'channel':'experimental',
            'expected_channel_id':disabled['id']},'disabled_run_rejected','RULE_CHANNEL_INACTIVE')
        b=post('/drafts',{'experience_version':EXPERIENCE,'expected_recipe_sha256':initial['recipe_sha256']},'draft-b')
        eb=post('/drafts/'+b['id']+'/evaluate',{'expected_draft_sha256':b['sha256']},'evaluate-b')
        check('new_draft_has_own_evaluation',eb['passed']and eb['draft_sha256']==b['sha256']and b['id']!=a['id'])
        rb=publish(b,eb,'publish-b');put(out/'release-b.json',rb)
        pointer_b=client.call('/ai/rules')['channels']['experimental']
        negative('/channels/experimental',{'release_id':ra['id'],'expected_channel_id':pointer_a['id'],'confirm_change':True},
            'stale_channel_change_rejected','RULE_CHANNEL_CONFLICT')
        rolled=post('/channels/experimental',{'release_id':ra['id'],'expected_channel_id':pointer_b['id'],'confirm_change':True},'rollback-a')
        check('rollback_to_exact_old_release',rolled['release_id']==ra['id']and rolled['previous_id']==pointer_b['id'])
        after=released_run(ra,'run-after-rollback')
        check('same_source_method_candidates_retained',after['candidates']==run_a['candidates']and after['gaps']==run_a['gaps'])
        # 真正的第三方原字节仅作为适用性参考，待审oracle不冒充上游同一规则真值。
        source=json.loads((HOME/'external-reference-input.json').read_bytes())
        dataset=post('/datasets',source,'external-register');put(out/'external-pending.json',dataset)
        check('external_import_pending',dataset['status']=='pending'and dataset['external_independence']=='not_attested')
        negative('/drafts/'+a['id']+'/evaluate',{'expected_draft_sha256':a['sha256'],'dataset_version':dataset['id']},
            'pending_dataset_evaluation_rejected','RULE_DATASET_INACTIVE')
        review={'expected_previous_id':dataset['id'],'status':'approved','origin':'delegated_source_review',
            'note':'由开发助手受托核原字节与许可，参考区间预期属于本方法适用性推断，不是用户独立人工真值；缺匹配上游正例，不放行正式发布。',
            'confirm_origin':True,'confirm_oracle':True,'confirm_separation':True}
        approved=post('/datasets/'+dataset['dataset_id']+'/review',review,'external-reference-review')
        put(out/'external-approved-reference.json',approved)
        external=post('/drafts/'+a['id']+'/evaluate',{'expected_draft_sha256':a['sha256'],'dataset_version':approved['id']},'external-evaluate')
        put(out/'external-evaluation.json',external)
        check('external_originals_actually_evaluated',len(external['results'])==len(source['cases'])and external['dataset_sha256']==approved['sha256'])
        check('delegated_unknown_oracle_no_promotion',not external['promotion_eligible']and not external['independent_external'])
        negative('/drafts/'+a['id']+'/publish',{'evaluation_id':external['id'],'expected_draft_sha256':a['sha256'],
            'channel':'production','expected_channel_id':None,'confirm_publication':True},
            'unqualified_production_rejected','RULE_EXTERNAL_REQUIRED'if external['passed']else'RULE_EVALUATION')
        raw=client.call('/ai/rules/datasets/'+approved['id'])
        check('exact_external_original_download',raw==approved)
        # 先保存当前界面可供真实浏览器核对，再撤回参考版以验旧评估不再放行。
        put(out/'browser-target.json',{'origin':server.origin,'snapshot_id':PYGOAT,'draft_id':a['id'],'dataset_version':approved['id'],
            'project_name':next(r['name']for r in client.call('/projects')['items']if r['id']==PYGOAT)})
        code,browser=browser_check(out)
        check('actual_external_ui',code==0 and browser['ok'],browser)
        withdrawn=post('/datasets/'+dataset['dataset_id']+'/review',{'expected_previous_id':approved['id'],'status':'withdrawn',
            'note':'本批参考评估完成后撤回，旧结果保留；不让未知预期材料继续进入后续准入。','confirm_origin':False,
            'confirm_oracle':False,'confirm_separation':False,'origin':'delegated_source_review'},'withdraw-reference')
        check('external_withdrawal_appended',withdrawn['previous_id']==approved['id']and withdrawn['status']=='withdrawn')
        negative('/drafts/'+a['id']+'/evaluate',{'expected_draft_sha256':a['sha256'],'dataset_version':approved['id']},
            'withdrawn_dataset_evaluation_rejected','RULE_DATASET_INACTIVE')
        current=client.call('/ai/rules');pointer=current['channels']['experimental']
        final=post('/channels/experimental',{'release_id':None,'expected_channel_id':pointer['id'],'confirm_change':True},'final-disable')
        check('experimental_left_disabled',final['release_id']is None)
        baseline=client.call('/ai/rules');put(out/'final-view.json',baseline)
        first=stop_server(server,thread);server=thread=None;put(out/'platform-stop-1.json',first)
        server,thread,client=start_server(store);new=client.call('/ai/rules')
        check('restart_exact_channel_and_history',new==baseline)
        check('production_never_published',new['channels']['production']is None and not any(r['channel']=='production'for r in new['releases']))
        check('original_ai_records_and_events_unchanged',ai_identity(store)==ai_before and states(ai_for(server))==events_before)
        check('normal_workspace_history_unchanged',old_identity(root_store)==normal)
        originals=json.loads((HOME/'old-originals.json').read_bytes())
        check('old_file_originals_unchanged',all(c.digest((ROOT/r['path']).read_bytes())==r['sha256']for r in originals),len(originals))
        okay=True
    except BaseException:put(out/'failure.json',{'traceback':traceback.format_exc(),'new_product_model_calls':0})
    finally:
        if server:
            # 失败也只停用本批拥有的实验release；出现其他窗口发布时保留未知归属而不覆盖。
            try:
                ptr=client.call('/ai/rules')['channels']['experimental']
                if ptr and ptr['release_id']in owned:
                    cleanup['owned_channel_disabled']=post('/channels/experimental',{'release_id':None,
                        'expected_channel_id':ptr['id'],'confirm_change':True},'failure-disable')['release_id']is None
                elif ptr and ptr['release_id']:cleanup['unowned_active_channel']=ptr['id']
            except Exception as exc:cleanup['channel_cleanup_error']=type(exc).__name__
            cleanup['platform']=stop_server(server,thread)
        if started:
            try:cleanup['database_stop']=env.stop();cleanup['data_preserved']=True
            except Exception as exc:cleanup['database_stop_error']=type(exc).__name__
        sys.stderr=old_stderr;log.close()
        passed=okay and not any(k in cleanup for k in ['database_stop_error','channel_cleanup_error','unowned_active_channel'])
        put(out/'result.json',{'passed':passed,'checks':checks,'cleanup':cleanup,'experimental_releases':owned,
            'production_published':False,'new_product_model_calls':0,'external_positive_oracle_missing':True})
        print(json.dumps({'passed':passed,'checks':len(checks),'passed_checks':sum(r['ok']for r in checks),'result':str(out/'result.json')},ensure_ascii=False))
    return 0 if passed else 1


def browser_check(out):
    """复用既有观察式浏览器回收规则，但只派发本批的只读UI检查。"""
    from verification.d116 import acceptance as prior
    # 临时替换路径解析，仅作用于该次受控helper；不修改旧文件/旧原件。
    original=prior.working_path
    def path(root,logical):
        return ROOT/'tests/verification/d117/browser.mjs'if logical=='verification/d116/browser.mjs'else original(root,logical)
    from unittest.mock import patch
    with patch.object(prior,'working_path',side_effect=path):return prior.browser_check(out)


if __name__=='__main__':raise SystemExit(run())
