"""D149：只验新反序列化配方，不重放D148已通过业务链。

先核冻结分析器，再以既有登记开发源补经验/真实试用；独立oracle先于首次
分析固化。所有POST有幂等键及独占缓存，接续只回读已完成任务，不再次付费。
"""
from pathlib import Path
import base64
import getpass
import json
import sys
import time
import traceback
import uuid
from urllib.error import HTTPError

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/'src'),str(ROOT/'tests/verification'),str(Path(__file__).parent)]
from product_console.environment import Environment
from product_console.store import Store
from product_console.security import contracts as c
from product_console.security.ai import recipe_registry as recipes
from product_console.security.ai.routes import manager_for as ai_for
from product_console.security.ai.rule_lifecycle import RuleLifecycle
from run_chain import history,start_server,stop_server,WORKSPACE

SNAPSHOT='ss-e0706f54959a5ced806fbd53df68145c'
ANALYSIS='st-110d194d1d855af8993407b9281274a2'
NAMES={'insec_des_lab','a9_lab'}


def load(path):return json.loads(Path(path).read_bytes())


def save(path,value):
    """证据只新增；不存在后才独占写入，不修改原失败结果。"""
    with Path(path).open('xb')as stream:stream.write(c.encoded(value))


def verify_analysis_seal():
    """首评前后都逐件核分析器/模型身份，不能看过独立输出再悄悄调规则。"""
    seal=load(ROOT/'runtime/d149/analysis-freeze.json')
    for row in seal['files']:
        raw=(ROOT/row['path']).read_bytes()
        if len(raw)!=row['bytes']or c.digest(raw)!=row['sha256']:raise RuntimeError('D149_ANALYSIS_FREEZE_CHANGED')
    if recipes.identity(recipes.recipe(recipes.DESERIALIZATION_ID))!=seal['engine_sha256']:
        raise RuntimeError('D149_ANALYSIS_IMPLEMENTATION_CHANGED')
    return seal


def main():
    """首次执行或同根只读接续；本任务没有目标、Docker或正式发布入口。"""
    if sys.argv[1:]==['--execute']:
        home=ROOT/'runtime/d149/platform-run'
        home.mkdir(exist_ok=False)
        (home/'actions').mkdir()
    elif len(sys.argv)==3 and sys.argv[1]=='--resume':
        home=Path(sys.argv[2]).resolve(strict=True)
        if home!=(ROOT/'runtime/d149/platform-run').resolve():raise ValueError('D149_RESUME_SCOPE')
    else:raise SystemExit('Use --execute or --resume <same D149 run>')
    out=home/('attempt-'+time.strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:6]);out.mkdir()
    checks=[];env=Environment(ROOT);server=thread=store=None;started=False;before=None;cleanup={}
    previous_stderr=sys.stderr;log=(out/'service.stderr.log').open('x',encoding='utf8')
    result={'schema':'d149-new-recipe-acceptance/1','passed':False,'target_started':False,
        'docker_calls':0,'d148_chain_rerun':False,'production_published':False,'source_imports':0}

    def check(name,condition,detail=None):
        checks.append({'name':name,'passed':bool(condition),'detail':detail})
        if not condition:raise AssertionError(name)

    def post(path,body,label):
        cached=home/'actions'/(label+'.json')
        if cached.exists():return load(cached)
        try:
            value=client.call(path,body,key='d149:'+label)
        except HTTPError as exc:
            # HTTP前置失败与检测效果分开保原文，后续接线修复不自动重算已完成动作。
            raw=exc.read()
            (out/('http-error-'+c.digest(label.encode())[:16]+'.bin')).write_bytes(raw)
            raise RuntimeError('D149_HTTP_'+str(exc.code)+'_'+raw.decode('utf8','replace')[:600])from exc
        save(cached,value)
        return value

    try:
        seal=verify_analysis_seal();save(out/'analysis-seal.json',seal)
        state=env.status();save(out/'database-before.json',state)
        if state['state']!='running':save(out/'database-start.json',env.start());started=True
        base=Store.from_root(ROOT,getpass.getuser());before=history(base);save(out/'records-before.json',before)
        store=Store(base.connection,WORKSPACE,getpass.getuser());sys.stderr=log
        server,thread,client=start_server(store)
        sources=client.call('/projects')['items'];tasks=client.call('/tasks')['items']
        check('existing_source_no_capacity_change',any(x['id']==SNAPSHOT for x in sources))
        # 旧结果只读，绝不重新调用D148模型或执行旧方法。
        old=client.call('/ai/jobs/aij-f459217740a352c790242a89c22eceed')
        check('old_ai_result_still_readable',old['state']['state']=='completed')
        RuleLifecycle(ai_for(server))._release('er-release-7a9349b46c7a4cb7a81cedeea1168d55','experimental',None)
        check('old_release_identity_still_valid_without_run',True)
        regions=client.call('/projects/'+SNAPSHOT+'/ai/regions/'+ANALYSIS)['items']
        chosen=[r for r in regions if r['kind']=='independent_review'and r['focus_name']in NAMES]
        check('new_mechanism_explicit_function_contexts',len(chosen)==2)
        status=client.call('/ai/status')
        if not(home/'actions/accepted.json').exists():
            probe=post('/ai/codex/probe',{},'codex-metadata')
            check('codex_subscription_metadata',probe['auth_type']=='chatgpt'and probe['model_calls']==0)
        else:probe=load(home/'actions/codex-metadata.json')
        body={'analysis_task_id':ANALYSIS,'mode':'independent_review','context_ids':[r['id']for r in chosen]}
        preview=post('/projects/'+SNAPSHOT+'/ai/preview',body,'new-context-preview')
        accepted=post('/projects/'+SNAPSHOT+'/ai',{**body,'provider':'codex_pro','confirm_external':True,
            'context_sha256':preview['transport_sha256'],'expected_settings_revision':probe['revision']},'accepted')
        result['ai_job']=accepted['id']
        deadline=time.monotonic()+290
        while time.monotonic()<deadline:
            detail=client.call('/ai/jobs/'+accepted['id'])
            if detail['state']['state']not in{'queued','dispatching','running'}:break
            time.sleep(.5)
        else:raise TimeoutError('D149_AI_WAIT_NO_RETRY')
        save(out/'real-ai-result.json',detail)
        check('new_real_ai_committed',detail['state']['state']=='completed',detail['state'])
        candidates=[f for f in detail['result']['findings']if f['disposition']=='risk_candidate'and
            any(t in f['title']+f['explanation']for t in('反序列化','pickle','YAML','yaml'))and
            any(r['path']=='introduction/views.py'and 202<=r['quote_start_line']<=557 for r in f['references'])]
        check('ai_reports_matching_new_mechanism',bool(candidates))
        # 源码机制已在冻结前开发回归核实，审核不把模型意见或认证装饰器当充分证明。
        finding=candidates[0]
        proposed=post('/ai/jobs/'+accepted['id']+'/propose',{'finding_id':finding['id']},'experience-proposal')
        approved=post('/ai/experiences/'+proposed['experience_id']+'/review',{
            'expected_previous_id':proposed['id'],'status':'approved','origin':'delegated_source_review','days':90,
            'note':'用户委托新增反序列化规则。已核固定PyGoat Cookie/Base64/pickle与上传/YAML Loader原位；不是独立人工结论或实际执行证明。',
            'refinement':{'kind':'risk_pattern','recipe_ids':[recipes.DESERIALIZATION_ID],
                'conditions':['仅对闭合请求来源和准确pickle或不安全YAML Loader身份提出条件候选。',
                    'Base64/编码非认证；须复核部署入口、权限、输入完整性及库版本。'],
                'exceptions':['safe_load/SafeLoader并非危险sink；其结果仍可携带原输入。',
                    '默认/动态Loader、项目遮蔽、跨文件包装和运行条件未知保留缺口；不确认执行。']}},'experience-approved')
        check('experience_explicitly_bound_to_new_recipe',approved['rule_recipe_ids']==[recipes.DESERIALIZATION_ID])
        view=client.call('/ai/rules');recipe=next(r for r in view['recipes']if r['id']==recipes.DESERIALIZATION_ID)
        draft=post('/ai/rules/drafts',{'experience_version':approved['id'],'recipe_id':recipes.DESERIALIZATION_ID,
            'expected_recipe_sha256':recipe['recipe_sha256']},'new-draft')
        evaluated=post('/ai/rules/drafts/'+draft['id']+'/evaluate',{'expected_draft_sha256':draft['sha256']},'internal-evaluation')
        check('new_internal_positive_normal_gap_cases',evaluated['passed']and evaluated['counts']['total']==32,evaluated['counts'])
        trial=post('/ai/rules/drafts/'+draft['id']+'/trial',{'snapshot_id':SNAPSHOT,'expected_draft_sha256':draft['sha256']},'new-source-trial')
        hits={(r['path'],r['start_line'],r['destination'])for r in trial['candidates']}
        check('real_development_missing_chains_now_detected',
              ('introduction/views.py',211,'pickle.loads')in hits and('introduction/views.py',551,'yaml.load')in hits,
              {'hits':sorted(hits),'gaps':len(trial['gaps'])})
        # 独立组先准备oracle再开首评；不把本轮开发PyGoat伪装成独立来源。
        oracle_path=ROOT/'runtime/d149/independent/oracle-freeze.json'
        oracle_deadline=time.monotonic()+300
        while not oracle_path.exists()and time.monotonic()<oracle_deadline:
            # 独立线正在按冻结后源码制定预期；只等待文件提交，不读取其中间草稿或输出。
            time.sleep(.5)
        independent=load(oracle_path)
        check('independent_oracle_bound_before_first_evaluation',independent['analysis_engine_sha256']==seal['engine_sha256']and
              independent['detector_output_read_before_oracle']is False and len(independent['dataset_inputs'])==2)
        save(out/'independent-oracle-reference.json',{'path':oracle_path.relative_to(ROOT).as_posix(),
            'sha256':c.digest(oracle_path.read_bytes()),'bytes':oracle_path.stat().st_size})
        external=[]
        for name in independent['dataset_inputs']:
            payload_path=ROOT/name;payload=load(payload_path)
            # 人类可读名称不适合作文件名/幂等键；完整规范摘要既无特殊字符也不截断碰撞。
            payload_id=c.digest(c.encoded(payload))
            dataset=post('/ai/rules/datasets',payload,'external-'+payload_id)
            reviewed=post('/ai/rules/datasets/'+dataset['dataset_id']+'/review',{
                'expected_previous_id':dataset['id'],'status':'approved','origin':'delegated_source_review',
                'note':'规则/模型冻结后才打开固定上游源码，独立线在首次检测前以实际语义制定预期；受托源码审查，不冒充操作员独立声明。',
                'confirm_origin':True,'confirm_oracle':True,'confirm_separation':True},'review-'+payload_id)
            evaluated_external=post('/ai/rules/drafts/'+draft['id']+'/evaluate',{
                'expected_draft_sha256':draft['sha256'],'dataset_version':reviewed['id']},'evaluate-'+payload_id)
            external.append(evaluated_external)
        save(out/'independent-first-evaluations.json',external)
        # 效果可以失败；不得在读了独立输出后改规则/预期求通过，仍完成回读和清理。
        result['independent_evaluations']=[{'id':r['id'],'passed':r['passed'],'counts':r['counts'],
            'unlabelled_candidates':len(r['unlabelled_candidates']),'promotion_eligible':r['promotion_eligible']}for r in external]
        verify_analysis_seal()
        save(out/'browser-target.json',{'origin':server.origin,'snapshot_id':SNAPSHOT,'draft_id':draft['id'],
            'project_name':next(x['name']for x in sources if x['id']==SNAPSHOT),'recipe_id':recipes.DESERIALIZATION_ID,
            'ai_job_id':accepted['id']})
        # 专属新配方页面检查不点击模型、旧配方试用或发布按钮。
        from verify_recipe_browser import browser_check
        browser=browser_check(out)
        check('new_recipe_actual_ui',browser['passed'],browser)
        before_restart=client.call('/ai/rules');jobs=ai_for(server).repo.list('job')
        save(out/'before-restart.json',before_restart)
        first=stop_server(server,thread);server=thread=None;save(out/'first-stop.json',first)
        check('first_service_clean',first['ai_threads_exited']and not first['ai_active']and first['platform_thread_exited'])
        server,thread,client=start_server(store)
        check('new_recipe_results_survive_restart',client.call('/ai/rules')==before_restart)
        check('restart_no_model_dispatch',ai_for(server).repo.list('job')==jobs)
        check('source_and_native_task_counts_unchanged',client.call('/projects')['items']==sources and client.call('/tasks')['items']==tasks)
        result.update(passed=True,status='new_recipe_development_and_independent_effect_recorded',
            experience_version=approved['id'],draft_id=draft['id'],internal_counts=evaluated['counts'],
            development_candidates=sorted(hits),development_gap_count=len(trial['gaps']),
            independent_all_passed=all(r['passed']for r in external),usage=detail['provider_receipt'].get('usage'))
    except Exception as exc:
        result.update(passed=False,status='failed',error_type=type(exc).__name__,error=str(exc)[:800])
        (out/'failure.traceback.txt').write_text(traceback.format_exc(),encoding='utf8')
    finally:
        if server is not None:
            try:cleanup['server']=stop_server(server,thread)
            except Exception as exc:cleanup['server_error']=type(exc).__name__
        if before is not None and store is not None:
            try:
                after=history(store);save(out/'records-after.json',after)
                cleanup['old_records_preserved']=all(all(row in after[k]for row in rows)for k,rows in before.items())
            except Exception as exc:cleanup['history_error']=type(exc).__name__
        if started:
            try:cleanup['database']=env.stop()
            except Exception as exc:cleanup['database_error']=type(exc).__name__
        sys.stderr=previous_stderr;log.close()
        clean=cleanup.get('server',{})
        if not(clean.get('ai_threads_exited')is True and not clean.get('ai_active',True)and
               clean.get('platform_thread_exited')is True and clean.get('requests_drained')is True and
               cleanup.get('old_records_preserved')is True)or any(k.endswith('error')for k in cleanup):
            result.update(passed=False,status='cleanup_or_history_unconfirmed')
        result.update(checks_passed=sum(r['passed']for r in checks),checks_total=len(checks))
        save(out/'cleanup.json',cleanup);save(out/'checks.json',checks);save(out/'result.json',result)
        save(out/'manifest.json',{'files':[{'path':p.relative_to(ROOT).as_posix(),'bytes':p.stat().st_size,
            'sha256':c.digest(p.read_bytes())}for p in sorted(out.rglob('*'))if p.is_file()],'self_excluded':True})
    print(json.dumps({'passed':result['passed'],'result':str(out/'result.json'),'status':result['status']},ensure_ascii=False))
    return 0 if result['passed']else 1


if __name__=='__main__':raise SystemExit(main())
