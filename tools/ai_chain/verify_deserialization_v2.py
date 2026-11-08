"""D150新版接线和冻结后独立效果验证；不重跑已完成AI/发布链或目标。

动作缓存绑定规范载荷摘要，接续只读已完成提交；失败原件独占保存。
开发回归另走静态原件，不伪造未见资料隔离声明或正式发布资格。
"""
from pathlib import Path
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
from product_console.security.ai.routes import manager_for
from run_chain import start_server,stop_server,history,WORKSPACE
from verify_recipe_browser import browser_check

SNAPSHOT='ss-e0706f54959a5ced806fbd53df68145c'
REUSED_JOB='aij-97c545ea4e8e5898b4379d28ca3608f5'
YAML_FINDING='ai-c2049b42ecd6900eded8b96c159250bb3627c66615f2af34517554867e5a9c9b'


def load(path):
    """只读取准确本地JSON，不跟随资料中的外部URL。"""
    return json.loads(Path(path).read_bytes())


def save(path,value):
    """证据独占写入，错误接续不覆盖首次失败。"""
    with Path(path).open('xb') as stream:
        stream.write(c.encoded(value))


def seal():
    """首次评价前后重核实际算法和公共接线；不接收调用方自报通过。"""
    value=load(ROOT/'runtime/d150/analysis-freeze.json')
    for item in value['files']:
        raw=(ROOT/item['path']).read_bytes()
        if len(raw)!=item['bytes'] or c.digest(raw)!=item['sha256']:
            raise RuntimeError('D150_ANALYSIS_FREEZE_CHANGED:'+item['path'])
    recipe=recipes.recipe(recipes.DESERIALIZATION_V2_ID)
    if value['engine_sha256']!=recipes.identity(recipe):
        raise RuntimeError('D150_IMPLEMENTATION_CHANGED')
    return value,recipe


def main():
    """真实平台只运行新配方；已通过的模型链、旧原生和目标均不派发。"""
    home=ROOT/'runtime/d150/platform-run'
    if sys.argv[1:]==['--execute']:
        home.mkdir(exist_ok=False);(home/'actions').mkdir()
    elif sys.argv[1:]==['--resume']:
        if not (home/'actions').is_dir():raise RuntimeError('D150_NO_RESUME_STATE')
    else:raise SystemExit('Use --execute or --resume; no automatic retries')
    out=home/('attempt-'+time.strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:6]);out.mkdir()
    result={'schema':'d150-rule-effect/1','workflow_passed':False,'independent_effect_passed':False,
        'model_calls':0,'target_started':False,'docker_calls':0,'old_chain_rerun':False,
        'source_imports':0,'production_published':False}
    checks=[];env=Environment(ROOT);started=False;store=server=thread=None;before=None;datasets_before=None;cleanup={}
    old_stderr=sys.stderr;log=(out/'service.stderr.log').open('x',encoding='utf8')

    def check(name,condition,detail=None):
        row={'name':name,'passed':bool(condition),'detail':detail};checks.append(row)
        save(out/('check-%03d.json'%len(checks)),row)
        if not condition:raise AssertionError(name)

    def post(path,body,label):
        # 同标签不能换载荷补结果；缓存中保存准确请求摘要和已提交回执。
        signature=c.digest(c.encoded({'path':path,'body':body}));cached=home/'actions'/(label+'.json')
        if cached.exists():
            row=load(cached)
            if row['request_sha256']!=signature:raise RuntimeError('D150_CACHED_ACTION_CHANGED:'+label)
            return row['result']
        try:value=client.call(path,body,key='d150:'+label)
        except HTTPError as exc:
            raw=exc.read();(out/('http-error-'+label+'.bin')).write_bytes(raw)
            raise RuntimeError('D150_HTTP_'+str(exc.code)+':'+raw.decode('utf8','replace')[:500])from exc
        save(cached,{'request_sha256':signature,'result':value});return value

    try:
        binding,recipe=seal();save(out/'analysis-seal.json',binding)
        oracle=load(ROOT/'runtime/d150/holdout/oracle-freeze.json')
        check('unseen_source_oracle_precedes_first_detector',oracle['analysis_engine_sha256']==binding['engine_sha256'] and
            oracle['detector_output_read_before_oracle']is False)
        save(out/'oracle-reference.json',{'path':'runtime/d150/holdout/oracle-freeze.json',
            'sha256':c.digest((ROOT/'runtime/d150/holdout/oracle-freeze.json').read_bytes()),
            'bytes':(ROOT/'runtime/d150/holdout/oracle-freeze.json').stat().st_size})
        state=env.status();save(out/'database-before.json',state)
        if state['state']!='running':save(out/'database-start.json',env.start());started=True
        base=Store.from_root(ROOT,getpass.getuser());before=history(base);save(out/'records-before.json',before)
        with base.connect()as db:
            datasets_before=db.execute('SELECT workspace,id,payload_sha256 FROM security_rule_dataset_records ORDER BY workspace,id').fetchall()
        save(out/'dataset-records-before.json',datasets_before)
        store=Store(base.connection,WORKSPACE,getpass.getuser());sys.stderr=log
        server,thread,client=start_server(store)
        before_view=client.call('/ai/rules');sources=client.call('/projects')['items'];tasks=client.call('/tasks')['items']
        ai_before=manager_for(server).repo.list('job')
        check('registered_source_still_available',any(row['id']==SNAPSHOT for row in sources))
        # 本次只消费此前已付费、引用已核的YAML意见，不调用模型或重跑D148。
        detail=client.call('/ai/jobs/'+REUSED_JOB)
        finding=next(row for row in detail['result']['findings']if row['id']==YAML_FINDING)
        check('prior_ai_source_reused_not_inferred',finding['disposition']=='risk_candidate')
        proposed=post('/ai/jobs/'+REUSED_JOB+'/propose',{'finding_id':YAML_FINDING},'v2-experience-proposal')
        reviewed=post('/ai/experiences/'+proposed['experience_id']+'/review',{
            'expected_previous_id':proposed['id'],'status':'approved','origin':'delegated_source_review','days':90,
            'note':'D150受托核固定反序列化源码关系并补编码、文件内容和精确依赖版本证据；复用旧AI意见，不是新增推理或独立人工结论。',
            'refinement':{'kind':'risk_pattern','recipe_ids':[recipes.DESERIALIZATION_V2_ID],
                'conditions':['只对准确请求来源、保源转换和确定危险sink输出条件候选。',
                    '版本仅来自同作用域准确依赖原件；不是实际安装或部署证明。'],
                'exceptions':['未知来源、未知Loader/版本冲突、跨函数文件状态和未解析入口保留方法缺口。',
                    '其他语义限制保原位另列，不能宣传任意语言覆盖或已确认执行。']}},'v2-experience-approved')
        draft=post('/ai/rules/drafts',{'experience_version':reviewed['id'],'recipe_id':recipes.DESERIALIZATION_V2_ID,
            'expected_recipe_sha256':c.digest(c.encoded(recipe))},'v2-draft')
        result['draft_id']=draft['id'];result['experience_version']=reviewed['id']
        internal=post('/ai/rules/drafts/'+draft['id']+'/evaluate',{'expected_draft_sha256':draft['sha256']},'v2-internal')
        check('v2_internal_corpus_actual',internal['passed'],internal['counts'])
        trial=post('/ai/rules/drafts/'+draft['id']+'/trial',{'snapshot_id':SNAPSHOT,
            'expected_draft_sha256':draft['sha256']},'v2-registered-source-trial')
        hits={(row['path'],row['start_line'],row['destination'])for row in trial['candidates']}
        check('v2_keeps_development_two_chains',('introduction/views.py',211,'pickle.loads')in hits and
            ('introduction/views.py',551,'yaml.load')in hits,sorted(hits))
        check('other_semantic_limits_preserved_and_separated','coverage_limitations'in trial)
        external=[]
        for item in oracle['dataset_inputs']:
            # 与独立线约定的原件路径均在本轮holdout；不接受任意机器路径。
            relative=c.relative_path(item)
            if not relative.startswith('runtime/d150/holdout/'):raise RuntimeError('D150_HOLDOUT_PATH')
            payload=load(ROOT/relative);label=c.digest(c.encoded(payload))
            dataset=post('/ai/rules/datasets',payload,'external-'+label)
            approved=post('/ai/rules/datasets/'+dataset['dataset_id']+'/review',{
                'expected_previous_id':dataset['id'],'status':'approved','origin':'delegated_source_review',
                'note':'规则和输入接线先冻结，随后首次取此固定来源并在检测前按源码原义冻结预期；是受托参考审查，不是上游标签或操作者独立认证。',
                'confirm_origin':True,'confirm_oracle':True,'confirm_separation':True},'review-'+label)
            evaluated=post('/ai/rules/drafts/'+draft['id']+'/evaluate',{'expected_draft_sha256':draft['sha256'],
                'dataset_version':approved['id']},'evaluate-'+label)
            external.append(evaluated)
        save(out/'independent-first-evaluations.json',external)
        check('independent_effect_recorded_without_relabel',bool(external))
        result['independent_effect_passed']=all(row['passed']for row in external)
        result['independent_evaluations']=[{'id':row['id'],'passed':row['passed'],'counts':row['counts'],
            'unlabelled_candidates':len(row['unlabelled_candidates'])}for row in external]
        seal()
        save(out/'browser-target.json',{'origin':server.origin,'project_name':next(r['name']for r in sources if r['id']==SNAPSHOT),
            'recipe_id':recipes.DESERIALIZATION_V2_ID,'draft_id':draft['id'],'evaluation_id':external[-1]['id'],
            'dataset_version':external[-1]['dataset_version']})
        browser=browser_check(out,script=Path(__file__).with_name('deserialization_v2_browser.mjs'))
        check('v2_materials_and_limits_actual_page',browser['passed'],browser)
        snapshot=client.call('/ai/rules');save(out/'before-restart.json',snapshot)
        stopped=stop_server(server,thread);save(out/'first-stop.json',stopped);server=thread=None
        check('first_owned_service_exited',stopped['ai_threads_exited']and not stopped['ai_active']and
            stopped['platform_thread_exited']and stopped['requests_drained']and stopped['listener_closed'])
        server,thread,client=start_server(store)
        check('v2_persisted_result_readback',client.call('/ai/rules')==snapshot)
        check('no_new_ai_inference_or_auto_rerun',manager_for(server).repo.list('job')==ai_before)
        check('source_capacity_and_native_tasks_unchanged',client.call('/projects')['items']==sources and client.call('/tasks')['items']==tasks)
        check('old_release_channels_unchanged',client.call('/ai/rules')['channels']==before_view['channels'])
        result.update(workflow_passed=True,status='workflow_complete_effect_pass'if result['independent_effect_passed']else
            'workflow_complete_independent_effect_failed',internal_counts=internal['counts'],development_candidates=sorted(hits),
            development_method_gaps=len(trial['gaps']),development_other_limits=len(trial['coverage_limitations']))
    except Exception as exc:
        result.update(status='failed',error_type=type(exc).__name__,error=str(exc))
        (out/'failure.traceback.txt').write_text(traceback.format_exc(),encoding='utf8')
    finally:
        if server is not None:
            try:
                cleanup['server']=stop_server(server,thread)
                stopped=cleanup['server']
                if not(stopped['ai_threads_exited']and not stopped['ai_active']and stopped['platform_thread_exited']and
                       stopped['requests_drained']and stopped['listener_closed']):
                    result['workflow_passed']=False
            except Exception as exc:cleanup['server_error']=repr(exc)
        if before is not None and store is not None:
            try:
                after=history(store)
                check('old_record_ids_and_hashes_preserved',all(all(row in after[k]for row in rows)for k,rows in before.items()))
                with store.connect()as db:
                    datasets_after=db.execute('SELECT workspace,id,payload_sha256 FROM security_rule_dataset_records ORDER BY workspace,id').fetchall()
                check('old_dataset_originals_preserved',all(row in datasets_after for row in datasets_before))
            except Exception as exc:cleanup['history_error']=repr(exc);result['workflow_passed']=False
        if started:
            try:cleanup['database']=env.stop()
            except Exception as exc:cleanup['database_error']=repr(exc);result['workflow_passed']=False
        log.flush();sys.stderr=old_stderr;log.close()
        if cleanup.get('server_error')or cleanup.get('database_error'):result['workflow_passed']=False
        result['checks']=checks;result['result_path']=(out/'result.json').relative_to(ROOT).as_posix()
        save(out/'cleanup.json',cleanup);save(out/'result.json',result)
    print(json.dumps({'workflow_passed':result['workflow_passed'],'independent_effect_passed':result['independent_effect_passed'],
        'result':str(out/'result.json')},ensure_ascii=False))
    return 0 if result['workflow_passed']else 1


if __name__=='__main__':
    raise SystemExit(main())
