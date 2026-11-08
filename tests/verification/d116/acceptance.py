# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""真实规则工作流验收：只读源码，不调用模型，不自动发布规则。"""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
import getpass,json,subprocess,sys,threading,time,traceback,uuid
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3];sys.path.insert(0,str(ROOT));sys.path.insert(0,str(working_path(ROOT, 'verification')))
import psutil
from product_console.environment import Environment
from product_console.store import Store
from product_console.security import contracts as c
from product_console.security.ai.rule_prepare import prepare
from product_console.security.ai.rule_lifecycle import RuleLifecycle
from product_console.security.ai.routes import manager_for as ai_for
from d108_platform import WORKSPACE,Client,old_identity
from verification.d115.acceptance import start_server,stop_server,ai_identity,states

HOME=ROOT/'runtime/d116/stage3-20261104-v1'
PYGOAT='ss-e0706f54959a5ced806fbd53df68145c'
EXPERIENCE='aix-b11e547a3e085ef3929b93a157b645a5:2'


def put(p,v):
    """原件只新增；同名文件存在时不覆盖。"""
    with p.open('xb')as f:f.write(c.encoded(v))


def browser_check(out):
    """追踪本轮浏览器树的PID和创建时间；失败时不误关已有用户窗口。"""
    owned={};process=None
    def absent(row):
        try:return psutil.Process(row['pid']).create_time()!=row['create_time']
        except psutil.NoSuchProcess:return True
    try:
        with(out/'browser.stdout').open('xb')as stdout,(out/'browser.stderr').open('xb')as stderr:
            process=subprocess.Popen(['node',str(working_path(ROOT, 'verification/d116/browser.mjs')),str(out)],cwd=ROOT,
                stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,creationflags=subprocess.CREATE_NO_WINDOW)
            parent=psutil.Process(process.pid);owned[parent.pid]={'pid':parent.pid,'create_time':parent.create_time()}
            deadline=time.monotonic()+150
            while process.poll()is None and time.monotonic()<deadline:
                try:
                    for child in parent.children(recursive=True):owned[child.pid]={'pid':child.pid,'create_time':child.create_time()}
                except psutil.Error:pass
                time.sleep(.1)
            if process.poll()is None:raise TimeoutError('D116_BROWSER_TIMEOUT')
        return process.returncode,json.loads((out/'browser-result.json').read_bytes())
    finally:
        if process and process.poll()is None:
            for row in reversed(list(owned.values())):
                if not absent(row):
                    try:psutil.Process(row['pid']).terminate()
                    except psutil.Error:pass
            try:process.wait(timeout=10)
            except subprocess.TimeoutExpired:process.kill();process.wait(timeout=5)
        receipt={'observed':list(owned.values()),'remaining':[r for r in owned.values()if not absent(r)]}
        put(out/'browser-cleanup.json',receipt)
        if receipt['remaining']:raise RuntimeError('D116_BROWSER_EXIT_UNKNOWN')


def run():
    out=HOME/('run-'+time.strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:6]);out.mkdir()
    env=Environment(ROOT);started=False;server=thread=None;checks=[];okay=False;cleanup={}
    log=(out/'service.stderr.log').open('x',encoding='utf-8');prior_stderr=sys.stderr
    def check(name,ok,detail=None):
        row={'name':name,'ok':bool(ok),'detail':detail};checks.append(row);put(out/('check-%03d.json'%len(checks)),row)
        if not ok:raise AssertionError(name)
    try:
        sys.stderr=log
        check('bounded_host_review_memory',psutil.virtual_memory().available>=1610612736)
        if env.status()['state']!='running':put(out/'database-start.json',env.start());started=True
        root_store=Store.from_root(ROOT,getpass.getuser());normal=old_identity(root_store)
        store=Store(root_store.connection,WORKSPACE,getpass.getuser());old_ai=ai_identity(store)
        # DDL仅通过本次具名入口显式准备；新旧表互相独立。
        put(out/'schema-prepare.json',prepare(ROOT))
        server,thread,client=start_server(store);broker=ai_for(server);old_states=states(broker)
        view=client.call('/ai/rules');check('rule_schema_ready',view['schema_ready'])
        check('unapproved_experience_not_offered',all(r['id']==EXPERIENCE for r in view['experiences']))
        body={'experience_version':EXPERIENCE,'expected_recipe_sha256':view['recipe_sha256']}
        draft=client.call('/ai/rules/drafts',body,key='d116-real-draft-v1');put(out/'draft.json',draft)
        check('real_experience_bound',draft['experience_version']==EXPERIENCE and not draft['formal_publication'])
        check('draft_replay_not_duplicate',client.call('/ai/rules/drafts',body,key='d116-real-draft-v1')==draft)
        expected={'expected_draft_sha256':draft['sha256']}
        evaluation=client.call('/ai/rules/drafts/'+draft['id']+'/evaluate',expected,key='d116-real-evaluation-v1')
        put(out/'evaluation.json',evaluation)
        check('all_fixed_review_cases_evaluated',evaluation['counts']['total']==12 and len(evaluation['results'])==12)
        check('sealed_review_cases_passed',evaluation['passed'],evaluation['counts'])
        check('internal_cases_not_external_admission',not evaluation['independent_external']and not evaluation['promotion_eligible'])
        # 审核通过的内部资料不能替代外部真值；请求正式发布必须被阻止。
        try:
            client.call('/ai/rules/drafts/'+draft['id']+'/publish',{'evaluation_id':evaluation['id'],
                'expected_draft_sha256':draft['sha256'],'channel':'production','expected_channel_id':None,
                'confirm_publication':True},key='d116-production-negative')
            check('production_without_external_rejected',False)
        except __import__('urllib.error',fromlist=['HTTPError']).HTTPError as exc:
            response=json.loads(exc.read());put(out/'production-negative.json',{'status':exc.code,'body':response})
            check('production_without_external_rejected',exc.code==409 and 'EXTERNAL_REQUIRED'in json.dumps(response))
        trial=client.call('/ai/rules/drafts/'+draft['id']+'/trial',{'snapshot_id':PYGOAT,**expected},key='d116-real-pygoat-trial-v1')
        put(out/'pygoat-trial.json',trial)
        check('real_trial_no_ai_or_execution',trial['source_execution']is False and trial['model_calls']==0 and trial['trial_only'])
        check('real_pygoat_original_gap_now_has_code_write_candidate',any(r['path']=='introduction/apis.py'for r in trial['candidates']),
            {'candidates':len(trial['candidates']),'gaps':len(trial['gaps'])})
        # 位置与原文件SHA关联，由项目只读存储负责原字节核验。
        check('candidate_evidence_locations',all(r['classification']=='candidate_only'and r['source_sha256']
            and r['start_byte']<r['end_byte']and r['evidence']for r in trial['candidates']))
        current=client.call('/ai/rules')
        check('no_automatic_publication',not current['releases']and all(v is None for v in current['channels'].values()))
        check('old_ai_states_untouched',states(broker)==old_states and ai_identity(store)==old_ai)
        put(out/'browser-target.json',{'origin':server.origin,'snapshot_id':PYGOAT,'draft_id':draft['id'],
            'project_name':next(r['name']for r in client.call('/projects')['items']if r['id']==PYGOAT)})
        # 浏览器只读已有结果；禁止该验证文件触发任何POST。
        code,browser=browser_check(out)
        check('actual_rule_browser',code==0 and browser['ok'],browser)
        first=stop_server(server,thread);server=thread=None;put(out/'platform-stop-1.json',first)
        server,thread,client=start_server(store);new=client.call('/ai/rules')
        check('service_restart_keeps_draft_and_evaluation',any(r['id']==draft['id']for r in new['drafts'])
            and any(r['id']==evaluation['id']for r in new['evaluations']))
        check('service_restart_keeps_trial_no_autorun',[r['id']for r in new['runs']]==[r['id']for r in current['runs']]
            and ai_identity(store)==old_ai and states(ai_for(server))==old_states)
        check('normal_workspace_history_unchanged',old_identity(root_store)==normal)
        originals=json.loads((HOME/'old-originals.json').read_bytes())
        changed=[r['path']for r in originals if c.digest((ROOT/r['path']).read_bytes())!=r['sha256']]
        check('old_originals_unchanged',not changed,{'files':len(originals),'changed':changed})
        put(out/'current-view.json',new);okay=True
    except BaseException:put(out/'failure.json',{'traceback':traceback.format_exc(),'product_model_calls':0})
    finally:
        if server:cleanup['platform']=stop_server(server,thread)
        if started:
            try:cleanup['database_stop']=env.stop();cleanup['data_preserved']=True
            except Exception as exc:cleanup['database_stop_error']=type(exc).__name__
        sys.stderr=prior_stderr;log.close()
        passed=okay and not cleanup.get('database_stop_error')
        put(out/'result.json',{'passed':passed,'checks':checks,'cleanup':cleanup,'formal_publication':False,'new_product_model_calls':0})
        print(json.dumps({'passed':passed,'checks':len(checks),'passed_checks':sum(r['ok']for r in checks),'result':str(out/'result.json')},ensure_ascii=False))
    return 0 if passed else 1


if __name__=='__main__':raise SystemExit(run())
