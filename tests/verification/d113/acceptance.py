# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Named real provider/platform acceptance. No target, native scan or AI retry."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
import argparse
import getpass
import json
from pathlib import Path
import subprocess
import sys
import threading
import time
import traceback
import uuid
import urllib.error

ROOT=Path(__file__).resolve().parents[3];sys.path.insert(0,str(ROOT));sys.path.insert(0,str(working_path(ROOT, 'verification')))
import psutil
from product_console.environment import Environment
from product_console.store import Store
from product_console.server import ConsoleServer
from product_console.security import contracts as c
from product_console.security.ai.prepare import prepare
from product_console.security.ai.routes import manager_for as ai_for
from d108_platform import WORKSPACE,Client,old_identity
from d112_platform import old_files

HOME=ROOT/'runtime/d113/ai-review-20261103-v1'
PYGOAT='ss-e0706f54959a5ced806fbd53df68145c'
NODEGOAT='ss-21aec73a7fcb56e1853b264fb9be3b76'
GOOF='ss-5b9b8c6c6e4452628ca71cdb53d80cea'

def put(path,value):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('xb')as out:out.write(c.encoded(value))

def run(*,models=False,cancel=False,browser=False,prepare_schema=False):
    out=HOME/('run-'+time.strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:6]);out.mkdir(exist_ok=False)
    checks=[];env=Environment(ROOT);db_started=False;server=None;thread=None;client=None;success=False
    stderr=sys.stderr;log=(out/'service.stderr.log').open('x',encoding='utf8');root_before=None;root_store=None
    launched=[];browser_processes={};old_tasks=None;before_sources=None;pointer=(ROOT/'runtime/security/native-engine/v1/installation.json').read_bytes()
    def check(name,ok,detail=None):
        row={'name':name,'ok':bool(ok),'detail':detail};checks.append(row);put(out/('check-%03d.json'%len(checks)),row)
        if not ok:raise AssertionError(name+': '+str(detail)[:500])
    def expected_error(name,fn,code):
        try:fn();check(name,False,'request unexpectedly accepted')
        except urllib.error.HTTPError as e:
            value=json.loads(e.read());check(name,value.get('error',{}).get('code')==code,{'status':e.code,'error':value.get('error')})
    def wait_job(identity):
        deadline=time.monotonic()+290
        while time.monotonic()<deadline:
            value=client.call('/ai/jobs/'+identity)
            if value['state']['state']not in {'queued','dispatching','running'}:return value
            time.sleep(.5)
        raise TimeoutError('AI_ACCEPTANCE_WAIT_NO_RETRY')
    try:
        available=psutil.virtual_memory().available
        # New AI/platform workload only; the old 4GiB/5s native criteria are NOT changed or exercised.
        check('ai_client_resource_precheck',available>=1536*1024*1024,{'available_bytes':available,'minimum':1536*1024*1024,'old_native_groups_executed':False})
        before=env.status();put(out/'database-before.json',before)
        if before['state']!='running':put(out/'database-start.json',env.start());db_started=True
        root_store=Store.from_root(ROOT,getpass.getuser());root_before=old_identity(root_store);put(out/'root-history-before.json',root_before)
        if prepare_schema:put(out/'schema-prepare.json',prepare(ROOT))
        store=Store(root_store.connection,WORKSPACE,getpass.getuser())
        server=ConsoleServer(('127.0.0.1',0),ROOT,store=store);sys.stderr=log
        recovered=ai_for(server).recover();put(out/'startup-recovery.json',recovered)
        thread=threading.Thread(target=server.serve_forever,daemon=True,name='D113-owned-platform');thread.start();client=Client(server)
        check('actual_role',store.healthy()['role']=='d9_console')
        before_sources=client.call('/projects')['items'];old_tasks=sorted(x['id']for x in client.call('/tasks')['items'])
        status=client.call('/ai/status');check('schema_ready',status['schema_ready']);check('two_provider_routes_only',set(x['provider']for x in status['providers'])=={'codex_pro','deepseek_api'})
        check('no_implicit_provider_fallback',status['automatic_fallback']is False and status['automatic_dual_run']is False)
        with store.connect()as db:
            privileges=db.execute("SELECT has_table_privilege(current_user,'d9_product.security_ai_records','SELECT') AS read,has_table_privilege(current_user,'d9_product.security_ai_records','INSERT') AS append,has_table_privilege(current_user,'d9_product.security_ai_records','UPDATE') AS change,has_table_privilege(current_user,'d9_product.security_ai_records','DELETE') AS remove").fetchone()
        check('append_only_database_permissions',privileges['read']and privileges['append']and not privileges['change']and not privileges['remove'])
        new_jobs_before=[j['id']for j in ai_for(server).repo.list('job')];contexts={};overview={}
        for snapshot in (PYGOAT,NODEGOAT,GOOF):
            value=client.call('/projects/'+snapshot+'/analysis');check('retained_project_map_'+snapshot,value['available'])
            rows=client.call('/projects/'+snapshot+'/ai/regions/'+value['task_id'])['items'];overview[snapshot]=value
            for mode in ('independent_review','gap_followup','candidate_review'):
                matches=[x for x in rows if x['kind']==mode];check('context_type_'+mode+'_'+snapshot,bool(matches))
                # Preview only one selected region. No project-name rule in implementation.
                selected=matches[0];payload={'analysis_task_id':value['task_id'],'mode':mode,'context_ids':[selected['id']]}
                preview=client.call('/projects/'+snapshot+'/ai/preview',payload);contexts[snapshot,mode]=preview
                check('preview_bound_'+mode+'_'+snapshot,preview['basis']['snapshot_id']==snapshot and bool(preview['snippets'])and bool(preview['transport_sha256']))
        put(out/'context-previews.json',[{'snapshot':s,'mode':m,'context':v}for(s,m),v in contexts.items()])
        check('read_and_preview_no_dispatch',[j['id']for j in ai_for(server).repo.list('job')]==new_jobs_before)
        expected_error('cross_project_context_rejected',lambda:client.call('/projects/'+NODEGOAT+'/ai/preview',{'analysis_task_id':overview[NODEGOAT]['task_id'],'mode':'independent_review','context_ids':[contexts[PYGOAT,'independent_review']['selected_contexts'][0]['id']]}),'SECURITY_AI_CONTEXT_SCOPE')
        expected_error('unregistered_provider_rejected',lambda:client.call('/projects/'+PYGOAT+'/ai',{'analysis_task_id':overview[PYGOAT]['task_id'],'mode':'independent_review','context_ids':[contexts[PYGOAT,'independent_review']['selected_contexts'][0]['id']],'provider':'other','context_sha256':contexts[PYGOAT,'independent_review']['transport_sha256'],'confirm_external':True,'expected_settings_revision':0}),'SECURITY_AI_EXTERNAL_CONFIRM')
        deepseek=next(x for x in status['providers']if x['provider']=='deepseek_api')
        check('missing_deepseek_key_visible_not_fake_pass',not deepseek['configured'],{'configured':deepseek['configured'],'real_deepseek_executed':False})
        # Every prior native result remains independently readable with AI disabled.
        for snapshot,count in ((PYGOAT,11),(NODEGOAT,7),(GOOF,2)):
            findings=client.call('/projects/'+snapshot+'/findings?engine=native-sast&run='+overview[snapshot]['task_id'])
            check('native_results_unchanged_'+snapshot,findings['total']==count,{'expected_candidates':count,'actual':findings['total']})
        if models or cancel:
            probe=client.call('/ai/codex/probe',{});put(out/'codex-probe.json',probe)
            check('chatgpt_login_and_model_catalog',probe['auth_type']=='chatgpt'and probe['model_calls']==0 and probe['local_exit_confirmed'])
        if models:
            for snapshot,mode in ((PYGOAT,'independent_review'),(NODEGOAT,'gap_followup'),(PYGOAT,'candidate_review')):
                ctx=contexts[snapshot,mode];journal=HOME/'real-dispatch-budget';journal.mkdir(exist_ok=True)
                if len(list(journal.glob('*.json')))>=6:raise RuntimeError('AI_REAL_TASK_BUDGET_6_REACHED_NO_RETRY')
                call_key='d113-real-'+uuid.uuid4().hex
                put(journal/(call_key+'.json'),{'created_at':time.time(),'mode':mode,'snapshot':snapshot,'retry':False})
                body={'analysis_task_id':ctx['analysis_task_id'],'mode':mode,'context_ids':[x['id']for x in ctx['selected_contexts']],
                    'provider':'codex_pro','context_sha256':ctx['transport_sha256'],'confirm_external':True,'expected_settings_revision':probe['revision']}
                accepted=client.call('/projects/'+snapshot+'/ai',body,key=call_key);launched.append(accepted['id']);put(out/('accepted-'+mode+'.json'),accepted)
                detail=wait_job(accepted['id']);put(out/('real-'+mode+'.json'),detail)
                check('real_model_'+mode,detail['state']['state']=='completed',{'state':detail['state'],'job':accepted['id']})
                check('real_receipt_'+mode,detail['provider_receipt'].get('requests')==1 and detail['provider_receipt'].get('thread_id')and detail['provider_receipt']['provider']=='codex_pro')
                check('source_checked_not_confirmed_'+mode,detail['result']['confirmed_vulnerabilities']==0 and detail['result']['rule_facts_modified']is False)
                check('local_process_exited_'+mode,detail['state']['local_exit_confirmed']is True)
                for name in ('result.json','context.json','process-receipt.json'):
                    raw=client.call('/ai/jobs/'+accepted['id']+'/artifacts/'+name,raw=True)
                    check('artifact_'+mode+'_'+name,c.digest(raw)==detail['state']['manifest']['artifacts'][name]['sha256'])
                if detail['result']['findings']:
                    proposal=client.call('/ai/jobs/'+accepted['id']+'/propose',{'finding_id':detail['result']['findings'][0]['id']})
                    check('actual_platform_proposal_pending_'+mode,proposal['status']=='pending'and not proposal['rule_publication']);put(out/('proposal-'+mode+'.json'),proposal)
        if cancel:
            ctx=contexts[GOOF,'independent_review'];journal=HOME/'real-dispatch-budget';journal.mkdir(exist_ok=True)
            if len(list(journal.glob('*.json')))>=6:raise RuntimeError('AI_REAL_TASK_BUDGET_6_REACHED_NO_RETRY')
            k='d113-real-cancel-'+uuid.uuid4().hex;put(journal/(k+'.json'),{'mode':'cancel','snapshot':GOOF,'retry':False})
            body={'analysis_task_id':ctx['analysis_task_id'],'mode':ctx['mode'],'context_ids':[x['id']for x in ctx['selected_contexts']],
                'provider':'codex_pro','context_sha256':ctx['transport_sha256'],'confirm_external':True,'expected_settings_revision':probe['revision']}
            accepted=client.call('/projects/'+GOOF+'/ai',body,key=k);launched.append(accepted['id']);deadline=time.monotonic()+30
            while time.monotonic()<deadline:
                detail=client.call('/ai/jobs/'+accepted['id'])
                if detail['state']['state']=='running'and detail['state'].get('owner',{}).get('inference_started'):break
                if detail['state']['state']not in {'queued','dispatching','running'}:raise RuntimeError('AI_CANCEL_NOT_RUNNING_NO_RETRY')
                time.sleep(.05)
            check('real_provider_running_before_cancel',detail['state']['state']=='running'and detail['state'].get('owner',{}).get('inference_started'))
            ack=client.call('/ai/jobs/'+accepted['id']+'/cancel',{});put(out/'cancel-ack.json',ack)
            detail=wait_job(accepted['id']);put(out/'cancel-result.json',detail)
            check('real_cancel_local_exit_not_ack',detail['state']['state']=='cancelled'and detail['state']['local_exit_confirmed']is True and detail['state']['provider_remote_cancel_confirmed']is False)
            check('cancel_does_not_publish_partial_result',detail['result']is None)
        if browser:
            put(out/'browser-target.json',{'origin':server.origin,'snapshot_id':PYGOAT,'project_name':next(x['name']for x in before_sources if x['id']==PYGOAT),
                'latest_ai_job':next((j['id']for j in reversed(ai_for(server).repo.list('job',PYGOAT))if ai_for(server).events(j['id'])[-1]['state']=='completed'),None)})
            command=['node',str(working_path(ROOT, 'verification/d113/browser.mjs')),str(out)]
            with(out/'browser.stdout').open('xb')as stdout,(out/'browser.stderr').open('xb')as err:
                process=subprocess.Popen(command,cwd=ROOT,stdout=stdout,stderr=err,creationflags=subprocess.CREATE_NO_WINDOW)
                owner=psutil.Process(process.pid);deadline=time.monotonic()+150
                while process.poll()is None and time.monotonic()<deadline:
                    try:
                        for p in owner.children(recursive=True):browser_processes[p.pid]={'pid':p.pid,'create_time':p.create_time()}
                    except psutil.Error:pass
                    time.sleep(.1)
                if process.poll()is None:raise TimeoutError('AI_BROWSER_TIMEOUT')
            browser_result=json.loads((out/'browser-result.json').read_bytes());check('actual_browser',process.returncode==0 and browser_result['ok'],browser_result)
        # Necessary actual platform restart: no inference is repeated on startup or readback.
        state_before={j['id']:ai_for(server).events(j['id'])[-1]for j in ai_for(server).repo.list('job')}
        server.shutdown();thread.join(timeout=10);check('platform_threads_stopped',not thread.is_alive()and ai_for(server).close())
        server.server_close();check('requests_drained',server.drain())
        server=ConsoleServer(('127.0.0.1',0),ROOT,store=store);recovered=ai_for(server).recover()
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start();client=Client(server)
        state_after={j['id']:ai_for(server).events(j['id'])[-1]for j in ai_for(server).repo.list('job')}
        check('actual_restart_does_not_rerun_or_rewrite',state_before==state_after and recovered==[])
        for identity in launched:
            detail=client.call('/ai/jobs/'+identity);check('restart_readback_'+identity,detail['state']==state_before[identity])
        check('no_new_native_jobs',old_tasks==sorted(x['id']for x in client.call('/tasks')['items']))
        check('no_new_uploads_or_snapshots',before_sources==client.call('/projects')['items'])
        check('native_installation_untouched',pointer==(ROOT/'runtime/security/native-engine/v1/installation.json').read_bytes())
        check('root_history_untouched',root_before==old_identity(root_store))
        old=old_files();put(out/'old-originals-check.json',old);check('old_originals_unchanged',not old['changed'],{'count':old['checked']})
        success=True
    except BaseException as exc:
        response_error=None
        if isinstance(exc,urllib.error.HTTPError):
            try:response_error=json.loads(exc.read())
            except Exception:response_error={'status':exc.code,'body_unavailable':True}
        put(out/'failure.json',{'error':str(exc),'response_error':response_error,'traceback':traceback.format_exc(),'automatic_retry':False})
    finally:
        clean={}
        if server:
            broker=ai_for(server)
            for identity in launched:
                try:
                    if broker.events(identity)[-1]['state']in {'queued','dispatching','running'}:broker.cancel(identity,'d113-finally-'+uuid.uuid4().hex)
                except Exception:pass
            clean['ai_threads_exited']=broker.close();clean['ai_active_or_unknown']=broker.has_active()
            if thread and thread.is_alive():server.shutdown()
            if thread:thread.join(timeout=10)
            server.server_close();clean.update(listener_closed=True,platform_thread_exited=not thread or not thread.is_alive(),requests_drained=server.drain())
        remaining=[]
        for row in browser_processes.values():
            try:
                p=psutil.Process(row['pid'])
                if p.create_time()==row['create_time']:remaining.append(row)
            except psutil.Error:pass
        clean['observed_browser_processes']=len(browser_processes);clean['browser_processes_remaining']=remaining
        if db_started and not clean.get('ai_active_or_unknown'):
            try:clean['database_stop']=env.stop();clean['database_data_preserved']=True
            except Exception as exc:clean['database_stop_error']=type(exc).__name__
        else:clean['database_not_stopped_reason']='not_started_here_or_responsibility_unknown'
        sys.stderr=stderr;log.close();put(out/'cleanup.json',clean)
        passed=success and clean.get('ai_threads_exited',True)and not clean.get('ai_active_or_unknown')and not remaining and not clean.get('database_stop_error')
        result={'schema':'d113-acceptance/1','passed':passed,'checks':checks,'launched_jobs':launched,'cleanup':clean,
            'target_apps_started':False,'new_native_runs':0,'model_calls_budget_consumed':len(list((HOME/'real-dispatch-budget').glob('*.json'))),
            'real_deepseek_executed':False,'AI_accuracy_or_recall':None}
        put(out/'result.json',result);print(json.dumps({'passed':passed,'checks_passed':sum(x['ok']for x in checks),'checks':len(checks),'result':str(out/'result.json')},ensure_ascii=False),flush=True)
    return 0 if passed else 1

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--models',action='store_true');parser.add_argument('--cancel',action='store_true');parser.add_argument('--browser',action='store_true');parser.add_argument('--prepare-schema',action='store_true');args=parser.parse_args()
    raise SystemExit(run(models=args.models,cancel=args.cancel,browser=args.browser,prepare_schema=args.prepare_schema))
