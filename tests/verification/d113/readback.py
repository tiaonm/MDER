# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Readback/UI continuation only. No provider inference or source task dispatch."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
import getpass,json,subprocess,sys,threading,time,traceback,uuid
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3];sys.path.insert(0,str(ROOT));sys.path.insert(0,str(working_path(ROOT, 'verification')))
import psutil
from product_console.environment import Environment
from product_console.store import Store
from product_console.server import ConsoleServer
from product_console.security import contracts as c
from product_console.security.ai.routes import manager_for as ai_for
from d108_platform import WORKSPACE,Client,old_identity

HOME=ROOT/'runtime/d113/ai-review-20261103-v1'
PYGOAT='ss-e0706f54959a5ced806fbd53df68145c'
def put(p,v):
    with Path(p).open('xb')as f:f.write(c.encoded(v))

def run():
    out=HOME/('readback-'+time.strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:6]);out.mkdir(exist_ok=False)
    checks=[];server=None;thread=None;process=None;owned={};started=False;env=Environment(ROOT);okay=False;old_stderr=sys.stderr
    log=(out/'service.stderr.log').open('x',encoding='utf8');initial_models=len(list((HOME/'real-dispatch-budget').glob('*.json')))
    def check(name,ok,detail=None):
        row={'name':name,'ok':bool(ok),'detail':detail};checks.append(row);put(out/('check-%03d.json'%len(checks)),row)
        if not ok:raise AssertionError(name+':'+str(detail)[:600])
    def absent(row):
        try:return psutil.Process(row['pid']).create_time()!=row['create_time']
        except psutil.NoSuchProcess:return True
    try:
        if env.status()['state']!='running':put(out/'database-start.json',env.start());started=True
        root_store=Store.from_root(ROOT,getpass.getuser());history=old_identity(root_store)
        store=Store(root_store.connection,WORKSPACE,getpass.getuser());server=ConsoleServer(('127.0.0.1',0),ROOT,store=store)
        sys.stderr=log;recovered=ai_for(server).recover();check('no_startup_rerun',recovered==[]and not ai_for(server).has_active())
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start();client=Client(server)
        jobs=ai_for(server).repo.list('job');before={j['id']:ai_for(server).events(j['id'])[-1]for j in jobs}
        put(out/'states-before.json',before)
        for j in jobs:
            view=client.call('/ai/jobs/'+j['id']);check('readback_'+j['id'],view['state']==before[j['id']])
            if view['result']:
                check('older_passes_keep_source_and_method_'+j['id'],view['result']['confirmed_vulnerabilities']==0 and view['context']['basis']==j['basis'])
        latest=next(j for j in reversed(jobs)if j['snapshot_id']==PYGOAT and before[j['id']]['state']=='completed')
        # Exact replay of an old accepted command must only return the old task,
        # including jobs created before the controller-instance field existed.
        journal=None
        for p in (HOME/'real-dispatch-budget').glob('*.json'):
            if 'aij-'+uuid.uuid5(uuid.NAMESPACE_URL,WORKSPACE+':ai:'+p.stem).hex==latest['id']:journal=p;break
        check('accepted_command_key_retained',journal is not None)
        body={'analysis_task_id':latest['analysis_task_id'],'mode':latest['mode'],'context_ids':latest['context_ids'],
            'provider':latest['provider'],'context_sha256':latest['context_sha256'],'confirm_external':True,
            'expected_settings_revision':latest['settings']['revision']}
        replay=client.call('/projects/'+PYGOAT+'/ai',body,key=journal.stem)
        check('old_accepted_post_is_readback_not_redispatch',replay['id']==latest['id']and ai_for(server).events(latest['id'])[-1]==before[latest['id']]and not ai_for(server).workers)
        # Missing credentials stay a visible error, not a switch or a paid call.
        status=client.call('/ai/status');check('deepseek_still_requires_local_key',not next(r for r in status['providers']if r['provider']=='deepseek_api')['configured'])
        # A different authenticated workspace cannot obtain this workspace's job.
        other=Store(root_store.connection,'d113-readback-other-workspace',getpass.getuser())
        from product_console.security.ai.repository import Repository
        try:Repository(other).get('job',latest['id']);check('cross_workspace_job_blocked',False)
        except StoreError as exc:check('cross_workspace_job_blocked',exc.code=='SECURITY_AI_NOT_FOUND')
        sources=client.call('/projects')['items'];pyjobs=[j for j in jobs if j['snapshot_id']==PYGOAT]
        put(out/'browser-target.json',{'origin':server.origin,'snapshot_id':PYGOAT,'project_name':next(x['name']for x in sources if x['id']==PYGOAT),
            'latest_ai_job':latest['id'],'old_ai_job':next((j['id']for j in pyjobs if before[j['id']]['state']=='failed'and j['id']!=latest['id']),None),
            'check_experience_editors':True})
        with(out/'browser.stdout').open('xb')as stdout,(out/'browser.stderr').open('xb')as err:
            process=subprocess.Popen(['node',str(working_path(ROOT, 'verification/d113/browser.mjs')),str(out)],cwd=ROOT,stdout=stdout,stderr=err,creationflags=subprocess.CREATE_NO_WINDOW)
            parent=psutil.Process(process.pid);owned[parent.pid]={'pid':parent.pid,'create_time':parent.create_time()};deadline=time.monotonic()+180
            while process.poll()is None and time.monotonic()<deadline:
                try:
                    for child in parent.children(recursive=True):owned[child.pid]={'pid':child.pid,'create_time':child.create_time()}
                except psutil.Error:pass
                time.sleep(.1)
            if process.poll()is None:raise TimeoutError('D113_BROWSER_TIMEOUT_NO_RETRY')
        browser=json.loads((out/'browser-result.json').read_bytes());check('actual_final_browser',process.returncode==0 and browser['ok'],browser)
        after={j['id']:ai_for(server).events(j['id'])[-1]for j in ai_for(server).repo.list('job')}
        check('no_job_or_event_changed_by_views',after==before)
        check('no_product_model_dispatch',len(list((HOME/'real-dispatch-budget').glob('*.json')))==initial_models)
        check('root_history_unchanged',old_identity(root_store)==history)
        check('experience_proposals_not_auto_approved',all(x['status']=='pending'for x in client.call('/ai/experiences')['items']))
        okay=True
    except BaseException as exc:put(out/'failure.json',{'error':str(exc),'traceback':traceback.format_exc(),'new_model_calls':0})
    finally:
        # Timeout handling is limited to identities observed under this fresh
        # browser process. Never terminate other Node/Edge/Codex instances.
        if process and process.poll()is None:
            for row in reversed(list(owned.values())):
                if not absent(row):
                    try:psutil.Process(row['pid']).terminate()
                    except psutil.Error:pass
            try:process.wait(timeout=10)
            except subprocess.TimeoutExpired:process.kill();process.wait(timeout=5)
        cleanup={}
        if server:
            cleanup['ai_threads_exited']=ai_for(server).close();cleanup['ai_active']=ai_for(server).has_active()
            if thread and thread.is_alive():server.shutdown();thread.join(timeout=10)
            server.server_close();cleanup.update(listener_closed=True,requests_drained=server.drain(),platform_thread_exited=not thread or not thread.is_alive())
        cleanup['observed_browser_processes']=len(owned);cleanup['browser_remaining']=[r for r in owned.values()if not absent(r)]
        if started and not cleanup.get('ai_active'):
            try:cleanup['database_stop']=env.stop();cleanup['database_data_preserved']=True
            except Exception as exc:cleanup['database_stop_error']=type(exc).__name__
        sys.stderr=old_stderr;log.close()
        passed=okay and not cleanup.get('ai_active')and not cleanup['browser_remaining']and not cleanup.get('database_stop_error')
        put(out/'cleanup.json',cleanup);put(out/'result.json',{'passed':passed,'checks':checks,'cleanup':cleanup,'new_model_calls':0,'old_results_replayed_not_reexecuted':True})
        print(json.dumps({'passed':passed,'checks_passed':sum(r['ok']for r in checks),'checks':len(checks),'result':str(out/'result.json')},ensure_ascii=False))
    return 0 if passed else 1

from product_console.store import StoreError
if __name__=='__main__':raise SystemExit(run())
