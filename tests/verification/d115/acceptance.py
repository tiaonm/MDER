# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D115 real review persistence and restart readback; no inference or targets."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
from copy import deepcopy
import getpass,json,os,subprocess,sys,threading,time,traceback,uuid
from pathlib import Path

ROOT=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(working_path(ROOT, 'verification')))
import psutil
from product_console.environment import Environment
from product_console.store import Store,StoreError
from product_console.server import ConsoleServer
from product_console.security import contracts as c
from product_console.security.ai.routes import manager_for as ai_for
from product_console.security.ai.experience import Experiences
from product_console.security.ai.repository import Repository
from d108_platform import Client,WORKSPACE,old_identity

HOME=ROOT/'runtime/d115/stage2-closeout-20261104-v1'
D113=ROOT/'runtime/d113/ai-review-20261103-v1'
REVIEW=ROOT/'runtime/d114/experience-review-20261103-v1/review.json'
PY='aix-b11e547a3e085ef3929b93a157b645a5'
NODE='aix-2a8107f25fce5519a35ac5f24ef0f080'


def put(path,value):
    with Path(path).open('xb')as f:f.write(c.encoded(value))


def ai_identity(store):
    with store.connect()as db:
        return db.execute('SELECT workspace,kind,id,payload_sha256 FROM security_ai_records ORDER BY workspace,kind,id').fetchall()


def states(broker):
    return {j['id']:broker.events(j['id'])for j in broker.repo.list('job')}


def start_server(store):
    server=ConsoleServer(('127.0.0.1',0),ROOT,store=store)
    recovered=ai_for(server).recover()
    if recovered or ai_for(server).has_active():
        server.server_close()
        raise RuntimeError('D115_UNEXPECTED_ACTIVE_AI_NO_NEW_DISPATCH')
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    return server,thread,Client(server)


def stop_server(server,thread):
    broker=ai_for(server);exited=broker.close()
    server.shutdown();thread.join(timeout=10);server.server_close()
    return {'ai_threads_exited':exited,'ai_active':broker.has_active(),
        'requests_drained':server.drain(),'platform_thread_exited':not thread.is_alive(),'listener_closed':True}


def payloads(review_sha):
    note=('用户要求继续完成第二阶段，依D114源码复核，由开发助手受托提交；'
        '不是用户本人独立人工结论，不是确认漏洞或正式规则。'
        '意见原件runtime/d114/experience-review-20261103-v1/review.json，SHA256 '+review_sha+'。')
    return {
        PY:{'expected_previous_id':PY+':1','origin':'delegated_source_review','status':'approved','days':90,
            'note':note+'仅采纳为有条件的源码完整性/权限审查提示，运行时载入和实际权限未知。',
            'refinement':{'kind':'risk_pattern','conditions':[
                '请求或其他不可信数据到服务端持久源码写入具有静态依据；只提出条件性审查候选。',
                '核对实际写入处理函数及网关授权，不能用讨论页面的认证替代处理函数授权。',
                '实际可达性、文件可写权限、载入方式和用户/进程隔离须另有部署证据。'],
                'exceptions':[
                '固定路径不支持路径遍历结论；普通数据文件写入不是同一模式。',
                '明确授权且经核实隔离的编辑/教学功能，应按其权限边界另行判断。',
                '已有import不证明覆盖后重新载入；未证明实际写入或提交内容执行。',
                '当前仅固定源码与准确组合/模型包内的审核提示，不推广为通用已确认缺陷。']}},
        NODE:{'expected_previous_id':NODE+':1','origin':'delegated_source_review','status':'rejected','days':90,
            'note':note+'暂不采用当前风险表述进入复用；保留原候选及真实模型/输入信任缺口，不判为误报。',
            'refinement':{'kind':'model_gap','conditions':[
                'Gruntfile.js第3行已确认exec绑定到child_process.exec；关闭此项源码绑定未知。',
                '开发/维护任务的环境值及参数控制主体、部署/CI调用和权限边界尚待证据。',
                '未证明不可信主体控制输入，不作为通用注入风险经验纳入复用。'],
                'exceptions':[
                '环境变量既不自动等于不可信输入，也不自动等于可信输入。',
                '49个所选JS文件的限定文本检索未识别HTTP调用链，不代表完整调用图或绝对不可达。',
                '否决的是现有经验复用表述，不是否认原候选或确认误报；原缺口和版本保留。']}}
    }


def fresh_readback(out):
    server=thread=None;checks=[];cleanup={};okay=False
    def check(name,ok,detail=None):
        checks.append({'name':name,'ok':bool(ok),'detail':detail})
        if not ok:raise AssertionError(name)
    try:
        expected=json.loads((out/'restart-expectations.json').read_bytes())
        root_store=Store.from_root(ROOT,getpass.getuser())
        store=Store(root_store.connection,WORKSPACE,getpass.getuser())
        server,thread,client=start_server(store);broker=ai_for(server)
        check('fresh_process_identity',os.getpid()!=expected['previous_pid'],os.getpid())
        check('fresh_instance',server.instance_id!=expected['previous_instance_id'])
        history=client.call('/ai/experiences')
        for eid,status in ((PY,'approved'),(NODE,'rejected')):
            row=next(x for x in history['items']if x['experience_id']==eid)
            check('persisted_review_'+eid,row['id']==eid+':2'and row['status']==status
                and row['review_origin']=='delegated_source_review'and row['review_actor']==getpass.getuser())
        check('history_old_versions_preserved',all(broker.repo.get('experience',r['id'])==r for r in expected['old_proposals']))
        check('jobs_and_events_not_restarted',states(broker)==expected['states']and not broker.workers)
        preview=client.call('/projects/'+expected['snapshot_id']+'/ai/preview',expected['preview_payload'])
        check('approved_hint_retrievable_after_restart',[r['id']for r in preview['experiences']]==[PY+':2'])
        check('no_model_dispatch_journal',len(list((D113/'real-dispatch-budget').glob('*.json')))==expected['model_journals'])
        check('normal_workspace_unchanged',old_identity(root_store)==expected['normal_workspace'])
        okay=True
    except BaseException:
        put(out/'restart-failure.json',{'traceback':traceback.format_exc()})
    finally:
        if server:cleanup=stop_server(server,thread)
        passed=okay and cleanup.get('requests_drained')and cleanup.get('platform_thread_exited')and not cleanup.get('ai_active')
        put(out/'restart-result.json',{'passed':bool(passed),'checks':checks,'cleanup':cleanup,'new_model_calls':0})
    return 0 if passed else 1


def run():
    out=HOME/('run-'+time.strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:6]);out.mkdir(exist_ok=False)
    checks=[];server=thread=None;started=False;env=Environment(ROOT);okay=False;cleanup={};owned={}
    log=(out/'service.stderr.log').open('x',encoding='utf-8');old_stderr=sys.stderr
    def check(name,ok,detail=None):
        row={'name':name,'ok':bool(ok),'detail':detail};checks.append(row)
        put(out/('check-%03d.json'%len(checks)),row)
        if not ok:raise AssertionError(name+': '+str(detail)[:400])
    def absent(r):
        try:return psutil.Process(r['pid']).create_time()!=r['create_time']
        except psutil.NoSuchProcess:return True
    try:
        sys.stderr=log
        check('non_native_platform_resource_precheck',psutil.virtual_memory().available>=1610612736,
            {'available_bytes':psutil.virtual_memory().available,'minimum_bytes':1610612736,'native_4GiB_gate_unchanged':True})
        put(out/'database-before.json',env.status())
        if env.status()['state']!='running':put(out/'database-start.json',env.start());started=True
        root_store=Store.from_root(ROOT,getpass.getuser());normal=old_identity(root_store)
        store=Store(root_store.connection,WORKSPACE,getpass.getuser());before_ai=ai_identity(store)
        put(out/'ai-identities-before.json',before_ai)
        server,thread,client=start_server(store);broker=ai_for(server);before_states=states(broker)
        check('retained_five_ai_jobs',len(before_states)==5)
        put(out/'states-before.json',before_states)
        old_proposals=[]
        for eid,filename in ((PY,'proposal-independent_review.json'),(NODE,'proposal-gap_followup.json')):
            row=broker.repo.get('experience',eid+':1')
            original=json.loads((D113/'run-20261103-220732-f7bb19'/filename).read_bytes())
            check('proposal_original_matches_'+eid,row==original)
            old_proposals.append(row)
        review=json.loads(REVIEW.read_bytes());review_sha=c.digest(REVIEW.read_bytes());bodies=payloads(review_sha)
        # Do not overwrite an unexpected concurrent revision. A continuation may
        # replay only this exact idempotent command, never author revision three.
        current={r['experience_id']:r for r in client.call('/ai/experiences')['items']}
        for eid in bodies:
            row=current[eid]
            check('review_baseline_or_exact_own_continuation_'+eid,row['id']==eid+':1'or(
                row['id']==eid+':2'and row['review_origin']=='delegated_source_review'and row['review_note']==bodies[eid]['note']))
        check('D114_review_input_binding',len(review['items'])==2 and review['state']=='source_review_completed')
        for old in old_proposals:
            source=client.call('/ai/jobs/'+old['source_job'])
            check('review_source_still_valid_'+old['experience_id'],source['state']['state']=='completed'
                and source['state']['manifest']['artifacts']['result.json']['sha256']==old['source_result_sha256'])
        put(out/'review-requests.json',bodies)
        for eid,body in bodies.items():
            key='d115-delegated-review-'+eid
            row=client.call('/ai/experiences/'+eid+'/review',body,key=key);put(out/(eid+'-review.json'),row)
            check('append_review_'+eid,row['id']==eid+':2'and row['review_origin']=='delegated_source_review'
                and row['review_actor']==getpass.getuser()and not row['confirmed_vulnerability']and not row['rule_publication'])
            repeat=client.call('/ai/experiences/'+eid+'/review',body,key=key)
            check('idempotent_review_'+eid,repeat==row)
        history=client.call('/ai/experiences');put(out/'experience-history.json',history)
        check('old_and_new_experience_versions',len(history['history'])==4 and {r['id']for r in history['history']}=={x+':'+str(n)for x in(PY,NODE)for n in(1,2)})
        check('old_proposals_not_rewritten',all(broker.repo.get('experience',r['id'])==r for r in old_proposals))
        try:
            client.call('/ai/experiences/'+PY+'/review',bodies[PY],key='d115-stale-version-negative')
            check('stale_review_rejected',False)
        except __import__('urllib.error',fromlist=['HTTPError']).HTTPError as exc:
            raw=exc.read();put(out/'stale-review-reply.json',{'status':exc.code,'body':json.loads(raw)})
            check('stale_review_rejected',exc.code==409)
        pyjob=broker.repo.get('job',old_proposals[0]['source_job'])
        preview_body={'analysis_task_id':pyjob['analysis_task_id'],'mode':pyjob['mode'],'context_ids':pyjob['context_ids']}
        preview=client.call('/projects/'+pyjob['snapshot_id']+'/ai/preview',preview_body)
        put(out/'approved-preview.json',preview)
        check('only_approved_hint_enters_preview',[r['id']for r in preview['experiences']]==[PY+':2'])
        hint=preview['experiences'][0]
        check('review_conditions_exceptions_origin_propagate',hint['review_origin']=='delegated_source_review'
            and hint['review_actor']==getpass.getuser()and hint['conditions']==bodies[PY]['refinement']['conditions']
            and hint['exceptions']==bodies[PY]['refinement']['exceptions']and hint['review_note']==bodies[PY]['note'])
        nj=broker.repo.get('job',old_proposals[1]['source_job'])
        node_preview=client.call('/projects/'+nj['snapshot_id']+'/ai/preview',
            {'analysis_task_id':nj['analysis_task_id'],'mode':nj['mode'],'context_ids':nj['context_ids']})
        check('rejected_and_wrong_language_hints_excluded',node_preview['experiences']==[])
        other=Store(root_store.connection,'d115-other-workspace',getpass.getuser())
        check('other_workspace_experiences_empty',Repository(other).list('experience')==[])
        try:Repository(other).get('experience',PY+':2');check('cross_workspace_row_blocked',False)
        except StoreError as exc:check('cross_workspace_row_blocked',exc.code=='SECURITY_AI_NOT_FOUND')
        status=client.call('/ai/status');put(out/'provider-status.json',status)
        check('only_two_explicit_channels',set(r['provider']for r in status['providers'])=={'codex_pro','deepseek_api'}
            and not status['automatic_fallback']and not status['automatic_dual_run'])
        block_receipt=json.loads((D113/'provider-block-readback.json').read_bytes())
        blocked=[block_receipt['job_id']]if any(r['provider_code']=='cyberPolicy'for r in block_receipt['observed_events'])else[]
        check('provider_block_original_receipt_binding',bool(blocked)and
            c.digest((broker.directory(blocked[0])/'stdout.jsonl').read_bytes())==block_receipt['original_stdout_sha256'])
        check('provider_block_original_still_failed',bool(blocked)and all(before_states[jid][-1]['state']in('failed','provider_blocked')for jid in blocked),blocked)
        sources=client.call('/projects')['items']
        put(out/'browser-target.json',{'origin':server.origin,'project_name':next(x['name']for x in sources if x['id']==pyjob['snapshot_id']),
            'snapshot_id':pyjob['snapshot_id'],'py_title':old_proposals[0]['title'],'node_title':old_proposals[1]['title'],
            'latest_ai_job':pyjob['id']})
        process=None
        try:
            with(out/'browser.stdout').open('xb')as stdout,(out/'browser.stderr').open('xb')as stderr:
                process=subprocess.Popen(['node',str(working_path(ROOT, 'verification/d115/browser.mjs')),str(out)],cwd=ROOT,
                    stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,creationflags=subprocess.CREATE_NO_WINDOW)
                parent=psutil.Process(process.pid);owned[parent.pid]={'pid':parent.pid,'create_time':parent.create_time()}
                deadline=time.monotonic()+180
                while process.poll()is None and time.monotonic()<deadline:
                    try:
                        for child in parent.children(recursive=True):owned[child.pid]={'pid':child.pid,'create_time':child.create_time()}
                    except psutil.Error:pass
                    time.sleep(.1)
                if process.poll()is None:raise TimeoutError('D115_BROWSER_TIMEOUT')
            browser=json.loads((out/'browser-result.json').read_bytes())
            check('actual_browser',process.returncode==0 and browser['ok'],browser)
        finally:
            if process and process.poll()is None:
                for r in reversed(list(owned.values())):
                    if not absent(r):
                        try:psutil.Process(r['pid']).terminate()
                        except psutil.Error:pass
                try:process.wait(timeout=10)
                except subprocess.TimeoutExpired:process.kill();process.wait(timeout=5)
        check('no_ai_job_or_event_changes',states(broker)==before_states and not broker.workers)
        model_journals=len(list((D113/'real-dispatch-budget').glob('*.json')))
        check('product_dispatch_journal_still_five',model_journals==5)
        put(out/'restart-expectations.json',{'previous_pid':os.getpid(),'previous_instance_id':server.instance_id,
            'old_proposals':old_proposals,'states':before_states,'model_journals':model_journals,'normal_workspace':normal,
            'snapshot_id':pyjob['snapshot_id'],'preview_payload':preview_body})
        first_stop=stop_server(server,thread);server=thread=None;put(out/'first-platform-stop.json',first_stop)
        check('first_platform_stopped',first_stop['requests_drained']and first_stop['platform_thread_exited']and not first_stop['ai_active'])
        with(out/'restart.stdout').open('xb')as stdout,(out/'restart.stderr').open('xb')as stderr:
            child=subprocess.run([sys.executable,'-I','-B','-X','utf8',str(Path(__file__)),'--readback',str(out)],
                cwd=ROOT,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,timeout=180,creationflags=subprocess.CREATE_NO_WINDOW)
        restart=json.loads((out/'restart-result.json').read_bytes())
        check('fresh_process_restart_readback',child.returncode==0 and restart['passed'],restart)
        after_ai=ai_identity(store);before_map={(r['workspace'],r['kind'],r['id']):r for r in before_ai}
        after_map={(r['workspace'],r['kind'],r['id']):r for r in after_ai}
        check('all_previous_ai_rows_unchanged',all(after_map.get(k)==v for k,v in before_map.items()))
        allowed={(WORKSPACE,'experience',PY+':2'),(WORKSPACE,'experience',NODE+':2')}
        check('only_two_review_rows_appended',set(after_map)-set(before_map)<=allowed and all(k in after_map for k in allowed))
        check('normal_source_history_unchanged',old_identity(root_store)==normal)
        old=json.loads((HOME/'old-originals.json').read_bytes())
        changed=[r['path']for r in old if not(ROOT/r['path']).is_file()or c.digest((ROOT/r['path']).read_bytes())!=r['sha256']]
        check('previous_file_originals_unchanged',not changed,{'files':len(old),'changed':changed})
        put(out/'external-items.json',{'candidate_review':{'status':'blocked_preserved','job_ids':blocked,'retried':False},
            'deepseek':{'configured':next(r for r in status['providers']if r['provider']=='deepseek_api')['configured'],
                'new_real_calls':0,'real_acceptance':'not_executed_no_credentials_or_new_inference_budget'},
            'stage3_rule_publication':False})
        okay=True
    except BaseException:
        put(out/'failure.json',{'traceback':traceback.format_exc(),'automatic_retry':False,'new_model_calls':0})
    finally:
        if server:cleanup['platform']=stop_server(server,thread)
        cleanup['observed_browser_processes']=len(owned);cleanup['remaining_browser_processes']=[r for r in owned.values()if not absent(r)]
        if started:
            try:cleanup['database_stop']=env.stop();cleanup['database_data_preserved']=True
            except Exception as exc:cleanup['database_stop_error']=type(exc).__name__
        sys.stderr=old_stderr;log.close()
        passed=okay and not cleanup['remaining_browser_processes']and not cleanup.get('database_stop_error')
        put(out/'cleanup.json',cleanup)
        put(out/'result.json',{'passed':bool(passed),'checks':checks,'cleanup':cleanup,'new_product_model_calls':0,
            'target_applications_started':0,'formal_rules_published':False,'external_real_validations_still_incomplete':True})
        print(json.dumps({'passed':bool(passed),'passed_checks':sum(r['ok']for r in checks),'checks':len(checks),'result':str(out/'result.json')},ensure_ascii=False))
    return 0 if passed else 1


if __name__=='__main__':
    raise SystemExit(fresh_readback(Path(sys.argv[2]))if sys.argv[1:2]==['--readback']else run())
