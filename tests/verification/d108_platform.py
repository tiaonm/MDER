# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Actual PostgreSQL + HTTP + native worker integration in a separate workspace."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
import base64
from copy import deepcopy
import getpass
import hashlib
import http.cookiejar
import json
from pathlib import Path
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
import psutil

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT));sys.path.append(str(working_path(ROOT, 'verification')))
from product_console.server import ConsoleServer
from product_console.store import Store
from product_console.security.projects import SecurityProjects
from product_console.security.tasks import manager_for
from product_console.security.findings import Findings
from product_console.security import contracts as c, task_records as records
from product_console.security.native_tool import installation
from product_console.local_projects import save_new
from d108_cases import cases

HOME=ROOT/'runtime/d108/rules-platform-20261103-v1'
WORKSPACE=hashlib.sha256(str(HOME/'platform-workspace').casefold().encode()).hexdigest()
BASE='/api/security/v1'


class Client:
    def __init__(self,server):
        self.server=server;self.origin=server.origin
        self.jar=http.cookiejar.CookieJar();self.opener=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.opener.open(self.origin+'/security',timeout=10).read()
        self.session=self.call('/api/session',absolute=True)
    def call(self,path,body=None,*,key=None,absolute=False,raw=False):
        headers={'Accept':'application/json'}
        if body is not None:headers.update({'Content-Type':'application/json','Origin':self.origin,'X-Console-CSRF':self.session['csrf_token'],'Idempotency-Key':key or str(uuid.uuid4())})
        request=urllib.request.Request(self.origin+(''if absolute else BASE)+path,data=c.encoded(body)if body is not None else None,headers=headers)
        with self.opener.open(request,timeout=90)as response:
            value=response.read()
            return value if raw else json.loads(value)


def upload(client,name,sources,version='D108 authored controls, not real-project oracle'):
    data={p:(v.encode('utf8')if type(v)is str else v)for p,v in sources.items()}
    entries=[{'path':p,'bytes':len(raw),'sha256':c.digest(raw)}for p,raw in sorted(data.items())]
    for old in client.call('/projects')['items']:
        if old['name']==name and old['version_label']==version and old['source_sha256']==c.digest(c.encoded(entries)):
            return old  # Same immutable sources; a repair adds a new run, not a duplicate upload.
    value=client.call('/uploads',{'schema':'security-upload-request/v2','policy_version':'security-intake-policy/v2',
        'name':name,'version_label':version,'files':entries,'excluded':[]})
    for i in range(0,len(entries),100):
        client.call('/uploads/'+value['id']+'/files',{'schema':'security-upload-batch/v1','files':[
            {'path':r['path'],'content_base64':base64.b64encode(data[r['path']]).decode('ascii')}for r in entries[i:i+100]]})
    return client.call('/uploads/'+value['id']+'/commit',{'schema':'security-upload-commit/v1','expected_selection_sha256':value['selection_sha256']})


def start(client,snapshot,selected=None):
    ready=client.call('/projects/'+snapshot['id']+'/native-readiness')
    if selected is not None:ready=client.call('/projects/'+snapshot['id']+'/native-selection',{'schema':'security-native-select-request/v1','selected_rules':selected})
    assert ready['ready'],ready
    if '--reuse-completed' in sys.argv:
        for task in client.call('/tasks')['items']:
            if (task.get('engine')=='native-sast' and task['snapshot_id']==snapshot['id'] and task['status']=='completed'
                and task['observed_status']=='completed' and task['exit_confirmed'] and task['cleanup_state']=='released_evidence_retained'):
                request=client.call('/tasks/'+task['id']+'/artifacts/request.json')
                if (request['specification']==ready['selection']['specification'] and request['selection_sha256']==ready['expected_selection_sha256']
                    and request['plan_sha256']==ready['expected_plan_sha256']):
                    # Explicit acceptance continuation, not a new execution or
                    # a production GET-triggered recovery. Original IDs remain.
                    return task
    # Wait BEFORE admission. This is not a second test run and writes no task
    # until the original resource gate is satisfied in the actual controller.
    deadline=time.monotonic()+300
    while psutil.virtual_memory().available<4294967296:
        if time.monotonic()>=deadline:raise RuntimeError('RESOURCE_DEFERRED_BEFORE_ADMISSION')
        time.sleep(2)
    body={'schema':'security-native-run-request/v1','snapshot_id':snapshot['id'],'expected_plan_sha256':ready['expected_plan_sha256'],
        'expected_selection_sha256':ready['expected_selection_sha256'],'expected_composition_sha256':ready['selection']['specification']['composition_sha256'],
        'selected_rules':ready['selection']['specification']['selected_rules'],'engines':['native-sast'],'local_confirmed':True}
    key=str(uuid.uuid4());task=client.call('/tasks',body,key=key)
    replay=client.call('/tasks',body,key=key)
    assert replay['id']==task['id']
    return task


def wait(client,tid,timeout=1200):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        state=client.call('/tasks/'+tid)
        if state['status'] in records.TERMINAL:
            assert state['observed_status']==state['status'] and state['exit_confirmed'] and state['cleanup_state']=='released_evidence_retained',state
            return state
        if state['observed_status']=='execution_unknown':raise AssertionError(state)
        time.sleep(.15)
    raise AssertionError('TASK_NOT_TERMINAL_WITHIN_BUDGET')


def listing(client,snapshot):
    data=client.call('/projects/'+snapshot['id']+'/findings');items=list(data['items'])
    page=1
    while len(items)<data['total']:
        extra=client.call('/projects/'+snapshot['id']+'/findings?page='+str(page));items.extend(extra['items']);page+=1
    return data,items


def old_identity(store):
    with store.connect()as db:
        objects=db.execute('SELECT id,kind,payload_sha256 FROM security_objects WHERE workspace=%s ORDER BY kind,id',(store.workspace,)).fetchall()
        jobs=db.execute('SELECT id,request_sha256 FROM security_jobs WHERE workspace=%s ORDER BY id',(store.workspace,)).fetchall()
    files=[]
    for job in jobs:
        folder=records.folder(ROOT,job['id'])
        for path in sorted(folder.rglob('*')):
            if path.is_file():files.append({'path':path.relative_to(ROOT).as_posix(),'bytes':path.stat().st_size,'sha256':c.digest(path.read_bytes())})
    return {'objects':objects,'jobs':jobs,'files':files,'sha256':c.digest(c.encoded([objects,jobs,files]))}


def run(label):
    out=HOME/label;out.mkdir(exist_ok=False)
    root_store=Store.from_root(ROOT,getpass.getuser());before=old_identity(root_store)
    save_new(out/'old-history-before.json',c.encoded(before))
    store=Store(root_store.connection,WORKSPACE,getpass.getuser())
    server=ConsoleServer(('127.0.0.1',0),ROOT,store=store)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    checks=[];tasks=[]
    def check(name,condition,details=None):
        row={'name':name,'ok':bool(condition),'details':details};checks.append(row)
        save_new(out/f'check-{len(checks):03d}.json',c.encoded(row))
        if not condition:raise AssertionError(name+':'+str(details)[:300])
    try:
        client=Client(server)
        check('actual_database_role',store.healthy()['role']=='d9_console')
        initial=client.call('/tasks')['items']
        client.call('/catalog')
        check('readiness_GET_no_task',[r['id']for r in initial]==[r['id']for r in client.call('/tasks')['items']])
        controls=upload(client,'D108 规则/函数模型正负对照',{r['path']:r['text']for r in cases()})
        task=start(client,controls);tasks.append(task['id']);state=wait(client,task['id'])
        check('controls_completed_actual_native',state['status']=='completed',state)
        view,items=listing(client,controls)
        check('current_normal_task_usable',next(r for r in view['runs']if r['id']==task['id'])['usable'],view['runs'])
        compared=[]
        for case in cases():
            actual=sorted({r['code']for r in items if r['source']['path']==case['path']})
            compared.append({'id':case['id'],'ok':actual==case['expected_rules'],'expected':case['expected_rules'],'actual':actual})
        save_new(out/'controls-comparison.json',c.encoded(compared))
        check('control_rules_in_real_issue_list',all(r['ok']for r in compared),[r for r in compared if not r['ok']])
        detail=client.call('/projects/'+controls['id']+'/findings/'+items[0]['id'])
        occurrence=detail['occurrences'][0]
        check('candidate_evidence_and_source_location',occurrence['source_evidence']['available']and occurrence['native_evidence']['runtime_trace']is False and occurrence['basis']['model_pack_sha256'])
        raw=client.call('/projects/'+controls['id']+'/findings/'+items[0]['id']+'/occurrences/'+occurrence['id']+'/source',raw=True)
        check('download_exact_source',c.digest(raw)==occurrence['source']['sha256'])
        check('no_security_confirmation',all(x['classification']=='candidate_only'for x in items))
        for original_id in ('ss-b844c3a01af25dd99a4519ab35f753fd','ss-6cc7dd5e85b952358c6890e4be87da6f'):
            projects=SecurityProjects(ROOT,root_store);original=projects.detail(original_id)['snapshot']
            sources={r['path']:projects.sources.read(original['upload_id'],r)for r in original['files']}
            snapshot=upload(client,'D108 真实来源复用 · '+original['name'],sources,original['version_label'])
            check('real_source_set_unchanged_'+original_id,snapshot['source_sha256']==original['source_sha256'])
            save_new(out/(original_id+'-source.json'),c.encoded({'original':SecurityProjects.public(original),'acceptance_snapshot':snapshot}))
            task=start(client,snapshot);tasks.append(task['id']);state=wait(client,task['id'])
            check('real_native_completed_'+original_id,state['status']=='completed',state)
            view,real_items=listing(client,snapshot)
            check('real_results_usable_'+original_id,next(r for r in view['runs']if r['id']==task['id'])['usable'],view['runs'])
            check('real_candidates_present_'+original_id,bool(real_items),{'count':len(real_items)})
            # Every candidate location goes through retained-byte reader validation.
            save_new(out/(original_id+'-findings.json'),c.encoded(view))
            point=client.call('/projects/'+snapshot['id']+'/findings/'+real_items[0]['id'])
            check('real_source_navigation_'+original_id,point['occurrences'][0]['source_evidence']['available'])
        # Large ordinary code inventory holds the real parser long enough to
        # observe running before cancellation; no sleep hidden in engine code.
        source='from flask import request\nimport os\ndef handle():\n    value=request.args.get("value")\n    os.system(value)\n'
        large=upload(client,'D108 运行中取消资料',{f'cancel_units/unit_{i:04d}.py':source for i in range(1200)})
        task=start(client,large);tasks.append(task['id'])
        deadline=time.monotonic()+120
        while time.monotonic()<deadline:
            active=client.call('/tasks/'+task['id'])
            if active.get('running_observed'):break
            if active['status']in records.TERMINAL:raise AssertionError('cancel inventory ended before actual running observed')
            time.sleep(.05)
        check('actual_running_before_cancel',active.get('running_observed')is True,active)
        client.call('/tasks/'+task['id']+'/stop',{'schema':'security-task-control/v1'})
        cancelled=wait(client,task['id'])
        check('cancelled_no_publish',cancelled['status']=='cancelled'and cancelled['result']is None and cancelled['exit_confirmed'],cancelled)
        check('original_container_removed',read_json_bytes(records.folder(ROOT,task['id'])/'container-receipt.json')['container_removed'])
        before_restart=client.call('/tasks');before_findings=listing(client,controls)[1]
        server.shutdown();server.server_close();thread.join(10)
        check('original_platform_thread_exited',not thread.is_alive())
        server=ConsoleServer(('127.0.0.1',0),ROOT,store=store);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start();client=Client(server)
        after_restart=client.call('/tasks')
        check('restart_no_rerun_same_tasks',[(x['id'],x['status'],x['artifacts'])for x in before_restart['items']]==[(x['id'],x['status'],x['artifacts'])for x in after_restart['items']])
        check('restart_issue_identity',[(x['id'],x['occurrence_count'])for x in before_findings]==[(x['id'],x['occurrence_count'])for x in listing(client,controls)[1]])
        after=old_identity(root_store);save_new(out/'old-history-after.json',c.encoded(after))
        check('old_source_results_failures_immutable',before['sha256']==after['sha256'])
        save_new(out/'browser-target.json',c.encoded({'origin':server.origin,'snapshot_id':controls['id'],'workspace':WORKSPACE}))
        # Browser check is launched separately by the supervisor while this
        # controlled server stays alive only if requested by an explicit flag.
        if '--browser' in sys.argv:
            import subprocess
            browser=subprocess.run(['node',str(working_path(ROOT, 'verification/d108_browser.mjs')),str(out)],cwd=ROOT,
                capture_output=True,timeout=120,creationflags=subprocess.CREATE_NO_WINDOW)
            save_new(out/'browser.stdout.log',browser.stdout);save_new(out/'browser.stderr.log',browser.stderr)
            check('browser_completed',browser.returncode==0 and (out/'browser-result.json').is_file() and read_json_bytes(out/'browser-result.json')['ok'],{'exit_code':browser.returncode})
        result={'ok':True,'checks':checks,'tasks':tasks,'workspace':WORKSPACE,'target_apps_started':False,'models_called':False}
        save_new(out/'result.json',c.encoded(result));print(json.dumps({'ok':True,'checks':len(checks),'tasks':tasks},ensure_ascii=False));return 0
    except Exception:
        import traceback
        save_new(out/'failure.log',traceback.format_exc().encode('utf8'))
        save_new(out/'result.json',c.encoded({'ok':False,'checks':checks,'tasks':tasks,'workspace':WORKSPACE}))
        raise
    finally:
        # Only this server's own jobs; never foreign Docker/WSL/app processes.
        manager=server.security_task_manager
        if manager:
            for flag in manager.cancel_flags.values():flag.set()
            for running in manager.threads.values():running.join(timeout=30)
        server.shutdown();server.server_close();thread.join(timeout=10)


def read_json_bytes(path):return json.loads(Path(path).read_bytes())
if __name__=='__main__':raise SystemExit(run(sys.argv[1]))
