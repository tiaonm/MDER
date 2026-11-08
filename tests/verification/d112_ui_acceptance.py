# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""UI-only D112 continuation: real retained evidence, no engine dispatch."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
import argparse,getpass,json,shutil,subprocess,sys,threading,time,traceback,uuid
from pathlib import Path
import xml.etree.ElementTree as ET
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT));sys.path.insert(0,str(working_path(ROOT, 'verification')))
import psutil
from d112_prepare import HOME,ref,put
from d112_platform import read,docker_count,old_files
from d108_platform import WORKSPACE,Client,old_identity
from product_console.environment import Environment
from product_console.store import Store
from product_console.server import ConsoleServer
from product_console.security import contracts as c,task_records as records
from product_console.security.native_tool import installation
PRIOR=HOME/'run-20261103-194309-89e605'
BASELINE=HOME/'d112-candidate-r4-binding.json'
ALLOWED={'frontend/src/security/ProjectAnalysis.jsx','frontend/build-meta.json','product_console/static/security.js',
         'product_console/static/security.css','product_console/__init__.py','tools/native_rules_v2/d112_standalone.py'}
UI_FILES=ALLOWED|{'frontend/src/security/project-analysis-state.mjs','verification/d112_ui_cases.mjs',
                 'verification/d112_ui_browser.mjs','verification/d112_ui_acceptance.py'}
def verify_ref(row):
    p=(ROOT/row['path']).resolve()
    assert p.is_relative_to(ROOT)and ref(p)==row,'BOUND_MATERIAL_CHANGED:'+row['path']
def freeze(label,unit):
    prior=read(BASELINE);unchanged=[r for r in prior['files']if r['path']not in ALLOWED]
    for row in unchanged:verify_ref(row)
    refs=[ref(p)for p in sorted(PRIOR.rglob('*'))if p.is_file()]
    for component in read(PRIOR/'components.json'):
        refs.extend(ref(p)for p in sorted((ROOT/component['path']).rglob('*'))if p.is_file())
    for tid in read(PRIOR/'tasks.json'):
        refs.extend(ref(p)for p in sorted(records.folder(ROOT,tid).rglob('*'))if p.is_file())
    unit_file=HOME/'ui-fix'/unit/'result.json';assert read(unit_file)['ok']and read(unit_file)['tests']==27
    b={'schema':'d112-ui-binding/1','files':[ref(ROOT/n)for n in sorted(UI_FILES)],'unchanged_files':unchanged,
       'prior_binding':ref(BASELINE),'prior_result':ref(PRIOR/'result.json'),'reused_materials':refs,
       'unit_result':ref(unit_file),'platform_version':'0.27.0rc2','composition_manifest':prior['composition_manifest'],
       'minimum_windows_bytes':4294967296,'image_builds':0,'new_native_runs':0,'new_docker_calls':0,
       'parent_docker_limit':220,'source_execution':False,'target_apps_started':False,'model_calls':0}
    path=HOME/(label+'-binding.json');put(path,b)
    for row in b['files']:
        dest=HOME/'ui-fix'/(label+'-authors')/row['path'];dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(ROOT/row['path'],dest)
    print(json.dumps(ref(path)));return path
def verify(b):
    assert b['schema']=='d112-ui-binding/1'and b['new_native_runs']==0 and b['new_docker_calls']==0
    for row in b['files']+b['unchanged_files']+b['reused_materials']+[b[k]for k in ('prior_binding','prior_result','unit_result','composition_manifest')]:verify_ref(row)
    parent=(ROOT/b['composition_manifest']['path']).parent
    for row in read(parent/'composition-manifest.json')['files']:
        p=parent/row['path'];assert p.stat().st_size==row['bytes']and c.digest(p.read_bytes())==row['sha256'],'NATIVE_COMPOSITION_CHANGED'
    prior=read(ROOT/b['prior_result']['path'])
    assert prior['status']=='failed'and len(prior['checks'])==190
    assert [r['name']for r in prior['checks']if not r['ok']]==['browser_actual_flow'],'REUSE_REQUIRES_EXACT_KNOWN_FAILURE'
    assert sum(r['ok']for r in prior['checks'])==189
    for row in read(PRIOR/'components.json'):
        g=read(ROOT/row['grade']['path']);assert g['ok']and g['composition_sha256']==b['composition_manifest']['sha256']
        assert c.digest((ROOT/row['path']/'stdout.json').read_bytes())==g['stdout_sha256']
def run(binding_file,agent=False):
    b=read(binding_file);verify(b)
    out=HOME/('run-ui-'+time.strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:6]);out.mkdir(exist_ok=False)
    checks=[];server=None;thread=None;env=Environment(ROOT);db_started=False;success=False;deferred=False
    current=ROOT/'runtime/security/native-engine/v1/installation.json';pointer=current.read_bytes()
    put(out/'installation-before.json',read(current));put(out/'binding-ref.json',ref(binding_file))
    start=time.monotonic();docker_before=docker_count()
    log=(out/'service.stderr.log').open('x',encoding='utf8');old_stderr=sys.stderr
    def check(name,ok,details=None):
        row={'name':name,'ok':bool(ok),'details':details};checks.append(row);put(out/('check-'+str(len(checks)).zfill(3)+'.json'),row)
        if not ok:raise AssertionError(name+':'+str(details)[:800])
    try:
        samples=[];deadline=time.monotonic()+(15 if agent else 1200)
        while True:
            free=psutil.virtual_memory().available
            absent=agent or not any((p.info['name']or'').lower()=='codex.exe'for p in psutil.process_iter(['name']))
            samples.append({'at':time.time(),'available_bytes':free,'codex_absent_required':not agent,'codex_absent':bool(absent)})
            if free>=b['minimum_windows_bytes']and absent:break
            if time.monotonic()>deadline:raise RuntimeError('RESOURCE_DEFERRED_UI_NOT_STARTED')
            time.sleep(2)
        put(out/'resource-wait.json',samples)
        check('reused_native_and_platform_exact_evidence',True,{'prior_passed_main':189,'native_scope':201,'no_findings_scope':2,'platform_controls':171,'new_engine_runs':0})
        before=env.status();put(out/'database-before.json',before)
        if before['state']!='running':put(out/'database-start.json',env.start());db_started=True
        root_store=Store.from_root(ROOT,getpass.getuser());root_before=old_identity(root_store);put(out/'root-history-before.json',root_before)
        store=Store(root_store.connection,WORKSPACE,getpass.getuser());check('actual_role',store.healthy()['role']=='d9_console')
        server=ConsoleServer(('127.0.0.1',0),ROOT,store=store);sys.stderr=log
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start();client=Client(server)
        old_tasks=sorted(r['id']for r in client.call('/tasks')['items'])
        old_projects=client.call('/projects')['items']
        put(out/'tasks-before.json',old_tasks)
        # Only the approved engineering workspace can use this pending method.
        candidate=read(PRIOR/'installation-engineering.json')
        current.write_bytes(c.encoded(candidate));put(out/'installation-engineering.json',candidate)
        target=read(PRIOR/'browser-target.json');target['origin']=server.origin;put(out/'browser-target.json',target)
        for comparison in read(PRIOR/'real-comparisons.json'):
            sid=comparison['snapshot_id'];view=client.call('/projects/'+sid+'/analysis')
            check('current_map_'+sid,view['task_id']==comparison['new_task']and view['analysis_id']==comparison['analysis_id']and view['current_method'])
            check('legacy_and_current_results_'+sid,all(any(r['id']==tid and r['usable']for r in client.call('/projects/'+sid+'/findings')['runs'])for tid in (comparison['old_task'],comparison['new_task'])))
        owned={}
        with (out/'browser.stdout.log').open('xb')as stdout,(out/'browser.stderr.log').open('xb')as stderr:
            process=subprocess.Popen(['node',str(working_path(ROOT, 'verification/d112_ui_browser.mjs')),str(out)],cwd=ROOT,stdout=stdout,stderr=stderr,creationflags=subprocess.CREATE_NO_WINDOW)
            deadline=time.monotonic()+240
            while process.poll()is None:
                try:
                    parent=psutil.Process(process.pid)
                    for p in [parent,*parent.children(recursive=True)]:
                        try:owned[(p.pid,p.create_time())]={'pid':p.pid,'created':p.create_time(),'name':p.name()}
                        except psutil.NoSuchProcess:pass
                except psutil.NoSuchProcess:pass
                if time.monotonic()>deadline:
                    process.kill();process.wait(10);raise RuntimeError('OWNED_BROWSER_DEADLINE')
                time.sleep(.2)
        def live_owned():
            alive=[]
            for row in owned.values():
                try:
                    if abs(psutil.Process(row['pid']).create_time()-row['created'])<.001:alive.append(row)
                except psutil.NoSuchProcess:pass
            return alive
        for _ in range(10):
            if not live_owned():break
            time.sleep(.5)
        put(out/'browser-processes.json',{'owner_pid':process.pid,'observed':list(owned.values()),'still_present':live_owned()})
        browser=read(out/'browser-result.json')if (out/'browser-result.json').exists()else{'ok':False,'exit_code':process.returncode}
        check('actual_browser_regression',process.returncode==0 and browser['ok'],browser)
        check('owned_browser_processes_exited',not live_owned(),{'observed':len(owned)})
        check('no_new_tasks',old_tasks==sorted(r['id']for r in client.call('/tasks')['items']))
        check('no_new_source_registration',old_projects==client.call('/projects')['items'])
        check('root_history_unchanged',root_before==old_identity(root_store))
        old=old_files();put(out/'old-originals.json',old);check('old17360_unchanged',not old['changed'],{'count':old['checked']})
        check('no_docker_or_native_dispatch',docker_count()==docker_before,{'before':docker_before,'after':docker_count()})
        verify(b);success=True
    except Exception as exc:
        deferred=type(exc)is RuntimeError and 'RESOURCE_DEFERRED'in str(exc)
        (out/'failure.log').write_text(traceback.format_exc(),encoding='utf8')
    finally:
        cleanup={'own_database_started':db_started,'target_apps_started':False,'model_calls':0,'new_native_runs':0}
        if server:
            manager=server.security_task_manager
            if manager:
                for flag in manager.cancel_flags.values():flag.set()
                for worker in manager.threads.values():worker.join(30)
                cleanup['workers_exited']=not any(t.is_alive()for t in manager.threads.values())
                if not cleanup['workers_exited']:success=False
            server.shutdown();server.server_close();thread.join(10);cleanup['platform_exited']=not thread.is_alive()
            if not cleanup['platform_exited']:success=False
        if db_started:
            try:cleanup['database_stop']=env.stop()
            except Exception:cleanup['database_stop_error']=traceback.format_exc();success=False
        put(out/'cleanup.json',cleanup);sys.stderr=old_stderr;log.close()
        if not success:current.write_bytes(pointer)
        result={'schema':'d112-ui-acceptance/1','status':'passed'if success else'deferred_resource'if deferred else'failed',
          'binding':ref(binding_file),'prior_result':b['prior_result'],'reused_main_passed':189,'excluded_prior_failure':'browser_actual_flow',
          'checks':checks,'elapsed_seconds':time.monotonic()-start,'docker_before':docker_before,'docker_after':docker_count(),
          'source_execution':False,'target_apps_started':False,'model_calls':0,'new_native_runs':0,'cleanup':cleanup}
        put(out/'result.json',result)
        xml=ET.Element('testsuite',name='D112 UI continuation',tests=str(len(checks)),failures=str(sum(not r['ok']for r in checks)))
        for row in checks:
            case=ET.SubElement(xml,'testcase',name=row['name'])
            if not row['ok']:ET.SubElement(case,'failure').text=str(row['details'])
        ET.ElementTree(xml).write(out/'junit.xml',encoding='utf8',xml_declaration=True)
        print(json.dumps({'status':result['status'],'checks':len(checks),'result':str(out/'result.json')},ensure_ascii=False))
    if success:
        v=read(current)
        evidence=[ref(out/'result.json'),ref(out/'browser-result.json'),ref(out/'old-originals.json'),ref(out/'cleanup.json'),
          b['prior_binding'],b['prior_result'],b['unit_result']]
        for component in read(PRIOR/'components.json'):
            evidence.extend(ref(ROOT/component['path']/n)for n in ('grade.json','case-comparison.json','stdout.json','container-receipt.json'))
        evidence.extend(ref(PRIOR/n)for n in ('registered171.json','real-comparisons.json','cleanup.json'))
        for tid in read(PRIOR/'tasks.json'):
            evidence.extend(ref(records.folder(ROOT,tid)/n)for n in ('request.json','result.json','stdout.json','container-receipt.json'))
        receipt={'schema':'security-native-acceptance/v1','status':'passed','source_execution':False,
          **{k:v[k]for k in ('composition_sha256','rule_pack_sha256','model_pack_sha256','image_id')},
          'scope':'D112 unchanged r4 native/platform subgroups plus repaired actual UI; prior failed run remains failed','evidence':evidence}
        body=c.encoded(receipt);path=ROOT/'runtime/security/native-engine/v1/acceptances'/(c.digest(body)+'.json')
        path.write_bytes(body)
        v.update(admission='evaluated',acceptance_receipt=ref(path),acceptance_result=(out/'result.json').relative_to(ROOT).as_posix(),
          notice='D112第一大阶段限定范围已验：项目地图/规划/静态跨文件/缺口/本地上下文及界面；原生组复用r4，候选不是确认，未运行目标或AI。')
        current.write_bytes(c.encoded(v));put(out/'installation-evaluated.json',v)
        installation(ROOT)
    return 0 if success else 1
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--freeze');p.add_argument('--unit');p.add_argument('--binding');p.add_argument('--agent',action='store_true');p.add_argument('--reuse-completed',action='store_true');a=p.parse_args()
    if a.freeze:freeze(a.freeze,a.unit)
    else:raise SystemExit(run(ROOT/a.binding,a.agent))
