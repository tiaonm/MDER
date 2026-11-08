# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Project-level first phase: real native, existing registered sources, HTTP/UI."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
import argparse,base64,getpass,json,subprocess,sys,threading,time,traceback,uuid
from pathlib import Path
import urllib.error
import xml.etree.ElementTree as ET
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT));sys.path.insert(0,str(working_path(ROOT, 'verification')))
import psutil
from engine_protocol.rules import digest,canonical
from engine_protocol.project import unbundle
from product_console.environment import Environment
from product_console.store import Store
from product_console.server import ConsoleServer
from product_console.local_projects import save_new
from product_console.security import contracts as c,task_records as records
from product_console.security.native_tool import IMAGE
from product_console.security.docker_cli import executable_sha
from d108_platform import WORKSPACE,Client,start,wait,listing,old_identity
from d111_compare import identity,expected_matches
from d111_scope import frozen_subset,compare
from d112_prepare import HOME,ref,put,current_source,source_ref
from d112_native import oracle,run as native,grade,PACK
OLD_TASKS=('st-4c1a2206f03155d083d92b4bfba1b1ac','st-d731ea7eb11a5f6e9636fe8918bc0ce5','st-1bf93d227faa5520a19c0e3d2632cacc')
CONTROLS='st-0b71e216f7975f56b1b8452d99df645d'
def read(p):return json.loads(Path(p).read_bytes())
def freeze(label,engineering,artifact_label=None):
    comp=ROOT/'runtime/security/native-engine/v1/compositions'/label
    e=read(HOME/engineering/'result.json');assert e['ok']
    artifact_label=artifact_label or label
    assert artifact_label.startswith('d112-')and all(x.isalnum()or x in '-_'for x in artifact_label)
    op=HOME/(artifact_label+'-oracle.json');put(op,oracle())
    files=[]
    for folder in ('product_console/security','security_engine/rules','security_engine/project','engine_protocol/project','frontend/src/security','rules/native-source/0.2.0-rc1'):
        # 当前来源从迁移目录读取；绑定仍用logical键，不改旧binding或其摘要。
        source=current_source(folder)
        files.extend(source_ref(folder+'/'+p.relative_to(source).as_posix())for p in sorted(source.rglob('*'))if p.is_file()and '__pycache__'not in p.parts)
    files.extend(source_ref(n)for n in ('product_console/__init__.py','product_console/static/security.js','product_console/static/security.css','frontend/build-meta.json'))
    files.extend(source_ref(n)for n in ('verification/d112_prepare.py','verification/d112_native.py','verification/d112_platform.py','verification/d112_engineering.py','verification/d112_browser.mjs','verification/d112_cases.py','verification/test_d112_project.py','verification/test_d112_views.py','tools/native_rules_v2/d112_standalone.py'))
    binding={'schema':'d112-binding/1','files':files,'composition_manifest':ref(comp/'composition-manifest.json'),'oracle':ref(op),
      'engineering':ref(HOME/engineering/'result.json'),'baseline_installation':ref(HOME/'before/runtime/security/native-engine/v1/installation.json'),
      'old_originals':ref(HOME/'old-originals.json'),'registered_controls_oracle':ref(ROOT/'runtime/d111/nosql-template-20261103-v1/d111-candidate-r7-oracle.json'),
      'old_task_requests':[ref(records.folder(ROOT,t)/'request.json')for t in (*OLD_TASKS,CONTROLS)],
      'minimum_windows_bytes':4294967296,'minimum_linux_bytes':2147483648,'file_ms':5000,
      'budget':{'docker_calls':220,'cleanup_reserve':20,'image_builds':0,'run_seconds':7200},
      'source_execution':False,'target_apps_started':False,'model_calls':0,'new_source_registration':False}
    bp=HOME/(artifact_label+'-binding.json');put(bp,binding)
    archive=HOME/(artifact_label+'-authors')
    for row in files:
        p=archive/row['path'];p.parent.mkdir(parents=True,exist_ok=True);save_new(p,current_source(row['path']).read_bytes())
    print(json.dumps(ref(bp)));return bp
def verify(b):
    # 只有作者源文件映射；冻结composition/原件/历史任务继续核原位置。
    for row in b['files']:
        assert source_ref(row['path'])==row,'BOUND_MEMBER_CHANGED:'+row['path']
    for row in [b[k]for k in ('composition_manifest','oracle','engineering','baseline_installation','old_originals','registered_controls_oracle')]+b['old_task_requests']:
        assert ref(ROOT/row['path'])==row,'BOUND_MEMBER_CHANGED:'+row['path']
    folder=(ROOT/b['composition_manifest']['path']).parent
    for row in read(folder/'composition-manifest.json')['files']:
        p=folder/row['path'];assert p.stat().st_size==row['bytes']and c.digest(p.read_bytes())==row['sha256'],'COMPOSITION_CHANGED:'+row['path']
def docker_count(extra=()):
    paths=set(HOME.glob('component-*'))
    ids=set(extra)
    for p in HOME.glob('run-*/tasks.json'):ids.update(read(p))
    paths.update(records.folder(ROOT,t)for t in ids)
    return sum(len(list((p/'management').glob('*.intent.json')))for p in paths)
def install(comp,out):
    current=ROOT/'runtime/security/native-engine/v1/installation.json';old=read(current)
    assert old['image_id']==IMAGE and old['docker_sha256']==executable_sha()
    pack=comp/'rules'/PACK
    v={k:old[k]for k in ('schema','image_id','docker_sha256')}
    v.update({'composition_path':comp.relative_to(ROOT).as_posix(),'composition_sha256':c.digest((comp/'composition-manifest.json').read_bytes()),
      'rule_pack':PACK,'rule_pack_sha256':digest(read(pack/'rules.json')),'model_pack_sha256':digest(read(pack/'models.json')),
      'admission':'engineering_only','engineering_workspaces':[WORKSPACE],'notice':'D112项目分析范围验收，未通过前不默认准入。'})
    current.write_bytes(c.encoded(v));put(out/'installation-engineering.json',v)
def old_files():
    failures=[]
    rows=read(HOME/'old-originals.json')
    for row in rows:
        p=ROOT/row['path']
        if not p.is_file()or ref(p)!=row:failures.append(row['path'])
    return {'checked':len(rows),'changed':failures}
def run(binding_file,agent=False):
    b=read(binding_file);verify(b);comp=(ROOT/b['composition_manifest']['path']).parent
    out=HOME/('run-'+time.strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:6]);out.mkdir(exist_ok=False)
    started=time.monotonic();checks=[];tasks=[];success=False;deferred=False;server=None;thread=None;root_server=None;root_thread=None
    env=Environment(ROOT);db_started=False;current=ROOT/'runtime/security/native-engine/v1/installation.json';pointer=current.read_bytes()
    put(out/'installation-before.json',read(current));put(out/'binding-ref.json',ref(binding_file))
    service_log=(out/'service.stderr.log').open('x',encoding='utf8');stderr=sys.stderr
    def check(name,ok,details=None):
        row={'name':name,'ok':bool(ok),'details':details};checks.append(row);put(out/('check-'+str(len(checks)).zfill(3)+'.json'),row)
        if not ok:raise AssertionError(name+':'+str(details)[:1200])
    def guard():
        verify(b);assert time.monotonic()-started<b['budget']['run_seconds']and docker_count(tasks)<200,'D112_BUDGET_RESERVE'
    def error(client,url,expected,body=None):
        try:client.call(url,body);return False
        except urllib.error.HTTPError as exc:return exc.code in expected
    try:
        samples=[];deadline=time.monotonic()+(15 if agent else 1200)
        while True:
            free=psutil.virtual_memory().available
            absent=agent or not any((p.info['name']or'').lower()=='codex.exe'for p in psutil.process_iter(['name']))
            samples.append({'at':time.time(),'available_bytes':free,'codex_absent_required':not agent,'codex_absent':bool(absent)})
            if free>=4294967296 and absent:break
            if time.monotonic()>=deadline:raise RuntimeError('RESOURCE_DEFERRED_NO_NATIVE_ADMISSION')
            time.sleep(2)
        put(out/'resource-wait.json',samples)
        rows=read(ROOT/b['oracle']['path']);sources={r['path']:base64.b64decode(r['source_base64'],validate=True)for r in rows}
        from d112_cases import unsupported
        component_refs=[]
        for suffix,chosen,meta in (('full',rows,unsupported()),('no-findings',[r for r in rows if r['path']in ('project/no_findings/main.py','project/bom/main.py')],{})):
            guard()
            prior=next((p for p in sorted(HOME.glob('component-*'),reverse=True)if (p/'grade.json').is_file()and
                read(p/'grade.json')['ok']and read(p/'grade.json')['composition_sha256']==b['composition_manifest']['sha256']and
                read(p/'grade.json')['scope_files']==len(chosen)and
                read(p/'grade.json').get('stdout_sha256')==digest((p/'stdout.json').read_bytes())and
                read(p/'grade.json').get('inventory_sha256')==digest((p/'job/inventory.json').read_bytes())),None)
            if prior:
                component_refs.append({'path':prior.relative_to(ROOT).as_posix(),'execution':'reused_same_composition','grade':ref(prior/'grade.json')})
            else:
                label='component-'+suffix+'-'+time.strftime('%H%M%S')+'-'+uuid.uuid4().hex[:4]
                value=native(label,comp.name,{r['path']:sources[r['path']]for r in chosen},meta)
                check('native_'+suffix+'_produced',value is not None)
                check('native_'+suffix+'_graded',grade(HOME/label,value,chosen,suffix=='no-findings'))
                component_refs.append({'path':(HOME/label).relative_to(ROOT).as_posix(),'execution':'new','grade':ref(HOME/label/'grade.json')})
        put(out/'components.json',component_refs)
        state=env.status();put(out/'database-before.json',state)
        if state['state']!='running':put(out/'database-start.json',env.start());db_started=True
        root_store=Store.from_root(ROOT,getpass.getuser());before=old_identity(root_store);put(out/'root-history-before.json',before)
        store=Store(root_store.connection,WORKSPACE,getpass.getuser());check('actual_role',store.healthy()['role']=='d9_console')
        server=ConsoleServer(('127.0.0.1',0),ROOT,store=store);sys.stderr=service_log
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start();client=Client(server)
        original_count=len(client.call('/projects')['items']);initial=client.call('/tasks')['items']
        capacity=client.call('/policy');put(out/'capacity.json',{'projects':original_count,'tasks_before':len(initial),'policy':capacity,'new_uploads':0,'quota_changed':False})
        check('task_capacity_before_admission',len(initial)+4<=50)
        oldreq=read(records.folder(ROOT,OLD_TASKS[1])/'request.json');sid=oldreq['snapshot']['id'];base='/projects/'+sid+'/analysis'
        check('old_run_explicit_no_map',error(client,base+'/'+OLD_TASKS[1]+'/plans/0',{409}))
        cancelled=next((r for r in initial if r.get('engine')=='native-sast'and r['status']=='cancelled'),None)
        if cancelled:
            check('cancelled_not_normal_map',error(client,'/projects/'+cancelled['snapshot_id']+'/analysis/'+cancelled['id']+'/plans/0',{409}))
        install(comp,out);selected=[r['id']for r in read(comp/'rules'/PACK/'rules.json')['rules']]
        targets=[];comparisons=[]
        for old_tid in (CONTROLS,*OLD_TASKS):
            guard();old=read(records.folder(ROOT,old_tid)/'request.json');snapshot=client.call('/projects/'+old['snapshot']['id'])['snapshot']
            task=start(client,snapshot,selected);tasks.append(task['id'])
            if (out/'tasks.json').exists():(out/'tasks.json').write_bytes(c.encoded(tasks))
            else:put(out/'tasks.json',tasks)
            end=wait(client,task['id']);check('normal_'+task['id'],end['status']=='completed',{'status':end['status'],'failure':end.get('error')})
            raw,a=unbundle(read(records.folder(ROOT,task['id'])/'stdout.json'))
            if old_tid==CONTROLS:
                subset=frozen_subset(snapshot['files'],rows);projection=compare(subset,raw);put(out/'registered171.json',projection)
                check('registered171_exact_sources',len(projection)==171 and {r['path']:r for r in subset}=={r['path']:r for r in read(ROOT/b['registered_controls_oracle']['path'])})
                check('registered171_expected',all(r['ok']for r in projection),[r for r in projection if not r['ok']])
            else:
                older=read(records.folder(ROOT,old_tid)/'stdout.json');previous={identity(r):r for r in older['observations']};fresh={identity(r):r for r in raw['observations']}
                retained=[{'identity':list(k),'old_fingerprint':r['fingerprint'],'new_fingerprint':fresh[k]['fingerprint']if k in fresh else None,'status':'retained'if k in fresh else 'missing'}for k,r in previous.items()]
                check('old_candidates_retained_'+old_tid,all(r['status']=='retained'for r in retained),{'old':len(previous),'new':len(fresh)})
                added=[r for k,r in fresh.items()if k not in previous]
                comparisons.append({'old_task':old_tid,'new_task':task['id'],'snapshot_id':snapshot['id'],'old_count':len(previous),'new_count':len(fresh),'comparison':retained,
                    'added':added,'analysis_id':a['id'],'state':a['processing_state'],'coverage':a['coverage'],'gap_count':len(a['gaps']),
                    'cross_file_calls':sum(c['cross_file']for c in a['calls']),'contexts':len(a['contexts']),'execution_rules':a['execution_rules'],'security_confirmation':False})
                if old_tid==OLD_TASKS[1]:
                    check('Node_numeric_source_not_candidate',not expected_matches(raw['observations'],{'rule':'native.nosql','path':'app/data/allocations-dao.js','line':87,'input_path':'app/routes/allocations.js','input_line':14}))
                    check('Node_template_config_retained',expected_matches(raw['observations'],{'rule':'native.templateescape','path':'server.js','line':135,'input_path':None,'input_line':None}))
                targets.append({'origin':server.origin,'snapshot_id':snapshot['id'],'old_task':old_tid,'new_task':task['id'],'project_name':snapshot['name']})
            projectbase='/projects/'+snapshot['id']+'/analysis';view=client.call(projectbase)
            check('project_map_bound_'+task['id'],view['available']and view['task_id']==task['id']and view['dispatch_allowed']is False and view['model_calls']==0)
            check('plans_from_API_'+task['id'],client.call(projectbase+'/'+task['id']+'/plans/0')['total']==9)
            for section in ('files','functions','imports','calls','gaps','contexts'):
                page=client.call(projectbase+'/'+task['id']+'/'+section+'/0')
                check('API_'+section+'_'+task['id'],page['analysis_id']==a['id']and page['total']==len(a[section])and page['summary']['task_id']==task['id'])
            check('map_input_source_counts_'+task['id'],a['coverage']['supported_files']==len(raw['coverage'])and a['coverage']['input_files']==len(snapshot['files']))
            if old_tid!=OLD_TASKS[2]:check('cross_file_static_targets_'+task['id'],any(r['cross_file']for r in a['calls']))
            else:check('third_static_module_or_unknown_boundary',any(i['targets']for i in a['imports'])and bool(a['gaps']))
            check('local_independent_context_'+task['id'],bool(a['contexts'])and any(r['kind']=='independent_review'for r in a['contexts']))
            exported=client.call(projectbase+'/'+task['id']+'/download');check('export_same_doc_'+task['id'],exported==a)
            row=next(r for r in a['calls']if r['span'])
            check('source_location_API_'+task['id'],client.call(projectbase+'/'+task['id']+'/source/'+row['id'])['source']['span']==row['span'])
            check('forged_location_rejected_'+task['id'],error(client,projectbase+'/'+task['id']+'/source/unknown.reference',{404}))
            check('invalid_page_rejected_'+task['id'],error(client,projectbase+'/'+task['id']+'/calls/-1',{400}))
            check('GET_no_execute_flag_'+task['id'],view['execution_enabled']is False)
            listing_view,issues=listing(client,snapshot)
            check('both_old_new_usable_'+task['id'],all(any(r['id']==t and r['usable']for r in listing_view['runs'])for t in (old_tid,task['id'])))
            current_rows=[r for r in issues if any(o['task_id']==task['id']for o in r['occurrences'])]
            check('new_format_candidates_in_issue_list_'+task['id'],len(current_rows)==len(raw['observations']),{'visible':len(current_rows),'raw':len(raw['observations'])})
            for r in current_rows:
                detail=client.call('/projects/'+snapshot['id']+'/findings/'+r['id'])
                check('bound_evidence_'+task['id']+'_'+r['id'],all(o['source_evidence']['available']for o in detail['occurrences']))
            receipt=read(records.folder(ROOT,task['id'])/'container-receipt.json')
            check('original_cleanup_'+task['id'],receipt['exit_confirmed']and receipt['container_removed']and receipt['helpers_exit_confirmed']and receipt['error']is None)
        put(out/'real-comparisons.json',comparisons)
        check('project_capacity_unchanged',len(client.call('/projects')['items'])==original_count)
        before_navigation=sorted(r['id']for r in client.call('/tasks')['items'])
        check('analysis_POST_not_run',error(client,'/projects/'+targets[1]['snapshot_id']+'/analysis',{405},{'run':True}))
        root_server=ConsoleServer(('127.0.0.1',0),ROOT,store=root_store);root_thread=threading.Thread(target=root_server.serve_forever,daemon=True);root_thread.start()
        outsider=Client(root_server)
        check('cross_workspace_project_denied',error(outsider,'/projects/'+targets[1]['snapshot_id']+'/analysis',{403,404}))
        check('cross_snapshot_task_denied',error(client,'/projects/'+targets[0]['snapshot_id']+'/analysis/'+targets[1]['new_task']+'/plans/0',{404}))
        put(out/'browser-target.json',targets[1])
        process=subprocess.run(['node',str(working_path(ROOT, 'verification/d112_browser.mjs')),str(out)],cwd=ROOT,capture_output=True,timeout=180,creationflags=subprocess.CREATE_NO_WINDOW)
        save_new(out/'browser.stdout.log',process.stdout);save_new(out/'browser.stderr.log',process.stderr)
        check('browser_actual_flow',process.returncode==0 and read(out/'browser-result.json')['ok'],read(out/'browser-result.json')if (out/'browser-result.json').exists()else{'exit':process.returncode})
        check('view_and_browser_no_dispatch',before_navigation==sorted(r['id']for r in client.call('/tasks')['items']))
        check('root_history_unchanged',old_identity(root_store)==before)
        old=old_files();put(out/'old-originals-readback.json',old);check('all_old_files_unchanged',not old['changed'],old)
        check('docker_budget_preserved',docker_count(tasks)<=220,{'used':docker_count(tasks),'limit':220})
        verify(b);success=True
    except Exception as exc:
        deferred=type(exc)is RuntimeError and ('RESOURCE_DEFERRED'in str(exc))
        save_new(out/'failure.log',traceback.format_exc().encode('utf8'))
    finally:
        cleanup={'own_database_started':db_started,'target_apps_started':False,'model_calls':0}
        for name,srv,th in (('platform',server,thread),('root_read_only',root_server,root_thread)):
            if srv:
                manager=srv.security_task_manager
                if manager:
                    for f in manager.cancel_flags.values():f.set()
                    for t in manager.threads.values():t.join(30)
                    cleanup[name+'_workers_exited']=not any(t.is_alive()for t in manager.threads.values())
                    if not cleanup[name+'_workers_exited']:success=False
                srv.shutdown();srv.server_close();th.join(10);cleanup[name+'_exited']=not th.is_alive()
                if not cleanup[name+'_exited']:success=False
        if db_started:
            try:cleanup['database_stop']=env.stop()
            except Exception:cleanup['database_stop_error']=traceback.format_exc();success=False
        put(out/'cleanup.json',cleanup)
        sys.stderr=stderr;service_log.close()
        if not success:current.write_bytes(pointer)
        result={'schema':'d112-acceptance/1','status':'passed'if success else'deferred_resource'if deferred else'failed','binding':ref(binding_file),'checks':checks,'tasks':tasks,
            'docker_used':docker_count(tasks),'elapsed_seconds':time.monotonic()-started,'source_execution':False,'target_apps_started':False,'model_calls':0,'cleanup':cleanup}
        put(out/'result.json',result)
        xml=ET.Element('testsuite',name='D112 real project analysis',tests=str(len(checks)),failures=str(sum(not r['ok']for r in checks)))
        for r in checks:
            case=ET.SubElement(xml,'testcase',name=r['name'])
            if not r['ok']:ET.SubElement(case,'failure').text=str(r['details'])
        ET.ElementTree(xml).write(out/'junit.xml',encoding='utf8',xml_declaration=True)
        print(json.dumps({'status':result['status'],'checks':len(checks),'result':str(out/'result.json')},ensure_ascii=False))
    if success:
        v=read(current);receipt={'schema':'security-native-acceptance/v1','status':'passed','source_execution':False,
          **{k:v[k]for k in ('composition_sha256','rule_pack_sha256','model_pack_sha256','image_id')},
          'evidence':[ref(out/'result.json'),b['engineering'],ref(out/'components.json'),ref(out/'registered171.json'),ref(out/'real-comparisons.json'),ref(out/'browser-result.json')]}
        body=c.encoded(receipt);p=ROOT/'runtime/security/native-engine/v1/acceptances'/(c.digest(body)+'.json');save_new(p,body)
        v.update(admission='evaluated',acceptance_receipt=ref(p),acceptance_result=(out/'result.json').relative_to(ROOT).as_posix(),
            notice='D112项目地图/适用规划/静态跨文件/缺口和本地上下文已按具名来源验收；非全部安全覆盖，未运行目标或模型。')
        current.write_bytes(c.encoded(v));put(out/'installation-evaluated.json',v)
    return 0 if success else 1
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--freeze');p.add_argument('--freeze-label');p.add_argument('--engineering');p.add_argument('--binding');p.add_argument('--agent',action='store_true');p.add_argument('--reuse-completed',action='store_true');a=p.parse_args()
    if a.freeze:freeze(a.freeze,a.engineering,a.freeze_label)
    else:raise SystemExit(run(ROOT/a.binding,a.agent))
