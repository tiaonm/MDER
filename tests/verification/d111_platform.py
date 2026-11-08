# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D111 real source/platform acceptance; NEVER run/import any target source."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
import argparse
import base64
import getpass
import json
from pathlib import Path
import subprocess
import sys
import threading
import time
import traceback
import uuid
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT)); sys.path.insert(0,str(working_path(ROOT, 'verification')))
import psutil
from engine_protocol.rules import digest as pdigest
from product_console.server import ConsoleServer
from product_console.store import Store
from product_console.environment import Environment
from product_console.security import contracts as c, task_records as records
from product_console.security.native_tool import IMAGE
from product_console.security.docker_cli import executable_sha
from product_console.local_projects import save_new
from d108_platform import Client, upload, start, wait, listing, old_identity, WORKSPACE
from d108_cases import cases as first_cases
from d109_cases import cases as second_cases
from d110_cases import cases as third_cases
from d111_cases import cases as fourth_cases
from d111_boundary_cases import cases as boundary_cases, crossfile_cases
from d111_compare import identity,expected_matches
from d111_scope import frozen_subset,compare as compare_controls,complete_layer
from d111_native import run as native_controls

HOME=ROOT/'runtime/d111/nosql-template-20261103-v1'
PACK='native-source/0.1.3-rc3'
BASELINES=('st-c5ceb4b4988d5130b614ff5cd2675afe','st-0ece2525b7395a438b8a6cf841646faf')
ANNOTATED_NODE='st-869d05b381d65bd3b2495ad65f9d268b'
REGISTERED_CONTROLS='st-f92fe2f173e85a4db8dfa9f240f8e1c2'


def read(path):return json.loads(Path(path).read_bytes())
def put(path,value):save_new(path,c.encoded(value))
def ref(path):
    p=Path(path);raw=p.read_bytes()
    return {'path':p.relative_to(ROOT).as_posix(),'bytes':len(raw),'sha256':c.digest(raw)}


def freeze(label,engineering,artifact_label=None):
    engineering_doc=read(HOME/engineering/'result.json')
    composition_ref=ref(ROOT/'runtime/security/native-engine/v1/compositions'/label/'composition-manifest.json')
    assert engineering_doc['ok'] and engineering_doc['composition']==label and engineering_doc['composition_sha256']==composition_ref['sha256']
    oracle=first_cases()+second_cases()+third_cases()+fourth_cases()+boundary_cases()+crossfile_cases()
    oracle=[{**{k:v for k,v in r.items()if k!='text'},'source_base64':base64.b64encode(r['text']if type(r['text'])is bytes else r['text'].encode('utf8')).decode('ascii')}for r in oracle]
    assert len(oracle)==186 and len({r['path']for r in oracle})==186
    artifact_label=artifact_label or label
    assert artifact_label.startswith('d111-') and all(x.isalnum()or x in '-_'for x in artifact_label)
    op=HOME/(artifact_label+'-oracle.json');put(op,oracle)
    third=read(HOME/'third-source/manifest.json');entries=[];excluded=[]
    for row in third['files']:
        reason=c.exclusion_reason(row['path'],version='security-intake-policy/v2',environment_roots=[])
        if row['path'].startswith('exploits/'):
            reason='上游演示执行材料不属于本轮应用源码；固定归档原件保留，不执行。'
        if reason:excluded.append({'path':row['path'],'reason':reason})
        else:entries.append({k:row[k]for k in ('path','bytes','sha256')})
    payload={'schema':'security-upload-request/v2','policy_version':'security-intake-policy/v2',
             'name':'D111 Goof 1.0.1 fixed source','version_label':'1.0.1 / 921250ba01a8e947f280c410eef5c0ea53328710 / source only',
             'files':entries,'excluded':excluded}
    c.manifest(payload);tp=HOME/(artifact_label+'-third-intake.json');put(tp,payload)
    files=[]
    for folder in ('product_console','security_engine/rules','engine_protocol/rules','rules/'+PACK):
        files.extend(ref(p)for p in sorted((ROOT/folder).rglob('*'))if p.is_file()and '__pycache__'not in p.parts)
    files.extend(ref(p)for p in sorted((working_path(ROOT, 'verification')).glob('*d111*.py')))
    files.extend(ref(ROOT/p)for p in ('verification/d111_browser.mjs','tools/native_rules_v2/d111_standalone.py'))
    doc={'schema':'d111-binding/1','files':files,'composition_manifest':composition_ref,
         'oracle':ref(op),'third_intake':ref(tp),'third_manifest':ref(HOME/'third-source/manifest.json'),
         'baseline_installation':ref(HOME/'before/runtime/security/native-engine/v1/installation.json'),
         'engineering':ref(HOME/engineering/'result.json'),
         'registered_controls_request':ref(records.folder(ROOT,REGISTERED_CONTROLS)/'request.json'),
         'registered_controls_oracle':ref(HOME/'d111-candidate-r7-oracle.json'),
         'controls_method':'All186 in exact native harness + registered171 platform projection; no new source registration or quota change',
         'expected_node':[{'rule':'native.nosql','path':'app/data/allocations-dao.js','line':87,'input_path':'app/routes/allocations.js','input_line':16},
                          {'rule':'native.templateescape','path':'server.js','line':135,'input_path':None,'input_line':None}],
         'expected_third':[{'rule':'native.nosql','path':'routes/index.js','line':36,'min_count':2,
                            'source_targets':['express.request.body.username','express.request.body.password']}],
         'forbidden_node':[{'rule':'native.nosql','path':'app/data/allocations-dao.js','line':87,'input_path':'app/routes/allocations.js','input_line':14}],
         'source_execution':False,'target_apps_started':False,'model_calls':0,
         'budget':{'docker_calls':180,'image_builds':0,'run_seconds':7200},
         'minimum_windows_bytes':4294967296,'minimum_linux_bytes':2147483648,'file_ms':5000}
    bp=HOME/(artifact_label+'-binding.json');put(bp,doc)
    archive=HOME/(artifact_label+'-authors')
    for row in files:
        p=archive/row['path'];p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes((ROOT/row['path']).read_bytes())
    print(json.dumps(ref(bp),ensure_ascii=False));return bp


def verify(binding):
    for item in binding['files']+[binding[k]for k in ('composition_manifest','oracle','third_intake','third_manifest','baseline_installation','engineering','registered_controls_request','registered_controls_oracle')]:
        assert ref(ROOT/item['path'])==item,'BINDING_CHANGED:'+item['path']
    base=(ROOT/binding['composition_manifest']['path']).parent
    for item in read(base/'composition-manifest.json')['files']:
        body=(base/item['path']).read_bytes()
        assert len(body)==item['bytes']and c.digest(body)==item['sha256'],'COMPOSITION_CHANGED:'+item['path']
    for item in read(ROOT/binding['third_manifest']['path'])['files']:
        raw=(HOME/'third-source/source'/item['path']).read_bytes()
        assert len(raw)==item['bytes']and c.digest(raw)==item['sha256'],'THIRD_SOURCE_CHANGED:'+item['path']


def docker_count(task_ids=()):
    ids=set(task_ids)
    for p in HOME.glob('run-*/tasks-*.json'):ids.update(read(p))
    dirs={records.folder(ROOT,t)for t in ids}
    dirs.update(p for p in HOME.glob('component-*')if p.is_dir())
    return sum(len(list((p/'management').glob('*.intent.json')))for p in dirs)


def install(composition,out):
    current=ROOT/'runtime/security/native-engine/v1/installation.json';old=read(current)
    assert old['image_id']==IMAGE and old['docker_sha256']==executable_sha()
    pack=composition/'rules'/PACK
    value={k:old[k]for k in ('schema','image_id','docker_sha256')}
    value.update({'composition_path':composition.relative_to(ROOT).as_posix(),'composition_sha256':c.digest((composition/'composition-manifest.json').read_bytes()),
                  'rule_pack':PACK,'rule_pack_sha256':pdigest(read(pack/'rules.json')),'model_pack_sha256':pdigest(read(pack/'models.json')),
                  'admission':'engineering_only','engineering_workspaces':[WORKSPACE],'notice':'D111具名工程工作区，未完成真实来源前不默认准入。'})
    current.write_bytes(c.encoded(value));put(out/'installation-engineering.json',value)


def upload_third(client,binding):
    payload=read(ROOT/binding['third_intake']['path']);selected=c.manifest(payload)
    for old in client.call('/projects')['items']:
        if old['name']==payload['name']and old['version_label']==payload['version_label']and old['selection_sha256']==selected['selection_sha256']:
            return old
    value=client.call('/uploads',payload)
    for at in range(0,len(payload['files']),100):
        client.call('/uploads/'+value['id']+'/files',{'schema':'security-upload-batch/v1','files':[
            {'path':row['path'],'content_base64':base64.b64encode((HOME/'third-source/source'/row['path']).read_bytes()).decode('ascii')}
            for row in payload['files'][at:at+100]]})
    return client.call('/uploads/'+value['id']+'/commit',{'schema':'security-upload-commit/v1','expected_selection_sha256':value['selection_sha256']})


def run(binding_file,agent=False):
    binding=read(binding_file);verify(binding)
    out=HOME/('run-'+time.strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:6]);out.mkdir(exist_ok=False)
    put(out/'binding-ref.json',ref(binding_file));checks=[];tasks=[];started=time.monotonic();success=False
    environment=Environment(ROOT);db_started=False;server=thread=None
    current=ROOT/'runtime/security/native-engine/v1/installation.json';original_pointer=current.read_bytes()
    put(out/'installation-before.json',read(current));stderr_before=sys.stderr
    service_log=(out/'service.stderr.log').open('x',encoding='utf8')
    def check(name,ok,details=None):
        row={'name':name,'ok':bool(ok),'details':details};checks.append(row);put(out/('check-'+str(len(checks)).zfill(3)+'.json'),row)
        if not ok:raise AssertionError(name+':'+str(details)[:500])
    def guard():
        verify(binding);assert time.monotonic()-started<7200 and docker_count(tasks)<160,'D111_BUDGET_WITH_CLEANUP_RESERVE'
    def task_start(client,snapshot,selected):
        guard();task=start(client,snapshot,selected=selected);tasks.append(task['id']);put(out/('tasks-'+str(len(tasks))+'.json'),tasks)
        state=wait(client,task['id']);check('completed_'+task['id'],state['status']=='completed',{'status':state['status'],'exit_code':state.get('exit_code')})
        return task
    try:
        samples=[];deadline=time.monotonic()+(120 if agent else 1200)
        while True:
            free=psutil.virtual_memory().available
            absent=agent or not any(p.info['name'].lower()=='codex.exe'for p in psutil.process_iter(['name'])if p.info['name'])
            samples.append({'at':time.time(),'available_bytes':free,'codex_absent_required':not agent,'codex_absent':bool(absent)})
            if free>=4294967296 and absent:break
            if time.monotonic()>=deadline:raise RuntimeError('RESOURCE_DEFERRED_NO_NATIVE_ADMISSION')
            time.sleep(2)
        put(out/'resource-wait.json',samples)
        guard();oracle=read(ROOT/binding['oracle']['path'])
        component_label='component-full-'+time.strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:6]
        composition=(ROOT/binding['composition_manifest']['path']).parent
        component_code=native_controls(component_label,composition.name,
            {r['path']:base64.b64decode(r['source_base64'],validate=True)for r in oracle})
        component=HOME/component_label
        put(out/'native-controls-ref.json',{'component':component.relative_to(ROOT).as_posix(),
            'exit_code':component_code,'receipt':ref(component/'container-receipt.json')})
        check('native186_actual_output',component_code==0)
        raw=read(component/'stdout.json');rows=compare_controls(oracle,raw)
        put(out/'controls-comparison.json',rows)
        for layer,count in (('original109',109),('authored48',48),('boundary26',26),('CommonJS3',3)):
            chosen=[r for r in rows if r['layer']==layer]
            check('controls_'+layer,complete_layer(rows,layer,count),{'total':len(chosen),'expected_count':count,'failures':[r for r in chosen if not r['ok']]})
        receipt=read(component/'container-receipt.json')
        check('native186_original_cleanup',receipt['exit_confirmed']and receipt['container_removed']and receipt['helpers_exit_confirmed']and receipt['error']is None)
        before_db=environment.status();put(out/'database-before.json',before_db)
        if before_db['state']!='running':put(out/'database-start.json',environment.start());db_started=True
        root_store=Store.from_root(ROOT,getpass.getuser());before=old_identity(root_store);put(out/'root-history-before.json',before)
        store=Store(root_store.connection,WORKSPACE,getpass.getuser());check('actual_database_role',store.healthy()['role']=='d9_console')
        server=ConsoleServer(('127.0.0.1',0),ROOT,store=store);sys.stderr=service_log
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start();client=Client(server)
        from product_console.security.repository import SecurityRepository
        uploads=SecurityRepository(store).list('upload')
        put(out/'source-capacity-readback.json',{'registered':len(uploads),'policy':client.call('/policy'),
            'new_sources_registered':False,'quota_modified':False,'history_deleted':False,
            'method':binding['controls_method']})
        baseline=read(ROOT/binding['baseline_installation']['path']);current.write_bytes(c.encoded(baseline))
        for tid in BASELINES:
            old=read(records.folder(ROOT,tid)/'request.json');view=client.call('/projects/'+old['snapshot']['id']+'/findings?run='+tid)
            check('baseline_usable_'+tid,any(x['id']==tid and x['usable']for x in view['runs']))
        third=upload_third(client,binding);put(out/'third-project.json',third)
        old_rules=[r['id']for r in read(ROOT/baseline['composition_path']/'rules'/baseline['rule_pack']/'rules.json')['rules']]
        baseline_third=task_start(client,third,old_rules);put(out/'third-baseline.json',baseline_third)
        install(composition,out)
        selected=[r['id']for r in read(composition/'rules'/PACK/'rules.json')['rules']]
        prior=read(ROOT/binding['registered_controls_request']['path'])
        controls=client.call('/projects/'+prior['snapshot']['id'])['snapshot']
        subset=frozen_subset(controls['files'],oracle)
        check('registered171_exact_unchanged',len(subset)==171 and
            {r['path']:r for r in subset}=={r['path']:r for r in read(ROOT/binding['registered_controls_oracle']['path'])})
        task=task_start(client,controls,selected);raw=read(records.folder(ROOT,task['id'])/'stdout.json')
        projected=compare_controls(subset,raw);put(out/'platform-controls-comparison.json',projected)
        check('registered171_current_platform_projection',all(r['ok']for r in projected),
              {'total':len(projected),'failures':[r for r in projected if not r['ok']]})
        comparisons=[]
        for old_tid in (*BASELINES,baseline_third['id']):
            old_folder=records.folder(ROOT,old_tid);old_request=read(old_folder/'request.json');old_raw=read(old_folder/'stdout.json');snapshot=old_request['snapshot']
            task=task_start(client,snapshot,selected);now=read(records.folder(ROOT,task['id'])/'stdout.json')
            previous={identity(r):r for r in old_raw['observations']};fresh={identity(r):r for r in now['observations']}
            check('no_same_line_source_collapse_'+old_tid,len(fresh)==len(now['observations'])and len(previous)==len(old_raw['observations']))
            retained=[{'identity':list(k),'old_fingerprint':r['fingerprint'],'new_fingerprint':fresh[k]['fingerprint']if k in fresh else None,'status':'retained'if k in fresh else 'missing'}for k,r in previous.items()]
            added=[r for k,r in fresh.items()if k not in previous]
            value={'old_task':old_tid,'new_task':task['id'],'snapshot_id':snapshot['id'],'old_count':len(previous),'new_count':len(fresh),
                   'old_rule_sha256':old_raw['rule_pack_sha256'],'new_rule_sha256':now['rule_pack_sha256'],
                   'old_model_sha256':old_raw['model_pack_sha256'],'new_model_sha256':now['model_pack_sha256'],
                   'comparison':retained,'added':[{'rule':r['rule_id'],'path':r['source']['path'],'line':r['start']['line'],
                     'input_path':r['input_location']['path']if r['input_location']else None,'input_line':r['input_location']['start']['line']if r['input_location']else None,'fingerprint':r['fingerprint']}for r in added],
                   'analysis_state':now['analysis_state'],'coverage':now['coverage'],'unresolved_gap_count':len(now['gaps']),'security_confirmation':False}
            comparisons.append(value);put(out/('real-comparison-'+old_tid+'.json'),value)
            check('old_candidates_retained_'+old_tid,all(r['status']=='retained'for r in retained),{'old':len(previous),'new':len(fresh)})
            expected=binding['expected_node']if old_tid==BASELINES[1]else binding['expected_third']if old_tid==baseline_third['id']else []
            for item in expected:
                check('expected_'+old_tid+'_'+item['rule'],expected_matches(added,item),{'expected':item,'added':value['added']})
            if old_tid==BASELINES[1]:
                for item in binding['forbidden_node']:
                    check('numeric_query_source_not_reclassified',not expected_matches(now['observations'],item),item)
            if old_tid==baseline_third['id']:
                check('third_plain_context_not_template_code',not any(r['rule_id']=='native.template'for r in now['observations']))
            view,items=listing(client,snapshot)
            check('both_versions_usable_'+old_tid,len([r for r in view['runs']if r['id']in (old_tid,task['id'])and r['usable']])==2)
            matching=[r for r in items if r['basis'].get('model_pack_sha256')==now['model_pack_sha256']and any(x['task_id']==task['id']for x in r['occurrences'])]
            check('new_candidate_count_'+old_tid,len(matching)==len(now['observations']),{'visible':len(matching),'raw':len(now['observations'])})
            for row in matching:
                detail=client.call('/projects/'+snapshot['id']+'/findings/'+row['id'])
                check('evidence_'+task['id']+'_'+row['id'],all(x['source_evidence']['available']and x['basis']['model_pack_sha256']==now['model_pack_sha256']for x in detail['occurrences']))
        put(out/'real-comparisons.json',comparisons)
        after=old_identity(root_store);put(out/'root-history-after.json',after);check('root_old_history_unchanged',before==after)
        for tid in tasks:
            receipt=read(records.folder(ROOT,tid)/'container-receipt.json')
            check('original_container_cleanup_'+tid,receipt['exit_confirmed']and receipt['container_removed']and receipt['helpers_exit_confirmed']and receipt['error']is None,
                  {'exit':receipt['exit_code'],'cid':receipt['container']['id'],'removed':receipt['container_removed']})
        check('docker_budget',docker_count(tasks)<=180,{'used':docker_count(tasks),'limit':180})
        node_snapshot=read(records.folder(ROOT,BASELINES[1])/'request.json')['snapshot']
        put(out/'browser-target.json',{'origin':server.origin,'snapshot_id':node_snapshot['id'],'old_task':ANNOTATED_NODE,
                                      'new_task':comparisons[1]['new_task'],'project_name':'D108 真实来源复用 · NodeGoat v1.4 · 策略v2'})
        browser=subprocess.run(['node',str(working_path(ROOT, 'verification/d111_browser.mjs')),str(out)],cwd=ROOT,capture_output=True,timeout=150,creationflags=subprocess.CREATE_NO_WINDOW)
        save_new(out/'browser.stdout.log',browser.stdout);save_new(out/'browser.stderr.log',browser.stderr)
        check('browser_versions_and_evidence',browser.returncode==0 and read(out/'browser-result.json')['ok'],{'exit_code':browser.returncode})
        verify(binding);success=True
    except Exception:
        save_new(out/'failure.log',traceback.format_exc().encode('utf8'))
    finally:
        cleanup={'platform_started':server is not None,'own_database_started':db_started}
        if server:
            manager=server.security_task_manager
            if manager:
                for flag in manager.cancel_flags.values():flag.set()
                for worker in manager.threads.values():worker.join(30)
                cleanup['own_worker_threads_exited']=not any(t.is_alive()for t in manager.threads.values())
            server.shutdown();server.server_close();thread.join(10);cleanup['platform_thread_exited']=not thread.is_alive()
            if not cleanup.get('own_worker_threads_exited',True)or not cleanup['platform_thread_exited']:success=False
        if db_started:
            try:cleanup['database_stop']=environment.stop()
            except Exception:cleanup['database_stop_error']=traceback.format_exc();success=False
        put(out/'cleanup.json',cleanup);sys.stderr=stderr_before;service_log.flush();service_log.close()
        if not success:current.write_bytes(original_pointer)
        result={'schema':'d111-acceptance-result/1','status':'passed'if success else 'failed','checks':checks,'tasks':tasks,'binding':ref(binding_file),
                'docker_used':docker_count(tasks),'elapsed_seconds':time.monotonic()-started,'source_execution':False,'target_apps_started':False,'model_calls':0,'cleanup':cleanup}
        put(out/'result.json',result)
        suite=ET.Element('testsuite',name='D111 actual platform',tests=str(len(checks)),failures=str(sum(not r['ok']for r in checks)))
        for row in checks:
            case=ET.SubElement(suite,'testcase',name=row['name'])
            if not row['ok']:ET.SubElement(case,'failure').text=str(row['details'])
        ET.ElementTree(suite).write(out/'junit.xml',encoding='utf8',xml_declaration=True)
        print(json.dumps({'status':result['status'],'checks':len(checks),'tasks':tasks,'result':str(out/'result.json')},ensure_ascii=False))
    if success:
        value=read(current)
        receipt={'schema':'security-native-acceptance/v1','status':'passed','source_execution':False,
                 **{k:value[k]for k in ('composition_sha256','rule_pack_sha256','model_pack_sha256','image_id')},
                 'evidence':[ref(out/'result.json'),binding['engineering'],ref(out/'controls-comparison.json'),
                             ref(out/'native-controls-ref.json'),ref(out/'platform-controls-comparison.json'),
                             ref(out/'real-comparisons.json'),ref(out/'browser-result.json')]}
        body=c.encoded(receipt);dest=ROOT/'runtime/security/native-engine/v1/acceptances'/(c.digest(body)+'.json');save_new(dest,body)
        value.update({'admission':'evaluated','acceptance_receipt':ref(dest),'acceptance_result':(out/'result.json').relative_to(ROOT).as_posix(),
                      'notice':'D111固定来源NoSQL/模板模型与迁移验收；仍为有覆盖缺口的静态风险候选，未运行目标或AI。'})
        current.write_bytes(c.encoded(value));put(out/'installation-evaluated.json',value)
    return 0 if success else 1


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--freeze');parser.add_argument('--freeze-label');parser.add_argument('--engineering');parser.add_argument('--binding');parser.add_argument('--agent',action='store_true');parser.add_argument('--reuse-completed',action='store_true')
    args=parser.parse_args()
    if args.freeze:freeze(args.freeze,args.engineering,args.freeze_label)
    else:raise SystemExit(run(ROOT/args.binding,args.agent))
