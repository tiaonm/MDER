# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D109 real platform/DB/native acceptance. Never starts or imports targets."""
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
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(working_path(ROOT, 'verification')))
import psutil
from product_console.server import ConsoleServer
from product_console.store import Store
from product_console.environment import Environment
from product_console.security import contracts as c, task_records as records
from product_console.security.native_tool import IMAGE
from product_console.security.docker_cli import executable_sha
from product_console.local_projects import save_new
from d108_platform import Client, upload, start, wait, listing, old_identity, WORKSPACE
from d108_cases import cases as old_cases
from d109_cases import cases as new_cases

HOME = ROOT/'runtime/d109/source-review-20261103-v1'
ORIGINAL_TASKS = ('st-1bf6487b1f6d57c6841d95949dec879f','st-869d05b381d65bd3b2495ad65f9d268b')


def read(path): return json.loads(Path(path).read_bytes())
def put(path, value): save_new(path, c.encoded(value))
def ref(path):
    path = Path(path); raw = path.read_bytes()
    return {'path':path.relative_to(ROOT).as_posix(), 'bytes':len(raw), 'sha256':c.digest(raw)}


def freeze(label):
    # Explicit controls frozen before native execution; no oracle from results.
    oracle = old_cases() + new_cases()
    oracle = [{**{k:v for k,v in row.items() if k != 'text'},
               'source_base64':base64.b64encode(row['text'] if type(row['text']) is bytes else row['text'].encode('utf8')).decode('ascii')}
              for row in oracle]
    assert len({r['path'] for r in oracle}) == len(oracle)
    oracle_path = HOME/(label+'-oracle.json')
    if not oracle_path.exists(): put(oracle_path, oracle)
    else: assert read(oracle_path) == oracle
    composition = ROOT/'runtime/security/native-engine/v1/compositions'/label
    manifest = ref(composition/'composition-manifest.json')
    members = []
    for folder in ('product_console','security_engine/rules','engine_protocol/rules','rules/native-source/0.1.1-rc1'):
        members.extend(ref(p) for p in sorted((ROOT/folder).rglob('*')) if p.is_file() and '__pycache__' not in p.parts)
    for name in ('verification/d109_cases.py','verification/d109_platform.py','verification/d109_browser.mjs',
                 'verification/d109_engineering.py','verification/test_d109_contracts.py',
                 'verification/test_d109_transport.py','verification/d109_review.py',
                 'tools/native_rules_v1/d109_standalone.py',
                 'frontend/src/security/FindingAssessment.jsx','frontend/src/security/NativeTasks.jsx','frontend/package.json','frontend/package-lock.json'):
        members.append(ref(ROOT/name))
    binding = {'schema':'d109-acceptance-binding/1','files':members,'composition_manifest':manifest,
        'review':ref(HOME/'source-review.json'), 'oracle':ref(oracle_path),
        'engineering':ref(HOME/'engineering-08/result.json'),
        'host_algorithm':ref(HOME/'host-algorithms-03/result.json'),
        'budget':{'docker_calls':100,'image_builds':0,'run_seconds':5400},
        'minimum_windows_memory':4294967296,'minimum_linux_memory':2147483648,'file_ms':5000,
        'source_execution':False,'target_apps_started':False,'model_calls':0}
    tag = label
    index = 2
    while (HOME/(tag+'-binding.json')).exists():
        tag = label+'-revision'+str(index); index += 1
    destination = HOME/(tag+'-binding.json'); put(destination,binding)
    archive = HOME/(tag+'-authors')
    for item in members:
        path = archive/item['path']; path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes((ROOT/item['path']).read_bytes())
    return destination


def verify(binding):
    for item in binding['files']+[binding['composition_manifest'],binding['review'],binding['oracle'],binding['engineering'],binding['host_algorithm']]:
        assert ref(ROOT/item['path']) == item, 'BINDING_CHANGED:'+item['path']
    base = (ROOT/binding['composition_manifest']['path']).parent
    for item in read(base/'composition-manifest.json')['files']:
        body = (base/item['path']).read_bytes()
        assert len(body) == item['bytes'] and c.digest(body) == item['sha256'], 'COMPOSITION_CHANGED:'+item['path']


def install_for_test(composition, out):
    current = ROOT/'runtime/security/native-engine/v1/installation.json'
    put(out/'installation-before.json',read(current))
    pack = composition/'rules/native-source/0.1.1-rc1'
    old = read(current)
    value = {k:old[k] for k in ('schema','image_id','docker_sha256')}
    assert value['image_id'] == IMAGE and value['docker_sha256'] == executable_sha()
    value.update({'composition_path':composition.relative_to(ROOT).as_posix(),
        'composition_sha256':c.digest((composition/'composition-manifest.json').read_bytes()),
        'rule_pack':'native-source/0.1.1-rc1','rule_pack_sha256':c.digest(c.encoded(read(pack/'rules.json'))),
        'model_pack_sha256':c.digest(c.encoded(read(pack/'models.json'))),'admission':'engineering_only',
        'engineering_workspaces':[WORKSPACE],'notice':'D109修订仅在具名验收工作区运行；旧版原件保留，未验不默认准入。'})
    current.write_bytes(c.encoded(value)); put(out/'installation-engineering.json',value)


def docker_count(task_ids):
    ids = set(task_ids)
    for path in HOME.glob('run-*/result.json'):
        ids.update(read(path).get('tasks', []))
    for path in HOME.glob('run-*/tasks-*.json'):
        ids.update(read(path))
    return sum(len(list((records.folder(ROOT,tid)/'management').glob('*.intent.json'))) for tid in ids)


def run(binding_file, agent=False):
    binding = read(binding_file); verify(binding)
    stamp = time.strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:6]
    out = HOME/('run-'+stamp); out.mkdir(exist_ok=False)
    put(out/'binding-ref.json',ref(binding_file))
    started = time.monotonic(); checks = []; tasks = []; reviews_added = []
    environment = Environment(ROOT); db_started = False; server = thread = None
    original_pointer = (ROOT/'runtime/security/native-engine/v1/installation.json').read_bytes()
    stderr_before = sys.stderr
    service_log = (out/'service.stderr.log').open('x',encoding='utf8')
    success = False
    def check(name, ok, details=None):
        row = {'name':name,'ok':bool(ok),'details':details}; checks.append(row)
        put(out/('check-'+str(len(checks)).zfill(3)+'.json'),row)
        if not ok: raise AssertionError(name+':'+str(details)[:300])
    def guard():
        verify(binding)
        assert time.monotonic()-started < 5400 and docker_count(tasks) < 80, 'D109_BUDGET_WITH_CLEANUP_RESERVE'
    def resource_wait(seconds):
        deadline = time.monotonic()+seconds
        samples = []
        while True:
            free = psutil.virtual_memory().available
            absent = not any(p.info['name'].lower()=='codex.exe' for p in psutil.process_iter(['name']) if p.info['name']) if not agent else True
            samples.append({'at':time.time(),'available_bytes':free,'codex_absent_required':not agent,'codex_absent':absent})
            if free >= 4294967296 and absent: return samples
            if time.monotonic() >= deadline:
                put(out/'resource-wait.json',samples)
                raise RuntimeError('RESOURCE_DEFERRED_NO_NATIVE_CHECK_STARTED')
            time.sleep(2)
    try:
        samples = resource_wait(120 if agent else 1200); put(out/'resource-wait.json',samples)
        db_before = environment.status(); put(out/'database-before.json',db_before)
        if db_before['state'] != 'running':
            state = environment.start(); db_started = True; put(out/'database-start.json',state)
        root_store = Store.from_root(ROOT,getpass.getuser())
        before = old_identity(root_store); put(out/'root-history-before.json',before)
        store = Store(root_store.connection,WORKSPACE,getpass.getuser())
        # Actual DB/permissions retained. This is not a pretend identity/database.
        server = ConsoleServer(('127.0.0.1',0),ROOT,store=store)
        sys.stderr = service_log
        thread = threading.Thread(target=server.serve_forever,daemon=True); thread.start()
        client = Client(server)
        check('actual_database_role',store.healthy()['role']=='d9_console')
        composition = (ROOT/binding['composition_manifest']['path']).parent
        install_for_test(composition,out)
        initial_tasks = client.call('/tasks')['items']
        for tid in ORIGINAL_TASKS:
            task = client.call('/tasks/'+tid)
            data = client.call('/projects/'+task['snapshot_id']+'/findings?run='+tid)
            check('old_result_readable_'+tid, any(r['id']==tid and r['usable'] for r in data['runs']))
        check('read_only_did_not_run', len(client.call('/tasks')['items'])==len(initial_tasks))
        # Append actual source-based opinions to the eight OLD occurrences only.
        review_doc = read(HOME/'source-review.json')
        for row in review_doc['items']:
            data = client.call('/projects/'+row['snapshot_id']+'/findings?run='+row['task_id'])
            item = next(r for r in data['items'] if r['code']==row['rule_id'] and r['source']==row['source'] and r['start']==row['sink_location']['start'])
            prefix = '/projects/'+row['snapshot_id']+'/findings/'+item['id']
            detail = client.call(prefix+'/assessment')
            occ = next(r for r in detail['occurrences'] if r['task_id']==row['task_id'])
            check('review_source_binding_'+row['id'],occ['fingerprint']==row['fingerprint'] and occ['raw_ref']['pointer']==row['raw_ref']['pointer'])
            proof_note = ('D109源码依据复核（非独立人工验收）；复核材料SHA256='+binding['review']['sha256']+
                '，条目='+row['id']+'；原始stdout SHA256='+row['raw_ref']['sha256']+' '+row['raw_ref']['pointer']+
                '。依据：'+'；'.join(p['path']+':'+str(p['start_line'])+'-'+str(p['end_line'])+' SHA256='+p['sha256'] for p in row['evidence'])+
                '。保留部署/可达性/类型未知，不确认漏洞。')
            prior = occ['reviews'][0] if occ['reviews'] else None
            if prior and prior['origin']=='source_review' and prior['reason']==row['reason'] and prior['evidence_note']==proof_note:
                saved = prior  # Explicit continuation; no duplicate review or inheritance.
            else:
                saved = client.call(prefix+'/reviews',{'schema':'security-review-request/v1','occurrence_id':occ['id'],
                    'expected_result_sha256':occ['result_ref']['sha256'],'expected_previous_id':prior['id'] if prior else None,
                    'decision':row['decision'],'reason':row['reason'],'evidence_note':proof_note,'origin':'source_review'},
                    key='d109-review-'+row['fingerprint'])
            fresh = client.call(prefix+'/assessment')
            checked = next(r for r in fresh['occurrences'] if r['id']==occ['id'])
            check('source_review_'+row['id'], any(r['id']==saved['id'] and r['basis_current'] and r['origin']=='source_review' for r in checked['reviews']))
            reviews_added.append({'review':saved,'issue_id':item['id'],'row':row['id']})
        put(out/'reviews.json',reviews_added)
        oracle = read(ROOT/binding['oracle']['path'])
        controls = upload(client,'D109 规则模型修订正负对照',{r['path']:base64.b64decode(r['source_base64'],validate=True) for r in oracle},version='D109 authored controls; original51/new35 remain separate')
        guard(); task = start(client,controls); tasks.append(task['id']); put(out/('tasks-'+str(len(tasks))+'.json'),tasks)
        state = wait(client,task['id']); check('controls_completed_fixed_native',state['status']=='completed',state)
        raw = read(records.folder(ROOT,task['id'])/'stdout.json')
        comparison = []
        for row in oracle:
            actual = sorted({o['rule_id'] for o in raw['observations'] if o['source']['path']==row['path']})
            comparison.append({'id':row['id'],'path':row['path'],'expected':row['expected_rules'],'actual':actual,
                'ok':actual==row['expected_rules'],'layer':'original51' if row['path'] in {r['path'] for r in old_cases()} else 'new_models'})
        put(out/'controls-comparison.json',comparison)
        check('original_51_controls',all(r['ok'] for r in comparison if r['layer']=='original51'),[r for r in comparison if not r['ok']])
        check('new_35_controls',all(r['ok'] for r in comparison if r['layer']=='new_models'),[r for r in comparison if not r['ok']])
        ci, _ = listing(client,controls)
        check('new_normalized_run_visible',any(r['id']==task['id'] and r['usable'] for r in ci['runs']))
        new_results = []
        for old_tid in ORIGINAL_TASKS:
            previous_folder = records.folder(ROOT,old_tid)
            old_request = read(previous_folder/'request.json'); old_raw = read(previous_folder/'stdout.json')
            snapshot = old_request['snapshot']
            guard(); task = start(client,snapshot); tasks.append(task['id']); put(out/('tasks-'+str(len(tasks))+'.json'),tasks)
            state = wait(client,task['id']); check('real_source_completed_'+old_tid,state['status']=='completed',state)
            now_raw = read(records.folder(ROOT,task['id'])/'stdout.json')
            def identity(row):
                source = row.get('input_location')
                return (row['rule_id'],row['source']['path'],row['source']['sha256'],row['start']['line'],
                        source['path'] if source else None,source['start']['line'] if source else None)
            old_map = {identity(r):r for r in old_raw['observations']}; now_map = {identity(r):r for r in now_raw['observations']}
            compare = [{'old_fingerprint':r['fingerprint'],'identity':list(k),'status':'retained' if k in now_map else 'missing',
                        'new_fingerprint':now_map[k]['fingerprint'] if k in now_map else None} for k,r in old_map.items()]
            expected_lines = {159,869,211} if old_tid==ORIGINAL_TASKS[0] else set()
            added = [r for k,r in now_map.items() if k not in old_map]
            new_results.append({'old_task':old_tid,'new_task':task['id'],'snapshot_id':snapshot['id'],'old_count':len(old_map),
                'new_count':len(now_map),'old_rule_sha256':old_raw['rule_pack_sha256'],'new_rule_sha256':now_raw['rule_pack_sha256'],
                'old_model_sha256':old_raw['model_pack_sha256'],'new_model_sha256':now_raw['model_pack_sha256'],
                'comparison':compare,'added':[{'rule':r['rule_id'],'path':r['source']['path'],'line':r['start']['line'],
                     'input_line':r['input_location']['start']['line'] if r['input_location'] else None,'fingerprint':r['fingerprint']} for r in added],
                'analysis_state':now_raw['analysis_state'],'coverage':now_raw['coverage'],
                'unresolved_gap_count':len(now_raw['gaps']),'security_confirmation':False})
            put(out/('real-comparison-'+old_tid+'.json'),new_results[-1])
            check('old_candidates_retained_'+old_tid,all(r['status']=='retained' for r in compare),compare)
            check('expected_missing_models_now_present_'+old_tid,expected_lines <= {r['start']['line'] for r in added},new_results[-1]['added'])
            # Validate the actual normalized issue/evidence path, not just stdout.
            view, items = listing(client,snapshot)
            usable = [r for r in view['runs'] if r['id'] in (old_tid,task['id'])]
            check('both_versions_usable_'+old_tid,len(usable)==2 and all(r['usable'] for r in usable),usable)
            raw_new_ids = {r['fingerprint'] for r in now_raw['observations']}
            match = [r for r in items if r['basis'].get('model_pack_sha256')==now_raw['model_pack_sha256']
                     and any(o['task_id']==task['id'] for o in r['occurrences'])]
            check('new_candidate_count_and_source_'+old_tid,len(match)==len(raw_new_ids),{'visible':len(match),'raw':len(raw_new_ids)})
            detail = client.call('/projects/'+snapshot['id']+'/findings/'+match[0]['id'])
            check('new_evidence_identity_'+old_tid,all(r['source_evidence']['available'] and r['basis']['model_pack_sha256']==now_raw['model_pack_sha256'] for r in detail['occurrences']))
        put(out/'real-comparisons.json',new_results)
        after = old_identity(root_store); put(out/'root-history-after.json',after)
        check('root_old_history_unchanged',before==after)
        for tid in tasks:
            receipt = read(records.folder(ROOT,tid)/'container-receipt.json')
            check('original_container_cleanup_'+tid,receipt['exit_confirmed'] and receipt['container_removed'] and receipt['error'] is None,receipt)
        check('docker_budget',docker_count(tasks)<=100,{'used':docker_count(tasks),'limit':100})
        put(out/'browser-target.json',{'origin':server.origin,'snapshot_id':review_doc['items'][-1]['snapshot_id'],
                                      'old_task':ORIGINAL_TASKS[1],'project_name':'D108 真实来源复用 · NodeGoat v1.4 · 策略v2'})
        browser = subprocess.run(['node',str(working_path(ROOT, 'verification/d109_browser.mjs')),str(out)],cwd=ROOT,
            capture_output=True,timeout=120,creationflags=subprocess.CREATE_NO_WINDOW)
        save_new(out/'browser.stdout.log',browser.stdout); save_new(out/'browser.stderr.log',browser.stderr)
        check('browser_review_and_version',browser.returncode==0 and read(out/'browser-result.json')['ok'],{'exit_code':browser.returncode})
        verify(binding); success = True
    except Exception:
        save_new(out/'failure.log',traceback.format_exc().encode('utf8'))
    finally:
        cleanup = {'platform_started':server is not None,'own_database_started':db_started}
        if server:
            manager = server.security_task_manager
            if manager:
                for flag in manager.cancel_flags.values(): flag.set()
                for worker in manager.threads.values(): worker.join(30)
                cleanup['own_worker_threads_exited'] = not any(t.is_alive() for t in manager.threads.values())
            server.shutdown(); server.server_close(); thread.join(10)
            cleanup['platform_thread_exited'] = not thread.is_alive()
            if not cleanup.get('own_worker_threads_exited', True) or not cleanup['platform_thread_exited']:
                success = False  # Never publish an acceptance with retained execution responsibility.
        if db_started:
            try: cleanup['database_stop'] = environment.stop()
            except Exception: cleanup['database_stop_error'] = traceback.format_exc(); success = False
        put(out/'cleanup.json',cleanup)
        sys.stderr = stderr_before; service_log.flush(); service_log.close()
        if not success:
            # Do not leave an unaccepted package selected for normal users.
            (ROOT/'runtime/security/native-engine/v1/installation.json').write_bytes(original_pointer)
        value = {'schema':'d109-acceptance-result/1','status':'passed' if success else 'failed','checks':checks,'tasks':tasks,
            'binding':ref(binding_file),'docker_used':docker_count(tasks),'elapsed_seconds':time.monotonic()-started,
            'source_execution':False,'target_apps_started':False,'model_calls':0,'cleanup':cleanup,
            'reviews':len(reviews_added)}
        put(out/'result.json',value)
        suite = ET.Element('testsuite',name='D109 actual platform',tests=str(len(checks)),failures=str(sum(not r['ok'] for r in checks)))
        for row in checks:
            case = ET.SubElement(suite,'testcase',name=row['name'])
            if not row['ok']: ET.SubElement(case,'failure').text = str(row['details'])
        ET.ElementTree(suite).write(out/'junit.xml',encoding='utf8',xml_declaration=True)
        print(json.dumps({'status':value['status'],'checks':len(checks),'reviews':len(reviews_added),'tasks':tasks,'result':str(out/'result.json')},ensure_ascii=False))
    if success:
        current = ROOT/'runtime/security/native-engine/v1/installation.json'; value = read(current)
        receipt = {'schema':'security-native-acceptance/v1','status':'passed','source_execution':False,
            **{k:value[k] for k in ('composition_sha256','rule_pack_sha256','model_pack_sha256','image_id')},
            'evidence':[ref(out/'result.json'),binding['engineering'],ref(out/'controls-comparison.json'),
                        ref(out/'real-comparisons.json'),ref(out/'browser-result.json')]}
        raw = c.encoded(receipt); dest = ROOT/'runtime/security/native-engine/v1/acceptances'/(c.digest(raw)+'.json')
        save_new(dest,raw); value.update({'admission':'evaluated','acceptance_receipt':ref(dest),
            'acceptance_result':(out/'result.json').relative_to(ROOT).as_posix(),
            'notice':'D109具名模型对照与固定来源复核已验；仍是有覆盖缺口的静态风险候选，不确认漏洞。'})
        current.write_bytes(c.encoded(value)); put(out/'installation-evaluated.json',value)
    return 0 if success else 1


if __name__ == '__main__':
    parser = argparse.ArgumentParser(); parser.add_argument('--freeze'); parser.add_argument('--binding'); parser.add_argument('--agent',action='store_true')
    parser.add_argument('--reuse-completed',action='store_true',help='Reuse only fully released tasks with identical selection/specification; never retry failed tasks.')
    args = parser.parse_args()
    if args.freeze: print(freeze(args.freeze))
    else: raise SystemExit(run(ROOT/args.binding,args.agent))
