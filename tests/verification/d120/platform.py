"""准确I2真实源码任务到旧平台问题/证据链；不运行目标或模型。"""
from pathlib import Path
import getpass, json, subprocess, sys, time, traceback, uuid
import xml.etree.ElementTree as ET
ROOT = Path(__file__).resolve().parents[3]
for part in ('src','tests','tests/verification'): sys.path.insert(0,str(ROOT/part))
import psutil
from product_console.environment import Environment
from product_console.store import Store
from product_console.security import contracts as c, task_records
from product_console.security.native_candidate import load
from product_console.security.tasks import manager_for
from verification.d115.acceptance import start_server,stop_server,ai_identity
from verification.d108_platform import old_identity,upload,wait,listing
from verification.d120.prepare import HOME,WORKSPACE

def put(p,v):
    p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('xb') as f:f.write(c.encoded(v))

def run():
    out=HOME/('run-platform-'+time.strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:6]);out.mkdir()
    env=Environment(ROOT);started=False;server=thread=None;checks=[];ids=[];cleanup={};passed=False
    saved_stderr=sys.stderr;log=(out/'service.stderr.log').open('x',encoding='utf8')
    def check(name,ok,detail=None):
        row={'name':name,'ok':bool(ok),'detail':detail};checks.append(row);put(out/('check-%03d.json'%len(checks)),row)
        if not ok:raise AssertionError(name)
    def negative(client,path,body,code):
        import urllib.error
        try:client.call(path,body);check('reject_'+code,False)
        except urllib.error.HTTPError as e:
            raw=e.read();put(out/('negative-'+code+'.json'),{'status':e.code,'body':json.loads(raw)})
            check('reject_'+code,e.code in (400,409) and code in raw.decode())
    try:
        sys.stderr=log
        check('original_host_4GiB_gate',psutil.virtual_memory().available>=4294967296)
        installed_raw=(ROOT/'runtime/security/native-engine/v1/installation.json').read_bytes()
        installed,composition,rules,models=load(ROOT,'e0007-i2')
        material=json.loads((composition/'verification/security_engine_v2/e0007/native_cases.json').read_bytes())
        selected=[next(r for r in material['cases'] if r['id']==name) for name in ('py-sql-wrapper','js-outbound-object-wrapper')]
        if env.status()['state']!='running':put(out/'database-start.json',env.start());started=True
        normal=Store.from_root(ROOT,getpass.getuser());normal_before=old_identity(normal);ai_before=ai_identity(normal)
        put(out/'normal-before.json',normal_before)
        store=Store(normal.connection,WORKSPACE,getpass.getuser());server,thread,client=start_server(store)
        initial=client.call('/tasks')['items'];task_count=len(initial);rows=[]
        for case in selected:
            snapshot=upload(client,'D120 I2 '+case['id'],{r['path']:r['text'] for r in case['files']},version='I2 original CC0 development controls, not holdout')
            path='/projects/'+snapshot['id']+'/native-'
            default=client.call(path+'readiness')
            check('default_D112_'+case['id'],default['selection']['specification']['rule_pack']=='native-source/0.2.0-rc1')
            negative(client,path+'selection',[], 'INVALID_JSON')
            negative(client,path+'selection',{'schema':'security-native-select-request/v2','engine_revision':'unregistered','selected_rules':None},'SECURITY_NATIVE_REVISION')
            ready=client.call(path+'selection',{'schema':'security-native-select-request/v2','engine_revision':'e0007-i2','selected_rules':None})
            check('explicit_I2_ready_'+case['id'],ready['ready'] and ready['selection']['specification']['rule_pack']==installed['rule_pack'])
            check('GET_selection_no_dispatch_'+case['id'],len(client.call('/tasks')['items'])==task_count)
            # 票据绑定确切源码/规则/模型/组合；同键回读不创建第二任务。
            body={'schema':'security-native-run-request/v2','snapshot_id':snapshot['id'],'engine_revision':'e0007-i2',
                  'expected_plan_sha256':ready['expected_plan_sha256'],'expected_selection_sha256':ready['expected_selection_sha256'],
                  'expected_composition_sha256':installed['composition_sha256'],
                  'selected_rules':ready['selection']['specification']['selected_rules'],'engines':['native-sast'],'local_confirmed':True}
            check('admission_memory_'+case['id'],psutil.virtual_memory().available>=4294967296)
            key='d120-'+out.name+'-'+case['id'];task=client.call('/tasks',body,key=key);ids.append(task['id']);task_count+=1
            check('same_request_no_redispatch_'+case['id'],client.call('/tasks',body,key=key)['id']==task['id'])
            state=wait(client,task['id']);put(out/(case['id']+'-state.json'),state)
            check('native_completed_'+case['id'],state['status']=='completed',state.get('error'))
            result=client.call('/tasks/'+task['id']+'/artifacts/result.json')
            check('new_pack_identity_'+case['id'],all(result[k]==installed[k] for k in ('composition_sha256','rule_pack_sha256','model_pack_sha256')))
            findings,items=listing(client,snapshot)
            actual=sorted({r['code'] for r in items})
            check('same_frozen_expected_'+case['id'],actual==case['expected_rules'],{'expected':case['expected_rules'],'actual':actual})
            view=client.call('/projects/'+snapshot['id']+'/engine-integration?run='+task['id'])
            check('map_bridge_exact_I2_'+case['id'],view['available'] and view['basis']['composition_sha256']==installed['composition_sha256'] and view['method']['engine_revision']=='e0007-i2')
            detail=client.call('/projects/'+snapshot['id']+'/findings/'+items[0]['id']);occ=detail['occurrences'][0]
            raw=client.call('/projects/'+snapshot['id']+'/findings/'+items[0]['id']+'/occurrences/'+occ['id']+'/source',raw=True)
            check('evidence_exact_original_'+case['id'],c.digest(raw)==occ['source']['sha256'] and occ['native_evidence']['runtime_trace'] is False)
            rows.append({'case_id':case['id'],'snapshot_id':snapshot['id'],'task_id':task['id'],'view':view,'findings':findings,'project_name':snapshot['name']})
        put(out/'browser-target.json',{'origin':server.origin,'rows':rows,'composition_sha256':installed['composition_sha256']})
        with (out/'browser.stdout').open('xb') as stdout,(out/'browser.stderr').open('xb') as stderr:
            browser=subprocess.run(['node',str(ROOT/'tests/verification/d120/browser.mjs'),str(out)],cwd=ROOT,stdout=stdout,stderr=stderr,timeout=180,creationflags=subprocess.CREATE_NO_WINDOW)
        observed=json.loads((out/'browser-result.json').read_bytes());check('actual_browser_source_evidence',browser.returncode==0 and observed['ok'],observed)
        check('normal_history_unchanged',old_identity(normal)==normal_before)
        check('all_AI_records_unchanged',ai_identity(normal)==ai_before)
        check('old_default_installation_bytes_unchanged',(ROOT/'runtime/security/native-engine/v1/installation.json').read_bytes()==installed_raw)
        originals=json.loads((ROOT/'runtime/d117/stage3-completion-20261105-v1/old-originals.json').read_bytes())
        check('old_originals_unchanged',all((ROOT/r['path']).stat().st_size==r['bytes'] and c.digest((ROOT/r['path']).read_bytes())==r['sha256'] for r in originals),len(originals))
        passed=True
    except BaseException:
        put(out/'failure.json',{'traceback':traceback.format_exc()})
    finally:
        if server:
            try:
                manager=manager_for(server)
                for worker in manager.threads.values():worker.join(timeout=10)
                cleanup['native_threads_exited']=not any(w.is_alive() for w in manager.threads.values())
                cleanup['platform']=stop_server(server,thread)
            except BaseException:cleanup['error']=traceback.format_exc();passed=False
        if started:
            try:cleanup['database']=env.stop()
            except BaseException:cleanup['database_error']=traceback.format_exc();passed=False
        put(out/'cleanup.json',cleanup);sys.stderr=saved_stderr;log.close()
        if server and (not cleanup.get('native_threads_exited') or not cleanup.get('platform',{}).get('platform_thread_exited')):passed=False
        put(out/'result.json',{'schema':'d120-i2-platform-acceptance/1','passed':passed,'checks':checks,'task_ids':ids,'cleanup':cleanup,'source_execution':False,'model_calls':0})
        suite=ET.Element('testsuite',name='D120-I2-platform',tests=str(len(checks)),failures=str(sum(not r['ok'] for r in checks)))
        for r in checks:
            child=ET.SubElement(suite,'testcase',name=r['name'])
            if not r['ok']:ET.SubElement(child,'failure').text=str(r['detail'])
        with (out/'junit.xml').open('xb') as f:f.write(ET.tostring(suite,encoding='utf8',xml_declaration=True))
    print(json.dumps({'passed':passed,'result':str(out/'result.json')},ensure_ascii=False));return 0 if passed else 1
if __name__=='__main__':raise SystemExit(run())
