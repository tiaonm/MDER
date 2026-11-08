"""非原生HTTP/UI接线验收；原1.5GiB平台门不替代4GiB原生门，无检查派发。"""
from pathlib import Path
import getpass,json,subprocess,sys,time,traceback,uuid
ROOT=Path(__file__).resolve().parents[3]
for part in ('src','tests','tests/verification'):sys.path.insert(0,str(ROOT/part))
import psutil
from product_console.environment import Environment
from product_console.store import Store
from product_console.security import contracts as c
from product_console.security.native_candidate import load
from verification.d115.acceptance import start_server,stop_server,ai_identity
from verification.d108_platform import old_identity,upload
from verification.d120.prepare import HOME,WORKSPACE
from verification.d120.platform import put
def run():
    out=HOME/('run-preflight-'+time.strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:6]);out.mkdir()
    env=Environment(ROOT);started=False;server=thread=None;checks=[];passed=False;cleanup={}
    saved=sys.stderr;log=(out/'service.stderr.log').open('x',encoding='utf8')
    def check(name,ok,detail=None):
        row={'name':name,'ok':bool(ok),'detail':detail};checks.append(row);put(out/('check-%02d.json'%len(checks)),row)
        if not ok:raise AssertionError(name)
    try:
        sys.stderr=log
        check('platform_only_1_5GiB_gate',psutil.virtual_memory().available>=1610612736)
        install,directory,_,_=load(ROOT,'e0007-i2')
        data=json.loads((directory/'verification/security_engine_v2/e0007/native_cases.json').read_bytes())
        if env.status()['state']!='running':put(out/'database-start.json',env.start());started=True
        normal=Store.from_root(ROOT,getpass.getuser());before=old_identity(normal);ai=ai_identity(normal)
        store=Store(normal.connection,WORKSPACE,getpass.getuser());server,thread,client=start_server(store)
        initial=client.call('/tasks');rows=[]
        import urllib.error
        for name in ('py-sql-wrapper','js-outbound-object-wrapper'):
            case=next(r for r in data['cases'] if r['id']==name)
            snapshot=upload(client,'D120 I2 '+name,{r['path']:r['text'] for r in case['files']},version='I2 original CC0 development controls, not holdout')
            base='/projects/'+snapshot['id']+'/native-'
            ready=client.call(base+'readiness');check('default_old_installation_'+name,ready['selection']['specification']['rule_pack']=='native-source/0.2.0-rc1')
            try:client.call(base+'selection',[]);check('array_body_'+name,False)
            except urllib.error.HTTPError as e:
                raw=e.read();put(out/(name+'-array-rejection.json'),{'status':e.code,'body':json.loads(raw)})
                # 真实HTTP外层先拒绝非JSON对象；路由级替身测试才会进入SECURITY_FIELDS。
                check('array_body_'+name,e.code==400 and b'INVALID_JSON' in raw)
            candidate=client.call(base+'selection',{'schema':'security-native-select-request/v2','engine_revision':'e0007-i2','selected_rules':None})
            check('explicit_three_mechanisms_'+name,candidate['ready'] and len(candidate['tool']['rules'])==3 and candidate['tool']['model_count']==17)
            spec=candidate['selection']['specification']
            body={'schema':'security-native-run-request/v2','snapshot_id':snapshot['id'],'engine_revision':'e0007-i2','expected_plan_sha256':candidate['expected_plan_sha256'],
                'expected_selection_sha256':candidate['expected_selection_sha256'],'expected_composition_sha256':'f'*64,
                'selected_rules':spec['selected_rules'],'engines':['native-sast'],'local_confirmed':True}
            try:client.call('/tasks',body);check('changed_composition_rejected_'+name,False)
            except urllib.error.HTTPError as e:check('changed_composition_rejected_'+name,e.code==409 and b'SECURITY_NATIVE_SELECTION_CHANGED' in e.read())
            rows.append({'case_id':name,'project_name':snapshot['name'],'snapshot_id':snapshot['id']})
        put(out/'browser-target.json',{'origin':server.origin,'preflight_only':True,'rows':rows})
        with (out/'browser.stdout').open('xb') as stdout,(out/'browser.stderr').open('xb') as stderr:
            value=subprocess.run(['node',str(ROOT/'tests/verification/d120/browser.mjs'),str(out)],cwd=ROOT,stdout=stdout,stderr=stderr,timeout=180,creationflags=subprocess.CREATE_NO_WINDOW)
        result=json.loads((out/'browser-result.json').read_bytes());check('actual_version_selection_UI',value.returncode==0 and result['ok'],result)
        check('no_native_job_created',client.call('/tasks')==initial)
        check('ordinary_history_unchanged',old_identity(normal)==before)
        check('AI_records_unchanged',ai_identity(normal)==ai)
        passed=True
    except BaseException:put(out/'failure.json',{'traceback':traceback.format_exc()})
    finally:
        if server:
            try:cleanup['platform']=stop_server(server,thread)
            except BaseException:cleanup['platform_error']=traceback.format_exc();passed=False
        if started:
            try:cleanup['database']=env.stop()
            except BaseException:cleanup['database_error']=traceback.format_exc();passed=False
        sys.stderr=saved;log.close()
        if server and not cleanup.get('platform',{}).get('platform_thread_exited'):passed=False
        put(out/'result.json',{'schema':'d120-I2-preflight-only/1','passed':passed,'checks':checks,'cleanup':cleanup,
            'native_effects':'not_run','docker_calls':0,'model_calls':0,'source_execution':False})
    print(json.dumps({'passed':passed,'result':str(out/'result.json')},ensure_ascii=False));return 0 if passed else 1
if __name__=='__main__':raise SystemExit(run())
