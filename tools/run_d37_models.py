"""D37 named acceptance only: frozen D36 engineering, build, SQL model dataset.

Never starts a target application or submits four/28-unit engine runs.
"""
from pathlib import Path
from datetime import datetime, timezone
import argparse, hashlib, http.client, io, json, os, shutil, subprocess, time, traceback, unittest, uuid
import xml.etree.ElementTree as ET

ROOT=Path(__file__).resolve().parents[1]
PACK_SHA='158e2e70b4f58ef74fc41f0ce7dfad81b05676786b8cd5ecc458b9a3972a3ea6'
BINDING_SHA='025e75fcaec50e19f85cbafc47809f68d2a64b2ca5db94bf93b06174be558cfb'
DATASET='python-sql-models-v1'

def encoded(v):return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode('utf-8')
def read(p):return json.loads(p.read_bytes())
def sha(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):h.update(chunk)
    return h.hexdigest()
def save(p,v):
    p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('xb') as f:f.write(v if isinstance(v,bytes) else encoded(v))
def require(v,msg):
    if not v:raise AssertionError(msg)
def folder(p):
    p=p.resolve();require(p.is_relative_to(ROOT/'runtime/d37/acceptance'),'FOLDER_SCOPE');return p
def pinned():
    require(sha(ROOT/'rules/python-sql-flow/0.1.0-rc1/manifest.json')==PACK_SHA,'D36_PACK_CHANGED')
    require(sha(ROOT/'规划/冻结计划/D36_sql_artifact_binding_v1.json')==BINDING_SHA,'D36_BINDING_CHANGED')

def bootstrap():
    f=ROOT/'runtime/d37/acceptance'/('models-'+datetime.now().strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:8]);f.mkdir(parents=True)
    save(f/'scope.json',{'schema':'d37-named-model-acceptance/v1','created_utc':datetime.now(timezone.utc).isoformat(),
        'authorization':'用户确认按D36冻结摘要完成新包语法、接线及16模型验收；允许必要构建和平台启停。',
        'dataset':DATASET,'rule_pack_sha256':PACK_SHA,'binding_sha256':BINDING_SHA,
        'target_apps_started':0,'four_unit_engine_runs_allowed':False,'regression_28_engine_runs_allowed':False,
        'rule_changes_require_new_confirmation':True,'old_results_append_only':True})
    pinned();baseline=read(ROOT/'实施记录/D36_rc1_源码基线_20261031.json')
    for row in baseline['files']:
        p=ROOT/row['path'];require(p.stat().st_size==row['bytes'] and sha(p)==row['sha256'],'SOURCE_CHANGED:'+row['path'])
        save(f/'before/source'/row['path'],p.read_bytes())
    save(f/'before/source-manifest.json',baseline['files'])
    originals=[]
    for prefix in ('runtime/security','runtime/d34/acceptance','runtime/d35/review','runtime/d36','tools/security-engines','rules','calibration','releases'):
        for p in sorted((ROOT/prefix).rglob('*')):
            if p.is_file():originals.append({'path':p.relative_to(ROOT).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p)})
    save(f/'before/originals.json',originals)
    (ROOT/'_work/d37_current.txt').write_text(str(f),encoding='utf-8')
    save(f/'before/verified.json',{'source_files':len(baseline['files']),'old_files':len(originals),'frozen_bytes_match':True})
    print(str(f))

def command(f,label,argv,timeout=180,env=None):
    d=f/label;d.mkdir(parents=True,exist_ok=False)
    save(d/'invocation.json',{'arguments':argv,'timeout':timeout,'created_utc':datetime.now(timezone.utc).isoformat()})
    start=time.perf_counter()
    p=subprocess.run(argv,cwd=ROOT,capture_output=True,timeout=timeout,env=env,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    save(d/'stdout.log',p.stdout);save(d/'stderr.log',p.stderr)
    report={'exit_code':p.returncode,'seconds':time.perf_counter()-start,'stdout_sha256':sha(d/'stdout.log'),'stderr_sha256':sha(d/'stderr.log')}
    save(d/'result.json',report);print(json.dumps(report));print(p.stdout.decode('utf-8',errors='replace')[-4000:]);print(p.stderr.decode('utf-8',errors='replace')[-4000:])
    return p.returncode

def engineering(f):
    from tools.run_d27_engineering import Recorded
    d=f/'engineering';d.mkdir(exist_ok=False)
    stream=io.StringIO();start=time.perf_counter()
    result=unittest.TextTestRunner(stream=stream,verbosity=2,resultclass=Recorded).run(unittest.defaultTestLoader.loadTestsFromName('verification.test_d36_python_sql'))
    suite=ET.Element('testsuite',name='D36 frozen SQL adapter contracts',tests=str(result.testsRun),failures=str(len(result.failures)),errors=str(len(result.errors)),skipped=str(len(result.skipped)))
    for row in result.rows:
        cls,_,name=row['id'].rpartition('.');case=ET.SubElement(suite,'testcase',classname=cls,name=name,time=str(row['elapsed']))
        for kind,message in row['problems']:ET.SubElement(case,kind).text=message
        if row['skipped'] is not None:ET.SubElement(case,'skipped',message=row['skipped'])
    save(d/'junit.xml',ET.tostring(suite,encoding='utf-8',xml_declaration=True));save(d/'stdout.log',stream.getvalue().encode('utf-8'))
    report={'tests':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'passed':result.wasSuccessful(),'seconds':time.perf_counter()-start,'engine_executed':False}
    save(d/'result.json',report);print(stream.getvalue());print(json.dumps(report));return 0 if result.wasSuccessful() else 1

class API:
    def __init__(self,f,old=False):
        from product_console.__main__ import ConsoleLifecycle
        self.f=f
        owner=read(ROOT/'runtime/d9/http-owner.json')
        self.identity,self.cookie,self.csrf=ConsoleLifecycle(ROOT,expected_version=owner['version'] if old else None).handshake()
    def request(self,path,body=None,expected=(200,),key=None):
        require(path.startswith('/api/security/v1/') or path in ('/api/session','/api/health'),'API_SCOPE')
        if body and path=='/api/security/v1/tasks':
            require(body.get('schema')=='security-run-request/v4','MODEL_REQUEST_VERSION')
            snap=self.request('/api/security/v1/projects/'+body['snapshot_id'])[1]['snapshot']
            require(snap.get('calibration',{}).get('dataset_id')==DATASET,'ONLY_16_MODELS')
        conn=http.client.HTTPConnection('127.0.0.1',18769,timeout=90)
        headers={'Cookie':self.cookie};raw=None if body is None else encoded(body)
        if body is not None:headers.update({'Content-Type':'application/json','Origin':'http://127.0.0.1:18769','X-Console-CSRF':self.csrf,'Idempotency-Key':key or 'd37-'+uuid.uuid4().hex})
        try:
            conn.request('GET' if body is None else 'POST',path,body=raw,headers=headers);response=conn.getresponse();data=response.read(48*1024*1024+1)
            require(len(data)<=48*1024*1024,'BODY_LIMIT')
            index=str(time.time_ns());save(self.f/'http'/f'{index}.response.json',data)
            save(self.f/'http'/f'{index}.receipt.json',{'path':path,'method':'GET' if body is None else 'POST','status':response.status,'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest(),'request_sha256':hashlib.sha256(raw).hexdigest() if raw else None})
            require(response.status in expected,'HTTP_STATUS:'+str(response.status)+':'+data[:600].decode('utf-8',errors='replace'))
            return response.status,None if '/artifacts/' in path else json.loads(data),data
        finally:conn.close()

def before_live(f):
    from product_console.environment import read_credentials
    from product_console.store import Store
    api=API(f,old=True);save(f/'before/identity.json',api.identity)
    for name in ('tasks','projects'):save(f/'before'/f'{name}.json',api.request('/api/security/v1/'+name)[2])
    store=Store.from_root(ROOT,'d37-preservation')
    with store.connect() as db:
        data={table:db.execute('SELECT kind,id,payload,payload_sha256 FROM '+table+' WHERE workspace=%s ORDER BY kind,id',(store.workspace,)).fetchall() for table in ('security_assessments','security_retests')}
    save(f/'before/persistent-records.json',data)
    credentials=read_credentials(ROOT)['admin'];env={**os.environ,'PGPASSWORD':credentials['password'],'PGCLIENTENCODING':'UTF8'}
    dump=f/'private/database-before.dump';dump.parent.mkdir(exist_ok=True)
    code=command(f,'database-backup',[str(ROOT/'tools/postgres16/pgsql/bin/pg_dump.exe'),'--host',credentials['host'],'--port',str(credentials['port']),'--username',credentials['user'],'--dbname',credentials['dbname'],'--format=custom','--no-password','--file',str(dump)],120,env)
    env.pop('PGPASSWORD',None);require(code==0 and dump.stat().st_size>0,'DB_BACKUP')
    save(f/'private/backup.json',{'bytes':dump.stat().st_size,'sha256':sha(dump),'restore_tested':False,'customer_export':False})
    print('Old API records and database backup retained.')

def preserve(f):
    old=read(f/'before/originals.json')
    for row in old:
        p=ROOT/row['path'];require(p.stat().st_size==row['bytes'] and sha(p)==row['sha256'],'OLD_CHANGED:'+row['path'])
    pinned();save(f/'preservation.json',{'old_files_unchanged':len(old),'old_pack_and_d36_pack_unchanged':True,'four_unit_engine_runs':0,'regression_28_engine_runs':0})
    print('Old files unchanged:',len(old))


def models(f):
    api=API(f)
    catalog=api.request('/api/security/v1/calibration/catalog')[1]
    dataset=next(x for x in catalog['items'] if x['id']==DATASET)
    require(dataset['available'] and len(dataset['cases'])==16,'MODEL_DATASET')
    baseline_tasks=api.request('/api/security/v1/tasks')[1]['items']
    require(not any(t['observed_status'] not in {'completed','failed','cancelled','timed_out'} or t['cleanup_state']!='released_evidence_retained' for t in baseline_tasks),'NO_OLD_RETAINED_EXECUTION')
    save(f/'models/dataset.json',dataset)
    body={'schema':'security-calibration-import/v1','expected_dataset_sha256':dataset['sha256']}
    imported=api.request('/api/security/v1/calibration/datasets/'+DATASET+'/import',body,key='d37-model-import-'+f.name)[1]
    snapshot=imported['id'];save(f/'models/import.json',imported)
    catalog=api.request('/api/security/v1/catalog')[1]
    body={'schema':'security-semgrep-select-request/v1','rule_pack':'python-sql-flow/0.1.0-rc1','expected_binding_sha256':BINDING_SHA}
    selected=api.request('/api/security/v1/projects/'+snapshot+'/semgrep-selection',body,key='d37-select-'+f.name)[1]
    save(f/'models/selection.json',selected)
    require(selected['ready'] and selected['rule_pack']['sha256']==PACK_SHA and len(selected['inputs'])==16,'SELECTION_READY')
    after_select=api.request('/api/security/v1/tasks')[1]['items']
    require(len(after_select)==len(baseline_tasks),'SELECTION_DID_NOT_START_TASK')
    request={'schema':'security-run-request/v4','snapshot_id':snapshot,'expected_plan_sha256':selected['expected_plan_sha256'],
        'expected_image_id':selected['tool']['image_id'],'expected_rule_pack_sha256':PACK_SHA,
        'rule_pack':'python-sql-flow/0.1.0-rc1','expected_selection_sha256':selected['expected_selection_sha256'],
        'expected_binding_sha256':BINDING_SHA,'engines':['semgrep-ce'],'local_confirmed':True,'candidate_confirmed':True}
    checks=[]
    for field,value in [('candidate_confirmed',False),('expected_selection_sha256','0'*64),('expected_binding_sha256','0'*64)]:
        bad={**request,field:value}
        response=api.request('/api/security/v1/tasks',bad,expected=(400,409))[1]
        checks.append({'case':field,'rejected':True,'error':response})
    save(f/'models/admission-negatives.json',checks)
    require(len(api.request('/api/security/v1/tasks')[1]['items'])==len(baseline_tasks),'REJECTIONS_DID_NOT_START_TASK')
    key='d37-model-run-'+f.name
    save(f/'models/submission-intent.json',{'key':key,'body':request,'only_dataset':DATASET})
    task=api.request('/api/security/v1/tasks',request,expected=(202,),key=key)[1]
    save(f/'models/submission-response.json',task);tid=task['id']
    deadline=time.monotonic()+450;seen=[]
    while time.monotonic()<deadline:
        task=api.request('/api/security/v1/tasks/'+tid)[1]
        if not seen or (seen[-1]['observed_status'],seen[-1]['cleanup_state'])!=(task['observed_status'],task['cleanup_state']):
            seen.append({k:task.get(k) for k in ('observed_status','status','cleanup_state','analysis_state','exit_confirmed','error')})
        if task['status'] in {'completed','failed','cancelled','timed_out'} and task['cleanup_state']=='released_evidence_retained':break
        time.sleep(.5)
    save(f/'models/observed-states.json',seen);save(f/'models/task.json',task)
    require(task['cleanup_state']=='released_evidence_retained' and task['exit_confirmed'] is True,'MODEL_RESOURCE_RELEASE_UNCONFIRMED')
    for name in task['artifacts']:
        raw=api.request('/api/security/v1/tasks/'+tid+'/artifacts/'+name)[2]
        save(f/'models/artifacts'/name,raw)
        require(hashlib.sha256(raw).hexdigest()==task['artifacts'][name]['sha256'],'ARTIFACT_SHA:'+name)
    report={'task_id':tid,'snapshot_id':snapshot,'status':task['status'],'cleanup_state':task['cleanup_state'],
            'syntax_and_models_passed':False,'total_units':16,'not_run_four_or_28':True}
    if task['status']=='completed':
        evaluation=api.request('/api/security/v1/calibration/datasets/'+DATASET+'/evaluate',{
            'schema':'security-calibration-evaluate/v1','expected_dataset_sha256':dataset['sha256'],'task_id':tid},key='d37-model-evaluate-'+f.name)[1]
        save(f/'models/evaluation.json',evaluation)
        counts=evaluation['groups'][0]['counts'];report.update(counts=counts,syntax_and_models_passed=counts=={'TP':4,'FP':0,'FN':0,'TN':12,'unassessable':0})
        suite=ET.Element('testsuite',name='Frozen D36 Python SQL 16 static model units',tests='16',
            failures=str(sum(x['classification'] in {'FP','FN'} for x in evaluation['cases'])),
            errors='0',skipped=str(sum(x['classification']=='unassessable' for x in evaluation['cases'])))
        for row in evaluation['cases']:
            case=ET.SubElement(suite,'testcase',classname=DATASET,name=row['case']['id'])
            if row['classification'] in {'FP','FN'}:ET.SubElement(case,'failure',message=row['classification']).text=json.dumps(row,ensure_ascii=False)
            if row['classification']=='unassessable':ET.SubElement(case,'skipped',message=row['gap'])
        save(f/'models/junit.xml',ET.tostring(suite,encoding='utf-8',xml_declaration=True))
    else:
        report.update(unassessable=16,error=task.get('error'))
        suite=ET.Element('testsuite',name='Frozen D36 Python SQL 16 static model units',tests='16',failures='0',errors='0',skipped='16')
        for row in dataset['cases']:
            case=ET.SubElement(suite,'testcase',classname=DATASET,name=row['id'])
            ET.SubElement(case,'skipped',message='Engine task did not complete; no model verdict').text=str(task.get('error'))
        save(f/'models/junit.xml',ET.tostring(suite,encoding='utf-8',xml_declaration=True))
    save(f/'models/result.json',report);print(json.dumps(report,ensure_ascii=False))

def main():
    p=argparse.ArgumentParser();p.add_argument('action',choices=('bootstrap','engineering','build','status','before-live','upgrade','preserve','image-status','models'))
    p.add_argument('--folder',type=Path);a=p.parse_args()
    if a.action=='bootstrap':bootstrap();return 0
    f=folder(a.folder);pinned()
    if a.action=='engineering':return engineering(f)
    if a.action=='build':return command(f,'build',[str(Path('C:/Program Files/nodejs/node.exe')),str(ROOT/'frontend/build.mjs')])
    if a.action=='status':return command(f,'status',[str(ROOT/'env/d2/Scripts/python.exe'),'-X','utf8','-B','-m','product_console','status'])
    if a.action=='before-live':before_live(f)
    if a.action=='upgrade':
        from product_console.__main__ import ConsoleLifecycle
        old=read(ROOT/'runtime/d9/http-owner.json')
        save(f/'upgrade/stop.json',ConsoleLifecycle(ROOT,expected_version=old['version']).stop())
        save(f/'upgrade/start.json',ConsoleLifecycle(ROOT).start())
        api=API(f);save(f/'upgrade/identity.json',api.identity)
        print(api.request('/api/session')[1]['version'])
    if a.action=='image-status':
        from product_console.security.docker_cli import DockerCommands
        from product_console.security.semgrep_tool import IMAGE,validate_image
        d=f/'image-status';d.mkdir(exist_ok=False);cli=DockerCommands(ROOT,d)
        item=validate_image(cli.require(cli.command(['image','inspect',IMAGE]))['out'])
        save(d/'identity.json',{'Id':item['Id'],'Architecture':item['Architecture'],'Os':item['Os'],'RepoDigests':item['RepoDigests'],'unknown_helper':cli.unknown})
        print('Fixed local image identity verified; no pull/container start.')
    if a.action=='preserve':preserve(f)
    if a.action=='models':models(f)
    return 0

if __name__=='__main__':raise SystemExit(main())
