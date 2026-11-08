"""D38: one explicitly authorized frozen four-unit CWE89 source run.

Only the local platform and the fixed dataset are writable operations. Never
starts target applications, changes rules, or submits the 28-unit dataset.
"""
from pathlib import Path
from datetime import datetime, timezone
import argparse, hashlib, http.client, json, os, subprocess, time, uuid
import xml.etree.ElementTree as ET

ROOT=Path(__file__).resolve().parents[1]
DATASET='python-sql-four-v1'
DATASET_PATH='calibration/security-baseline-v1/d36-sql-four.json'
DATASET_SHA='c99048c312b56bdd73ad73fa7a0a6732faf48caec72b54d3082fd555c1edd136'
PACK_SHA='158e2e70b4f58ef74fc41f0ce7dfad81b05676786b8cd5ecc458b9a3972a3ea6'
BINDING_SHA='025e75fcaec50e19f85cbafc47809f68d2a64b2ca5db94bf93b06174be558cfb'
BASELINE='实施记录/D37_rc3_源码基线_20261031.json'
BASELINE_SHA='88f9f929cfd2e0a4a7463bf247c165376a937fec74fc8d25538cecf1b98bbdcd'
VERSION='0.24.0rc3'

def encoded(value):return json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode('utf-8')
def read(path):return json.loads(path.read_bytes())
def sha(path):
    h=hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda:stream.read(1024*1024),b''):h.update(block)
    return h.hexdigest()
def require(value,label):
    if not value:raise AssertionError(label)
def save(path,value):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('xb') as stream:stream.write(value if isinstance(value,bytes) else encoded(value))
def folder(value):
    value=value.resolve();require(value.is_relative_to(ROOT/'runtime/d38/acceptance'),'FOLDER_SCOPE');return value
def pins():
    for name,expected in [(BASELINE,BASELINE_SHA),(DATASET_PATH,DATASET_SHA),
        ('rules/python-sql-flow/0.1.0-rc1/manifest.json',PACK_SHA),
        ('规划/冻结计划/D36_sql_artifact_binding_v1.json',BINDING_SHA)]:require(sha(ROOT/name)==expected,'PIN_CHANGED:'+name)


def bootstrap():
    f=ROOT/'runtime/d38/acceptance'/('four-'+datetime.now().strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:8]);f.mkdir(parents=True)
    save(f/'scope.json',{'schema':'d38-frozen-four-unit-acceptance/v1','created_utc':datetime.now(timezone.utc).isoformat(),
        'authorization':'用户确认按D37最终版本和D36冻结规则运行原冻结4个CWE89单元、保存逐单元/真实路径/清理，保留旧结果，不启动目标应用、不运行28单元。',
        'execution_authorized':True,'source_and_runtime_version':VERSION,'dataset':DATASET,
        'dataset_sha256':DATASET_SHA,'rule_pack_sha256':PACK_SHA,'D36_binding_sha256':BINDING_SHA,
        'source_baseline_sha256':BASELINE_SHA,'engine_task_budget':1,'target_application_starts_allowed':0,
        'regression_28_allowed':False,'model_16_rerun_allowed':False,'automatic_rule_or_oracle_revision':False})
    pins();base=read(ROOT/BASELINE)
    for row in base['files']:
        path=ROOT/row['path'];require(path.stat().st_size==row['bytes'] and sha(path)==row['sha256'],'SOURCE_CHANGED:'+row['path'])
        save(f/'before/source'/row['path'],path.read_bytes())
    save(f/'before/source-manifest.json',base['files'])
    originals=[]
    for prefix in ('runtime/security','runtime/d34/acceptance','runtime/d35/review','runtime/d36','runtime/d37','tools/security-engines','rules','calibration','releases'):
        for path in sorted((ROOT/prefix).rglob('*')):
            if path.is_file():originals.append({'path':path.relative_to(ROOT).as_posix(),'bytes':path.stat().st_size,'sha256':sha(path)})
    save(f/'before/originals.json',originals)
    from product_console.security.calibration_datasets import load
    ds=load(ROOT,DATASET);require(len(ds['cases'])==len(ds['source_files'])==4,'FOUR_UNITS')
    require(sum(x['bytes'] for x in ds['source_files'])==6916,'FROZEN_TOTAL_BYTES')
    save(f/'before/dataset.json',ds)
    save(f/'before/verified.json',{'source_files':len(base['files']),'old_original_files':len(originals),'four_source_bytes':6916,'frozen_bytes_match':True})
    (ROOT/'_work/d38_current.txt').write_text(str(f),encoding='utf-8')
    print(str(f))


class API:
    def __init__(self,f):
        from product_console.__main__ import ConsoleLifecycle
        self.f=f
        self.identity,self.cookie,self.csrf=ConsoleLifecycle(ROOT,expected_version=VERSION).handshake()
    def request(self,path,body=None,expected=(200,),key=None):
        require(path.startswith('/api/security/v1/') or path in ('/api/session','/api/health'),'API_SCOPE')
        if body is not None:
            if path=='/api/security/v1/tasks':
                require(body.get('schema')=='security-run-request/v4' and body.get('expected_rule_pack_sha256')==PACK_SHA,'RUN_VERSION_OR_RULES')
                snap=self.request('/api/security/v1/projects/'+body['snapshot_id'])[1]['snapshot']
                ds=read(ROOT/DATASET_PATH)
                require(snap.get('calibration')=={'dataset_id':DATASET,'dataset_sha256':DATASET_SHA}
                        and snap['files']==ds['source_files'] and not snap['excluded'],'ONLY_FROZEN_FOUR')
            else:
                require(path in {'/api/security/v1/calibration/datasets/'+DATASET+'/import',
                                 '/api/security/v1/calibration/datasets/'+DATASET+'/evaluate'}
                        or (path.startswith('/api/security/v1/projects/') and path.endswith('/semgrep-selection')),'POST_SCOPE')
        conn=http.client.HTTPConnection('127.0.0.1',18769,timeout=90)
        raw=None if body is None else encoded(body);headers={'Cookie':self.cookie}
        if raw is not None:headers.update({'Content-Type':'application/json','Origin':'http://127.0.0.1:18769',
            'X-Console-CSRF':self.csrf,'Idempotency-Key':key or 'd38-'+uuid.uuid4().hex})
        try:
            conn.request('GET' if body is None else 'POST',path,body=raw,headers=headers)
            response=conn.getresponse();data=response.read(48*1024*1024+1);require(len(data)<=48*1024*1024,'HTTP_LIMIT')
            stem=str(time.time_ns());save(self.f/'http'/(stem+'.body'),data)
            save(self.f/'http'/(stem+'.receipt.json'),{'path':path,'method':'GET' if body is None else 'POST',
                'status':response.status,'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest(),
                'request_sha256':hashlib.sha256(raw).hexdigest() if raw else None})
            require(response.status in expected,'HTTP_STATUS:'+str(response.status)+':'+data[:700].decode('utf-8',errors='replace'))
            return response.status,None if '/artifacts/' in path or path.endswith('/source') else json.loads(data),data
        finally:conn.close()


def before_live(f):
    from product_console.store import Store
    from product_console.environment import read_credentials
    api=API(f);save(f/'before/identity.json',api.identity)
    session=api.request('/api/session')[1];require(session['version']==VERSION,'RUNTIME_VERSION')
    save(f/'before/session-identity.json',{k:session.get(k) for k in ['version','workspace','pid','create_time','instance_id']})
    for name in ('tasks','projects'):save(f/'before'/(name+'.json'),api.request('/api/security/v1/'+name)[2])
    store=Store.from_root(ROOT,'d38-preservation')
    with store.connect() as db:
        rows={table:db.execute('SELECT kind,id,payload,payload_sha256 FROM '+table+' WHERE workspace=%s ORDER BY kind,id',(store.workspace,)).fetchall()
              for table in ('security_assessments','security_retests')}
    save(f/'before/persistent-records.json',rows)
    credentials=read_credentials(ROOT)['admin'];env={**os.environ,'PGPASSWORD':credentials['password'],'PGCLIENTENCODING':'UTF8'}
    dump=f/'private/database-before.dump';dump.parent.mkdir(exist_ok=True)
    args=[str(ROOT/'tools/postgres16/pgsql/bin/pg_dump.exe'),'--host',credentials['host'],'--port',str(credentials['port']),
          '--username',credentials['user'],'--dbname',credentials['dbname'],'--format=custom','--no-password','--file',str(dump)]
    save(f/'private/backup-invocation.json',{'arguments':args,'timeout':120,'contains_password':False})
    p=subprocess.run(args,cwd=ROOT,capture_output=True,timeout=120,env=env,creationflags=subprocess.CREATE_NO_WINDOW)
    env.pop('PGPASSWORD',None);save(f/'private/backup.stdout.log',p.stdout);save(f/'private/backup.stderr.log',p.stderr)
    require(p.returncode==0 and dump.stat().st_size>0,'DB_BACKUP')
    save(f/'private/backup.json',{'exit_code':p.returncode,'bytes':dump.stat().st_size,'sha256':sha(dump),'restore_tested':False,'customer_export':False})
    print('Current platform identity, previous records and private DB backup retained.')


def execute(f):
    pins();api=API(f);dataset=read(f/'before/dataset.json')
    existing=api.request('/api/security/v1/tasks')[1]['items']
    require(not any(t['observed_status'] not in {'completed','failed','cancelled','timed_out'} or t['cleanup_state']!='released_evidence_retained' for t in existing),'RETAINED_EXECUTION')
    body={'schema':'security-calibration-import/v1','expected_dataset_sha256':DATASET_SHA}
    imported=api.request('/api/security/v1/calibration/datasets/'+DATASET+'/import',body,key='d38-import-'+f.name)[1]
    save(f/'run/import.json',imported);snapshot=imported['id']
    selected=api.request('/api/security/v1/projects/'+snapshot+'/semgrep-selection',{
        'schema':'security-semgrep-select-request/v1','rule_pack':'python-sql-flow/0.1.0-rc1','expected_binding_sha256':BINDING_SHA},key='d38-select-'+f.name)[1]
    require(selected['ready'] and len(selected['inputs'])==4 and selected['selection']['dataset_id']==DATASET,'FOUR_SELECTION_READY')
    require(selected['selection']['specification']['active_configs']==['rules.json']
            and selected['selection']['specification']['adapter_version']=='semgrep-sql-adapter/v4','D37_ADAPTER_AND_NEW_TWO_RULES')
    save(f/'run/selection.json',selected)
    require(len(api.request('/api/security/v1/tasks')[1]['items'])==len(existing),'SELECTION_IS_NOT_EXECUTION')
    body={'schema':'security-run-request/v4','snapshot_id':snapshot,'expected_plan_sha256':selected['expected_plan_sha256'],
        'expected_image_id':selected['tool']['image_id'],'expected_rule_pack_sha256':PACK_SHA,
        'rule_pack':'python-sql-flow/0.1.0-rc1','expected_selection_sha256':selected['expected_selection_sha256'],
        'expected_binding_sha256':BINDING_SHA,'engines':['semgrep-ce'],'local_confirmed':True,'candidate_confirmed':True}
    key='d38-four-run-'+f.name;save(f/'run/submission-intent.json',{'key':key,'body':body,'dataset':DATASET,'engine_task_budget':1})
    task=api.request('/api/security/v1/tasks',body,expected=(202,),key=key)[1];save(f/'run/submission-response.json',task)
    tid=task['id'];deadline=time.monotonic()+450;observed=[]
    while time.monotonic()<deadline:
        task=api.request('/api/security/v1/tasks/'+tid)[1]
        state={k:task.get(k) for k in ['status','observed_status','cleanup_state','analysis_state','exit_confirmed','error']}
        if not observed or state!=observed[-1]:observed.append(state)
        if task['status'] in {'completed','failed','cancelled','timed_out'} and task['cleanup_state']=='released_evidence_retained':break
        time.sleep(.5)
    save(f/'run/observed-states.json',observed);save(f/'run/task.json',task)
    require(task['exit_confirmed'] and task['cleanup_state']=='released_evidence_retained','RESOURCE_RELEASE_UNCONFIRMED')
    for name,entry in task['artifacts'].items():
        raw=api.request('/api/security/v1/tasks/'+tid+'/artifacts/'+name)[2]
        require(len(raw)==entry['bytes'] and hashlib.sha256(raw).hexdigest()==entry['sha256'],'ARTIFACT_BYTES:'+name)
        save(f/'run/artifacts'/name,raw)
    result={'schema':'d38-four-unit-run-result/v1','task_id':tid,'snapshot_id':snapshot,'runtime_version':VERSION,
        'status':task['status'],'scope_units':4,'passed':False,'regression_28_engine_runs':0,'target_apps_started':0}
    suite=ET.Element('testsuite',name='Frozen upstream four CWE89 units',tests='4')
    if task['status']=='completed':
        evaluation=api.request('/api/security/v1/calibration/datasets/'+DATASET+'/evaluate',{
            'schema':'security-calibration-evaluate/v1','expected_dataset_sha256':DATASET_SHA,'task_id':tid},key='d38-evaluate-'+f.name)[1]
        save(f/'run/evaluation.json',evaluation);counts=evaluation['groups'][0]['counts']
        result.update(counts=counts,evaluation_id=evaluation['id'],passed=counts=={'TP':2,'TN':2,'FP':0,'FN':0,'unassessable':0})
        normalized=read(f/'run/artifacts/result.json');trace=(f/'run/artifacts/dataflow.txt').read_bytes()
        require(trace==(f/'run/artifacts/stderr.log').read_bytes(),'SAME_INVOCATION_TRACE')
        for row in evaluation['cases']:
            case=row['case'];case_id=case['id'];source=next(x for x in dataset['source_files'] if x['path']==case['path'])
            _,detail,detail_raw=api.request('/api/security/v1/calibration/evaluations/'+evaluation['id']+'/cases/'+case_id)
            source_raw=api.request('/api/security/v1/calibration/evaluations/'+evaluation['id']+'/cases/'+case_id+'/source')[2]
            require(len(source_raw)==source['bytes'] and hashlib.sha256(source_raw).hexdigest()==source['sha256'],'CASE_SOURCE_BYTES')
            save(f/'run/cases'/(case_id+'.source.py'),source_raw);save(f/'run/cases'/(case_id+'.detail.json'),detail_raw)
            paths=[]
            for obs in normalized['observations']:
                if obs['source']['path']==case['path']:
                    evidence=obs['dataflow_evidence'];item={'rule_id':obs['rule_id'],'source':obs['source'],'start':obs['start'],'end':obs['end'],'raw_json_ref':obs['raw_ref'],'dataflow_evidence':evidence}
                    if evidence['state']=='engine_provided':
                        span=evidence['raw_ref']['byte_range'];require(0<=span['start']<span['end']<=len(trace),'TRACE_BYTE_RANGE')
                        item['actual_text_block']=trace[span['start']:span['end']].decode('utf-8')
                    paths.append(item)
            save(f/'run/cases'/(case_id+'.verdict.json'),{'case':case,'source':source,'classification':row['classification'],
                'detected':row['detected'],'gap':row['gap'],'matches':row['matches'],'actual_paths':paths,
                'task_id':tid,'evaluation_id':evaluation['id'],'not_runtime_sql_execution':True})
            test=ET.SubElement(suite,'testcase',classname=DATASET,name=case_id)
            if row['classification'] in {'FP','FN'}:ET.SubElement(test,'failure',message=row['classification']).text=json.dumps(row,ensure_ascii=False)
            if row['classification']=='unassessable':ET.SubElement(test,'skipped',message=row['gap'])
        suite.set('failures',str(counts['FP']+counts['FN']));suite.set('errors','0');suite.set('skipped',str(counts['unassessable']))
    else:
        result.update(unassessable=4,error=task.get('error'))
        suite.set('failures','0');suite.set('errors','0');suite.set('skipped','4')
        for case in dataset['cases']:
            test=ET.SubElement(suite,'testcase',classname=DATASET,name=case['id'])
            ET.SubElement(test,'skipped',message='No completed engine analysis; no unit verdict').text=str(task.get('error'))
    save(f/'run/junit.xml',ET.tostring(suite,encoding='utf-8',xml_declaration=True));save(f/'run/result.json',result)
    print(json.dumps(result,ensure_ascii=False))


def finish(f):
    pins();api=API(f);result=read(f/'run/result.json');tid=result['task_id'];snap=result['snapshot_id']
    save(f/'final/findings.json',api.request('/api/security/v1/projects/'+snap+'/findings?run='+tid)[2])
    # Database and source history are protected independently of a positive result.
    from product_console.store import Store
    before=read(f/'before/persistent-records.json');store=Store.from_root(ROOT,'d38-final-preservation')
    with store.connect() as db:
        after={table:db.execute('SELECT kind,id,payload,payload_sha256 FROM '+table+' WHERE workspace=%s ORDER BY kind,id',(store.workspace,)).fetchall() for table in before}
    for table,rows in before.items():
        lookup={(x['kind'],x['id']):x for x in after[table]}
        require(all(lookup.get((x['kind'],x['id']))==x for x in rows),'OLD_DATABASE_ROWS:'+table)
    save(f/'final/persistent-records.json',after);save(f/'final/database-preservation.json',{'old_rows_unchanged':{t:len(v) for t,v in before.items()},'current_rows':{t:len(v) for t,v in after.items()}})
    from product_console.security.docker_cli import DockerCommands
    from product_console.security import semgrep_container as container
    receipt=read(f/'run/artifacts/container-receipt.json');cid=receipt['container']['id']
    require(receipt['exit_confirmed'] and receipt['container_exit_observed'] and receipt['container_removed'] and receipt['helpers_exit_confirmed'],'RELEASE_RECEIPT')
    d=f/'final/resources';d.mkdir(parents=True,exist_ok=False);cli=DockerCommands(ROOT,d)
    require(container.absent(cli,cid) and not cli.unknown,'EXACT_CONTAINER_NOT_ABSENT')
    save(d/'result.json',{'container_id':cid,'absent':True,'helpers_exit_confirmed':True,'unknown_helper':False})
    old_ids={x['id'] for x in read(f/'before/tasks.json')['items']}
    new=[x for x in api.request('/api/security/v1/tasks')[1]['items'] if x['id'] not in old_ids]
    require([x['id'] for x in new]==[tid],'ONE_NAMED_TASK_ONLY')
    request=read(f/'run/artifacts/request.json');require(request['snapshot']['calibration']['dataset_id']==DATASET and len(request['specification']['inputs'])==4,'FOUR_ONLY')
    save(f/'final/execution-scope.json',{'platform_version':VERSION,'new_task_ids':[tid],'engine_runs':1,'four_unit_source_files':4,
        'model_16_reruns':0,'regression_28_engine_runs':0,'target_apps_started':0,'product_code_or_rules_changed':False})
    originals=read(f/'before/originals.json')
    for row in originals:
        p=ROOT/row['path'];require(p.stat().st_size==row['bytes'] and sha(p)==row['sha256'],'OLD_ORIGINAL_CHANGED:'+row['path'])
    save(f/'final/preservation.json',{'old_files_unchanged':len(originals),'frozen_source_files':len(read(f/'before/source-manifest.json')),'old_results_recomputed':False})
    print('Old files and rows unchanged; one four-unit task; exact container absent.')


def main():
    p=argparse.ArgumentParser();p.add_argument('action',choices=('bootstrap','before-live','execute','finish'));p.add_argument('--folder',type=Path);a=p.parse_args()
    if a.action=='bootstrap':bootstrap();return
    f=folder(a.folder);pins()
    {'before-live':before_live,'execute':execute,'finish':finish}[a.action](f)


if __name__=='__main__':main()
