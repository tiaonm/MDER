"""Frozen D40: one real cancellation plus one controlled platform restart.

No source/rule changes, artificial delays, target application, or new evaluation.
"""
from pathlib import Path
from datetime import datetime, timezone
import argparse, hashlib, http.client, json, os, subprocess, time, uuid

from tools.run_d39_regression import ROOT,read,save,sha,require,encoded

PLAN='规划/冻结计划/D40_生命周期验收范围_v1.json'
PLAN_SHA='b9d7579e324edf03b5b7a57628b4efe17602db44841b346cdf95391fbebe0d31'
BASELINE='实施记录/D39_验收与引用基线_20261031.json'
BASELINE_SHA='3e70d9aad39d90ea649438146bba7615210f93405a500b7e2b1469b2ccc212c2'
DATASET='python-sql-regression-v1'
DATASET_SHA='d6b9215aa8c922ac367ecc8429213e86790223843ce3e129eea5e53f934bffbd'
SNAPSHOT='ss-1fb1d0c807b35261a2734cc892843bd8'
PACK_SHA='158e2e70b4f58ef74fc41f0ce7dfad81b05676786b8cd5ecc458b9a3972a3ea6'
BINDING_SHA='025e75fcaec50e19f85cbafc47809f68d2a64b2ca5db94bf93b06174be558cfb'
VERSION='0.24.0rc3'
TERMINAL={'completed','cancelled','failed','timed_out'}
TASK_FIELDS=('id','snapshot_id','request_sha256','status','observed_status','cleanup_state','analysis_state',
             'exit_confirmed','cancel_requested','artifacts','result','container')


def now():return datetime.now(timezone.utc).isoformat()
def pins():
    for name,digest in [(PLAN,PLAN_SHA),(BASELINE,BASELINE_SHA),
            ('calibration/security-baseline-v1/d36-sql-regression.json',DATASET_SHA),
            ('rules/python-sql-flow/0.1.0-rc1/manifest.json',PACK_SHA),
            ('规划/冻结计划/D36_sql_artifact_binding_v1.json',BINDING_SHA)]:
        require(sha(ROOT/name)==digest,'PIN_CHANGED:'+name)
    from product_console import __version__
    require(__version__==VERSION,'PRODUCT_SOURCE_VERSION')
def folder(path):
    path=path.resolve();require(path.is_relative_to(ROOT/'runtime/d40/acceptance'),'FOLDER_SCOPE');return path


def bootstrap():
    pins();f=ROOT/'runtime/d40/acceptance'/('lifecycle-'+datetime.now().strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:8]);f.mkdir(parents=True)
    save(f/'scope.json',(ROOT/PLAN).read_bytes())
    base=read(ROOT/BASELINE)
    for row in base['files']:
        p=ROOT/row['path'];require(p.stat().st_size==row['bytes'] and sha(p)==row['sha256'],'SOURCE_CHANGED:'+row['path'])
        save(f/'before/source'/row['path'],p.read_bytes())
    save(f/'before/source-manifest.json',base['files'])
    originals=[]
    for prefix in ('runtime/security','runtime/d34/acceptance','runtime/d35/review','runtime/d36','runtime/d37','runtime/d38','runtime/d39',
                   'tools/security-engines','rules','calibration','releases'):
        for p in sorted((ROOT/prefix).rglob('*')):
            if p.is_file():originals.append({'path':p.relative_to(ROOT).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p)})
    save(f/'before/originals.json',originals)
    save(f/'before/verified.json',{'frozen_source_files':len(base['files']),'old_original_files':len(originals),'scope_sha256':PLAN_SHA})
    (ROOT/'_work/d40_current.txt').write_text(str(f),encoding='utf-8')
    print(str(f))


class API:
    def __init__(self,f):
        from product_console.__main__ import ConsoleLifecycle
        self.f=f;self.identity,self.cookie,self.csrf=ConsoleLifecycle(ROOT,expected_version=VERSION).handshake()
    def request(self,path,body=None,expected=(200,),key=None):
        require(path.startswith('/api/security/v1/') or path in ('/api/session','/api/health'),'LOCAL_API_SCOPE')
        if body is not None:
            if path=='/api/security/v1/tasks':
                require(body.get('schema')=='security-run-request/v4' and body.get('snapshot_id')==SNAPSHOT
                    and body.get('expected_rule_pack_sha256')==PACK_SHA,'EXACT_FROZEN_RUN')
            elif path=='/api/security/v1/projects/'+SNAPSHOT+'/semgrep-selection':
                require(body.get('expected_binding_sha256')==BINDING_SHA,'SELECTION_BINDING')
            else:
                submitted=read(self.f/'cancel/submission-response.json')
                require(path=='/api/security/v1/tasks/'+submitted['id']+'/stop'
                    and body=={'schema':'security-task-control/v1'},'ONLY_OWN_STOP_REQUEST')
        conn=http.client.HTTPConnection('127.0.0.1',18769,timeout=90)
        raw=None if body is None else encoded(body);headers={'Cookie':self.cookie}
        if body is not None:headers.update({'Content-Type':'application/json','Origin':'http://127.0.0.1:18769',
            'X-Console-CSRF':self.csrf,'Idempotency-Key':key or 'd40-'+uuid.uuid4().hex})
        try:
            started=now();conn.request('GET' if body is None else 'POST',path,body=raw,headers=headers)
            response=conn.getresponse();data=response.read(48*1024*1024+1);require(len(data)<=48*1024*1024,'HTTP_BODY_LIMIT')
            stem=str(time.time_ns());save(self.f/'http'/(stem+'.body'),data)
            save(self.f/'http'/(stem+'.receipt.json'),{'path':path,'method':'GET' if body is None else 'POST','status':response.status,
                'started_at':started,'finished_at':now(),'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest(),
                'request_sha256':hashlib.sha256(raw).hexdigest() if raw else None})
            require(response.status in expected,'HTTP_STATUS:'+str(response.status)+':'+data[:600].decode('utf-8',errors='replace'))
            is_binary='/artifacts/' in path or path.endswith('/source')
            return response.status,None if is_binary else json.loads(data),data
        finally:conn.close()


def persistent_rows():
    from product_console.store import Store
    store=Store.from_root(ROOT,'d40-readonly-preservation')
    with store.connect() as db:
        return {table:db.execute('SELECT kind,id,payload,payload_sha256 FROM '+table+' WHERE workspace=%s ORDER BY kind,id',
                    (store.workspace,)).fetchall() for table in ('security_assessments','security_retests')}


def before_live(f):
    pins();api=API(f);save(f/'before/identity.json',api.identity)
    save(f/'private/platform-owner-before.json',(ROOT/'runtime/d9/http-owner.json').read_bytes())
    for name in ('tasks','projects'):save(f/'before'/(name+'.json'),api.request('/api/security/v1/'+name)[2])
    tasks=read(f/'before/tasks.json')['items']
    require(all(x['observed_status'] in TERMINAL and x['cleanup_state']=='released_evidence_retained' for x in tasks),'OLD_RETAINED_RESPONSIBILITY')
    snapshot=api.request('/api/security/v1/projects/'+SNAPSHOT)[1];save(f/'before/existing-source.json',snapshot)
    ds=read(ROOT/'calibration/security-baseline-v1/d36-sql-regression.json')
    require(snapshot['snapshot']['files']==ds['source_files'] and snapshot['snapshot'].get('calibration')==
            {'dataset_id':DATASET,'dataset_sha256':DATASET_SHA} and not snapshot['snapshot']['excluded'],'EXISTING_FROZEN_SOURCE')
    save(f/'before/calibration-catalog.json',api.request('/api/security/v1/calibration/catalog')[2])
    save(f/'before/persistent-records.json',persistent_rows())
    from product_console.environment import read_credentials
    credentials=read_credentials(ROOT)['admin'];env={**os.environ,'PGPASSWORD':credentials['password'],'PGCLIENTENCODING':'UTF8'}
    dump=f/'private/database-before.dump'
    args=[str(ROOT/'tools/postgres16/pgsql/bin/pg_dump.exe'),'--host',credentials['host'],'--port',str(credentials['port']),
          '--username',credentials['user'],'--dbname',credentials['dbname'],'--format=custom','--no-password','--file',str(dump)]
    save(f/'private/backup-invocation.json',{'arguments':args,'timeout':120})
    result=subprocess.run(args,cwd=ROOT,capture_output=True,timeout=120,env=env,creationflags=subprocess.CREATE_NO_WINDOW)
    env.pop('PGPASSWORD',None);save(f/'private/backup.stdout.log',result.stdout);save(f/'private/backup.stderr.log',result.stderr)
    require(result.returncode==0 and dump.stat().st_size>0,'DATABASE_BACKUP')
    save(f/'private/backup.json',{'bytes':dump.stat().st_size,'sha256':sha(dump),'restore_tested':False,'customer_export':False})
    print('Existing snapshot, old records, source identity and DB backup verified.')


def real_running_receipt(task,request):
    """Read the producer's actual completed inspect receipt; no new probe delay."""
    from product_console.security.task_records import folder as task_folder
    from product_console.security.semgrep_tool import KNOWN_DOCKER_IDS,IMAGE
    from product_console.security.semgrep_tasks import SemgrepTasks
    from product_console.security import semgrep_container as container
    if task.get('status')!='running' or task.get('observed_status')!='running' or not task.get('container'):return None
    cid=task['container']['id'];directory=task_folder(ROOT,task['id'])/'management'
    for path in sorted(directory.glob('*.json'),reverse=True):
        if path.name.endswith(('.intent.json','.process.json')):continue
        try:meta=read(path)
        except (OSError,ValueError):continue
        if meta.get('arguments')!=['container','inspect',cid]:continue
        if not (meta.get('exit_code')==0 and meta.get('capture_complete') and meta.get('helper_exit_confirmed')
                and not meta.get('output_truncated') and meta.get('error') is None):continue
        age=(datetime.now(timezone.utc)-datetime.fromisoformat(meta['finished_at'])).total_seconds()
        if not 0<=age<=1.0:continue
        stdout=directory/meta['stdout']['path']
        if not stdout.is_file() or stdout.stat().st_size!=meta['stdout']['bytes'] or sha(stdout)!=meta['stdout']['sha256']:continue
        values=read(stdout)
        if not isinstance(values,list) or len(values)!=1:continue
        item=values[0]
        if item.get('Id')!=cid or item.get('State',{}).get('Running') is not True:continue
        cfg,host=item['Config'],item['HostConfig'];adapter,_=SemgrepTasks.components(request['specification'])
        require(item['Image'] in KNOWN_DOCKER_IDS and cfg['Image'] in (IMAGE,'docker.io/'+IMAGE)
            and cfg['Cmd']==adapter.arguments() and cfg['Entrypoint']==['semgrep'],'RUNNING_IMAGE_COMMAND')
        require(all(cfg['Labels'].get(k)==v for k,v in container.labels(request).items()),'RUNNING_FULL_REQUEST_BINDING')
        require(cfg['User']=='65532:65532' and host['NetworkMode']=='none' and host['ReadonlyRootfs'] is True
            and host['Memory']==1536*1024*1024 and host['NanoCpus']==2000000000 and host['PidsLimit']==128,'RUNNING_ISOLATION')
        require(item['State']['Pid']>0,'RUNNING_ENGINE_PID')
        return {'container_id':cid,'actual_engine_pid':item['State']['Pid'],'producer_metadata':meta,
                'producer_metadata_path':path.relative_to(ROOT).as_posix(),'producer_metadata_sha256':sha(path),
                'producer_stdout_path':stdout.relative_to(ROOT).as_posix(),'producer_stdout_sha256':sha(stdout),
                'observed_at':now(),'age_seconds_at_observation':age,'actual_Running':True,
                'raw_stdout':stdout.read_bytes(),'raw_metadata':path.read_bytes()}
    return None


def cancel_run(f):
    pins();api=API(f)
    selected=api.request('/api/security/v1/projects/'+SNAPSHOT+'/semgrep-selection',{
        'schema':'security-semgrep-select-request/v1','rule_pack':'python-sql-flow/0.1.0-rc1','expected_binding_sha256':BINDING_SHA},key='d40-select-'+f.name)[1]
    require(selected['ready'] and len(selected['inputs'])==16 and selected['selection']['dataset_id']==DATASET
            and selected['selection']['specification']['active_configs']==['rules.json','baseline.json'],'EXACT_28_SELECTION')
    save(f/'cancel/selection.json',selected)
    body={'schema':'security-run-request/v4','snapshot_id':SNAPSHOT,'expected_plan_sha256':selected['expected_plan_sha256'],
        'expected_image_id':selected['tool']['image_id'],'expected_rule_pack_sha256':PACK_SHA,'rule_pack':'python-sql-flow/0.1.0-rc1',
        'expected_selection_sha256':selected['expected_selection_sha256'],'expected_binding_sha256':BINDING_SHA,
        'engines':['semgrep-ce'],'local_confirmed':True,'candidate_confirmed':True}
    key='d40-cancel-run-'+f.name;save(f/'cancel/submission-intent.json',{'key':key,'body':body,'budget':1})
    task=api.request('/api/security/v1/tasks',body,expected=(202,),key=key)[1]
    save(f/'cancel/submission-response.json',task);tid=task['id']
    from product_console.security.task_records import folder as task_folder
    request=read(task_folder(ROOT,tid)/'request.json')
    observed=[];proof=None;deadline=time.monotonic()+60
    while time.monotonic()<deadline:
        task=api.request('/api/security/v1/tasks/'+tid)[1]
        state={k:task.get(k) for k in ('status','observed_status','cleanup_state','cancel_requested','exit_confirmed')}
        if not observed or observed[-1]!=state:observed.append(state)
        proof=real_running_receipt(task,request)
        if proof:
            save(f/'cancel/running-state.json',task)
            save(f/'cancel/running-inspect.stdout.json',proof.pop('raw_stdout'))
            save(f/'cancel/running-inspect.receipt.json',proof.pop('raw_metadata'))
            save(f/'cancel/running-proof.json',proof)
            age=(datetime.now(timezone.utc)-datetime.fromisoformat(proof['producer_metadata']['finished_at'])).total_seconds()
            require(0<=age<=1.0,'RUNNING_OBSERVATION_TOO_OLD_NO_STOP_SENT')
            save(f/'cancel/stop-intent.json',{'task_id':tid,'container_id':proof['container_id'],'requested_after_running_at':now(),
                'age_seconds_before_stop':age,'running_proof_sha256':sha(f/'cancel/running-proof.json')})
            response=api.request('/api/security/v1/tasks/'+tid+'/stop',{'schema':'security-task-control/v1'},key='d40-stop-'+tid)[1]
            save(f/'cancel/stop-response.json',response)
            break
        if task['status'] in TERMINAL:break
        time.sleep(.05)
    save(f/'cancel/observed-states-before-stop.json',observed)
    deadline=time.monotonic()+450
    while time.monotonic()<deadline:
        task=api.request('/api/security/v1/tasks/'+tid)[1]
        if task['status'] in TERMINAL and task['cleanup_state']=='released_evidence_retained':break
        time.sleep(.25)
    save(f/'cancel/final-task.json',task)
    require(task['exit_confirmed'] and task['cleanup_state']=='released_evidence_retained','CANCEL_RESOURCE_RESPONSIBILITY_RETAINED_NO_RESTART')
    for name,entry in task['artifacts'].items():
        data=api.request('/api/security/v1/tasks/'+tid+'/artifacts/'+name)[2]
        require(len(data)==entry['bytes'] and hashlib.sha256(data).hexdigest()==entry['sha256'],'CANCEL_ARTIFACT_HASH:'+name)
        save(f/'cancel/artifacts'/name,data)
    receipt=read(f/'cancel/artifacts/container-receipt.json')
    index=read(f/'cancel/artifacts/management-index.json')
    require(receipt['container_exit_observed'] and receipt['container_removed'] and receipt['helpers_exit_confirmed'],'CANCEL_RELEASE_FACTS')
    stops=[x for x in index['commands'] if x['arguments']==['container','stop','--time','5',receipt['container']['id']]]
    real_stop=any(x['exit_code']==0 and x['helper_exit_confirmed'] and x['error'] is None for x in stops)
    success=bool(proof and task['status']=='cancelled' and task['cancel_requested'] and task.get('stop_reason')=='cancelled'
                 and task['result'] is None and 'result.json' not in task['artifacts'] and real_stop)
    save(f/'cancel/result.json',{'task_id':tid,'container_id':receipt['container']['id'],'actual_running_observed':proof is not None,
        'running_cancel_passed':success,'status':task['status'],'cancel_requested':task['cancel_requested'],
        'stop_reason':task.get('stop_reason'),'normal_result_created':'result.json' in task['artifacts'],
        'completed_stop_commands':stops,'cleanup_state':task['cleanup_state'],'error':task.get('error'),
        'not_detection_evaluation':True,'new_assessment_created':False,'engine_tasks_started':1,'automatic_retry':False})
    if success:
        _,_,negative=api.request('/api/security/v1/tasks/'+tid+'/artifacts/result.json',expected=(409,))
        save(f/'cancel/no-normal-result-response.json',negative)
    # A missed cancellation is preserved, not repeated. A released task may still
    # be read back across the authorized restart without disguising this failure.
    print(json.dumps({'task_id':tid,'actual_running_observed':proof is not None,'running_cancel_passed':success,'status':task['status'],'released':True}))


def owned_containers(cli,workspace):
    value=cli.require(cli.command(['container','ls','--all','--no-trunc','--filter','label=security.workspace='+workspace,
                                  '--format','{{json .}}'],stdout_limit=512*1024))
    rows=[json.loads(x) for x in value['out'].decode('utf-8').splitlines() if x.strip()]
    return [x for x in rows if str(x.get('Names','')).startswith('security-sast-')]


def restart_readback(f):
    pins();cancel=read(f/'cancel/final-task.json')
    require(cancel['exit_confirmed'] and cancel['cleanup_state']=='released_evidence_retained','NO_RESTART_UNDER_UNKNOWN_EXECUTION')
    from product_console.__main__ import ConsoleLifecycle
    from product_console.security.docker_cli import DockerCommands
    from product_console.security import semgrep_container as container
    life=ConsoleLifecycle(ROOT,expected_version=VERSION);owner=read(ROOT/'runtime/d9/http-owner.json')
    api=API(f);before=api.request('/api/security/v1/tasks')[1]['items'];save(f/'restart/tasks-before.json',before)
    expected_ids={x['id'] for x in before}
    old_ids={x['id'] for x in read(f/'before/tasks.json')['items']}
    require(expected_ids==old_ids|{cancel['id']},'ONLY_ONE_NEW_CANCEL_TASK')
    d=f/'restart/resources';d.mkdir(parents=True,exist_ok=False)
    cli=DockerCommands(ROOT,d)
    require(container.absent(cli,cancel['container']['id']) and not cli.unknown,'ORIGINAL_CONTAINER_NOT_ABSENT')
    require(not owned_containers(cli,owner['workspace']),'CHECK_CONTAINER_PRESENT_BEFORE_RESTART')
    stopped=life.stop();save(f/'restart/stop.json',stopped)
    exited={k:life.absent(owner[k]) for k in ('server','launcher') if owner.get(k)}
    require(all(exited.values()),'ORIGINAL_PLATFORM_GENERATION_STILL_PRESENT')
    life.free_port();save(f/'restart/original-exit.json',{'process_generations_absent':exited,'listener_port_free':True,'observed_at':now()})
    started=life.start();save(f/'private/platform-start.json',started)
    api=API(f);save(f/'restart/new-identity.json',api.identity)
    require(api.identity['instance_id']!=owner['instance_id'],'NEW_INSTANCE_ID_REQUIRED')
    require(read(ROOT/'runtime/d9/http-owner.json')['workspace']==owner['workspace'],'SAME_WORKSPACE')
    require(not owned_containers(cli,owner['workspace']),'CHECK_REPLAYED_IMMEDIATELY')
    observations=[];start=time.monotonic()
    for point in (0,3,6,9,12):
        delay=start+point-time.monotonic()
        if delay>0:time.sleep(delay)
        tasks=api.request('/api/security/v1/tasks')[1]['items']
        active=[x for x in tasks if x['observed_status'] not in TERMINAL or x['cleanup_state']!='released_evidence_retained']
        check_containers=owned_containers(cli,owner['workspace'])
        sample={'elapsed_seconds':time.monotonic()-start,'observed_at':now(),'task_ids':sorted(x['id'] for x in tasks),
                'active_task_ids':[x['id'] for x in active],'check_containers':check_containers}
        observations.append(sample)
        require({x['id'] for x in tasks}==expected_ids and not active and not check_containers,'AUTOMATIC_REPLAY_OR_UNKNOWN_RESPONSIBILITY')
    save(f/'restart/no-replay-observations.json',observations)
    after=api.request('/api/security/v1/tasks')[1]['items'];byid={x['id']:x for x in after}
    old_tasks=read(f/'before/tasks.json')['items'];artifact_count=0
    for old in old_tasks+[cancel]:
        current=byid[old['id']]
        for key in TASK_FIELDS:require(current.get(key)==old.get(key),'OLD_TASK_CHANGED:'+old['id']+':'+key)
        for name,entry in old['artifacts'].items():
            data=api.request('/api/security/v1/tasks/'+old['id']+'/artifacts/'+name)[2]
            require(len(data)==entry['bytes'] and hashlib.sha256(data).hexdigest()==entry['sha256'],'OLD_API_ARTIFACT_CHANGED')
            artifact_count+=1
    save(f/'restart/tasks-after.json',after)
    if cancel['status']=='cancelled':
        _,_,negative=api.request('/api/security/v1/tasks/'+cancel['id']+'/artifacts/result.json',expected=(409,))
        save(f/'restart/no-normal-result-response.json',negative)
    before_rows=read(f/'before/persistent-records.json');after_rows=persistent_rows()
    require(before_rows==after_rows,'OLD_ASSESSMENTS_OR_RETESTS_CHANGED_NO_NEW_EVALUATION_ALLOWED')
    save(f/'restart/persistent-records-after.json',after_rows)
    save(f/'restart/calibration-catalog-after.json',api.request('/api/security/v1/calibration/catalog')[2])
    require(container.absent(cli,cancel['container']['id']) and not cli.unknown,'ORIGINAL_CONTAINER_REAPPEARED')
    save(f/'restart/result.json',{'restart_readback_passed':True,'old_instance_id':owner['instance_id'],'new_instance_id':api.identity['instance_id'],
        'same_version':VERSION,'same_workspace':True,'original_process_generations_absent':exited,'listener_released_before_start':True,
        'task_count_unchanged_after_restart':len(expected_ids),'old_task_count':len(old_tasks),
        'old_and_cancel_task_artifacts_read_back':artifact_count,'old_database_rows_unchanged':{k:len(v) for k,v in before_rows.items()},
        'no_new_evaluation':True,'no_replay_observation_seconds':observations[-1]['elapsed_seconds'],
        'original_container_absent':True,'unknown_helper':False,'new_checks_submitted_during_restart':0})
    print('Controlled restart and all old artifact readbacks passed; no replay observed.')


def preserve(f):
    pins();old=read(f/'before/originals.json')
    for row in old:
        p=ROOT/row['path'];require(p.stat().st_size==row['bytes'] and sha(p)==row['sha256'],'OLD_ORIGINAL_CHANGED:'+row['path'])
    before=read(f/'before/source-manifest.json')
    for row in before:require(sha(ROOT/row['path'])==row['sha256'],'PRODUCT_OR_REFERENCE_CHANGED:'+row['path'])
    save(f/'preservation.json',{'old_files_unchanged':len(old),'all_prior_references_unchanged':len(before),
        'rules_or_oracles_changed':False,'remaining_three_FN_processed':False})
    print('Protected old files unchanged:',len(old))


def main():
    p=argparse.ArgumentParser();p.add_argument('action',choices=('bootstrap','before-live','cancel','restart','preserve'));p.add_argument('--folder',type=Path);a=p.parse_args()
    if a.action=='bootstrap':bootstrap();return
    f=folder(a.folder);pins();{'before-live':before_live,'cancel':cancel_run,'restart':restart_readback,'preserve':preserve}[a.action](f)


if __name__=='__main__':main()
