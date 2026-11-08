"""D44-pinned A0/A1/A2 only. No target applications or B/C/D execution."""
from pathlib import Path
from datetime import datetime,timezone
import argparse,hashlib,http.client,io,json,os,subprocess,time,traceback,unittest,uuid
import xml.etree.ElementTree as ET
from tools.run_d39_regression import ROOT,read,save,sha,require,encoded

VERSION='0.25.0rc2'
BASE='实施记录/D44_rc2_源码与容量制品基线_20261031.json'
BASE_SHA='e701a4be076261d02a20ec06db01d169fb5c0d418089ea57785a58b9b7c0ef7c'
BIND='规划/冻结计划/D44_capacity_process_crypto_artifact_binding_v1.json'
BIND_SHA='0e24b4ef23f1c5d603ae5105584a66b080003a33b1f5e271a8f75564dbc443e8'
PACK_SHA='3723fec40535931c0e3883cfc039272771866a4f95fd634dd9d2a27b8dfd932a'
PACK_ID='python-process-crypto/0.1.0-rc1'
DS='python-process-crypto-models-v1'
DS_PATH='calibration/security-baseline-v1/d42-process-crypto-models.json'
DS_SHA='d712c1ce104802e0a5f91697282cff67dde33b91e0bdf816adc265ede4016874'
TERMINAL={'completed','failed','cancelled','timed_out'}
def now():return datetime.now(timezone.utc).isoformat()
def folder():
    f=Path((ROOT/'_work/d45_current.txt').read_text(encoding='utf-8').strip()).resolve()
    require(f.is_relative_to(ROOT/'runtime/d45/acceptance'),'D45_FOLDER');return f
def pins():
    for n,d in [(BASE,BASE_SHA),(BIND,BIND_SHA),(DS_PATH,DS_SHA),('rules/'+PACK_ID+'/manifest.json',PACK_SHA)]:
        require(sha(ROOT/n)==d,'PIN_CHANGED:'+n)
    value=read(ROOT/BIND)
    for row in value['adapter_files']+value['capacity_files']+value['datasets']+value['model_files']:
        p=ROOT/row['path'];require(p.stat().st_size==row['bytes'] and sha(p)==row['sha256'],'FROZEN_FILE:'+row['path'])
def bootstrap():
    pins();f=ROOT/'runtime/d45/acceptance'/('models-'+datetime.now().strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:8]);f.mkdir(parents=True)
    base=read(ROOT/BASE)
    for row in base['files']:
        require(sha(ROOT/row['path'])==row['sha256'],'PREVIOUS_REFERENCE:'+row['path'])
        save(f/'before/source'/row['path'],(ROOT/row['path']).read_bytes())
    save(f/'before/source-manifest.json',base['files'])
    old=[]
    for prefix in ('runtime/security','runtime/d34/acceptance','runtime/d35/review','runtime/d36','runtime/d37','runtime/d38',
            'runtime/d39','runtime/d40','runtime/d41','runtime/d42','runtime/d43','runtime/d44','rules','calibration','releases','tools/security-engines'):
        for p in sorted((ROOT/prefix).rglob('*')):
            if p.is_file():old.append({'path':p.relative_to(ROOT).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p)})
    save(f/'before/originals.json',old)
    for p in sorted((ROOT/'product_console/static').rglob('*')):
        if p.is_file():save(f/'before/build'/p.relative_to(ROOT),p.read_bytes())
    if (ROOT/'frontend/build-meta.json').exists():save(f/'before/build/frontend/build-meta.json',(ROOT/'frontend/build-meta.json').read_bytes())
    save(f/'scope.json',{'schema':'d45-A0-A1-A2-acceptance/v1','created_at':now(),'product_version':VERSION,
        'D44_binding_sha256':BIND_SHA,'authorization':'用户确认D44新摘要，A0/A1/A2、原28工程与容量8分列，允许必要构建/平台启停；排除目标应用/B/C/D。',
        'budgets':{'A0_old_baseline_engine':1,'A1_syntax_engine':1,'A2_model_engine':1,'engineering28':1,'capacity8':1,'normal_platform_upgrade':1,'build':1},
        'failure_gate':'A2 requires A1 syntax and both engineering groups pass; do not change frozen files or retry to improve scores',
        'forbidden':['target application','8 upstream execution','SQL16 execution','original28 execution','cancel/special restart'],
        'old_files':len(old),'source_references':len(base['files'])})
    (ROOT/'_work/d45_current.txt').write_text(str(f),encoding='utf-8');print(str(f))
def command(f,label,args,timeout=180,env=None):
    d=f/label;d.mkdir(parents=True,exist_ok=False);save(d/'invocation.json',{'arguments':args,'started_at':now(),'timeout':timeout})
    start=time.monotonic();result=subprocess.run(args,cwd=ROOT,capture_output=True,timeout=timeout,env=env,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    save(d/'stdout.log',result.stdout);save(d/'stderr.log',result.stderr)
    record={'exit_code':result.returncode,'seconds':time.monotonic()-start,'stdout_sha256':sha(d/'stdout.log'),'stderr_sha256':sha(d/'stderr.log')}
    save(d/'result.json',record);return record
def engineering():
    f=folder();pins()
    from tools.run_d27_engineering import Recorded
    for label,module,count in [('engineering28','verification.test_d42_process_crypto',28),('capacity8','verification.test_d44_source_quota',8)]:
        d=f/label;d.mkdir();stream=io.StringIO();start=time.monotonic()
        result=unittest.TextTestRunner(stream=stream,verbosity=2,resultclass=Recorded).run(unittest.defaultTestLoader.loadTestsFromName(module))
        suite=ET.Element('testsuite',name=label,tests=str(result.testsRun),failures=str(len(result.failures)),errors=str(len(result.errors)),skipped=str(len(result.skipped)))
        for row in result.rows:
            cls,_,name=row['id'].rpartition('.');case=ET.SubElement(suite,'testcase',classname=cls,name=name,time=str(row.get('elapsed',0)))
            for kind,message in row['problems']:ET.SubElement(case,kind).text=message
            if row['skipped'] is not None:ET.SubElement(case,'skipped',message=row['skipped'])
        save(d/'junit.xml',ET.tostring(suite,encoding='utf-8',xml_declaration=True));save(d/'stdout.log',stream.getvalue().encode())
        report={'tests':result.testsRun,'expected':count,'failures':len(result.failures),'errors':len(result.errors),
            'skipped':len(result.skipped),'passed':result.wasSuccessful() and result.testsRun==count and not result.skipped,
            'seconds':time.monotonic()-start,'engine_executed':False}
        save(d/'result.json',report);print(label,json.dumps(report));print(stream.getvalue()[-2800:])

class API:
    def __init__(self,f,old=False):
        from product_console.__main__ import ConsoleLifecycle
        self.f=f;owner=read(ROOT/'runtime/d9/http-owner.json')
        self.identity,self.cookie,self.csrf=ConsoleLifecycle(ROOT,expected_version=owner['version'] if old else VERSION).handshake()
    def request(self,path,body=None,expected=(200,),key=None):
        require(path.startswith('/api/security/v1/') or path in ('/api/session','/api/health'),'API_SCOPE')
        if body is not None:
            allowed={'/api/security/v1/calibration/datasets/'+DS+'/import','/api/security/v1/calibration/datasets/'+DS+'/evaluate'}
            if path=='/api/security/v1/tasks':
                require(body.get('schema')=='security-run-request/v5' and body.get('rule_pack')==PACK_ID,'ONLY_FROZEN_V5')
                imported=read(self.f/'models/import.json');require(body['snapshot_id']==imported['id'],'ONLY_MODEL24_SNAPSHOT')
            else:require(path in allowed or path=='/api/security/v1/projects/'+read(self.f/'models/import.json')['id']+'/semgrep-selection','POST_SCOPE')
        conn=http.client.HTTPConnection('127.0.0.1',18769,timeout=90);raw=None if body is None else encoded(body)
        headers={'Cookie':self.cookie}
        if body is not None:headers.update({'Content-Type':'application/json','Origin':'http://127.0.0.1:18769','X-Console-CSRF':self.csrf,'Idempotency-Key':key or 'd45-'+uuid.uuid4().hex})
        try:
            started=now();conn.request('GET' if body is None else 'POST',path,body=raw,headers=headers);response=conn.getresponse();data=response.read(48*1024*1024+1)
            require(len(data)<=48*1024*1024,'HTTP_LIMIT');stem=str(time.time_ns());save(self.f/'http'/(stem+'.body'),data)
            save(self.f/'http'/(stem+'.receipt.json'),{'path':path,'method':'GET' if body is None else 'POST','status':response.status,'started_at':started,'finished_at':now(),
                'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest(),'request_sha256':hashlib.sha256(raw).hexdigest() if raw else None})
            require(response.status in expected,'HTTP_STATUS:'+str(response.status)+':'+data[:500].decode('utf-8',errors='replace'))
            return response.status,None if '/artifacts/' in path else json.loads(data),data
        finally:conn.close()
def db_rows():
    from product_console.store import Store
    store=Store.from_root(ROOT,'d45-readonly-preservation')
    with store.connect() as db:
        db.execute('SET TRANSACTION READ ONLY')
        rows={name:db.execute('SELECT kind,id,payload,payload_sha256 FROM '+name+' WHERE workspace=%s ORDER BY kind,id',(store.workspace,)).fetchall()
              for name in ('security_objects','security_assessments','security_retests')}
    return rows
def before_live():
    f=folder();pins();api=API(f,old=True);save(f/'before/identity.json',api.identity)
    for name in ('tasks','projects'):save(f/'before'/(name+'.json'),api.request('/api/security/v1/'+name)[2])
    tasks=read(f/'before/tasks.json')['items'];require(all(t['observed_status'] in TERMINAL and t['cleanup_state']=='released_evidence_retained' for t in tasks),'OLD_RESOURCE_RESPONSIBILITY')
    save(f/'before/database-rows.json',db_rows())
    save(f/'private/platform-owner-before.json',(ROOT/'runtime/d9/http-owner.json').read_bytes())
    from product_console.environment import read_credentials
    credentials=read_credentials(ROOT)['admin'];env={**os.environ,'PGPASSWORD':credentials['password'],'PGCLIENTENCODING':'UTF8'}
    dump=f/'private/database-before.dump';dump.parent.mkdir(exist_ok=True)
    record=command(f,'database-backup',[str(ROOT/'tools/postgres16/pgsql/bin/pg_dump.exe'),'--host',credentials['host'],'--port',str(credentials['port']),
        '--username',credentials['user'],'--dbname',credentials['dbname'],'--format=custom','--no-password','--file',str(dump)],120,env)
    env.pop('PGPASSWORD',None);require(record['exit_code']==0 and dump.stat().st_size>0,'DATABASE_BACKUP')
    save(f/'private/backup.json',{'bytes':dump.stat().st_size,'sha256':sha(dump),'restore_tested':False,'customer_export':False})
    print('Old tasks, rows, source identities and private backup saved.')
def build_upgrade():
    f=folder();pins()
    require((f/'private/backup.json').exists(),'BACKUP_BEFORE_UPGRADE')
    for label in ('engineering28','capacity8'):require(read(f/label/'result.json')['passed'],'ENGINEERING_GATE:'+label)
    result=command(f,'build',[str(Path('C:/Program Files/nodejs/node.exe')),str(ROOT/'frontend/build.mjs')]);require(result['exit_code']==0,'BUILD_FAILED')
    from product_console.__main__ import ConsoleLifecycle
    owner=read(ROOT/'runtime/d9/http-owner.json');life=ConsoleLifecycle(ROOT,expected_version=owner['version'])
    save(f/'upgrade/stop.json',life.stop())
    exited={k:life.absent(owner[k]) for k in ('server','launcher') if owner.get(k)};require(all(exited.values()),'OLD_PLATFORM_GENERATIONS')
    life.free_port();save(f/'upgrade/original-exit.json',{'generations_absent':exited,'port_released':True})
    save(f/'private/platform-start.json',ConsoleLifecycle(ROOT,expected_version=VERSION).start())
    api=API(f);save(f/'upgrade/identity.json',api.identity)
    policy=api.request('/api/security/v1/policy')[1];save(f/'upgrade/policy.json',policy)
    require(policy['limits']['uploads']==11 and policy['source_capacity']['extension_calibration']=={'dataset_id':DS,'dataset_sha256':DS_SHA},'DEPLOYED_EFFECTIVE_CAPACITY')
    rows=db_rows();objects=rows['security_objects'];uploads=[x['payload'] for x in objects if x['kind']=='upload'];snaps=[x['payload'] for x in objects if x['kind']=='snapshot']
    matched=[s for s in snaps if s.get('calibration')=={'dataset_id':DS,'dataset_sha256':DS_SHA}]
    needed=0 if matched else 1;total=sum(u['total_bytes'] for u in uploads);newbytes=0 if matched else 6451
    capacity={'uploads_registered':len(uploads),'effective_limit':policy['limits']['uploads'],'new_sources_needed':needed,'declared_bytes':total,'new_bytes':newbytes,
        'workspace_bytes_limit':policy['limits']['workspace_bytes'],'capacity_sufficient':len(uploads)+needed<=policy['limits']['uploads'] and total+newbytes<=policy['limits']['workspace_bytes']}
    save(f/'upgrade/capacity.json',capacity);require(capacity['capacity_sufficient'],'CAPACITY_GATE_NO_AUTOMATIC_INCREASE')
    print(json.dumps({'runtime_version':api.identity.get('version'),'effective_upload_limit':11,'capacity':capacity},ensure_ascii=False))

def diagnostic(stage):
    f=folder();pins();require(stage in {'A0','syntax','syntax-retry1'},'DIAGNOSTIC_SCOPE')
    if stage=='syntax-retry1':require(read(f/'scope-amendment-1.json')['additional_retry_max']==1,'RETRY_APPROVAL')
    require(read(f/'upgrade/capacity.json')['capacity_sufficient'],'CAPACITY_BEFORE_ACCEPTANCE')
    from product_console.security import semgrep_container as container
    from product_console.security.docker_cli import DockerCommands
    from product_console.security.semgrep_tool import IMAGE,validate_image
    from product_console.security.adapters.semgrep import SemgrepAdapter
    d=f/stage;d.mkdir(exist_ok=False);(d/'source').mkdir();(d/'rules').mkdir()
    inputs=[]
    if stage=='A0':
        frozen=read(ROOT/'规划/冻结计划/D42_process_crypto_ablation_inputs_v1.json')
        require(len(frozen['cases'])==4 and [x['id'] for x in frozen['cases']]==['d41-p03','d41-p04','d41-p05','d41-p06'],'EXACT_FOUR_ABLATION_MODELS')
        for case,entry in zip(frozen['cases'],frozen['inputs']):
            source=ROOT/entry['path'];require(sha(source)==entry['sha256'] and source.stat().st_size==entry['bytes'],'ABLATION_SOURCE_BYTES')
            save(d/'source'/case['path'],source.read_bytes());inputs.append({'path':case['path'],'bytes':entry['bytes'],'sha256':entry['sha256']})
        rule=ROOT/frozen['config']['path'];require(sha(rule)==frozen['config']['sha256'],'ORIGINAL_BASELINE_CONFIG')
        save(d/'rules/rules.json',rule.read_bytes())
        args=SemgrepAdapter.arguments();args[-1:-1]=['--dataflow-traces','--text-output=/dev/stderr']
    else:
        if stage=='syntax-retry1':
            save(d/'source/.validation-scope.json',{'purpose':'non-source scope metadata for Docker volume preflight',
                'D44_binding_sha256':BIND_SHA,'configs_only':['rules.json','sql.json','baseline.json'],'target_source_execution':False})
        for name in ('rules.json','sql.json','baseline.json'):save(d/'rules'/name,(ROOT/'rules'/PACK_ID/name).read_bytes())
        args=['scan','--oss-only','--validate','--config=/rules/rules.json','--config=/rules/sql.json','--config=/rules/baseline.json',
              '--json','--metrics=off','--disable-version-check']
    request={'schema':'d45-offline-source-diagnostic/v1','id':'st-'+uuid.uuid4().hex,
        'workspace':hashlib.sha256(str(ROOT.resolve()).casefold().encode()).hexdigest(),
        'scope':{'kind':'diagnostic_source_manifest_not_platform_snapshot','stage':stage,'inputs':inputs,'source_execution':False},
        'specification':{'container_profile':container.PROFILE}}
    save(d/'request.json',request);save(d/'source-manifest.json',inputs)
    cli=DockerCommands(ROOT,d);cid=None;intent=False;released=False;container_exit=False;error=None;run=None
    try:
        image=validate_image(cli.require(cli.command(['image','inspect',IMAGE]))['out'])
        save(d/'image-identity.json',{'Id':image['Id'],'RepoDigests':image['RepoDigests']})
        argv=container.create_arguments(request,d,args);save(d/'invocation.json',{'arguments':argv,'engine_arguments':args})
        intent=True;cid=cli.require(cli.command(argv))['out'].decode('ascii').strip()
        item=container.inspect_container(cli,cid,request,d,args);save(d/'container.json',{'id':item['Id'],'image_id':item['Image'],'labels':container.labels(request)})
        run=cli.command(['container','start','--attach',cid],timeout=300,stdout_limit=32*1024*1024,stderr_limit=4*1024*1024)
        save(d/'stdout.json',run['out']);save(d/'stderr.log',run['err'])
        current=container.inspect_container(cli,cid,request,d,args)
        container_exit=current['State'].get('Running') is False and current['State'].get('Status') in {'exited','dead'}
        require(container_exit and run['capture_complete'] and not run['output_truncated'] and run['helper_exit_confirmed'],'DIAGNOSTIC_CAPTURE_OR_EXIT')
    except Exception as exc:
        error=type(exc).__name__+':'+str(exc);save(d/'failure.log',traceback.format_exc().encode('utf-8'))
    finally:
        if intent:
            try:
                current=container.inspect_container(cli,cid or 'security-sast-'+request['id'],request,d,args);cid=current['Id']
                if current['State'].get('Running'):
                    cli.require(cli.command(['container','stop','--time','5',cid],timeout=15))
                    current=container.inspect_container(cli,cid,request,d,args)
                container_exit=current['State'].get('Running') is False and current['State'].get('Status') in {'created','exited','dead'}
                require(container_exit,'DIAGNOSTIC_ORIGINAL_RESOURCE_ACTIVE')
                cli.require(cli.command(['container','rm',cid]));released=container.absent(cli,cid) and not cli.unknown
            except Exception as exc:
                error=(error+'; ' if error else '')+type(exc).__name__+':'+str(exc)
        save(d/'management-index.json',{'commands':cli.index,'unknown_helper':cli.unknown})
        save(d/'cleanup.json',{'container_id':cid,'create_intent':intent,'original_exit_observed':container_exit,
            'removed_and_absent':released,'released':released,'unknown_helper':cli.unknown,'evidence_deleted':False})
    result={'stage':stage,'exit_code':run['exit_code'] if run else None,'released':released,'error':error,'engine_invocations':1,'passed':False}
    if run and not error and released:
        try:
            if stage=='A0':
                original=json.loads(run['out'])
                paths={p.removeprefix('/src/').removeprefix('./') for p in original['paths']['scanned']}
                require(run['exit_code']==0 and original['version']=='1.179.0' and paths=={x['path'] for x in inputs}
                        and not original['errors'] and not original['skipped_rules'],'ABLATION_ENGINE_COMPLETE')
                observed=[]
                for case in frozen['cases']:
                    matches=[x for x in original['results'] if x['check_id']=='PY.PROCESS.SHELL-001'
                        and x['path'].removeprefix('/src/').removeprefix('./')==case['path']]
                    observed.append({'id':case['id'],'path':case['path'],'reported':bool(matches),'raw_observations':len(matches)})
                result.update(passed=True,models=observed,not_accuracy_evaluation=True)
                save(d/'per-model.json',observed)
            else:
                # This exact version logs successful --validate to stderr and
                # does not emit a JSON valid=true object on success.
                conclusion='Configuration is valid - found 0 configuration error(s), and 13 rule(s).'
                stderr=run['err'].decode('utf-8',errors='strict')
                result.update(validation_conclusion_present=conclusion in stderr,
                    passed=run['exit_code']==0 and conclusion in stderr,
                    local_rule_count=13 if conclusion in stderr else None,
                    validation_evidence='original stderr CLI conclusion and native exit code; not generated JSON')
                if run['out'].strip():result['validation_output']=json.loads(run['out'])
        except Exception as exc:
            result['analysis_error']=type(exc).__name__+':'+str(exc);save(d/'analysis-failure.log',traceback.format_exc().encode('utf-8'))
    save(d/'result.json',result);print(json.dumps(result,ensure_ascii=False)[:4000])
    require(released,'DIAGNOSTIC_RESOURCE_UNKNOWN_NO_NEXT_ENGINE')

def models():
    f=folder();pins()
    syntax_stage='syntax-retry1' if (f/'syntax-retry1/result.json').exists() else 'syntax'
    for label in ('engineering28','capacity8',syntax_stage):require(read(f/label/'result.json')['passed'],'A1_GATE:'+label)
    require(read(f/'A0/cleanup.json')['released'],'A0_RESOURCE_GATE')
    api=API(f);session=api.request('/api/session')[1];require(session['version']==VERSION,'DEPLOYED_VERSION')
    save(f/'upgrade/runtime-version.json',{k:session.get(k) for k in ('version','workspace','pid','create_time','instance_id')})
    catalog=api.request('/api/security/v1/calibration/catalog')[1];dataset=next(x for x in catalog['items'] if x['id']==DS)
    require(dataset['available'] and dataset['sha256']==DS_SHA and len(dataset['cases'])==24,'ONLY_MODEL24_DATASET')
    save(f/'models/dataset.json',dataset)
    before=api.request('/api/security/v1/tasks')[1]['items'];require(all(x['observed_status'] in TERMINAL and x['cleanup_state']=='released_evidence_retained' for x in before),'NO_ACTIVE_TASKS')
    imported=api.request('/api/security/v1/calibration/datasets/'+DS+'/import',{'schema':'security-calibration-import/v1','expected_dataset_sha256':DS_SHA},
        key='d45-import-'+f.name)[1];save(f/'models/import.json',imported);snapshot=imported['id']
    selected=api.request('/api/security/v1/projects/'+snapshot+'/semgrep-selection',{'schema':'security-semgrep-select-request/v1','rule_pack':PACK_ID,
        'expected_binding_sha256':BIND_SHA},key='d45-select-'+f.name)[1];save(f/'models/selection.json',selected)
    require(selected['ready'] and len(selected['inputs'])==24 and selected['selection']['specification']['active_configs']==['rules.json'],'MODEL24_SELECTION')
    body={'schema':'security-run-request/v5','snapshot_id':snapshot,'expected_plan_sha256':selected['expected_plan_sha256'],
        'expected_image_id':selected['tool']['image_id'],'expected_rule_pack_sha256':PACK_SHA,'rule_pack':PACK_ID,
        'expected_selection_sha256':selected['expected_selection_sha256'],'expected_binding_sha256':BIND_SHA,
        'engines':['semgrep-ce'],'local_confirmed':True,'candidate_confirmed':True}
    negatives=[]
    for field,value in [('candidate_confirmed',False),('expected_selection_sha256','0'*64),('expected_binding_sha256','0'*64)]:
        rejected=api.request('/api/security/v1/tasks',{**body,field:value},expected=(400,409))[1]
        negatives.append({'field':field,'rejected':True,'error':rejected})
    save(f/'models/admission-negatives.json',negatives)
    require({x['id'] for x in api.request('/api/security/v1/tasks')[1]['items']}=={x['id'] for x in before},'SELECT_AND_NEGATIVES_NO_TASK')
    key='d45-model24-'+f.name;save(f/'models/submission-intent.json',{'key':key,'body':body,'engine_budget':1})
    task=api.request('/api/security/v1/tasks',body,expected=(202,),key=key)[1];save(f/'models/submission-response.json',task);tid=task['id']
    seen=[];deadline=time.monotonic()+450
    while time.monotonic()<deadline:
        task=api.request('/api/security/v1/tasks/'+tid)[1]
        state={k:task.get(k) for k in ('status','observed_status','cleanup_state','analysis_state','exit_confirmed','error')}
        if not seen or seen[-1]!=state:seen.append(state)
        if task['status'] in TERMINAL and task['cleanup_state']=='released_evidence_retained':break
        time.sleep(.5)
    save(f/'models/task.json',task);save(f/'models/observed-states.json',seen)
    for name,row in task['artifacts'].items():
        data=api.request('/api/security/v1/tasks/'+tid+'/artifacts/'+name)[2]
        require(len(data)==row['bytes'] and hashlib.sha256(data).hexdigest()==row['sha256'],'MODEL24_ARTIFACT_HASH')
        save(f/'models/artifacts'/name,data)
    require(task['exit_confirmed'] and task['cleanup_state']=='released_evidence_retained','MODEL24_RESOURCE_UNKNOWN')
    report={'task_id':tid,'snapshot_id':snapshot,'status':task['status'],'released':True,'passed':False,'units':24}
    if task['status']=='completed':
        ev=api.request('/api/security/v1/calibration/datasets/'+DS+'/evaluate',{'schema':'security-calibration-evaluate/v1','expected_dataset_sha256':DS_SHA,'task_id':tid},
            key='d45-evaluate-'+f.name)[1];save(f/'models/evaluation.json',ev)
        counts=ev['groups'][0]['counts'];report.update(evaluation_id=ev['id'],counts=counts,passed=counts=={'TP':10,'TN':14,'FP':0,'FN':0,'unassessable':0})
        cases=ev['cases']
    else:
        cases=[{'case':c,'classification':'unassessable','gap':'Engine task did not complete: '+str(task.get('error'))} for c in dataset['cases']]
        report.update(counts={'TP':0,'TN':0,'FP':0,'FN':0,'unassessable':24},error=task.get('error'))
    suite=ET.Element('testsuite',name='D42 frozen24 source models',tests='24',failures=str(sum(c['classification'] in {'FP','FN'} for c in cases)),
        errors='0',skipped=str(sum(c['classification']=='unassessable' for c in cases)))
    for row in cases:
        case=ET.SubElement(suite,'testcase',classname=DS,name=row['case']['id'])
        if row['classification'] in {'FP','FN'}:ET.SubElement(case,'failure',message=row['classification']).text=json.dumps(row,ensure_ascii=False)
        if row['classification']=='unassessable':ET.SubElement(case,'skipped',message=row.get('gap') or 'Missing original evidence')
        save(f/'models/cases'/(row['case']['id']+'.json'),row)
    save(f/'models/junit.xml',ET.tostring(suite,encoding='utf-8',xml_declaration=True));save(f/'models/result.json',report)
    print(json.dumps(report,ensure_ascii=False))

def finish_blocked():
    f=folder();pins();require(not read(f/'syntax-retry1/result.json')['passed'],'ONLY_BLOCKED_CLOSEOUT')
    api=API(f);session=api.request('/api/session')[1];require(session['version']==VERSION,'LIVE_VERSION')
    save(f/'upgrade/runtime-version.json',{k:session.get(k) for k in ('version','workspace','pid','create_time','instance_id')})
    policy=api.request('/api/security/v1/policy')[1];save(f/'final/effective-policy.json',policy)
    before_tasks=read(f/'before/tasks.json')['items'];after_tasks=api.request('/api/security/v1/tasks')[1]['items']
    save(f/'final/tasks.json',after_tasks);require({x['id'] for x in before_tasks}=={x['id'] for x in after_tasks},'NO_MODEL_TASK_SUBMITTED')
    immutable=('id','snapshot_id','request_sha256','status','observed_status','cleanup_state','analysis_state','artifacts','result')
    indexed={x['id']:x for x in after_tasks};artifacts=0
    for old in before_tasks:
        require(all(indexed[old['id']].get(k)==old.get(k) for k in immutable),'OLD_TASK_CHANGED')
        for name,row in old['artifacts'].items():
            data=api.request('/api/security/v1/tasks/'+old['id']+'/artifacts/'+name)[2]
            require(len(data)==row['bytes'] and hashlib.sha256(data).hexdigest()==row['sha256'],'OLD_ARTIFACT_CHANGED');artifacts+=1
    after_rows=db_rows();save(f/'final/database-rows.json',after_rows)
    require(after_rows==read(f/'before/database-rows.json'),'OLD_ROWS_CHANGED_OR_UNAPPROVED_IMPORT')
    from product_console.security.docker_cli import DockerCommands
    from product_console.security import semgrep_container as container
    resources=f/'final/resources';resources.mkdir(parents=True);cli=DockerCommands(ROOT,resources)
    absent=[]
    for stage in ('A0','syntax','syntax-retry1'):
        cleanup=read(f/stage/'cleanup.json');cid=cleanup['container_id']
        require(cleanup['released'] and container.absent(cli,cid),'ORIGINAL_DIAGNOSTIC_CONTAINER_RETAINED')
        absent.append({'stage':stage,'container_id':cid,'absent':True})
    workspace=read(ROOT/'runtime/d9/http-owner.json')['workspace']
    listed=cli.require(cli.command(['container','ls','--all','--no-trunc','--filter','label=security.workspace='+workspace,'--format','{{json .}}']))['out']
    rows=[json.loads(x) for x in listed.decode().splitlines() if x.strip()]
    require(not [x for x in rows if x.get('Names','').startswith('security-sast-')] and not cli.unknown,'WORKSPACE_ENGINE_RESPONSIBILITY')
    save(f/'final/resources/result.json',{'containers':absent,'workspace_engine_containers':0,'unknown_helper':cli.unknown,'commands':cli.index})
    save(f/'A2-not-executed.json',{'status':'not_executed','reason':'A1 validation unresolved: frozen offline CLI requires unprepared remote metachecks',
        'dataset':DS,'source_imported':False,'task_submitted':False,'evaluation_created':False,'source_units_executed':0,'not_zero_findings':True})
    save(f/'final/readback.json',{'version':session['version'],'old_task_count':len(before_tasks),'old_task_artifacts_verified':artifacts,
        'old_database_counts':{k:len(v) for k,v in after_rows.items()},'effective_upload_limit':policy['limits']['uploads'],
        'model24_new_uploads':0,'new_model_engine_tasks':0,'target_application_starts':0,'special_lifecycle_tests':0})
    print(json.dumps(read(f/'final/readback.json'),ensure_ascii=False))

def cache_audit():
    import shutil,stat,psutil
    f=folder();require((f/'final/readback.json').exists(),'AUDIT_AFTER_ENGINE_RELEASE')
    protected={x['path'] for x in read(f/'before/originals.json')}|{x['path'] for x in read(f/'before/source-manifest.json')}
    totals={};level2={};largest=[];candidates=[];skipped=[];files=0
    started=time.monotonic();partial=False;budget={'max_files':2000000,'max_seconds':120}
    stack=[ROOT]
    cache_names={'__pycache__','.pytest_cache','.mypy_cache','.ruff_cache','.cache'}
    keep_prefixes=('runtime/','rules/','calibration/','releases/','project-configs/')
    while stack:
        if files>=budget['max_files'] or time.monotonic()-started>=budget['max_seconds']:
            partial=True;break
        directory=stack.pop()
        try:entries=list(os.scandir(directory))
        except OSError as exc:skipped.append({'path':str(directory.relative_to(ROOT)),'error':type(exc).__name__});continue
        for entry in entries:
            p=Path(entry.path);rel=p.relative_to(ROOT).as_posix()
            try:
                s=entry.stat(follow_symlinks=False)
                if entry.is_symlink() or getattr(s,'st_file_attributes',0)&getattr(stat,'FILE_ATTRIBUTE_REPARSE_POINT',0x400):
                    skipped.append({'path':rel,'reason':'reparse/symlink not traversed'});continue
                if entry.is_dir(follow_symlinks=False):
                    if entry.name not in {'.git','.codex','.agents'}:stack.append(p)
                    continue
                if not entry.is_file(follow_symlinks=False):continue
                files+=1
                top=p.relative_to(ROOT).parts[0];parts=p.relative_to(ROOT).parts;second='/'.join(parts[:2])
                totals[top]=totals.get(top,0)+s.st_size;level2[second]=level2.get(second,0)+s.st_size
                largest.append({'path':rel,'bytes':s.st_size})
                if len(largest)>100:largest=sorted(largest,key=lambda x:x['bytes'],reverse=True)[:40]
                is_cache=any(x in cache_names for x in parts) or p.suffix.lower() in {'.pyc','.pyo','.part','.tmp'}
                if is_cache:
                    retain=rel in protected or rel.startswith(keep_prefixes)
                    candidates.append({'path':rel,'bytes':s.st_size,'class':'retain_evidence_or_frozen' if retain else 'rebuildable_cache_candidate',
                        'deleted':False,'note':'retained: snapshot/evidence/dependency context' if retain else 'candidate only; no deletion authorization inferred'})
            except OSError as exc:skipped.append({'path':rel,'error':type(exc).__name__})
    candidates.sort(key=lambda x:x['bytes'],reverse=True);disk=shutil.disk_usage(ROOT);memory=psutil.virtual_memory()
    report={'schema':'d45-cache-disk-audit/v1','observed_at':now(),'files_seen':files,
        'partial':partial,'budget':budget,'remaining_directories':len(stack),'seconds':time.monotonic()-started,
        'disk':{'total_bytes':disk.total,'used_bytes':disk.used,'free_bytes':disk.free},
        'RAM':{'total_bytes':memory.total,'available_bytes':memory.available,'percent_used':memory.percent},
        'scope':'workspace only, no symlinks/reparse traversal; logical file sizes are not physical allocation and may double-count hardlinks',
        'top_directories':sorted([{'path':k,'bytes':v} for k,v in totals.items()],key=lambda x:x['bytes'],reverse=True),
        'top_second_level':sorted([{'path':k,'bytes':v} for k,v in level2.items()],key=lambda x:x['bytes'],reverse=True)[:30],
        'largest_files':sorted(largest,key=lambda x:x['bytes'],reverse=True)[:25],
        'rebuildable_candidates':{'files':sum(x['class']=='rebuildable_cache_candidate' for x in candidates),
            'bytes':sum(x['bytes'] for x in candidates if x['class']=='rebuildable_cache_candidate')},
        'retained_cache_like_evidence':{'files':sum(x['class']=='retain_evidence_or_frozen' for x in candidates),
            'bytes':sum(x['bytes'] for x in candidates if x['class']=='retain_evidence_or_frozen')},
        'files_deleted':0,'uploads_are_evidence_not_cache':True,'skipped':skipped}
    save(f/'cache-audit/candidates.json',candidates);save(f/'cache-audit/result.json',report)
    print(json.dumps({k:report[k] for k in ('files_seen','disk','RAM','top_directories','rebuildable_candidates','files_deleted')},ensure_ascii=False))

def main():
    p=argparse.ArgumentParser();p.add_argument('action',choices=['bootstrap','engineering','before-live','upgrade','A0','syntax','syntax-retry1','models','finish-blocked','cache-audit']);a=p.parse_args()
    if a.action=='bootstrap':bootstrap();return
    f=folder();pins()
    try:
        {'engineering':engineering,'before-live':before_live,'upgrade':build_upgrade,'A0':lambda:diagnostic('A0'),
         'syntax':lambda:diagnostic('syntax'),'syntax-retry1':lambda:diagnostic('syntax-retry1'),'models':models,
         'finish-blocked':finish_blocked,'cache-audit':cache_audit}[a.action]()
    except Exception:
        save(f/'failures'/(a.action+'-'+str(time.time_ns())+'.log'),traceback.format_exc().encode('utf-8'));raise

if __name__=='__main__':main()
