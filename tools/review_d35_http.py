"""D35: read existing HTTP evidence and inventory only; never starts a check."""
import argparse,csv,io,json,threading,uuid
from pathlib import Path
from datetime import datetime,timezone
from types import SimpleNamespace
import xml.etree.ElementTree as ET
import psutil
from product_console import __version__
from product_console.local_projects import ordinary,save_new
from product_console.security import contracts as c

ROOT=Path(__file__).resolve().parents[1]
D34=ROOT/'runtime/d34/acceptance/retest-20261030-223955-1504e2a1'
PLAN=ROOT/'规划/冻结计划/D35_python_sql_flow_v1.json'
COMMIT='f1291485808b66e20ddb6b01b10dc71b3df8c8ba'
def save(path,value):save_new(path,c.encoded(value))
def read(path):return json.loads(path.read_bytes())
def sha(path):return c.digest(ordinary(path).read_bytes())
def require(value,label):
    if not value:raise AssertionError(label)
def catalog_files():
    rows=[]
    for prefix in ('runtime/security','runtime/d34/acceptance','tools/security-engines','rules','calibration','releases'):
        directory=ordinary(ROOT/prefix)
        if directory.exists():
            for path in sorted(directory.rglob('*')):
                ordinary(path)
                if path.is_file():rows.append({'path':path.relative_to(ROOT).as_posix(),'bytes':path.stat().st_size,'sha256':sha(path)})
    return rows
def verify_rows(base,rows):
    for row in rows:
        path=ordinary(base/row['path']);require(path.stat().st_size==row['bytes'] and sha(path)==row['sha256'],'FILE_CHANGED:'+row['path'])

def review():
    f=ROOT/'runtime/d35/review'/('http-closure-'+datetime.now().strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:8]);f.mkdir(parents=True)
    save(f/'scope.json',{'schema':'d35-readonly-acceptance/v1','created_utc':datetime.now(timezone.utc).isoformat(),
        'authorization':'本轮只验收既有HTTP闭环、冻结下一项检查计划；不启动任何新检查。',
        'allowed':'file/hash/event-chain/read-only database/read-only platform GET/Docker inventory only',
        'no_application_or_engine_start':True,'no_target_http_requests':True,'no_build_pull_install_or_restart':True})
    prior=read(ROOT/'实施记录/D34_rc1_源码基线_20261030.json');verify_rows(ROOT,prior['files'])
    index=read(D34/'evidence-index.json');verify_rows(D34,index['files'])
    originals=read(D34/'before/originals.json');verify_rows(ROOT,originals)
    before=catalog_files();save(f/'originals-before.json',before)
    from product_console.store import Store
    from product_console.security.http_retests import HTTPRetests,compare_facts
    from product_console.security.task_records import has_retained_responsibility
    store=Store.from_root(ROOT,'d35-readonly-acceptance')
    server=SimpleNamespace(root=ROOT,store=store,instance_id='d35-readonly-review',security_task_manager_lock=threading.Lock())
    manager=HTTPRetests(server);repair_id=read(D34/'repair-01/result.json')['repair_id'];comparison_id=read(D34/'compare-01/result.json')['comparison_id']
    repair=manager.records.get('repairs',repair_id);comparison=manager.records.get('comparisons',comparison_id);record=comparison['record']
    base,target=manager.side(record['base']['task_id']),manager.side(record['target']['task_id'])
    require(manager.public(base)==record['base'] and manager.public(target)==record['target'],'ORIGINAL_BOUND_SIDES')
    recomputed=compare_facts(base,target,repair['record']['expectation'],record['revision'])
    require(recomputed==record['delta'] and recomputed['configuration_presence_observed'] and not recomputed['fixed_confirmed'],'RECOMPUTED_DELTA')
    require(base['result']['observations'][0]['id']==record['base_observation_id'] and not target['result']['observations'],'OLD_NEW_CANDIDATES')
    save(f/'closure-review.json',{'repair_id':repair_id,'comparison_id':comparison_id,'comparison_sha256':comparison['record_sha256'],
         'base_task':base['state']['id'],'target_task':target['state']['id'],'delta':recomputed,
         'collection_versions':{'base':base['collection']['runtime_versions'],'target':target['collection']['runtime_versions']},
         'source_sha256':{'base':base['source']['har_sha256'],'target':target['source']['har_sha256']},
         'basis':'Recomputed from existing producer artifacts, not a new engine result'})
    restart=read(D34/'restart-01/http-retest-restart.json');require(restart['passed'],'PRIOR_RESTART_FACT')
    for before_name,after_name in (('tasks-before.json','tasks-after.json'),('sources-before.json','sources-after.json'),
        ('captures-before.json','captures-after.json'),('comparisons-before.json','comparisons-after.json')):
        require(read(D34/'restart-01'/before_name)==read(D34/'restart-01'/after_name),'PRIOR_RESTART:'+before_name)
    for prefix in ('capture-01','cancel-capture-01','analysis-01','cancel-analysis-01'):
        proof=read(D34/prefix/'artifacts/cleanup.json')
        require(proof['exit_confirmed'] and proof['helpers_exit_confirmed'] and proof['container_exit_observed'] and proof['container_removed'],'PRIOR_CLEANUP:'+prefix)
        if 'capture' in prefix:require(proof['network_absence_confirmed'],'PRIOR_NETWORK:'+prefix)
    from product_console.__main__ import ConsoleLifecycle
    import http.client
    identity,cookie,_=ConsoleLifecycle(ROOT).handshake()
    def get(suffix):
        path='/api/security/v1/http/'+suffix;connection=http.client.HTTPConnection('127.0.0.1',18769,timeout=15)
        try:
            connection.request('GET',path,headers={'Cookie':cookie});response=connection.getresponse();raw=response.read(8*1024*1024+1)
            require(response.status==200 and len(raw)<=8*1024*1024,'READBACK:'+suffix)
            save(f/'readback'/(suffix.replace('/','__')+'.json'),json.loads(raw));return json.loads(raw)
        finally:connection.close()
    captures=get('captures');tasks=get('tasks');sources=get('sources');repairs=get('retests/repairs');detail=get('retests/repairs/'+repair_id)
    require(captures==read(D34/'restart-01/captures-after.json') and tasks==read(D34/'restart-01/tasks-after.json')
        and sources==read(D34/'restart-01/sources-after.json'),'CURRENT_HISTORY_READBACK')
    require(detail==read(D34/'restart-01/comparisons-after.json')[repair_id],'CURRENT_COMPARISON_READBACK')
    facts={}
    with store.connect() as db:
        for table in ('security_assessments','security_retests'):
            facts[table]=db.execute('SELECT kind,id,payload,payload_sha256 FROM '+table+' WHERE workspace=%s ORDER BY kind,id',(store.workspace,)).fetchall()
    require(c.encoded(facts)==c.encoded(read(D34/'final-01-legacy/old-persistent-records.json')),'CURRENT_OLD_DATABASE')
    save(f/'database-records-readonly.json',facts)
    from product_console.security.docker_cli import DockerCommands
    cli=DockerCommands(ROOT,f/'resource-inventory');counts={}
    inventories={
        'capture_containers':['container','ls','--all','--no-trunc','--filter','label=security.capture.task','--format','{{.ID}}'],
        'capture_networks':['network','ls','--no-trunc','--filter','label=security.capture.task','--format','{{.ID}}'],
        'analysis_containers':['container','ls','--all','--no-trunc','--filter','label=security.http.task','--format','{{.ID}}']}
    for name,args in inventories.items():
        values=cli.require(cli.command(args,timeout=10))['out'].decode('ascii').splitlines();save(f/'resources'/(name+'.json'),values)
        require(not values,'CURRENT_RESOURCE:'+name);counts[name]=len(values)
    listeners=[{'ip':row.laddr.ip,'port':row.laddr.port,'pid':row.pid} for row in psutil.net_connections(kind='tcp')
        if row.status==psutil.CONN_LISTEN and row.laddr and row.laddr.port==13080]
    save(f/'resources/listeners13080.json',listeners);require(not listeners and not cli.unknown and not has_retained_responsibility(ROOT),'CURRENT_RELEASE')
    tests={}
    for name,path in [('components','engineering-01/engineering.junit.xml'),('worker','worker-01/worker.junit.xml'),('projection','node-01/node.junit.xml')]:
        tree=ET.fromstring((D34/path).read_bytes());cases=list(tree.iter('testcase'))
        require(not list(tree.iter('failure')) and not list(tree.iter('error')),'STORED_JUNIT:'+name);tests[name]=len(cases)
    after=catalog_files();require(before==after,'OLD_RESULTS_MODIFIED');save(f/'originals-after.json',after)
    result={'schema':'d35-http-closure-review/v1','passed':True,'product_version':__version__,
        'reviewed_source_files':len(prior['files']),'reviewed_d34_evidence_files':len(index['files']),
        'd34_older_originals_verified':len(originals),'current_preserved_files':len(before),
        'current_http_counts':{'captures':len(captures['items']),'tasks':len(tasks['items']),'sources':len(sources['items']),
            'repairs':len(repairs['items']),'comparisons':len(detail['comparisons'])},'stored_test_counts_not_rerun':tests,
        'current_resources':counts,'port13080_has_no_listener':True,'old_database_unchanged':True,'platform_identity':identity,
        'new_target_requests':0,'new_engine_runs':0,'new_capture_or_comparison_records':0,'platform_restart_performed':False,
        'closure_scope':'GET / header presence and its repair evidence only, not full vulnerability detection','independent_human_review':False}
    save(f/'result.json',result);print(json.dumps({'folder':str(f),**result},ensure_ascii=False))

def freeze(folder):
    f=ordinary(Path(folder).resolve());require(f.is_relative_to(ROOT/'runtime/d35/review'),'D35_FOLDER')
    require(read(f/'result.json')['passed'],'CLOSURE_NOT_ACCEPTED')
    manifest_path=ROOT/'calibration/security-baseline-v1/sast.json';m=read(manifest_path)
    cases=[deepcopy_case for deepcopy_case in m['cases'] if deepcopy_case.get('cwe')=='CWE-89']
    require(len(cases)==4 and sum(r['expected'] for r in cases)==2,'FROZEN_SQL_SELECTION')
    inputs=[]
    for case in cases:
        ref=next(row for row in m['source_files'] if row['path']==case['path']);local=m['file_origins'][case['path']]['local_path'];path=ROOT/local
        require(path.stat().st_size==ref['bytes'] and sha(path)==ref['sha256'],'SQL_SOURCE_CHANGED')
        csvpath=ROOT/m['reference_files'][0]['path'];line=csvpath.read_text('utf-8').splitlines()[case['expected_source']['line']-1]
        row=next(csv.reader([line]));require(row[0]==case['expected_source']['test_id'] and row[2].lower()==str(case['expected']).lower() and row[3]=='89','UPSTREAM_LABEL')
        inputs.append({'case':case,'local_path':local,'bytes':ref['bytes'],'sha256':ref['sha256'],'csv_row':row})
    from product_console.security import semgrep_tool
    from product_console.security.semgrep_container import PROFILE
    plan={'schema':'security-next-check-plan/v1','id':'python-sql-flow-candidates/v1','version':'1.0.0',
        'state':'scope_frozen_execution_blocked','execution_enabled':False,'execution_authorized':False,
        'created_at':datetime.now(timezone.utc).isoformat(),'accepted_http_review':{'path':(f/'result.json').relative_to(ROOT).as_posix(),'sha256':sha(f/'result.json')},
        'goal_codes':['G-PLAN','G-SECURITY','G-EVIDENCE','G-RETEST'],'objective':'Python SQL dataflow candidates; repair the two known CWE-89 false negatives in the fixed static subset',
        'method':'SAST; source only, not HTTP verification','engine':{'id':'semgrep-ce','version':semgrep_tool.VERSION,'image':semgrep_tool.IMAGE,
            'manifest_digest':semgrep_tool.MANIFEST_DIGEST,'config_digest':semgrep_tool.CONFIG_DIGEST,'identity_policy':semgrep_tool.IDENTITY_POLICY,
            'preparation_receipt':{'path':semgrep_tool.receipt_path(ROOT).relative_to(ROOT).as_posix(),'sha256':sha(semgrep_tool.receipt_path(ROOT))},
            'current_local_receipt':semgrep_tool.inspect(ROOT),'current_daemon_image_not_probed':True},
        'target':{'project':'OWASP BenchmarkPython','commit':COMMIT,'version_label':'v0.1 at pinned commit','source_kind':'calibration_not_customer_project',
            'input_manifest':{'path':manifest_path.relative_to(ROOT).as_posix(),'sha256':sha(manifest_path)},'selection_reason':'Existing two CWE-89 misses plus both original normal cases, not a new unbiased sample','cases':inputs,
            'regression_manifest':{'path':manifest_path.relative_to(ROOT).as_posix(),'sha256':sha(manifest_path),'units':28,'source_files':16}},
        'rules':{'original_pack':{'id':'security-baseline/0.1.0','manifest_sha256':sha(ROOT/'rules/security-baseline/0.1.0/manifest.json'),
            'rules_sha256':sha(ROOT/'rules/security-baseline/0.1.0/rules.json'),'change_allowed':False},
            'planned_pack_id':'python-sql-flow/0.1.0-rc1','planned_rule_ids':['PY.SQL.REQUEST-TO-EXEC-002','PY.SQL.MODELED-FLOW-003'],
            'planned_pack_bytes_sha256':None,'state':'not_implemented_or_registered','production_default_changes':False,
            'model_requirements':['Explicit request/form and approved wrapper models','Explicit ConfigParser and mapping propagation models','No generic cross-function or cross-file capability claim','No arbitrary SQL API name alone treated as a vulnerability']},
        'run_scope':{'container_profile':PROFILE,'network':'none','image_pull':'never','source_mount':'fixed snapshot readonly','rule_mount':'fixed registered pack readonly',
            'user':'65532:65532','memory_mib':1536,'cpu':2,'pids':128,'tmpfs_mib':256,'job_deadline_seconds':300,
            'first_target_files':4,'total_source_bytes':sum(v['bytes'] for v in inputs),'target_application_execution':False,
            'dependency_install':False,'http_requests':0,'database_requests':0,'accounts_required':False,'credentials_required':False,
            'allowed_future_runs':['one candidate-pack syntax/model validation','one fixed SQL subset analysis','one original 28-unit regression',
                'one named running cancellation without analyzing a different target'],
            'runtime_authorization_required_again':True,'not_allowed':['application startup','SQL requests or mutations','new targets or new language capabilities beyond the unchanged 28-unit regression','automatic registry rules','automatic dependency updates']},
        'expectation':{'kind':'frozen_acceptance_targets_not_observed_results','upstream_positive_ids':['BenchmarkTest00099','BenchmarkTest00283'],
            'upstream_normal_ids':['BenchmarkTest00011','BenchmarkTest00012'],'positive_units':2,'normal_units':2,
            'required_positive_units_reported':2,'required_normal_units_without_related_candidate':2,'missing_or_unparsed_is_not_negative':True,
            'normal_regression_false_positives':0,'old_other_category_results':'No regression; remaining original misses retained, never relabelled',
            'rule_must_not_match_test_ids_or_fixed_lines_or_expected_labels':True,
            'unknown_accuracy_for_real_projects':True,'old_5_false_negatives_and_16_7_percent_score_retained':True,'no_vulnerability_confirmation':True},
        'evidence_requirements':['Fixed input files/list/hash and original CSV row/label/hash','New rule bytes/license/pack hash and Semgrep runtime identity',
            'Original stdout/stderr/exit/parse/skip/errors and complete result JSON','File/line/column and source/sink trace when produced; no fabricated traces',
            'Per-unit TP/FP/FN/TN/unknown separated from engineering tests and other strata','Old task/result references, new task/source/plan/rule versions and coverage changes',
            'Owned process/container identity, actual cancellation/exit/removal and helper receipts','Readback after normal platform restart; no automatic rerun'],
        'blocking_conditions':['New rule pack bytes, license and digest not created or frozen','Known wrapper model reference bytes not yet verified; do not assume sanitization or semantics',
            'New pack selection, adapter allowance and old/new calibration separation not implemented','Model negatives and platform integration not validated','No current authorization to run the next check'],
        'preparation':{'user_action_now':'Keep existing source archives and platform; do not install dependencies, start apps or run checks',
            'existing_pygoat_directory':'C:/Users/hegua/Documents/SecuritySamples/stage2-20261029-124207-b1afa15f/PyGoat-v2.0.1',
            'pygoat_commit':'c11e8429349cc05ff38564d3bf7ef09fb2411874','pygoat_role':'later transfer candidate only, not in this first fixed run',
            'new_accounts_or_databases_required':False,'new_project_download_required_now':False,
            'assistant_next':'Implement separate candidate rule pack and selection/adapter, verify and freeze reference and rule bytes, then request named run approval'},
        'limitations':['Four previously known samples are a targeted remediation set, not a representative accuracy estimate',
            'Only original test files are selected; missing helper/application context remains a coverage gap','CE depth and explicit library models do not equal general interprocedural analysis',
            'A reportable static path is a candidate, not proof of deployed SQL execution or exploitability'],
        'references':['https://github.com/OWASP-Benchmark/BenchmarkPython/tree/'+COMMIT,'https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/overview']}
    save(PLAN,plan);save(f/'frozen-plan-binding.json',{'plan':PLAN.relative_to(ROOT).as_posix(),'sha256':sha(PLAN),'execution_enabled':False})
    print(json.dumps({'plan':str(PLAN),'sha256':sha(PLAN),'state':plan['state'],'new_checks_started':0},ensure_ascii=False))

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=['review','freeze']);p.add_argument('--folder',type=Path);a=p.parse_args()
    review() if a.action=='review' else freeze(a.folder)
