"""Named D34 authorization: same local container GET / configuration retest."""
import argparse,json,time,uuid,io,unittest
from datetime import datetime,timezone
from pathlib import Path
import xml.etree.ElementTree as ET
from tools.run_d31_authorized import ROOT,save,sha_file,require,Recorded,PRIOR
from tools.d31_http_acceptance import Acceptance
from tools.run_d32_10021 import command
from product_console.local_projects import ordinary
from tools.run_d33_capture import Checks as PriorChecks

REVISION='juice-shop-20.3.0-csp-presence-r1'
OLD=ROOT/'runtime/d33/acceptance/stage8c-20261030-215817-f223f697'
RULES=ROOT/'rules/http-revisions'/REVISION

def bootstrap():
    f=ROOT/'runtime/d34/acceptance'/('retest-'+datetime.now().strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:8]);f.mkdir(parents=True)
    baseline=json.loads((ROOT/'实施记录/D33_rc5_源码基线_20261030.json').read_bytes())
    for row in baseline['files']:
        path=ordinary(ROOT/row['path']);require(sha_file(path)==row['sha256'],'BASELINE_CHANGED:'+row['path']);save(f/'before/source'/row['path'],path.read_bytes())
    originals=[]
    for prefix in ('runtime/security','runtime/d31/acceptance','runtime/d32/acceptance','runtime/d33/acceptance','tools/security-engines','rules','calibration','releases'):
        directory=ordinary(ROOT/prefix)
        if directory.exists():
            for path in sorted(directory.rglob('*')):
                ordinary(path)
                if path.is_file():originals.append({'path':path.relative_to(ROOT).as_posix(),'bytes':path.stat().st_size,'sha256':sha_file(path)})
    save(f/'before/originals.json',originals)
    raw=(ROOT/'runtime/d31/preparation/43850f424c44417e95a9f7de43c92939/target-context/app/build/server.js').read_bytes()
    anchor=b'    app.use(helmet_1.default.noSniff());';require(raw.count(anchor)==1,'ONE_EXACT_MIDDLEWARE_ANCHOR')
    newline=b'\r\n' if b'\r\n' in raw else b'\n'
    added=b'''    app.use(helmet_1.default.contentSecurityPolicy({ useDefaults: false, directives: { "default-src": ["'self'"], "base-uri": ["'self'"], "object-src": ["'none'"] } }));'''
    revised=raw.replace(anchor,anchor+newline+added)
    from product_console.security.contracts import digest,encoded
    oldcollection=json.loads((OLD/'capture-05/artifacts/collection.json').read_bytes())
    manifest={'schema':'security-http-target-revision/v1','id':REVISION,'application_version':'20.3.0','node_version':'22.23.4',
        'version_label':'20.3.0 + local-csp-presence-r1','base_image_id':oldcollection['target_image_id'],
        'base_server_sha256':digest(raw),'server_sha256':digest(revised),'installed_path':'/app/build/server.js',
        'change':'Only add Helmet CSP middleware before static response handling; no dependency/package/body changes',
        'directives':{'default-src':["'self'"],'base-uri':["'self'"],'object-src':["'none'"]},'useDefaults':False,
        'scope':{'method':'GET','url':'http://127.0.0.1:13080/','network_namespace':'owned_target_container','get_budget':1,'host_port_published':False},
        'limitations':['Only CSP header presence in a selected response; not policy effectiveness or browser compatibility','Header values redacted; configuration bytes and runtime digests are separate evidence'],
        'reference':'https://github.com/helmetjs/helmet/blob/main/middlewares/content-security-policy/README.md'}
    save(RULES/'server.js',revised);save(RULES/'manifest.json',manifest)
    base_state=json.loads((OLD/'analysis-01/final-state.json').read_bytes());observation=base_state['result']['observations'][0]
    expectation={'schema':'security-http-retest-expectation/v1','revision_id':REVISION,'revision_manifest_sha256':digest(encoded(manifest)),
        'base_task_id':base_state['id'],'base_observation_id':observation['id'],'base_result_sha256':base_state['artifacts']['result.json']['sha256'],
        'base_source_sha256':base_state['request']['source_sha256'],'base_category':'10038-1','base_candidate_count':1,
        'expected_status':200,'expected_mime':'text/html','expected_xcto':'nosniff','expected_csp_present':True,'expected_cookie_present':False,
        'expected_target_candidate_categories':[],'body_bytes_unchanged':oldcollection['body_bytes_observed'],'body_sha256_unchanged':oldcollection['body_sha256'],
        'expected_verdict':'selected_response_configuration_observed','fixed_confirmed':False,
        'reason':'CSP middleware changes header only; response body remains fixed artifact; no policy effectiveness or whole-site claim'}
    save(RULES/'expectation.json',expectation)
    save(f/'frozen-inputs.json',{'revision':manifest,'expectation':expectation,'revision_sha256':digest(encoded(manifest)),
        'expectation_sha256':digest(encoded(expectation)),'frozen_at':datetime.now(timezone.utc).isoformat()})
    save(f/'scope.json',{'schema':'d34-authorization/v1','goals':['G-PLAN','G-SECURITY','G-EVIDENCE','G-EXEC','G-RETEST'],
        'authorization':'用户本次要求冻结配置修订/预期，同GET /范围修复前后复测、旧候选与新采集分析关联，测试、停止清理和重启回读。',
        'no_other_routes_parameters_credentials_assets_redirects':True,'no_host_port_published':True,'new_get_budget_per_capture':1,
        'normal_new_capture_budget':1,'running_cancel_get_budget':0,'old_results_append_only':True,'no_automatic_scope_expansion':True})
    print(json.dumps({'folder':str(f),'old_files':len(originals),'source_files':len(baseline['files']),'revision':REVISION}))

class Checks(PriorChecks):
    def __init__(self,root):
        self.root=ordinary(Path(root).resolve());require(self.root.is_relative_to(ROOT/'runtime/d34/acceptance'),'D34_SCOPE');self.cookie=self.csrf=None
    def repair(self,label):
        self.handshake();cat=self.get('http/retests/catalog')[0];e=cat['expectation']
        body={'schema':'security-http-repair-create/v1','base_task_id':e['base_task_id'],'base_observation_id':e['base_observation_id'],
            'revision_id':cat['id'],'revision_manifest_sha256':cat['manifest_sha256'],'expectation_sha256':cat['expectation_sha256']}
        key='d34-repair-'+uuid.uuid4().hex;save(self.root/label/'intent.json',{'body':body,'key':key})
        _,value,_=self.post('retests/repairs',body,key,expected=(201,));save(self.root/label/'record.json',value)
        _,again,_=self.post('retests/repairs',body,key,expected=(201,));require(again==value,'REPAIR_REPLAY')
        report={'passed':True,'repair_id':value['record']['id'],'sha256':value['record_sha256'],'fixed_confirmed':value['record']['fixed_confirmed']}
        require(not report['fixed_confirmed'],'RECORD_NOT_EXECUTION');save(self.root/label/'result.json',report);return report
    def revision_capture(self,label,cancel=False):
        self.handshake();directory=self.root/label;cat=self.get('http/captures/catalog')[0];selected=cat['target_revisions'][0]
        body={'schema':'security-http-capture-run/v2','profile_sha256':cat['profile']['sha256'],
            'tool_receipt_sha256':cat['tool_receipt_sha256'],'confirm_local_get_only':True,
            'target_revision_id':selected['id'],'revision_receipt_sha256':selected['receipt_sha256']}
        key='d34-capture-'+uuid.uuid4().hex;save(directory/'intent.json',{'body':body,'key':key})
        _,state,_=self.post('captures',body,key,expected=(202,));identifier=state['id'];deadline=time.monotonic()+240;sent=False;seen=[]
        while time.monotonic()<deadline:
            state=self.get('http/captures/'+identifier)[0];seen.append({'status':state['status'],'container':state['container'],'get_attempts':state['get_attempts']})
            if cancel and not sent and state['status']=='running':
                save(directory/'running-before-cancel.json',state)
                _,ack,_=self.post('captures/'+identifier+'/stop',{'schema':'security-http-control/v1'});save(directory/'cancel-ack.json',ack);sent=True
            if state['exit_confirmed']:break
            time.sleep(.06 if cancel else .4)
        save(directory/'states.json',seen);save(directory/'final.json',state)
        for name in state['artifacts']:
            _,_,raw=self.request('/api/security/v1/http/captures/'+identifier+'/artifacts/'+name);save(directory/'artifacts'/name,raw)
        require(state['status']==('cancelled' if cancel else 'completed') and state['exit_confirmed'],'CAPTURE_FINAL:'+str(state.get('error')))
        if cancel:require(sent and state['get_attempts']==0,'RUNNING_CANCEL_BEFORE_GET')
        else:
            meta=json.loads((directory/'artifacts/collection.json').read_bytes());e=json.loads((RULES/'expectation.json').read_bytes())
            require(meta['status']==e['expected_status'] and meta['body_sha256']==e['body_sha256_unchanged'] and meta['body_bytes_observed']==e['body_bytes_unchanged'],'FROZEN_BODY_STATUS')
            require(meta['target_revision']['id']==REVISION and meta['runtime_versions']=={'node':'22.23.4','application':'20.3.0','uid':65532},'ACTUAL_REVISION_RUNTIME')
            headers=json.loads((directory/'artifacts/input.har').read_bytes())['log']['entries'][0]['response']['headers']
            require({'name':'content-security-policy','value':'[redacted-present]'} in headers and {'name':'x-content-type-options','value':'nosniff'} in headers,'FROZEN_HEADER_EXPECTATION')
            require(not any(h['name']=='set-cookie' for h in headers),'NO_COOKIE_SCOPE_CHANGE')
            for name in ('configuration-before.json','configuration-after.json'):
                proof=json.loads((directory/'artifacts'/name).read_bytes());require(proof['server_sha256']==meta['target_revision']['server_sha256'],'ACTUAL_INSTALLED_CONFIG_BYTES')
        _,again,_=self.post('captures',body,key,expected=(202,));require(again==state,'CAPTURE_IDEMPOTENT')
        report={'passed':True,'capture_id':identifier,'source_id':state.get('source_id'),'get_attempts':state['get_attempts'],'status':state['status'],'exit_confirmed':True}
        save(directory/'result.json',report);return report
    def cancel_revision(self,label):return self.revision_capture(label,True)
    def analyze_revision(self,label,cancel=False):
        self.handshake();directory=self.root/label;capture=json.loads((self.root/'capture-01/result.json').read_bytes())
        src=self.get('http/sources/'+capture['source_id'])[0];source,plan=src['source'],src['plan']
        _,approval,_=self.post('sources/'+source['id']+'/confirm',{'schema':'security-http-confirm/v1','source_sha256':source['har_sha256'],'plan_sha256':plan['sha256'],'confirmed':True})
        body={'schema':'security-http-run/v1','source_id':source['id'],'approval_id':approval['id'],
            'source_sha256':source['har_sha256'],'plan_sha256':plan['sha256'],'tool_receipt_sha256':src['readiness']['receipt_sha256'],'confirm_no_target_requests':True}
        save(directory/'intent.json',body);_,state,_=self.post('tasks',body,expected=(202,));state,sent=self.wait(state['id'],label,cancel=cancel)
        require(state['status']==('cancelled' if cancel else 'completed') and state['exit_confirmed'],'ANALYSIS_FINAL:'+str(state.get('error')))
        if cancel:require(sent,'ACTUAL_ANALYSIS_RUNNING_CANCEL')
        else:
            require(state['result']['observations']==[],'FROZEN_ZERO_CANDIDATES')
            require(next(r for r in state['result']['coverage'] if r['alert_ref']=='10010')['state']=='not_applicable','COOKIE_NA_NOT_PASS')
            require(next(r for r in state['result']['coverage'] if r['alert_ref']=='10021')['state']=='required_value_observed','XCTO_FACT_RETAINED')
        report={'passed':True,'task_id':state['id'],'status':state['status'],'source_id':source['id'],
                'request_sha256':state['artifacts']['request.json']['sha256'],'result_sha256':state['artifacts'].get('result.json',{}).get('sha256'),'target_requests':0}
        save(directory/'result.json',report);return report
    def cancel_analysis(self,label):return self.analyze_revision(label,True)
    def compare(self,label):
        self.handshake();repair=json.loads((self.root/'repair-01/result.json').read_bytes());target=json.loads((self.root/'analysis-01/result.json').read_bytes())
        body={'schema':'security-http-retest-compare/v1','target_task_id':target['task_id'],
            'expected_target_request_sha256':target['request_sha256'],'expected_target_result_sha256':target['result_sha256']}
        key='d34-comparison-'+uuid.uuid4().hex;save(self.root/label/'intent.json',{'body':body,'key':key,'repair_id':repair['repair_id']})
        _,value,_=self.post('retests/repairs/'+repair['repair_id']+'/compare',body,key,expected=(201,));save(self.root/label/'record.json',value)
        _,again,_=self.post('retests/repairs/'+repair['repair_id']+'/compare',body,key,expected=(201,));require(again==value,'COMPARISON_REPLAY')
        delta=value['record']['delta'];require(delta['verdict']=='selected_response_configuration_observed' and delta['base_candidate_count']==1 and delta['target_candidate_count']==0,'EXPECTED_DELTA:'+str(delta['reasons']))
        require(delta['fixed_confirmed'] is False and delta['old_candidate_retained'],'NO_UNSUPPORTED_FIX_CLAIM')
        report={'passed':True,'comparison_id':value['record']['id'],'sha256':value['record_sha256'],'verdict':delta['verdict'],'old_candidates':1,'new_candidates':0}
        save(self.root/label/'result.json',report);return report
    def negatives(self,label):
        self.handshake();comparison=json.loads((self.root/'compare-01/intent.json').read_bytes());prefix='retests/repairs/'+comparison['repair_id']+'/compare'
        before=self.get('http/retests/repairs/'+comparison['repair_id'])[0];body=comparison['body'];results=[]
        wrong={**body,'expected_target_result_sha256':'0'*64};self.post(prefix,wrong,expected=(409,));results.append('wrong_result_sha')
        old={**body,'target_task_id':before['repair']['record']['base']['task_id']};self.post(prefix,old,expected=(409,));results.append('old_task_not_retest')
        cancelled=json.loads((self.root/'cancel-analysis-01/result.json').read_bytes())
        rejected={**body,'target_task_id':cancelled['task_id'],'expected_target_request_sha256':cancelled['request_sha256'],'expected_target_result_sha256':'0'*64}
        self.post(prefix,rejected,expected=(409,));results.append('cancelled_analysis_not_success')
        create=json.loads((self.root/'repair-01/intent.json').read_bytes())['body'];self.post('retests/repairs',{**create,'expectation_sha256':'0'*64},expected=(409,));results.append('wrong_expectation')
        self.request('/api/security/v1/http/'+prefix,body,expected=(401,403),authenticate=False);results.append('no_session')
        self.request('/api/security/v1/http/'+prefix,body,expected=(403,),origin='http://foreign.invalid');results.append('foreign_origin')
        require(before==self.get('http/retests/repairs/'+comparison['repair_id'])[0],'NEGATIVES_CHANGED_RECORDS')
        cat=self.get('http/captures/catalog')[0];chosen=cat['target_revisions'][0]
        capturebody={'schema':'security-http-capture-run/v2','profile_sha256':cat['profile']['sha256'],'tool_receipt_sha256':cat['tool_receipt_sha256'],
            'target_revision_id':REVISION,'revision_receipt_sha256':'0'*64,'confirm_local_get_only':True}
        captures=self.get('http/captures')[0];self.post('captures',capturebody,expected=(409,));results.append('stale_revision_receipt')
        self.post('captures',{**capturebody,'target_revision_id':'unregistered-image'},expected=(400,));results.append('unknown_revision')
        require(captures==self.get('http/captures')[0],'NEGATIVES_CREATED_CAPTURE')
        report={'passed':True,'cases':results,'new_execution_or_comparison':0};save(self.root/label/'result.json',report);return report
    def restart_all(self,label):
        self.handshake();repairs=self.get('http/retests/repairs')[0];save(self.root/label/'repairs-before.json',repairs)
        details={v['record']['id']:self.get('http/retests/repairs/'+v['record']['id'])[0] for v in repairs['items']};save(self.root/label/'comparisons-before.json',details)
        inherited=self.restart_checks(label)
        require(repairs==self.get('http/retests/repairs')[0],'RESTART_REPAIRS_CHANGED')
        after={v['record']['id']:self.get('http/retests/repairs/'+v['record']['id'])[0] for v in repairs['items']};require(after==details,'RESTART_COMPARISONS_CHANGED')
        save(self.root/label/'comparisons-after.json',after)
        report={'passed':True,'repair_count':len(repairs['items']),'comparison_count':sum(len(v['comparisons']) for v in details.values()),'inherited':inherited};save(self.root/label/'http-retest-restart.json',report);return report
    def final(self,label):
        report=self.final_checks(label)
        oldids={x['id'] for x in json.loads((OLD/'restart-01/captures-after.json').read_bytes())['items']}
        new=[x for x in self.get('http/captures')[0]['items'] if x['id'] not in oldids]
        require(len(new)==2 and sum(v['get_attempts'] for v in new)==1,'D34_CAPTURE_BUDGET')
        require(sorted(v['status'] for v in new)==['cancelled','completed'],'D34_CAPTURE_OUTCOMES')
        repair=self.get('http/retests/repairs')[0]['items'];require(len(repair)==1,'D34_ONE_REPAIR')
        detail=self.get('http/retests/repairs/'+repair[0]['record']['id'])[0];require(len(detail['comparisons'])==1,'D34_ONE_COMPARISON')
        report.update(d34_new_captures=2,d34_new_gets=1,repairs=1,comparisons=1)
        save(self.root/label/'d34-result.json',report);return report

def engineering(f):
    f.mkdir(parents=True,exist_ok=False);stream=io.StringIO();start=time.perf_counter()
    modules=['verification.test_d34_http_retests','verification.test_d33_capture','verification.test_d32_http_headers','verification.test_d31_http',
        'verification.test_d26_docker_preparation','verification.test_d26_image_identity','verification.test_d29_retests','verification.test_d28_assessments',*PRIOR]
    result=unittest.TextTestRunner(stream=stream,verbosity=2,resultclass=Recorded).run(unittest.defaultTestLoader.loadTestsFromNames(modules))
    suite=ET.Element('testsuite',name='D34 HTTP configuration retest regression',tests=str(result.testsRun),failures=str(len(result.failures)),errors=str(len(result.errors)),skipped=str(len(result.skipped)))
    for row in result.rows:
        cls,_,name=row['id'].rpartition('.');case=ET.SubElement(suite,'testcase',classname=cls,name=name,time=str(row['elapsed']))
        for kind,message in row['problems']:ET.SubElement(case,kind).text=message
        if row['skipped'] is not None:ET.SubElement(case,'skipped',message=row['skipped'])
    save(f/'engineering.junit.xml',ET.tostring(suite,encoding='utf-8',xml_declaration=True));save(f/'engineering.log',stream.getvalue().encode())
    report={'passed':result.wasSuccessful(),'tests':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'seconds':time.perf_counter()-start};save(f/'result.json',report);print(json.dumps(report));return 0 if result.wasSuccessful() else 1

def main():
    p=argparse.ArgumentParser();p.add_argument('action');p.add_argument('--folder',type=Path);p.add_argument('--label');a=p.parse_args()
    if a.action=='bootstrap':bootstrap();return 0
    obj=Checks(a.folder)
    if a.action=='engineering':return engineering(obj.root/a.label)
    if a.action=='worker_checks':
        from tools.run_d33_capture import worker_checks
        return worker_checks(obj.root/a.label)
    if a.action in ('build','prepare','node','status'):return command(obj.root/a.label,a.action)
    try:
        value=getattr(obj,a.action)(a.label);print(json.dumps(value,ensure_ascii=False));return 0
    except Exception:
        import traceback
        raw=traceback.format_exc();save(obj.root/(a.label or a.action)/('failure-'+str(time.time_ns())+'.log'),raw.encode());print(raw);return 1
if __name__=='__main__':raise SystemExit(main())
