"""Authorised Stage8C: fixed local Juice Shop, one ordinary GET / per capture."""
import argparse
from datetime import datetime,timezone
import json
from pathlib import Path
import uuid
from product_console.local_projects import ordinary
from tools.run_d31_authorized import ROOT,save,sha_file,require
from tools.d31_http_acceptance import Acceptance
from tools.run_d32_10021 import command,engineering as previous_engineering
import io,time,unittest,xml.etree.ElementTree as ET
from tools.run_d31_authorized import Recorded,PRIOR


class Checks(Acceptance):
    def __init__(self,root):
        self.root=ordinary(Path(root).resolve());require(self.root.is_relative_to(ROOT/'runtime/d33/acceptance'),'D33_SCOPE')
        self.cookie=self.csrf=None

    def capture(self,label,cancel=False):
        self.handshake();directory=self.root/label
        catalog=self.get('http/captures/catalog')[0];require(catalog['ready'],'CAPTURE_READY')
        payload={'schema':'security-http-capture-run/v1','profile_sha256':catalog['profile']['sha256'],
                 'tool_receipt_sha256':catalog['tool_receipt_sha256'],'confirm_local_get_only':True}
        key='d33-'+uuid.uuid4().hex
        save(directory/'intent.json',{'body':payload,'key':key,'expectation':'running cancel before GET' if cancel else 'frozen scope.json actual GET /'})
        _,state,_=self.post('captures',payload,key,expected=(202,));identifier=state['id'];cancelled=False
        deadline=time.monotonic()+240;seen=[]
        while time.monotonic()<deadline:
            state=self.get('http/captures/'+identifier)[0];seen.append({'status':state['status'],'container':state['container'],'get_attempts':state['get_attempts']})
            if cancel and not cancelled and state['status']=='running':
                self.post('captures',payload,expected=(409,))
                analysis=self.root/'analysis-01/intent.json'
                if analysis.is_file():self.post('tasks',json.loads(analysis.read_bytes()),expected=(409,))
                _,ack,_=self.post('captures/'+identifier+'/stop',{'schema':'security-http-control/v1'})
                save(directory/'cancel-ack.json',ack);cancelled=True
            if state['exit_confirmed']:break
            time.sleep(.08 if cancel else .6)
        save(directory/'states.json',seen);save(directory/'final.json',state)
        for name in state['artifacts']:
            _,_,raw=self.request('/api/security/v1/http/captures/'+identifier+'/artifacts/'+name)
            save(directory/'artifacts'/name,raw)
        require(state['exit_confirmed'] and state['status']==('cancelled' if cancel else 'completed'),'CAPTURE_TERMINAL:'+str(state.get('error')))
        if cancel:require(cancelled and state['container'] is not None and state['get_attempts']==0,'CANCEL_RUNNING_NO_GET')
        else:
            meta=json.loads((directory/'artifacts/collection.json').read_bytes())
            require(meta['status']==200 and meta['body_bytes_observed']>0 and meta['http_get_attempts']==1,'REAL_RESPONSE')
            require(meta['runtime_versions']=={'node':'22.23.4','application':'20.3.0','uid':65532},'FIXED_RUNTIME')
            value=state['source_id'];source=self.get('http/sources/'+value)[0];save(directory/'source.json',source)
            require(source['source']['source_kind']=='platform_capture' and source['plan_compatible'],'PLATFORM_SOURCE')
            headers=json.loads((directory/'artifacts/input.har').read_bytes())['log']['entries'][0]['response']['headers']
            require({'name':'x-content-type-options','value':'nosniff'} in headers,'EXPECTED_NOSNIFF')
            require(not any(h['name'] in {'set-cookie','content-security-policy'} for h in headers),'FROZEN_EXPECTED_CSP_COOKIE')
        _,again,_=self.post('captures',payload,key,expected=(202,));require(again==state,'CAPTURE_REPLAY_NO_EXECUTION')
        report={'passed':True,'id':identifier,'status':state['status'],'source_id':state.get('source_id'),'get_attempts':state['get_attempts'],
                'container_removed':True,'network_removed':True,'exit_confirmed':True}
        save(directory/'result.json',report);return report

    def cancel_capture(self,label):return self.capture(label,True)

    def analyze_capture(self,label):
        self.handshake();directory=self.root/label
        accepted=[json.loads(p.read_bytes()) for p in sorted(self.root.glob('capture-*/result.json'))]
        accepted=[v for v in accepted if v.get('passed') and v.get('source_id')]
        require(len(accepted)==1,'ONE_ACCEPTED_CAPTURE');prior=accepted[0];source_id=prior['source_id']
        source=self.get('http/sources/'+source_id)[0];src,plan=source['source'],source['plan']
        _,approval,_=self.post('sources/'+source_id+'/confirm',{'schema':'security-http-confirm/v1',
            'source_sha256':src['har_sha256'],'plan_sha256':plan['sha256'],'confirmed':True})
        body={'schema':'security-http-run/v1','source_id':source_id,'approval_id':approval['id'],
            'source_sha256':src['har_sha256'],'plan_sha256':plan['sha256'],
            'tool_receipt_sha256':source['readiness']['receipt_sha256'],'confirm_no_target_requests':True}
        save(directory/'intent.json',body)
        _,state,_=self.post('tasks',body,expected=(202,));identifier=state['id'];state,_=self.wait(identifier,label)
        require(state['status']=='completed' and state['exit_confirmed'],'ANALYSIS_COMPLETE')
        result=state['result'];require([x['alert_ref'] for x in result['observations']]==['10038-1'],'ACTUAL_FROZEN_CANDIDATE')
        row=result['observations'][0];require(row['source_kind']=='platform_capture','CANDIDATE_SOURCE')
        evidence=self.get('http/tasks/'+identifier+'/observations/'+row['id'])[0];save(directory/'evidence.json',evidence)
        require(evidence['collection']['capture_id']==prior['id'] and evidence['collection']['projection_sha256']==src['har_sha256'],'COLLECTION_EVIDENCE')
        require(next(x for x in result['coverage'] if x['alert_ref']=='10010')['state']=='not_applicable','COOKIE_NOT_APPLICABLE')
        require(next(x for x in result['coverage'] if x['alert_ref']=='10021')['state']=='required_value_observed','XCTO_OBSERVED')
        report={'passed':True,'task_id':identifier,'capture_id':prior['id'],'observations':1,'category':'10038-1',
                'source_kind':'platform_capture','analysis_target_requests':0,'evidence_bound':True}
        save(directory/'result.json',report);return report

    def capture_negatives(self,label):
        self.handshake();before=self.get('http/captures')[0];cat=self.get('http/captures/catalog')[0]
        payload={'schema':'security-http-capture-run/v1','profile_sha256':cat['profile']['sha256'],
                 'tool_receipt_sha256':cat['tool_receipt_sha256'],'confirm_local_get_only':True}
        results=[]
        for name,body in [('arbitrary_url',{**payload,'url':'http://127.0.0.1:13080/other'}),
            ('no_confirmation',{**payload,'confirm_local_get_only':False}),('stale_profile',{**payload,'profile_sha256':'0'*64})]:
            status,value,_=self.post('captures',body,expected=(400,409));results.append({'name':name,'status':status,'code':str(value)})
        self.request('/api/security/v1/http/captures',payload,expected=(401,403),authenticate=False)
        self.request('/api/security/v1/http/captures',payload,expected=(403,),origin='http://foreign.invalid')
        require(before==self.get('http/captures')[0],'NEGATIVES_CREATED_CAPTURE')
        report={'passed':True,'rejections':len(results)+2,'new_captures':0,'details':results};save(self.root/label/'result.json',report);return report

    def restart_checks(self,label):
        self.handshake();before,raw=self.get('http/captures');save(self.root/label/'captures-before.json',raw)
        require(all(x['exit_confirmed'] for x in before['items']),'CAPTURE_RESPONSIBILITY_BEFORE_RESTART')
        result=super().restart(label)
        after,raw=self.get('http/captures');save(self.root/label/'captures-after.json',raw)
        require(before==after,'RESTART_REDEPLOYED_OR_CHANGED_CAPTURE')
        report={'passed':True,'captures':len(after['items']),'no_automatic_deployment_or_get':True,'original_captures_unchanged':True,'http':result}
        save(self.root/label/'capture-restart-result.json',report);return report

    def final_checks(self,label):
        from product_console.security.docker_cli import DockerCommands
        from product_console.security.http_collector import port_free
        from product_console.security.task_records import has_retained_responsibility
        from product_console.security.adapters.osv import strict_json
        self.handshake();directory=self.root/label;directory.mkdir(parents=True,exist_ok=False)
        cli=DockerCommands(ROOT,directory)
        counts={}
        for name,args in [('capture_containers',['container','ls','--all','--no-trunc','--filter','label=security.capture.task','--format','{{.ID}}']),
            ('capture_networks',['network','ls','--no-trunc','--filter','label=security.capture.task','--format','{{.ID}}']),
            ('analysis_containers',['container','ls','--all','--no-trunc','--filter','label=security.http.task','--format','{{.ID}}'])]:
            rows=cli.require(cli.command(args,timeout=10))['out'].decode().splitlines();save(directory/(name+'.json'),rows);require(not rows,'LEFTOVER:'+name);counts[name]=len(rows)
        require(port_free(),'PORT_NOT_CLOSED');require(not cli.unknown,'HELPER_UNKNOWN');require(not has_retained_responsibility(ROOT),'RETAINED_RESPONSIBILITY')
        originals=json.loads((self.root/'before/originals.json').read_bytes())
        for row in originals:require((ROOT/row['path']).stat().st_size==row['bytes'] and sha_file(ROOT/row['path'])==row['sha256'],'OLD_ORIGINAL_CHANGED:'+row['path'])
        self.snapshot(label+'-legacy')
        require(json.loads((self.root/'legacy-before/old-persistent-records.json').read_bytes())==
                json.loads((self.root/(label+'-legacy')/'old-persistent-records.json').read_bytes()),'OLD_DB_RECORDS_CHANGED')
        captures=self.get('http/captures')[0]['items'];http=self.get('http/tasks')[0]['items'];sources=self.get('http/sources')[0]['items']
        require(all(t['exit_confirmed'] for t in captures+http),'UNCONFIRMED_TASK')
        report={'passed':True,'version':__import__('product_console').__version__,'old_originals_unchanged':len(originals),'old_database_records_unchanged':True,
            'captures':len(captures),'http_tasks':len(http),'http_sources':len(sources),'target_get_intents':sum(t['get_attempts'] for t in captures),
            'observed_complete_responses':sum(bool(t.get('response_completed')) for t in captures),'all_exit_confirmed':True,
            'port13080_closed':True,'host_port_published_in_final_profile':False,'docker_counts':counts}
        save(directory/'result.json',report);return report

def engineering(f):
    f.mkdir(parents=True,exist_ok=False);stream=io.StringIO();start=time.perf_counter()
    modules=['verification.test_d33_capture','verification.test_d32_http_headers','verification.test_d31_http',
        'verification.test_d26_docker_preparation','verification.test_d26_image_identity','verification.test_d29_retests','verification.test_d28_assessments',*PRIOR]
    result=unittest.TextTestRunner(stream=stream,verbosity=2,resultclass=Recorded).run(unittest.defaultTestLoader.loadTestsFromNames(modules))
    suite=ET.Element('testsuite',name='D33 components and regression',tests=str(result.testsRun),failures=str(len(result.failures)),errors=str(len(result.errors)),skipped=str(len(result.skipped)))
    for row in result.rows:
        cls,_,name=row['id'].rpartition('.');case=ET.SubElement(suite,'testcase',classname=cls,name=name,time=str(row['elapsed']))
        for kind,message in row['problems']:ET.SubElement(case,kind).text=message
        if row['skipped'] is not None:ET.SubElement(case,'skipped',message=row['skipped'])
    save(f/'engineering.junit.xml',ET.tostring(suite,encoding='utf-8',xml_declaration=True));save(f/'engineering.log',stream.getvalue().encode())
    report={'passed':result.wasSuccessful(),'tests':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'seconds':time.perf_counter()-start,'modules':modules}
    save(f/'result.json',report);print(json.dumps(report));return 0 if result.wasSuccessful() else 1

def worker_checks(f):
    import subprocess
    from tools.run_d31_authorized import NODE
    f.mkdir(parents=True,exist_ok=False)
    args=[str(NODE),'--test','--test-reporter=spec','--test-reporter-destination=stdout','--test-reporter=junit',
          '--test-reporter-destination='+str(f/'worker.junit.xml'),str(ROOT/'verification/test_d33_capture_worker.mjs')]
    result=subprocess.run(args,capture_output=True,timeout=30,creationflags=subprocess.CREATE_NO_WINDOW)
    save(f/'stdout.log',result.stdout);save(f/'stderr.log',result.stderr);save(f/'result.json',{'exit_code':result.returncode})
    print(result.stdout.decode('utf-8','replace'));return result.returncode


def bootstrap():
    f=ROOT/'runtime/d33/acceptance'/('stage8c-'+datetime.now().strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:8]);f.mkdir(parents=True)
    save(f/'scope.json',{'schema':'d33-stage8c-scope/v1','created_utc':datetime.now(timezone.utc).isoformat(),
        'authorization':'用户要求固定版本本地部署、普通GET /采集分析与证据，测试、停止清理及重启回读，不扩范围。',
        'goals':['G-PROFILE','G-PLAN','G-SECURITY','G-EXEC','G-EVIDENCE','G-ADAPT'],
        'target_version':'20.3.0','node_version':'22.23.4','origin':'http://127.0.0.1:13080','path':'/','method':'GET',
        'get_budget_per_capture':1,'follow_redirects':False,'readiness':'bounded TCP only; no health HTTP requests',
        'no_browser_target_navigation':True,'no_asset_loading_or_crawl':True,'no_credentials_or_parameters':True,
        'body_handling':'read bounded bytes for completion/hash, persist only header projection and original digests; no body/secret values persisted',
        'expected_actual_target':{'status':200,'mime_type':'text/html','xcto':'nosniff','csp_missing':True,'no_set_cookie':True,
            'candidate_categories':['10038-1'],'cookie_rule':'not_applicable'},
        'expectation_basis':'fixed build/server.js helmet.noSniff, no CSP middleware, static index before cookie/i18n; unexpected outcomes remain failures',
        'old_calibration_oracles_unchanged':True,'target_ephemeral_state_disposable':True,'unknown_resources_not_automatically_released':True})
    baseline=json.loads((ROOT/'实施记录/D32_rc6_源码基线_20261030.json').read_bytes())
    for row in baseline['files']:
        path=ordinary(ROOT/row['path']);require(sha_file(path)==row['sha256'],'RC6_BASELINE_CHANGED:'+row['path'])
        save(f/'before/source'/row['path'],path.read_bytes())
    originals=[]
    for prefix in ('runtime/security','runtime/d31/acceptance','runtime/d32/acceptance','tools/security-engines','rules','calibration','releases'):
        directory=ordinary(ROOT/prefix)
        if directory.exists():
            for path in sorted(directory.rglob('*')):
                ordinary(path)
                if path.is_file():originals.append({'path':path.relative_to(ROOT).as_posix(),'bytes':path.stat().st_size,'sha256':sha_file(path)})
    save(f/'before/originals.json',originals)
    p=ROOT/'runtime/d31/preparation/43850f424c44417e95a9f7de43c92939/target-context/app'
    for name in ('package.json','build/server.js','config/default.yml'):
        save(f/'before/target-source'/name,(p/name).read_bytes())
    print(json.dumps({'folder':str(f),'source_files':len(baseline['files']),'old_files':len(originals)},ensure_ascii=False))


def main():
    p=argparse.ArgumentParser();p.add_argument('action',choices=['bootstrap','before','upgrade','restart','snapshot','build','prepare','node','status','engineering','capture','cancel_capture','analyze_capture','capture_negatives','worker_checks','restart_checks','final_checks'])
    p.add_argument('--folder',type=Path);p.add_argument('--label');a=p.parse_args()
    if a.action=='bootstrap':bootstrap();return 0
    obj=Checks(a.folder)
    if a.action=='engineering':return engineering(obj.root/a.label)
    if a.action=='worker_checks':return worker_checks(obj.root/a.label)
    if a.action in ('build','prepare','node','status'):return command(obj.root,a.action)
    require(a.label and a.label.replace('-','').isalnum(),'LABEL')
    try:
        out=getattr(obj,a.action)(a.label);print(json.dumps(out,ensure_ascii=False));return 0
    except Exception:
        import traceback,time
        raw=traceback.format_exc();save(obj.root/a.label/('failure-'+str(time.time_ns())+'.log'),raw.encode());print(raw);return 1


if __name__=='__main__':raise SystemExit(main())
