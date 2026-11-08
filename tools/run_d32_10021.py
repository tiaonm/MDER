"""Explicitly authorised 10021 repair; materials only, never start the target."""
import argparse
import base64
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import time
import unittest
import uuid
import xml.etree.ElementTree as ET
from product_console.local_projects import ordinary
from product_console.security.contracts import encoded
from tools.run_d31_authorized import ROOT,NODE,save,sha_file,require,Recorded,PRIOR
from tools.d31_http_acceptance import Acceptance


class Checks(Acceptance):
    def __init__(self,root):
        self.root=ordinary(Path(root).resolve())
        require(self.root.is_relative_to(ROOT/'runtime/d32/acceptance'),'D32_SCOPE')
        self.cookie=self.csrf=None
    def payload(self,normal):
        value=super().payload(normal)
        old=ROOT/'runtime/d31/acceptance/stage8b-20261030-185416-89364469'
        path=old/('api-normal-01' if normal else 'ui-positive-05')/'artifacts/input.har'
        value.update(name='D32固定正常对照' if normal else 'D32固定10021修复正例',
            collector='原D31封存投影逐字节复用；本次D32复测，非现场采集',
            har_base64=base64.b64encode(path.read_bytes()).decode())
        return value

    def old_plan(self,label):
        self.handshake();old=ROOT/'runtime/d31/acceptance/stage8b-20261030-185416-89364469'
        tasks=self.get('http/tasks')[0]
        intent=json.loads((old/'api-normal-01/run-intent.json').read_bytes())
        _,detail,_=self.request('/api/security/v1/http/sources/'+intent['body']['source_id'])
        require(detail['plan_compatible'] is False,'OLD_PLAN_NOT_MARKED')
        _,error,raw=self.post('tasks',intent['body'],expected=(409,))
        require('HTTP_PLAN_REIMPORT' in str(error),'OLD_PLAN_ERROR')
        require(self.get('http/tasks')[0]==tasks,'OLD_PLAN_CREATED_TASK')
        save(self.root/label/'old-source-plan.json',detail)
        save(self.root/label/'response.json',raw)
        report={'passed':True,'old_plan_readable':True,'old_plan_not_reinterpreted':True,'task_not_created':True}
        save(self.root/label/'result.json',report);return report

    def multi(self,label):
        body=self.payload(False);har=json.loads(base64.b64decode(body['har_base64']))
        har['log']['entries'].extend(json.loads(base64.b64decode(self.payload(True)['har_base64']))['log']['entries'])
        body.update(name='D32原正/正常投影双消息',original_entry_count=2,har_base64=base64.b64encode(encoded(har)).decode())
        save(self.root/label/'frozen-expectation.json',{'entries':2,'candidate_entry_indices':{'10010':0,'10021':0,'10038-1':0},
            'meaning':'all three fact categories must bind entry0 only; entry1 has required normal headers'})
        tid=self.admit(label,body_override=body);state,_=self.wait(tid,label)
        require(state['status']=='completed' and state['exit_confirmed'],'MULTI_COMPLETE')
        result=state['result'];require(len(result['entry_map'])==2 and len({x['message_id'] for x in result['entry_map']})==2,'MULTI_IDS')
        require({x['alert_ref'] for x in result['observations']}=={'10010','10021','10038-1'},'MULTI_FACTS')
        require(all(x['source_pointer']=='/log/entries/0/response/headers' for x in result['observations']),'MULTI_POINTERS')
        report={'passed':True,'task_id':tid,'entries':2,'candidates':3,'original_zap_candidates':2,'platform_candidates':1}
        save(self.root/label/'result.json',report);return report

    def incomplete(self,label):
        body=self.payload(False);body.update(name='D32头部完整性未知对照',headers_complete=False)
        tid=self.admit(label,body_override=body);state,_=self.wait(tid,label)
        require(state['status']=='completed' and state['exit_confirmed'],'INCOMPLETE_COMPLETE')
        result=state['result'];require(not any(x['engine']=='platform-http-headers' for x in result['observations']),'FALSE_ABSENCE')
        require(next(x for x in result['coverage'] if x['alert_ref']=='10021')['state']=='indeterminate','INCOMPLETE_STATE')
        report={'passed':True,'task_id':tid,'platform_absence_candidates':0,'state':'indeterminate'}
        save(self.root/label/'result.json',report);return report


def bootstrap():
    f=ROOT/'runtime/d32/acceptance'/('10021-'+datetime.now().strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:8])
    f.mkdir(parents=True)
    save(f/'scope.json',{'schema':'d32-10021-scope/v1','created_utc':datetime.now(timezone.utc).isoformat(),
        'goals':['G-PLAN','G-SECURITY','G-EVIDENCE','G-RETEST','G-ADAPT'],
        'authorization':'本次用户明确要求查清10021原因、修复并测试；不启动目标，不进入8C。',
        'fixed_positive':['10010','10021','10038-1'],'fixed_normal':[],
        'no_original_or_oracle_edits':True,'no_target_start_or_requests':True,
        'missing_body_not_synthesised':True,'method_sources_must_be_distinct':True})
    baseline=json.loads((ROOT/'实施记录/D31_rc5_源码基线_20261030.json').read_bytes())
    for row in baseline['files']:
        path=ordinary(ROOT/row['path']);require(sha_file(path)==row['sha256'],'RC5_BASELINE_CHANGED:'+row['path'])
        save(f/'before/source'/row['path'],path.read_bytes())
    originals=[]
    for prefix in ('runtime/security','runtime/d31/acceptance','tools/security-engines','rules','calibration','releases'):
        directory=ordinary(ROOT/prefix)
        if directory.exists():
            for path in sorted(directory.rglob('*')):
                ordinary(path)
                if path.is_file():originals.append({'path':path.relative_to(ROOT).as_posix(),'bytes':path.stat().st_size,'sha256':sha_file(path)})
    save(f/'before/originals.json',originals)
    print(json.dumps({'folder':str(f),'source_files':len(baseline['files']),'old_files':len(originals)},ensure_ascii=False))


def engineering(f):
    f.mkdir(parents=True,exist_ok=False)
    modules=['verification.test_d32_http_headers','verification.test_d31_http','verification.test_d26_docker_preparation',
        'verification.test_d26_image_identity','verification.test_d29_retests','verification.test_d28_assessments',*PRIOR]
    stream=io.StringIO();start=time.perf_counter()
    result=unittest.TextTestRunner(stream=stream,verbosity=2,resultclass=Recorded).run(unittest.defaultTestLoader.loadTestsFromNames(modules))
    suite=ET.Element('testsuite',name='D32 components and related regression',tests=str(result.testsRun),
        failures=str(len(result.failures)),errors=str(len(result.errors)),skipped=str(len(result.skipped)))
    for row in result.rows:
        cls,_,name=row['id'].rpartition('.');case=ET.SubElement(suite,'testcase',classname=cls,name=name,time=str(row['elapsed']))
        for kind,message in row['problems']:ET.SubElement(case,kind).text=message
        if row['skipped'] is not None:ET.SubElement(case,'skipped',message=row['skipped'])
    save(f/'engineering.junit.xml',ET.tostring(suite,encoding='utf-8',xml_declaration=True));save(f/'engineering.log',stream.getvalue().encode())
    value={'tests':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'passed':result.wasSuccessful(),
           'seconds':time.perf_counter()-start,'modules':modules}
    save(f/'result.json',value);print(json.dumps(value));return 0 if result.wasSuccessful() else 1


def command(f,action):
    f.mkdir(parents=True,exist_ok=False)
    if action=='node':
        args=[str(NODE),'--test','--test-reporter=spec','--test-reporter-destination=stdout','--test-reporter=junit',
            '--test-reporter-destination='+str(f/'node.junit.xml'),str(ROOT/'verification/test_d31_http_intake.mjs')]
    else:args=[shutil.which('pwsh.exe') or 'powershell.exe','-NoProfile','-File',str(ROOT/'tools/security_stage8.ps1'),
               '-Action',{'prepare':'PrepareEngine','build':'Build','status':'Status'}[action]]
    save(f/'invocation.json',{'args':args,'target_started':False});env=dict(os.environ);env.pop('PSModulePath',None)
    start=time.perf_counter();p=subprocess.run(args,cwd=ROOT,env=env,capture_output=True,timeout=2700 if action=='prepare' else 240,
        creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    save(f/'stdout.log',p.stdout);save(f/'stderr.log',p.stderr)
    value={'action':action,'exit_code':p.returncode,'seconds':time.perf_counter()-start};save(f/'result.json',value)
    print(json.dumps(value));print((p.stdout if p.returncode==0 else p.stderr).decode('utf-8','replace')[-1500:]);return p.returncode


def main():
    p=argparse.ArgumentParser();p.add_argument('action',choices=['bootstrap','engineering','node','build','prepare','status',
        'before','upgrade','positive','normal','cancel','restart','bindings','snapshot','negatives','old_plan','multi','incomplete'])
    p.add_argument('--folder',type=Path);p.add_argument('--label');a=p.parse_args()
    if a.action=='bootstrap':bootstrap();return 0
    require(a.folder is not None,'FOLDER');f=Checks(a.folder).root
    if a.action=='engineering':return engineering(f)
    if a.action in ('node','build','prepare','status'):return command(f,a.action)
    require(a.label and a.label.replace('-','').isalnum(),'LABEL');obj=Checks(f)
    try:
        if a.action in ('positive','normal'):value=obj.normal(a.label,a.action=='normal')
        else:value=getattr(obj,a.action)(a.label)
        print(json.dumps(value,ensure_ascii=False));return 0
    except Exception:
        import traceback
        text=traceback.format_exc();save(f/a.label/('failure-'+str(time.time_ns())+'.log'),text.encode());print(text);return 1


if __name__=='__main__':raise SystemExit(main())
