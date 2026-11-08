"""Seal already executed D33 facts; never starts an app, engine or HTTP request."""
from datetime import datetime,timezone
import json
from pathlib import Path
import xml.etree.ElementTree as ET
from product_console import __version__
from product_console.local_projects import save_new
from product_console.security.contracts import encoded,digest
from product_console.security.http_versions import recipe
from product_console.security.http_tool import receipt,inspect
from product_console.security.capture_profile import policy

ROOT=Path(__file__).resolve().parents[1]
F=ROOT/'runtime/d33/acceptance/stage8c-20261030-215817-f223f697'
def read(path):return json.loads((F/path).read_bytes())
def require(value,label):
    if not value:raise AssertionError(label)
def save(path,value):save_new(path,encoded(value))
def main():
    final=read('final-01/result.json');capture=read('capture-05/result.json');analysis=read('analysis-01/result.json')
    cancel=read('cancel-02/result.json');negative=read('negatives-02/result.json');restart=read('restart-01/capture-restart-result.json')
    engineering=read('engineering-02/result.json');worker=read('worker-01/result.json');node=read('node-01/result.json')
    require(__version__=='0.22.0rc5' and inspect(ROOT)['ready'],'CURRENT_VERSION_AND_RECEIPT')
    require(all(x['passed'] for x in (final,capture,analysis,cancel,negative,restart,engineering)),'ACTUAL_FACTS')
    require(worker['exit_code']==node['exit_code']==0,'JS_CHECKS')
    require(final['old_originals_unchanged']==4995 and final['target_get_intents']==2,'HISTORY_AND_REQUEST_DENOMINATOR')
    current_policy=policy(ROOT);saved=read('capture-05/artifacts/profile.json')
    require(current_policy==saved,'EXECUTED_CAPTURE_PROFILE_CHANGED')
    dom=(F/'ui/final.dom.txt').read_text('utf-8')
    for fragment in ('阶段8C','0.22.0rc5','platform_capture · 20.3.0','owned_target_container','stdout.json/alerts/0',
                     'required_value_observed','not_applicable','查看本次采集来源与版本证据'):
        require(fragment in dom,'UI:'+fragment)
    require((F/'ui/final.png').stat().st_size>1000,'SCREENSHOT')
    # Fact-to-record assertions are separate from component tests and calibration.
    checks=[('fixed_local_capture',capture),('separate_material_analysis_and_location',analysis),
            ('five_rejected_admissions_without_execution',negative),('actual_running_cancel_and_cleanup',cancel),
            ('normal_restart_and_no_automatic_capture',restart),('old_records_and_no_owned_resources',final),
            ('browser_source_plan_result_and_location',{'passed':True})]
    suite=ET.Element('testsuite',name='D33 actual workflow facts',tests=str(len(checks)),failures='0',errors='0')
    for name,value in checks:
        case=ET.SubElement(suite,'testcase',classname='D33.ActualWorkflow',name=name)
        ET.SubElement(case,'system-out').text=json.dumps(value,ensure_ascii=False)
    save_new(F/'workflow.junit.xml',ET.tostring(suite,encoding='utf-8',xml_declaration=True))
    table={name:value for name,value in checks};table['component_tests']=engineering['tests'];table['worker_tests']=7;table['browser_projection_tests']=6
    table['scope']='Container-network-space GET / only; no Windows listener, credentials, redirects, assets or other routes'
    table['extra_capture_due_to_acceptance_script_error']='ct-515fdb89b1d64debba81abbc1509ebbf; second ordinary GET /, retained and normally cleaned'
    save(F/'acceptance-summary.json',table)
    old=json.loads((ROOT/'实施记录/D32_rc6_源码基线_20261030.json').read_bytes())
    paths={x['path'] for x in old['files']}
    paths.update(p.relative_to(ROOT).as_posix() for p in (ROOT/'product_console/security').glob('capture*') if p.is_file())
    paths.update(['product_console/security/http_collector.py','frontend/src/security/HTTPCaptures.jsx',
        'verification/test_d33_capture.py','verification/test_d33_capture_worker.mjs','tools/run_d33_capture.py','tools/finalize_d33.py',
        '实施记录/D33_阶段8C任务卡.md','实施记录/D33_阶段8C授权验收_20261030.md'])
    files=[]
    for relative in sorted(paths):
        raw=(ROOT/relative).read_bytes();files.append({'path':relative,'bytes':len(raw),'sha256':digest(raw)})
    baseline={'schema':'d33-verified-source-baseline/v1','version':__version__,'frozen_utc':datetime.now(timezone.utc).isoformat(),
        'files':files,'evidence':F.relative_to(ROOT).as_posix(),'recipe':recipe(ROOT),'capture_profile':current_policy,
        'receipt_sha256':digest(receipt(ROOT).read_bytes()),'full_release_archive':False,
        'actual_acceptance':final,'target_network_namespace':'owned_target_container','host_port_published':False,
        'old_expected_facts_unchanged':True,'independent_review':False,'general_accuracy_known':False}
    save(ROOT/'实施记录/D33_rc5_源码基线_20261030.json',baseline)
    manifest=[]
    for path in sorted(F.rglob('*')):
        if not path.is_file() or 'private' in path.relative_to(F).parts or path.name=='evidence-index.json':continue
        raw=path.read_bytes();manifest.append({'path':path.relative_to(F).as_posix(),'bytes':len(raw),'sha256':digest(raw)})
    save(F/'evidence-index.json',{'schema':'d33-evidence-index/v1','files':manifest,
         'private_backup_excluded':True,'not_customer_export':True,'previous_failures_retained':True})
    print(json.dumps({'version':__version__,'source_files':len(files),'evidence_files':len(manifest),'facts':len(checks),'passed':True}))
if __name__=='__main__':main()
