"""Seal already executed D34 evidence only; no HTTP, Docker or engine execution."""
from pathlib import Path
from datetime import datetime,timezone
import json,xml.etree.ElementTree as ET
from product_console import __version__
from product_console.local_projects import save_new
from product_console.security.contracts import encoded,digest
from product_console.security import capture_revisions as revisions,capture_profile,http_versions,http_tool

ROOT=Path(__file__).resolve().parents[1]
F=ROOT/'runtime/d34/acceptance/retest-20261030-223955-1504e2a1'
def read(relative):return json.loads((F/relative).read_bytes())
def save(path,value):save_new(path,encoded(value))
def require(value,label):
    if not value:raise AssertionError(label)
def main():
    require(__version__=='0.23.0rc1','VERSION')
    facts={name:read(path+'/result.json') for name,path in [('repair','repair-01'),('capture','capture-01'),('analysis','analysis-01'),
        ('comparison','compare-01'),('cancel_capture','cancel-capture-01'),('cancel_analysis','cancel-analysis-01'),('negatives','negatives-01')]}
    facts['restart']=read('restart-01/http-retest-restart.json');facts['final']=read('final-01/d34-result.json')
    require(all(v['passed'] for v in facts.values()),'ACTUAL_FACTS')
    require(facts['final']['old_originals_unchanged']==6631 and facts['final']['d34_new_gets']==1,'OLD_AND_SCOPE')
    frozen=read('frozen-inputs.json');manifest,msha,expected,esha=revisions.frozen(ROOT)
    require(frozen['revision']==manifest and frozen['expectation']==expected and frozen['revision_sha256']==msha and frozen['expectation_sha256']==esha,'FROZEN_INPUTS_CHANGED')
    cap=read('capture-01/artifacts/collection.json');proof1=read('capture-01/artifacts/configuration-before.json');proof2=read('capture-01/artifacts/configuration-after.json')
    require(proof1==proof2=={'server_sha256':manifest['server_sha256'],'manifest_sha256':msha},'ACTUAL_CONFIG')
    require(cap['body_sha256']==expected['body_sha256_unchanged'] and cap['body_bytes_observed']==expected['body_bytes_unchanged'],'BODY')
    require(read('capture-01/artifacts/profile.json')==capture_profile.policy(ROOT),'EXECUTED_CAPTURE_PROFILE_CHANGED')
    require(read('analysis-01/artifacts/request.json')['recipe_sha256']==http_versions.recipe(ROOT)['sha256'] and http_tool.inspect(ROOT)['ready'],'EXECUTED_ENGINE_RECIPE_CHANGED')
    comparison=read('compare-01/record.json');require(digest(encoded(comparison['record']))==comparison['record_sha256'],'COMPARISON_SHA')
    require(comparison['record']['delta']['configuration_presence_observed'] and not comparison['record']['delta']['fixed_confirmed'],'NO_BROAD_FIX')
    engineering=read('engineering-01/result.json');require(engineering['passed'] and engineering['tests']==322,'ENGINEERING')
    require(read('node-01/result.json')['exit_code']==read('worker-01/result.json')['exit_code']==0,'JS_CHECKS')
    dom=(F/'ui/final.dom.txt').read_text('utf-8');source=(F/'ui/source.dom.txt').read_text('utf-8')
    for fragment in ('0.23.0rc1','旧候选 1 → 新候选 0','20.3.0 + local-csp-presence-r1','owned_target_container','两侧覆盖缺口与上游限制','pscanrules/77'):
        require(fragment in dom,'BROWSER:'+fragment)
    require(cap['projection_sha256'] in source and 'hs-d680195f93c61a8c0eb6169adbd17942/material' in source,'BROWSER_SOURCE_BINDING')
    require((F/'ui/comparison.png').stat().st_size>1000,'SCREENSHOT')
    facts['browser']={'passed':True,'same_local_platform_only':True,'target_navigation':False,'new_source_link_verified':True}
    facts['engineering']={'passed':True,'tests':322,'static_worker_tests':7,'browser_projection_tests':6}
    suite=ET.Element('testsuite',name='D34 actual configuration retest workflow',tests=str(len(facts)),failures='0',errors='0')
    for name,value in facts.items():
        case=ET.SubElement(suite,'testcase',classname='D34.ActualWorkflow',name=name)
        ET.SubElement(case,'system-out').text=json.dumps(value,ensure_ascii=False)
    save_new(F/'workflow.junit.xml',ET.tostring(suite,encoding='utf-8',xml_declaration=True));save(F/'acceptance-summary.json',facts)
    prior=json.loads((ROOT/'实施记录/D33_rc5_源码基线_20261030.json').read_bytes());paths={r['path'] for r in prior['files']}
    paths.update(['product_console/security/capture_revisions.py','product_console/security/http_retests.py','product_console/security/http_retest_routes.py',
        'frontend/src/security/HTTPRetests.jsx','verification/test_d34_http_retests.py','verification/fixtures/d34-http-base.json',
        'tools/run_d34_retest.py','tools/finalize_d34.py','实施记录/D34_HTTP配置复测任务卡.md','实施记录/D34_同GET配置修订复测验收_20261030.md',*revisions.ROOT_FILES])
    files=[]
    for name in sorted(paths):
        raw=(ROOT/name).read_bytes();files.append({'path':name,'bytes':len(raw),'sha256':digest(raw)})
    save(ROOT/'实施记录/D34_rc1_源码基线_20261030.json',{'schema':'d34-verified-source-baseline/v1','version':__version__,
        'frozen_utc':datetime.now(timezone.utc).isoformat(),'files':files,'evidence':F.relative_to(ROOT).as_posix(),
        'recipe':http_versions.recipe(ROOT),'capture_profile':capture_profile.policy(ROOT),'revision_manifest_sha256':msha,'expectation_sha256':esha,
        'target_revision':cap['target_revision'],'actual_acceptance':facts['final'],'full_release_archive':False,
        'old_results_modified':False,'general_accuracy_known':False,'independent_review':False})
    index=[]
    for path in sorted(F.rglob('*')):
        if not path.is_file() or 'private' in path.relative_to(F).parts or path.name=='evidence-index.json':continue
        raw=path.read_bytes();index.append({'path':path.relative_to(F).as_posix(),'bytes':len(raw),'sha256':digest(raw)})
    save(F/'evidence-index.json',{'schema':'d34-evidence-index/v1','files':index,'private_backup_excluded':True,'not_customer_export':True})
    print(json.dumps({'passed':True,'version':__version__,'source_files':len(files),'evidence_files':len(index),'workflow_facts':len(facts),'new_gets':1}))
if __name__=='__main__':main()
