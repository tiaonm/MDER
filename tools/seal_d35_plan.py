"""Bind read-only closure review to a non-executable plan; no runtime tools."""
from pathlib import Path
from datetime import datetime,timezone
import json
from product_console.local_projects import save_new
from product_console.security.contracts import encoded,digest
from product_console import __version__

ROOT=Path(__file__).resolve().parents[1]
F=ROOT/'runtime/d35/review/http-closure-20261030-232850-e0ffad68'
PLAN=ROOT/'规划/冻结计划/D35_python_sql_flow_v1.json'
def read(path):return json.loads(path.read_bytes())
def sha(path):return digest(path.read_bytes())
def require(value,label):
    if not value:raise AssertionError(label)
def save(path,value):save_new(path,encoded(value))
def main():
    plan=read(PLAN);review=read(F/'result.json');bound=read(F/'frozen-plan-binding.json')
    require(sha(PLAN)==bound['sha256']=='9290d9a882e748407277e1acfe037ed721556d093a65a8df81976c3cb8fa25eb','PLAN_BYTES')
    require(review['passed'] and __version__==review['product_version']=='0.23.0rc1','ACCEPTED_PRODUCT')
    require(plan['execution_enabled'] is False and plan['execution_authorized'] is False
        and plan['state']=='scope_frozen_execution_blocked' and plan['rules']['planned_pack_bytes_sha256'] is None,'NOT_EXECUTABLE')
    require(plan['engine']['version']=='1.179.0' and len(plan['target']['cases'])==4 and plan['run_scope']['http_requests']==0,'FROZEN_SCOPE')
    require(sha(ROOT/plan['accepted_http_review']['path'])==plan['accepted_http_review']['sha256'],'ACCEPTANCE_BINDING')
    for row in read(F/'originals-after.json'):
        path=ROOT/row['path'];require(path.stat().st_size==row['bytes'] and sha(path)==row['sha256'],'OLD_RESULTS_CHANGED:'+row['path'])
    previous=read(ROOT/'实施记录/D34_rc1_源码基线_20261030.json');documentation_changes={'DEVELOPMENT.md','规划/路线.md'}
    files=[];unchanged=0
    for row in previous['files']:
        path=ROOT/row['path'];actual=sha(path)
        if row['path'] not in documentation_changes:require(actual==row['sha256'],'PRODUCT_SOURCE_CHANGED:'+row['path']);unchanged+=1
        files.append({'path':row['path'],'bytes':path.stat().st_size,'sha256':actual})
    extra=['tools/review_d35_http.py','tools/seal_d35_plan.py','实施记录/D35_HTTP闭环验收与下一项计划任务卡.md',
        '实施记录/D35_HTTP闭环只读验收记录_20261030.md','规划/冻结计划/D35_python_sql_flow_v1.json','规划/冻结计划/D35_下一项Python_SQL源码检查.md']
    for name in extra:
        path=ROOT/name;files.append({'path':name,'bytes':path.stat().st_size,'sha256':sha(path)})
    save(ROOT/'实施记录/D35_计划与引用基线_20261030.json',{'schema':'d35-planning-reference-baseline/v1',
        'frozen_utc':datetime.now(timezone.utc).isoformat(),'product_version':__version__,'new_product_release':False,
        'prior_baseline':'实施记录/D34_rc1_源码基线_20261030.json','prior_source_files_unchanged_excluding_documentation':unchanged,
        'allowed_documentation_changes':sorted(documentation_changes),'files':files,'plan_sha256':sha(PLAN),
        'plan_state':plan['state'],'review_result_sha256':sha(F/'result.json'),'new_target_requests':0,'new_engine_runs':0})
    index=[]
    for path in sorted(F.rglob('*')):
        if path.is_file() and path.name!='evidence-index.json':index.append({'path':path.relative_to(F).as_posix(),'bytes':path.stat().st_size,'sha256':sha(path)})
    save(F/'evidence-index.json',{'schema':'d35-evidence-index/v1','files':index,'not_customer_export':True,
        'new_engine_runs':0,'stored_prior_scores_not_rerun':True})
    print(json.dumps({'passed':True,'product_version':__version__,'plan_version':plan['version'],'plan_execution_enabled':False,
        'unchanged_previous_source_files':unchanged,'bound_files':len(files),'evidence_files':len(index),'new_checks_started':0}))
if __name__=='__main__':main()
