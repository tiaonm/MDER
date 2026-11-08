"""Bind completed D38 four-unit evidence without running another check."""
from pathlib import Path
from datetime import datetime, timezone
import xml.etree.ElementTree as ET
from tools.run_d38_four import ROOT,read,save,sha,require,pins,BASELINE,PACK_SHA,BINDING_SHA,DATASET_SHA,VERSION


def main():
    f=Path((ROOT/'_work/d38_current.txt').read_text());pins()
    result=read(f/'run/result.json');raw=read(f/'run/artifacts/stdout.json');normalized=read(f/'run/artifacts/result.json')
    evaluation=read(f/'run/evaluation.json');cleanup=read(f/'final/resources/result.json');scope=read(f/'final/execution-scope.json')
    preservation=read(f/'final/preservation.json');database=read(f/'final/database-preservation.json')
    require(result['passed'] and result['counts']=={'TP':2,'TN':2,'FP':0,'FN':0,'unassessable':0},'FOUR_EXPECTATIONS')
    require(raw['version']=='1.179.0' and not raw['errors'] and not raw['skipped_rules'] and len(raw['paths']['scanned'])==4,'EXACT_ENGINE_COVERAGE')
    require(len(normalized['observations'])==2 and all(x['dataflow_evidence']['state']=='engine_provided' for x in normalized['observations']),'TWO_ACTUAL_PATHS')
    require(normalized['adapter_version']=='semgrep-sql-adapter/v4' and normalized['active_configs']==['rules.json'],'FIXED_ADAPTER_AND_TWO_RULES')
    require(cleanup['absent'] and cleanup['helpers_exit_confirmed'] and not cleanup['unknown_helper'],'RESOURCE_RELEASE')
    require(scope['engine_runs']==1 and scope['regression_28_engine_runs']==scope['model_16_reruns']==scope['target_apps_started']==0,'NO_SCOPE_EXPANSION')
    junit=ET.parse(f/'run/junit.xml').getroot()
    require(junit.get('tests')=='4' and len(junit.findall('testcase'))==4
            and all(junit.get(x)=='0' for x in ['failures','errors','skipped']),'FOUR_JUNIT')
    expected=read(f/'before/dataset.json')
    verdicts=[]
    for row in evaluation['cases']:
        path=f/'run/cases'/(row['case']['id']+'.verdict.json');verdict=read(path)
        require(verdict['case']==next(x for x in expected['cases'] if x['id']==row['case']['id']),'UNCHANGED_EXPECTED_CASE')
        verdicts.append({'id':row['case']['id'],'path':row['case']['path'],'expected':row['case']['expected'],
            'classification':row['classification'],'observations':len(row['matches']),
            'evidence_path':path.relative_to(ROOT).as_posix(),'evidence_sha256':sha(path)})
    prior=read(ROOT/BASELINE);allowed_docs={'DEVELOPMENT.md','规划/路线.md'}
    unchanged=0
    for row in prior['files']:
        if row['path'] not in allowed_docs:
            require(sha(ROOT/row['path'])==row['sha256'],'D37_REFERENCE_CHANGED:'+row['path']);unchanged+=1
    summary={'schema':'d38-frozen-four-unit-acceptance/v1','sealed_utc':datetime.now(timezone.utc).isoformat(),
        'product_and_runtime_version':VERSION,'product_code_changed':False,'product_rebuilt_or_restarted':False,
        'scoped_acceptance_passed':True,'rule_pack_sha256':PACK_SHA,'D36_binding_sha256':BINDING_SHA,
        'dataset_sha256':DATASET_SHA,'adapter':normalized['adapter_version'],'engine_version':raw['version'],
        'result':result,'unit_verdicts':verdicts,'actual_dataflow_candidates':2,
        'engine_recorded_interval':normalized['execution_interval'],'resource_release':cleanup,
        'preservation':preservation,'database_preservation':database,'execution_scope':scope,
        'stored_old_comparison_path':(f/'run/comparison-sql-only.json').relative_to(ROOT).as_posix(),
        'old_28_unit_metrics_not_recomputed':True,'general_project_accuracy':'unknown',
        'target_application_executed':False,'cancel_test_executed':False,'restart_test_executed':False,
        'next_28_unit_run_authorized':False,'human_active_person_days':'unknown','independent_second_reviewer':False}
    save(f/'summary.json',summary)
    binding_path=ROOT/'规划/冻结计划/D38_四单元执行绑定_v1.json'
    save(binding_path,{'schema':'d38-four-unit-execution-binding/v1','authorization_scope':'completed frozen four units only',
        'product_version':VERSION,'D36_rule_pack_sha256':PACK_SHA,'D36_artifact_binding_sha256':BINDING_SHA,
        'D37_adapter_binding':{'path':'规划/冻结计划/D37_SQL文本证据适配绑定_v1.json','sha256':sha(ROOT/'规划/冻结计划/D37_SQL文本证据适配绑定_v1.json')},
        'dataset_sha256':DATASET_SHA,'task_id':result['task_id'],'snapshot_id':result['snapshot_id'],
        'evaluation_id':result['evaluation_id'],'source_manifest_sha256':sha(f/'run/artifacts/source-manifest.json'),
        'raw_json_sha256':sha(f/'run/artifacts/stdout.json'),'raw_text_sha256':normalized['raw_dataflow_sha256'],
        'summary_sha256':sha(f/'summary.json'),'next_run_authorized':False,'documentary_record_not_runtime_admission_token':True})
    names={x['path'] for x in prior['files']}|{'tools/run_d38_four.py','tools/finalize_d38.py',
        '实施记录/D38_冻结CWE89四单元任务卡.md','实施记录/D38_冻结CWE89四单元验收记录_20261031.md',
        '交付文档/D38_四单元结果与下一步.md','规划/冻结计划/D38_四单元执行绑定_v1.json'}
    baseline=ROOT/'实施记录/D38_验收与引用基线_20261031.json'
    save(baseline,{'schema':'d38-acceptance-reference-baseline/v1','product_version':VERSION,'new_product_release':False,
        'prior_baseline':BASELINE,'unchanged_prior_references_excluding_current_documents':unchanged,
        'allowed_documentation_changes':sorted(allowed_docs),'summary_sha256':sha(f/'summary.json'),
        'execution_binding_sha256':sha(binding_path),
        'files':[{'path':n,'bytes':(ROOT/n).stat().st_size,'sha256':sha(ROOT/n)} for n in sorted(names)]})
    index=[{'path':p.relative_to(f).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p)} for p in sorted(f.rglob('*')) if p.is_file() and p.name!='evidence-index.json']
    save(f/'evidence-index.json',{'schema':'d38-evidence-index/v1','private_local_evidence_not_customer_export':True,
        'reference_baseline_sha256':sha(baseline),'files':index})
    print({'four_units_passed':True,'old_files_unchanged':preservation['old_files_unchanged'],
        'product_version':VERSION,'product_code_changed':False,'new_reference_files':len(names),'evidence_files':len(index),
        'reference_baseline_sha256':sha(baseline),'next_28_run_started':False})


if __name__=='__main__':main()
