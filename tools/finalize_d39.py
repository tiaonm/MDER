"""Seal the original 28-unit regression; never starts another engine task."""
from pathlib import Path
from datetime import datetime,timezone
import xml.etree.ElementTree as ET
from tools.run_d39_regression import ROOT,read,save,sha,require,pins,BASELINE,PACK_SHA,BINDING_SHA,DATASET_SHA,VERSION


def main():
    f=Path((ROOT/'_work/d39_current.txt').read_text());pins()
    run=read(f/'run/result.json');evaluation=read(f/'run/evaluation.json');comparison=read(f/'run/comparison.json')
    normalized=read(f/'run/artifacts/result.json');raw=read(f/'run/artifacts/stdout.json')
    cleanup=read(f/'final/resources/result.json');scope=read(f/'final/execution-scope.json')
    preservation=read(f/'final/preservation.json');database=read(f/'final/database-preservation.json')
    require(run['status']=='completed' and comparison['regression_gate_passed'],'REGRESSION_CONSTRAINTS')
    require(len(evaluation['cases'])==28 and len(raw['paths']['scanned'])==16 and not raw['errors'] and not raw['skipped_rules'],'COMPLETE_FROZEN_INPUT')
    require(normalized['adapter_version']=='semgrep-sql-adapter/v4' and normalized['active_configs']==['rules.json','baseline.json'],'CUMULATIVE_FROZEN_RULES')
    require(normalized['rule_pack_sha256']==PACK_SHA and raw['version']=='1.179.0','ENGINE_RULE_IDENTITY')
    actual_groups={g['id']:g for g in evaluation['groups']}
    require(set(actual_groups)=={'declared-model-patterns','owasp-upstream-labels'},'SEPARATE_STRATA')
    require(actual_groups['declared-model-patterns']['total_units']==16 and actual_groups['owasp-upstream-labels']['total_units']==12,'UNCHANGED_STRATUM_DENOMINATORS')
    junit=ET.parse(f/'run/junit.xml').getroot()
    failures=sum(x['classification'] in {'FP','FN'} for x in evaluation['cases'])
    unknown=sum(x['classification']=='unassessable' for x in evaluation['cases'])
    require(junit.get('tests')=='28' and len(junit.findall('testcase'))==28
            and int(junit.get('failures'))==failures and int(junit.get('skipped'))==unknown,'RAW_ORACLE_JUNIT_NOT_RELABELED')
    for case in evaluation['cases']:
        original=read(f/'run/cases'/(case['case']['id']+'.verdict.json'))
        require(original['classification']==case['classification'],'PER_CASE_VERDICT')
        for obs in original['actual_paths']:
            require(obs['rule_id'] in case['case']['rule_ids'] and obs['start']['line']<=case['case']['end_line']
                    and obs['end']['line']>=case['case']['start_line'],'DO_NOT_ATTACH_OTHER_UNIT_OBSERVATIONS')
    require((f/'run/artifacts/dataflow.txt').read_bytes()==(f/'run/artifacts/stderr.log').read_bytes(),'SAME_INVOCATION_PATH_ORIGINAL')
    require(cleanup['absent'] and not cleanup['unknown_helper'] and scope['engine_runs']==1
            and scope['cancel_tests']==scope['special_restarts']==scope['target_apps_started']==0,'ONLY_AUTHORIZED_RUN_AND_RELEASE')
    gates={**comparison['gates'],'exact_container_removed':cleanup['absent'],
           'single_authorized_scope_only':scope['engine_runs']==1 and scope['regression_28_engine_runs']==1,
           'old_originals_preserved':preservation['old_files_unchanged']==len(read(f/'before/originals.json')),
           'old_database_rows_preserved':bool(database['old_rows_unchanged'])}
    require(all(gates.values()),'REGRESSION_AND_RELEASE_GATES')
    suite=ET.Element('testsuite',name='D39 regression and release constraints; not oracle detection scores',
                    tests=str(len(gates)),failures='0',errors='0',skipped='0')
    for name in gates:ET.SubElement(suite,'testcase',classname='D39.RegressionConstraints',name=name)
    save(f/'regression-constraints.junit.xml',ET.tostring(suite,encoding='utf-8',xml_declaration=True))
    old=read(ROOT/BASELINE);docs={'DEVELOPMENT.md','规划/路线.md'};unchanged=0
    for row in old['files']:
        if row['path'] in docs:continue
        require(sha(ROOT/row['path'])==row['sha256'],'OLD_PRODUCT_REFERENCE_CHANGED:'+row['path']);unchanged+=1
    summary={'schema':'d39-original-28-regression-summary/v1','sealed_utc':datetime.now(timezone.utc).isoformat(),
        'product_and_runtime_version':VERSION,'product_code_changed':False,'product_rebuilt_or_restarted':False,
        'execution_completed':True,'regression_constraints_satisfied':True,
        'all_oracle_units_matched':run['all_oracle_units_matched'],'raw_oracle_junit_failures':failures,
        'raw_oracle_junit_skipped':unknown,'groups':evaluation['groups'],'overall_accuracy':None,
        'remaining_FN':comparison['remaining_FN'],'raw_candidate_count':len(normalized['observations']),
        'engine_provided_text_path_count':sum(x['dataflow_evidence']['state']=='engine_provided' for x in normalized['observations']),
        'extra_unlabelled_observations':evaluation['extra_unlabelled_observations'],
        'rule_pack_sha256':PACK_SHA,'D36_binding_sha256':BINDING_SHA,'dataset_sha256':DATASET_SHA,
        'engine_version':raw['version'],'adapter':normalized['adapter_version'],
        'task_id':run['task_id'],'snapshot_id':run['snapshot_id'],'evaluation_id':run['evaluation_id'],
        'old_task_ids':comparison['old_task_ids'],'old_evaluation_count':len(comparison['prior_reports']),
        'old_scores_not_recomputed':True,'engine_recorded_interval':normalized['execution_interval'],
        'resource_release':cleanup,'preservation':preservation,'database_preservation':database,'execution_scope':scope,
        'general_project_accuracy':'unknown','human_active_person_days':'unknown',
        'next_lifecycle_run_authorized':False,'new_rule_run_authorized':False,'independent_second_reviewer':False}
    save(f/'summary.json',summary)
    binding=ROOT/'规划/冻结计划/D39_原28单元累计执行绑定_v1.json'
    save(binding,{'schema':'d39-original-28-execution-binding/v1','product_version':VERSION,
        'D36_rule_pack_sha256':PACK_SHA,'D36_artifact_binding_sha256':BINDING_SHA,'dataset_sha256':DATASET_SHA,
        'task_id':run['task_id'],'snapshot_id':run['snapshot_id'],'evaluation_id':run['evaluation_id'],
        'source_manifest_sha256':sha(f/'run/artifacts/source-manifest.json'),'raw_json_sha256':sha(f/'run/artifacts/stdout.json'),
        'raw_text_sha256':normalized['raw_dataflow_sha256'],'summary_sha256':sha(f/'summary.json'),
        'comparison_sha256':sha(f/'run/comparison.json'),'raw_oracle_junit_sha256':sha(f/'run/junit.xml'),
        'regression_gate_junit_sha256':sha(f/'regression-constraints.junit.xml'),
        'old_results_unchanged':True,'next_run_authorized':False,'documentary_record_not_runtime_admission_token':True})
    names={x['path'] for x in old['files']}|{'tools/run_d39_regression.py','tools/finalize_d39.py',
        '实施记录/D39_原28单元累计回归任务卡.md','实施记录/D39_原28单元累计回归验收记录_20261031.md',
        '交付文档/D39_累计回归结果与下一步.md','规划/冻结计划/D39_原28单元累计执行绑定_v1.json'}
    baseline=ROOT/'实施记录/D39_验收与引用基线_20261031.json'
    save(baseline,{'schema':'d39-regression-reference-baseline/v1','product_version':VERSION,'new_product_release':False,
        'prior_baseline':BASELINE,'unchanged_prior_references_excluding_current_documents':unchanged,
        'allowed_documentation_changes':sorted(docs),'summary_sha256':sha(f/'summary.json'),
        'execution_binding_sha256':sha(binding),
        'files':[{'path':n,'bytes':(ROOT/n).stat().st_size,'sha256':sha(ROOT/n)} for n in sorted(names)]})
    index=[{'path':p.relative_to(f).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p)} for p in sorted(f.rglob('*')) if p.is_file() and p.name!='evidence-index.json']
    save(f/'evidence-index.json',{'schema':'d39-evidence-index/v1','private_local_evidence_not_customer_export':True,
        'reference_baseline_sha256':sha(baseline),'files':index})
    print({'regression_constraints_satisfied':True,'all_oracle_units_matched':summary['all_oracle_units_matched'],
        'remaining_FN':summary['remaining_FN'],'old_files_unchanged':preservation['old_files_unchanged'],
        'reference_files':len(names),'evidence_files':len(index),'reference_baseline_sha256':sha(baseline)})


if __name__=='__main__':main()
