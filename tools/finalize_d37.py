"""Seal D37 observed evidence and source. No engine/app/network execution."""
from pathlib import Path
from datetime import datetime,timezone
import json
from tools.run_d37_models import ROOT,read,save,sha,require,pinned


def main():
    f=Path((ROOT/'_work/d37_current.txt').read_text());r=f/('rc3-'+f.name);pinned()
    model=read(r/'models/result.json');engineering=read(f/'final/engineering/result.json')
    resource=read(f/'final/resources/result.json');preserved=read(f/'preservation.json')
    scope=read(f/'final/execution-scope.json');database=read(f/'final/database-preservation.json')
    raw=read(r/'models/artifacts/stdout.json');normalized=read(r/'models/artifacts/result.json')
    require(model['syntax_and_models_passed'] and engineering['passed'] and engineering['tests']==16,'NAMED_ACCEPTANCE')
    require(raw['version']=='1.179.0' and not raw['errors'] and not raw['skipped_rules'] and len(raw['paths']['scanned'])==16,'ENGINE_SCOPE_SYNTAX')
    require(resource['all_absent'] and len(resource['container_ids'])==5,'ALL_OWNED_RESOURCES')
    require(scope['all_model_only'] and scope['four_unit_engine_runs']==scope['regression_28_engine_runs']==0,'NO_SCOPE_EXPANSION')
    require((r/'models/artifacts/dataflow.txt').read_bytes()==(r/'models/artifacts/stderr.log').read_bytes(),'SAME_INVOCATION_TEXT')
    require(len(normalized['observations'])==6 and all(x['dataflow_evidence']['state']=='engine_provided' for x in normalized['observations']),'ACTUAL_PATHS')
    # Executed code stays exactly as frozen before rc3. Only generated build outputs
    # and end-of-round documentation may differ; do not bless an unnoticed code edit.
    before=read(f/'rc3/source-before-execution.json')
    docs={'DEVELOPMENT.md','规划/路线.md','实施记录/D37_冻结SQL模型验收任务卡.md'}
    generated={'frontend/build-meta.json'}
    for row in before['files']:
        if row['path'] in docs|generated or row['path'].startswith('product_console/static/'):continue
        require(sha(ROOT/row['path'])==row['sha256'],'EXECUTED_SOURCE_CHANGED:'+row['path'])
    summary={'schema':'d37-frozen-model-acceptance/v1','created_utc':datetime.now(timezone.utc).isoformat(),
        'source_and_running_version':'0.24.0rc3','scope':'two frozen Python SQL rules; authored 16 models only',
        'scoped_acceptance_passed':True,'engine_version':'1.179.0','rule_pack_sha256':normalized['rule_pack_sha256'],
        'binding_sha256':normalized['binding_sha256'],'adapter':normalized['adapter_version'],
        'model':model,'engineering':engineering,'candidate_count':6,'actual_text_trace_count':6,
        'syntax_load_passed':True,'official_full_online_rule_lint_executed':False,
        'resource_cleanup':resource,'old_file_preservation':preserved,'database_preservation':database,
        'execution_scope':scope,'actual_engine_invocations':5,'platform_model_runs':3,'format_diagnostics':2,
        'earlier_attempts_preserved':True,'visual_browser_interaction_verified':False,
        'visual_gap':'browser.user is unavailable; real API and HTTP asset delivery verified, not graphical click acceptance',
        'four_or_28_started':False,'actual_project_accuracy':'unknown','next_step_requires_new_confirmation':True,
        'no_new_target_application_started':True,'independent_second_reviewer':False}
    save(f/'summary.json',summary)
    adapter_files=['product_console/security/adapters/python_sql.py','product_console/security/adapters/python_sql_text.py',
                   'product_console/security/sql_text_evidence.py','product_console/security/semgrep_tasks.py',
                   'product_console/security/observation_readers.py']
    binding_path=ROOT/'规划/冻结计划/D37_SQL文本证据适配绑定_v1.json'
    save(binding_path,{'schema':'d37-sql-text-adapter-binding/v1','source_version':'0.24.0rc3',
        'parent_artifact_binding':{'path':'规划/冻结计划/D36_sql_artifact_binding_v1.json','sha256':normalized['binding_sha256']},
        'rule_pack_sha256':normalized['rule_pack_sha256'],'adapter':normalized['adapter_version'],
        'files':[{'path':n,'sha256':sha(ROOT/n),'bytes':(ROOT/n).stat().st_size} for n in adapter_files],
        'actual_engine_arguments':read(r/'models/artifacts/invocation.json')['engine_arguments'],
        'validated_dataset':'python-sql-models-v1','final_task':model['task_id'],'model_units':16,
        'same_invocation_text':True,'actual_text_artifact_sha256':normalized['raw_dataflow_sha256'],
        'evidence_summary_sha256':sha(f/'summary.json'),'next_checks_execution_authorized':False,
        'documentary_binding_not_runtime_admission_token':True})
    names={x['path'] for x in before['files']}|{'tools/finalize_d37.py',
        '实施记录/D37_冻结SQL模型验收记录_20261031.md','交付文档/D37_验收结果与下一步.md',
        '规划/冻结计划/D37_SQL文本证据适配绑定_v1.json'}
    baseline_path=ROOT/'实施记录/D37_rc3_源码基线_20261031.json'
    save(baseline_path,{'schema':'d37-source-baseline/v1','source_version':'0.24.0rc3','published':False,
        'running_version':'0.24.0rc3','frozen_utc':datetime.now(timezone.utc).isoformat(),
        'prior_baseline':'实施记录/D36_rc1_源码基线_20261031.json','accepted_scope':'frozen 16 authored models; no four/28 or target apps',
        'files':[{'path':n,'bytes':(ROOT/n).stat().st_size,'sha256':sha(ROOT/n)} for n in sorted(names)],
        'summary_sha256':sha(f/'summary.json'),'adapter_binding_sha256':sha(binding_path),'new_rules_changed':False})
    index=[{'path':p.relative_to(f).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p)} for p in sorted(f.rglob('*')) if p.is_file() and p.name!='evidence-index.json']
    save(f/'evidence-index.json',{'schema':'d37-evidence-index/v1','private_local_evidence_not_customer_export':True,
        'files':index,'source_baseline_sha256':sha(baseline_path)})
    print(json.dumps({'scoped_acceptance_passed':True,'source_version':'0.24.0rc3','model_units':16,
        'engineering_tests':16,'old_files_unchanged':preserved['old_files_unchanged'],'owned_containers_absent':5,
        'source_files':len(names),'evidence_files':len(index),'source_baseline_sha256':sha(baseline_path)},ensure_ascii=False))


if __name__=='__main__':main()
