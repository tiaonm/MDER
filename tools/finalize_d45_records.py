"""File-only D45 closeout. Never starts an engine, server, target, or test."""
from pathlib import Path
import json,time,hashlib
from tools.run_d45_acceptance import ROOT,BASE,BASE_SHA,BIND,BIND_SHA,DS_SHA,PACK_SHA,VERSION,folder,pins,now
from tools.run_d39_regression import read,save,sha,require,encoded

REPORT='实施记录/D45_A0_A1_A2验收记录_20261031.md'
HANDOFF='交付文档/D45_验收结果与缓存说明.md'
RESULT_BIND='规划/冻结计划/D45_A0_A1_A2执行结果绑定_v1.json'
NEW_BASE='实施记录/D45_rc2_验收与引用基线_20261031.json'

def ref(p):
    p=Path(p)
    return {'path':p.relative_to(ROOT).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p)}

def main():
    start=time.monotonic();f=folder();pins()
    require(not (f/'summary.json').exists(),'CLOSEOUT_APPEND_ONLY')
    old=read(f/'before/originals.json')
    for row in old:
        p=ROOT/row['path']
        require(p.is_file() and p.stat().st_size==row['bytes'] and sha(p)==row['sha256'],'OLD_CHANGED:'+row['path'])
    before_source=read(f/'before/source-manifest.json');changed=[]
    for row in before_source:
        p=ROOT/row['path'];require(p.is_file(),'SOURCE_REMOVED:'+row['path'])
        if sha(p)!=row['sha256']:
            path=row['path']
            require(path in {'DEVELOPMENT.md','规划/路线.md','frontend/build-meta.json'} or path.startswith('product_console/static/'),'UNAPPROVED_SOURCE_CHANGE:'+path)
            changed.append({'path':path,'before_sha256':row['sha256'],'after_sha256':sha(p),
                'reason':'closeout documents' if path in {'DEVELOPMENT.md','规划/路线.md'} else 'authorized build outputs; original backed up'})
    groups={n:read(f/n/'result.json') for n in ('engineering28','capacity8')}
    require(groups['engineering28']['tests']==28 and groups['capacity8']['tests']==8 and all(x['passed'] for x in groups.values()),'ENGINEERING_RESULTS')
    a0=read(f/'A0/result.json');first=read(f/'syntax/result.json');retry=read(f/'syntax-retry1/result.json');a2=read(f/'A2-not-executed.json')
    require(a0['passed'] and len(a0['models'])==4 and all(x['reported'] for x in a0['models']),'A0_ACTUAL')
    require(first['exit_code']==2 and retry['exit_code']==2 and not first['passed'] and not retry['passed'],'A1_ACTUAL_FAILURES')
    require(a2['status']=='not_executed' and not a2['task_submitted'] and not (f/'models').exists(),'NO_A2')
    cleanup={n:read(f/n/'cleanup.json') for n in ('A0','syntax','syntax-retry1')}
    require(all(x['released'] and x['original_exit_observed'] and x['removed_and_absent'] and not x['unknown_helper'] for x in cleanup.values()),'CLEANUP')
    resources=read(f/'final/resources/result.json');readback=read(f/'final/readback.json');cache=read(f/'cache-audit/result.json')
    require(len(resources['containers'])==3 and all(x['absent'] for x in resources['containers']) and not resources['unknown_helper'],'FINAL_RESOURCE_FACTS')
    require(readback['version']==VERSION and readback['old_task_count']==22 and readback['old_task_artifacts_verified']==188,'OLD_READBACK')
    require(cache['files_deleted']==0,'NO_HISTORY_DELETION')
    preservation={'schema':'d45-file-preservation/v1','checked_at':now(),'old_files_verified':len(old),'old_files_changed':0,
        'source_references_before':len(before_source),'source_reference_changes':changed,
        'frozen_D44_binding_unchanged':True,'product_rules_models_adapter_unchanged':True,
        'reference_backups':'before/source/ and before/build/','old_database_readback':ref(f/'final/readback.json'),
        'method':'each listed original SHA256 and size; source references permit only authorized build outputs and two closeout docs'}
    save(f/'final/preservation.json',preservation)
    summary={'schema':'d45-A0-A1-A2-actual-results/v1','recorded_at':now(),'product_version':VERSION,
        'actual_binding_sha256':BIND_SHA,'acceptance_completed':False,'status':'A1_dependency_unresolved_A2_not_executed',
        'engineering_groups':groups,'A0':a0,'A1_attempts':[first,retry],'A2':a2,
        'engine_invocations_actual':3,'engine_invocations_by_stage':{'A0':1,'A1':2,'A2':0},
        'builds':1,'normal_platform_upgrades':1,'target_application_starts':0,'B_C_D_runs':0,
        'resources':{'original_containers_removed':3,'unknown_helpers':0},'readback':readback,
        'preservation':ref(f/'final/preservation.json'),'cache_audit':ref(f/'cache-audit/result.json'),
        'files_deleted':0,'actual_project_accuracy':'unknown','old_3_FN_not_retested':True,
        'failure_principle':'A1 dependency failure is not a finding that rules are invalid; no skipped check counted passed; no A2 scores',
        'human_person_days':None,'independent_human_review':False,'GUI_acceptance':False,
        'database_backup_restore_tested':False,'closeout_file_checks_seconds':time.monotonic()-start}
    save(f/'summary.json',summary)
    save(ROOT/RESULT_BIND,{'schema':'d45-execution-result-binding/v1','source_version':VERSION,
        'approved_input':{'path':BIND,'sha256':BIND_SHA},'source_baseline':{'path':BASE,'sha256':BASE_SHA},
        'rules_manifest_sha256':PACK_SHA,'model24_dataset_sha256':DS_SHA,
        'summary':ref(f/'summary.json'),'scope':ref(f/'scope.json'),'scope_amendment':ref(f/'scope-amendment-1.json'),
        'stage_results':[ref(f/n/'result.json') for n in ('engineering28','capacity8','A0','syntax','syntax-retry1')]+[ref(f/'A2-not-executed.json')],
        'frozen_inputs_modified':False,'authorizes_further_execution':False,'acceptance_completed':False,
        'not_customer_export':'Full batch contains host records, private database backup and owner data; do not share whole batch as customer package.'})
    paths={x['path'] for x in before_source}|{REPORT,HANDOFF,RESULT_BIND,'tools/run_d45_acceptance.py','tools/finalize_d45_records.py','实施记录/D45_A0_A1_A2具名验收任务卡.md'}
    files=[ref(ROOT/p) for p in sorted(paths)]
    save(ROOT/NEW_BASE,{'schema':'d45-source-and-result-reference-baseline/v1','source_version':VERSION,
        'built_or_deployed':True,'new_pack_accepted':False,'prior_baseline':{'path':BASE,'sha256':BASE_SHA},
        'actual_binding_sha256':BIND_SHA,'execution_result_binding':ref(ROOT/RESULT_BIND),
        'old_files_verified':len(old),'old_files_changed':0,'allowed_old_reference_changes':changed,
        'files':files,'summary_sha256':hashlib.sha256(encoded(files)).hexdigest()})
    index=[]
    for p in sorted(f.rglob('*')):
        if p.is_file():index.append({'path':p.relative_to(f).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p)})
    save(f/'evidence-index.json',{'schema':'d45-evidence-index/v1','created_at':now(),'private_local_not_customer_export':True,
        'files':index,'source_reference_baseline':ref(ROOT/NEW_BASE),'reports':[ref(ROOT/REPORT),ref(ROOT/HANDOFF)],
        'index_does_not_hash_itself':True})
    print(json.dumps({'status':summary['status'],'old_files_verified':len(old),'source_reference_changes':[x['path'] for x in changed],
        'reference_files':len(files),'evidence_files':len(index),'new_baseline':ref(ROOT/NEW_BASE),'result_binding':ref(ROOT/RESULT_BIND)},ensure_ascii=False))

if __name__=='__main__':main()
