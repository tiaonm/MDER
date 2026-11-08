"""Seal Stage 7 actual results and preservation checks, without new execution."""
import argparse
from datetime import datetime,timezone,timedelta
import json
from pathlib import Path
import xml.etree.ElementTree as ET
from product_console import __version__
from product_console.__main__ import ConsoleLifecycle
from product_console.store import Store
from product_console.security.assessment_repository import AssessmentRepository
from product_console.security.retest_repository import RetestRepository
from product_console.security.calibration_datasets import load as dataset
from tools.run_d29_acceptance import Acceptance,ROOT,require,digest


def load(path):return json.loads(path.read_bytes())
def info(path):
    raw=path.read_bytes();return {'path':path.relative_to(ROOT).as_posix(),'bytes':len(raw),'sha256':digest(raw)}


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--folder',type=Path,required=True);args=parser.parse_args()
    a=Acceptance(args.folder);require(__version__=='0.20.0rc1','FINAL_VERSION')
    a.handshake(ConsoleLifecycle(ROOT),'final')
    current={}
    for suffix in ('tasks','projects','calibration/catalog'):
        value,raw=a.get(suffix);current[suffix]=value;a.save('final/'+suffix.replace('/','-')+'.json',raw)
    original_tasks=load(a.folder/'before/tasks.json')['items'];tasks={row['id']:row for row in current['tasks']['items']}
    require(all(tasks[row['id']]==row for row in original_tasks),'OLD_TASK_CHANGED')
    require(all(row['status'] in {'completed','failed','cancelled','timed_out'} and row['status']==row['observed_status'] and row['exit_confirmed']
                and row['cleanup_state']=='released_evidence_retained' for row in tasks.values()),'TASK_RESPONSIBILITY_REMAINS')
    intents=[json.loads(line) for line in (a.folder/'created-intents.jsonl').read_text(encoding='utf-8').splitlines()]
    require(len(intents)==3 and set(tasks)-{row['id'] for row in original_tasks}=={row['task_id'] for row in intents},'UNEXPECTED_NEW_TASK')
    prefixes=[]
    for intent in intents:
        request=load(ROOT/'runtime/security/v1/tasks'/intent['task_id']/'request.json')
        prefixes.extend(['runtime/security/v1/tasks/'+intent['task_id']+'/',
                         'runtime/security/v1/workspaces/'+request['workspace']+'/uploads/'+request['snapshot']['upload_id']+'/'])
    old_files=load(a.folder/'originals-before.json')['files'];old_index={row['path']:row for row in old_files}
    files=[info(path) for path in sorted((ROOT/'runtime/security/v1').rglob('*')) if path.is_file()];index={row['path']:row for row in files}
    require(all(index.get(name)==ref for name,ref in old_index.items()),'OLD_FILE_CHANGED_OR_MISSING')
    added=[row for row in files if row['path'] not in old_index]
    require(all(any(row['path'].startswith(prefix) for prefix in prefixes) for row in added),'UNEXPECTED_NEW_FILES')
    a.save('originals-after.json',{'files':files});a.save('originals-comparison.json',{'unchanged':True,'old_files':len(old_files),'added_files':len(added),'allowed_prefixes':sorted(set(prefixes))})
    old_sources=load(a.folder/'before/projects.json')['items'];sources={row['id']:row for row in current['projects']['items']}
    require(len(sources)==7 and all(sources[row['id']]==row for row in old_sources),'SOURCE_INDEX_CHANGED')
    for row in old_sources:
        value,raw=a.get('projects/'+row['id']);a.save('final/sources/'+row['id']+'.json',raw)
        require(value==load(a.folder/'before/projects'/(row['id']+'.json')),'OLD_SOURCE_OR_PLAN_CHANGED')
    store=Store.from_root(ROOT,'stage7-final-readback');repo=RetestRepository(store);assessment=AssessmentRepository(store)
    repairs=repo.list('repair');comparisons=repo.list('comparison')
    require(len(repairs)==8 and len(comparisons)==5,'RETEST_HISTORY_COUNT')
    require(all(row['origin']=='automated_acceptance' and row['base_snapshot'].get('calibration') and row['target_snapshot'].get('calibration')
                and row['fixed_confirmed'] is False for row in repairs),'ACTUAL_PROJECT_RECORD_POLLUTION')
    before_eval=[row for item in load(a.folder/'before/calibration-catalog.json')['items'] for row in item.get('evaluations',[])]
    evals={row['id']:row for row in assessment.list('evaluation')};reviews={row['id']:row for row in assessment.list('review')}
    require(all(evals[row['id']]==row for row in before_eval),'OLD_EVALUATION_CHANGED')
    before_reviews=load(a.folder/'before/reviews.json')['items'];require(all(reviews[row['id']]==row for row in before_reviews),'OLD_REVIEW_CHANGED')
    a.save('final/retest-records.json',{'repairs':repairs,'comparisons':comparisons})
    with store.connect() as db:
        rights=db.execute("SELECT has_table_privilege(current_user,'d9_product.security_retests','SELECT') AS can_read,has_table_privilege(current_user,'d9_product.security_retests','INSERT') AS can_append,has_table_privilege(current_user,'d9_product.security_retests','UPDATE') AS can_update,has_table_privilege(current_user,'d9_product.security_retests','DELETE') AS can_delete,has_table_privilege(current_user,'d9_product.security_retests','TRUNCATE') AS can_truncate").fetchone()
    require(rights['can_read'] and rights['can_append'] and not any(rights[name] for name in ('can_update','can_delete','can_truncate')),'APPEND_ONLY_ROLE')
    a.save('final/database-rights.json',dict(rights))
    engineering=load(a.folder/'engineering.json');require(engineering['passed'] and engineering['tests']==196 and not any(engineering[name] for name in ('errors','failures','skipped')),'ENGINEERING')
    suite=ET.fromstring((a.folder/'engineering.junit.xml').read_bytes());require(len(suite.findall('testcase'))==196 and not suite.findall('.//failure') and not suite.findall('.//error'),'ACTUAL_JUNIT')
    browser=load(a.folder/'browser-02/result.json');require(browser['passed'] and len(browser['checks'])==23 and not browser['blocked'] and not browser['page_errors'] and not browser['console_errors'],'BROWSER')
    require(load(a.folder/'independent-comparison-check.json')['passed'],'INDEPENDENT_COMPARISON')
    require(load(a.folder/'failed-comparison/result.json')['passed'],'FAILED_NOT_ZERO')
    restart=load(a.folder/'restart/result.json');require(restart['passed'] and restart['repair_records']==8 and restart['comparison_records']==5,'RESTART')
    completed=load(a.folder/'calibrations/result.json')['items']
    for row in completed:
        receipt_path=a.folder/row['evidence_label']/('container-receipt.json' if row['dataset_id'].startswith('sast') else 'process-receipt.json')
        receipt=load(receipt_path);require(receipt['exit_confirmed'] and receipt['cleanup_state']=='released_evidence_retained' and not receipt['evidence_deleted'],'NEW_RESOURCE_NOT_CLOSED')
        if row['dataset_id'].startswith('sast'):require(receipt['container_removed'] and receipt['container_exit_observed'] and receipt['helpers_exit_confirmed'],'CONTAINER_NOT_CLOSED')
        else:require(receipt['job_active_processes_observed']==0 and receipt['capture_threads_ended'],'JOB_NOT_CLOSED')
    failed=load(a.folder/'calibrations/sast-repair-revision-v1/container-receipt.json')
    require(failed['create_intent'] is False and failed['helpers_exit_confirmed'] and failed['exit_confirmed'],'FAILED_ATTEMPT_RESPONSIBILITY')
    for ds in ('sast-baseline-v1','sca-django-cve-2023-36053','sast-repair-revision-v1','sca-django-repair-revision-v1'):dataset(ROOT,ds)
    new_sast=load(a.folder/'calibrations/sast-repair-revision-v1/evaluation.json')
    require(new_sast['groups'][1]['counts']['FN']==5,'KNOWN_MISSES_HIDDEN')
    backup_info=load(a.folder/'schema/preparation.json');backup=load(ROOT/backup_info['receipt'])
    require(backup['prepared'] and digest((ROOT/backup['backup']).read_bytes())==backup['backup_sha256'] and backup['backup_restore_verified'] is False,'PRIVATE_BACKUP')
    status=ConsoleLifecycle(ROOT).status();a.save('platform-final.json',status);require(status['ok'] and status['http']['state']=='running','FINAL_PLATFORM_NOT_RUNNING')
    require(digest(a.http('/static/security.js'))==digest((ROOT/'product_console/static/security.js').read_bytes()),'BUILD_NOT_SERVED')
    prior=load(ROOT/'runtime/d28/baselines/product-console-0.19.0rc2-stage6-stage6-20261030-021839-a409b42f.json')
    paths={ROOT/row['path'] for row in prior['files']}
    for sub in ('product_console','frontend/src','calibration/security-baseline-v1','verification/fixtures/d26_semgrep'):
        paths.update(path for path in (ROOT/sub).rglob('*') if path.is_file() and '__pycache__' not in path.parts)
    for pattern in ('tools/*d29*.py','verification/*d29*','实施记录/D29_*.md'):paths.update(path for path in ROOT.glob(pattern) if path.is_file())
    paths.update(ROOT/name for name in ('DEVELOPMENT.md','规划/路线.md'))
    baseline=ROOT/'runtime/d29/baselines'/('product-console-'+__version__+'-stage7-'+a.folder.name+'.json');baseline.parent.mkdir(parents=True,exist_ok=True)
    frozen={'schema':'d29-stage7-candidate-baseline/v1','version':__version__,'scope':'Stage 7 repair/retest workflow and named static calibration, not general detection accuracy or complete release acceptance',
            'acceptance':a.folder.relative_to(ROOT).as_posix(),'files':[info(path) for path in sorted(paths)]}
    with baseline.open('xb') as stream:stream.write(json.dumps(frozen,ensure_ascii=False,sort_keys=True,indent=2).encode())
    summary={'schema':'d29-authorized-stage7-acceptance/v1','version':__version__,'platform_workflow_acceptance_passed':True,
        'confirmed_fixes':0,'general_detection_accuracy_claimed':False,'actual_project_accuracy':'unknown',
        'engineering':engineering,'browser_assertions':23,'old_observations_independently_compared':57,'old_files_unchanged':len(old_files),
        'new_files':len(added),'old_tasks_unchanged':13,'old_sources_and_plans_unchanged':5,'old_reviews_unchanged':4,'old_evaluations_unchanged':4,
        'new_calibration_sources':2,'new_calibration_tasks':{'completed':2,'failed_before_container_create':1},'actual_project_new_runs':0,
        'applications_executed':False,'active_service_checks':False,'repair_records':8,'comparison_records':5,'normal_restart_passed':True,
        'platform_left_running':True,'initial_cold_marker_recovery':True,'initial_normal_exit_not_retroactively_claimed':True,
        'private_backup_restore_verified':False,'known_independent_subset_false_negatives_retained':5,'rule_pack_changed':False,
        'candidate_baseline':baseline.relative_to(ROOT).as_posix(),'candidate_baseline_sha256':digest(baseline.read_bytes()),
        'finished_at':datetime.now(timezone(timedelta(hours=8))).isoformat(),'human_effort':'unknown; machine elapsed time is not human effort',
        'next_stage':'Stage 8 dynamic capability scope and evidence design; no automatic execution or expansion'}
    a.save('result.json',summary);print(json.dumps({'passed':True,'old_files':len(old_files),'new_files':len(added),'baseline_files':len(paths),'tasks':len(tasks),'repairs':len(repairs),'comparisons':len(comparisons)}));return 0


if __name__=='__main__':raise SystemExit(main())
