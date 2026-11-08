"""Seal Stage 6 evidence without starting detection or modifying historical data."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import xml.etree.ElementTree as ET

from product_console import __version__
from product_console.__main__ import ConsoleLifecycle
from tools.run_d28_acceptance import Acceptance, ROOT, require, sha


def load(path):
    return json.loads(path.read_bytes())


def info(path):
    raw=path.read_bytes()
    return {'path':path.relative_to(ROOT).as_posix(),'bytes':len(raw),'sha256':sha(raw)}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--folder',type=Path,required=True)
    args=parser.parse_args()
    a=Acceptance(args.folder)
    require(__version__=='0.19.0rc2','FINAL_VERSION')
    a.handshake(ConsoleLifecycle(ROOT),'final')
    tasks,raw=a.get('tasks');a.save('final/tasks.json',raw)
    projects,raw=a.get('projects');a.save('final/projects.json',raw)
    catalog,raw=a.get('calibration/catalog');a.save('final/catalog.json',raw)
    old_tasks=load(a.folder/'before/tasks.json')['items']
    by_id={row['id']:row for row in tasks['items']}
    require(all(by_id[row['id']]==row for row in old_tasks),'OLD_TASK_CHANGED')
    require(all(row['status'] in {'completed','failed','cancelled','timed_out'}
                and row['status']==row['observed_status'] and row['exit_confirmed']
                and row['cleanup_state']=='released_evidence_retained' for row in tasks['items']),'RETAINED_TASK_RESPONSIBILITY')
    created=load(a.folder/'calibrations/result.json')['items']
    require(set(by_id)-{row['id'] for row in old_tasks}=={row['task_id'] for row in created}
            and len(created)==2,'UNEXPECTED_TASK_ADMISSION')
    old_projects=load(a.folder/'before/projects.json')['items']
    project_index={row['id']:row for row in projects['items']}
    require(all(project_index[row['id']]==row for row in old_projects),'OLD_PROJECT_INDEX_CHANGED')
    require(set(project_index)-{row['id'] for row in old_projects}=={row['snapshot_id'] for row in created},'UNEXPECTED_NEW_SOURCE')
    for old in old_projects:
        value,raw=a.get('projects/'+old['id']);a.save('final/old-projects/'+old['id']+'.json',raw)
        require(value==load(a.folder/'before/projects'/(old['id']+'.json')),'OLD_SOURCE_OR_PLAN_CHANGED')
    original=load(a.folder/'originals-before.json')['files']
    original_index={row['path']:row for row in original}
    current=[info(path) for path in sorted((ROOT/'runtime/security/v1').rglob('*')) if path.is_file()]
    current_index={row['path']:row for row in current}
    require(all(current_index.get(name)==row for name,row in original_index.items()),'ORIGINAL_FILE_CHANGED_OR_MISSING')
    prefixes=[]
    for item in created:
        request=load(a.folder/'calibrations'/item['dataset_id']/'request.json')
        prefixes += ['runtime/security/v1/tasks/'+item['task_id']+'/',
                     'runtime/security/v1/workspaces/'+request['workspace']+'/uploads/'+request['snapshot']['upload_id']+'/'
                     if 'workspace' in request else
                     'runtime/security/v1/workspaces/'+load(a.folder/'calibrations'/item['dataset_id']/'evaluation.json')['workspace']+'/uploads/'+request['snapshot']['upload_id']+'/']
    added=[row for row in current if row['path'] not in original_index]
    require(all(any(row['path'].startswith(prefix) for prefix in prefixes) for row in added),'UNEXPECTED_NEW_EVIDENCE_PATH')
    a.save('originals-after.json',{'schema':'d28-originals/v1','files':current})
    a.save('originals-comparison.json',{'unchanged':True,'old_files':len(original),'added_files':len(added),'allowed_new_prefixes':prefixes})
    engineering=load(a.folder/'engineering.json')
    require(engineering['passed'] and engineering['tests']==147 and not any(engineering[name] for name in ('errors','failures','skipped')),'ENGINEERING_CASES')
    junit=ET.fromstring((a.folder/'engineering.junit.xml').read_bytes())
    require(len(junit.findall('testcase'))==147 and not junit.findall('.//failure') and not junit.findall('.//error'),'ACTUAL_JUNIT')
    browser=load(a.folder/'browser-01/result.json')
    require(browser['passed'] and len(browser['checks'])==22 and not browser['blocked'] and not browser['page_errors'] and not browser['console_errors'],'BROWSER')
    independent=load(a.folder/'independent-score-check.json')
    require(independent['passed'],'INDEPENDENT_SCORE_RECONSTRUCTION')
    for label in ('before-restart','after-restart'):
        value=load(a.folder/'case-readback'/label/'result.json')
        require(value['passed'] and len(value['checked_cases'])==30 and value['review_revisions']==4,'CASE_EVIDENCE_OR_REVIEWS')
    restart=load(a.folder/'restart/result.json')
    stopped=load(a.folder/'restart/stop.json');started=load(a.folder/'restart/start.json')
    require(restart['passed'] and stopped['ok'] and stopped['http']['original_processes_absent']
            and stopped['http']['state']=='stopped' and started['ok'],'NORMAL_RESTART')
    receipt=load(a.folder/'calibrations/sast-baseline-v1/container-receipt.json')
    process=load(a.folder/'calibrations/sca-django-cve-2023-36053/process-receipt.json')
    require(receipt['container_exit_observed'] and receipt['container_removed'] and receipt['helpers_exit_confirmed']
            and receipt['exit_confirmed'] and not receipt['evidence_deleted'],'SAST_RESOURCE_CLOSURE')
    require(process['exit_confirmed'] and process['job_active_processes_observed']==0 and process['capture_threads_ended']
            and not process['evidence_deleted'],'SCA_RESOURCE_CLOSURE')
    backup=load(a.folder/'schema-preparation.json')
    backup_receipt=load(ROOT/backup['receipt'])
    require(backup_receipt['prepared'] and info(ROOT/backup_receipt['backup'])['sha256']==backup_receipt['backup_sha256'],'PRIVATE_BACKUP')
    status=ConsoleLifecycle(ROOT).status();a.save('platform-final.json',status)
    require(status['ok'] and status['http']['state']=='running','FINAL_PLATFORM_RUNNING')
    served=a.http('/static/security.js')
    require(sha(served)==sha((ROOT/'product_console/static/security.js').read_bytes()),'SERVED_BUILD_CHANGED')
    previous=load(ROOT/'runtime/d27/baselines/product-console-0.18.0rc4-stage5-stage5-20261030-013709-f20366c4.json')
    paths={ROOT/row['path'] for row in previous['files']}
    for folder in ('product_console','frontend/src','calibration/security-baseline-v1','verification/fixtures/d26_semgrep'):
        paths.update(path for path in (ROOT/folder).rglob('*') if path.is_file() and '__pycache__' not in path.parts)
    for pattern in ('tools/*d28*.py','verification/*d28*','实施记录/D28_*.md'):
        paths.update(path for path in ROOT.glob(pattern) if path.is_file())
    paths.update(ROOT/name for name in ('DEVELOPMENT.md','规划/路线.md'))
    require(all(path.is_relative_to(ROOT) and path.is_file() for path in paths),'BASELINE_PATHS')
    baseline=ROOT/'runtime/d28/baselines'/('product-console-'+__version__+'-stage6-'+a.folder.name+'.json')
    baseline.parent.mkdir(parents=True,exist_ok=True)
    baseline_value={'schema':'d28-stage6-candidate-baseline/v1','version':__version__,
        'acceptance':a.folder.relative_to(ROOT).as_posix(),
        'scope':'Stage 6 explanation, append-only review and fixed-dataset evaluation; not whole-platform release or general accuracy acceptance',
        'engine_task_producer_versions':['0.19.0rc1'], 'files':[info(path) for path in sorted(paths)]}
    with baseline.open('xb') as stream:stream.write(json.dumps(baseline_value,ensure_ascii=False,sort_keys=True,indent=2).encode())
    groups={item['dataset_id']:load(a.folder/'calibrations'/item['dataset_id']/'evaluation.json')['groups'] for item in created}
    misses=[row['case']['id'] for row in load(a.folder/'calibrations/sast-baseline-v1/evaluation.json')['cases'] if row['classification']=='FN']
    summary={'schema':'d28-authorized-stage6-acceptance/v1','version':__version__,
        'platform_workflow_acceptance_passed':True, 'general_detection_accuracy_claimed':False,'perfect_detection':False,
        'engineering':engineering,'browser_assertions':22,'independently_reconstructed_units':30,
        'case_source_readback_units_before_and_after_restart':30,'review_history_revisions':4,
        'normal_restart_passed':True,'historical_files_unchanged':len(original),'historical_tasks_unchanged':len(old_tasks),
        'historical_sources_and_plans_unchanged':len(old_projects),'new_calibration_sources':2,'new_calibration_tasks':2,
        'actual_project_engine_tasks_started':0,'applications_executed':False,'active_service_checks':False,
        'database_new_append_only_table':True,'old_tables_changed':False,'private_backup_restore_verified':False,
        'platform_left_running':True,'metric_strata':groups,'independent_subset_false_negatives':misses,
        'actual_project_accuracy':'unknown; incomplete ground truth',
        'rule_pack_changed':False,'candidate_baseline':baseline.relative_to(ROOT).as_posix(),
        'candidate_baseline_sha256':sha(baseline.read_bytes()),
        'finished_at':datetime.now(timezone.utc).astimezone().isoformat(),
        'human_effort':'unknown; machine receipt span is not human effort',
        'next_stage':'Stage 7 repair records and evidence-bound retest comparisons; preserve these five misses and all old results'}
    a.save('result.json',summary)
    print(json.dumps({'passed':True,'old_files':len(original),'added_files':len(added),'tasks':len(by_id),'baseline_files':len(paths),'misses':len(misses)}))
    return 0


if __name__=='__main__':
    raise SystemExit(main())
