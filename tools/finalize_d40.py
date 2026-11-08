"""File-only sealing of D40 receipts; never starts a task, container or service."""
from pathlib import Path
from datetime import datetime, timezone
import json
import xml.etree.ElementTree as ET

from tools.run_d40_lifecycle import (
    ROOT, read, save, sha, require, pins, PLAN, PLAN_SHA, BASELINE,
    BASELINE_SHA, VERSION, PACK_SHA, BINDING_SHA, DATASET_SHA, SNAPSHOT,
    TASK_FIELDS,
)


def main():
    f = Path((ROOT / '_work/d40_current.txt').read_text(encoding='utf-8').strip()).resolve()
    require(f.is_relative_to(ROOT / 'runtime/d40/acceptance'), 'D40_FOLDER')
    pins()
    require(sha(f / 'scope.json') == PLAN_SHA, 'SCOPE_FROZEN_BEFORE_EXECUTION')
    cancellation = read(f / 'cancel/result.json')
    task = read(f / 'cancel/final-task.json')
    proof = read(f / 'cancel/running-proof.json')
    intent = read(f / 'cancel/stop-intent.json')
    ack = read(f / 'cancel/stop-response.json')
    receipt = read(f / 'cancel/artifacts/container-receipt.json')
    management = read(f / 'cancel/artifacts/management-index.json')
    restart = read(f / 'restart/result.json')
    samples = read(f / 'restart/no-replay-observations.json')
    events = read(f / 'restart/event-history/result.json')
    exited = read(f / 'restart/original-exit.json')
    protection = read(f / 'preservation.json')
    cid, tid = proof['container_id'], task['id']
    native = read(f / 'cancel/running-inspect.stdout.json')[0]
    meta = read(f / 'cancel/running-inspect.receipt.json')
    for path, digest in [
        (f / 'cancel/running-inspect.stdout.json', proof['producer_stdout_sha256']),
        (f / 'cancel/running-inspect.receipt.json', proof['producer_metadata_sha256']),
        (ROOT / proof['producer_stdout_path'], proof['producer_stdout_sha256']),
        (ROOT / proof['producer_metadata_path'], proof['producer_metadata_sha256']),
        (f / 'cancel/running-proof.json', intent['running_proof_sha256']),
    ]:
        require(sha(path) == digest, 'RUNNING_PRODUCER_BYTES:' + str(path))
    parse_time = datetime.fromisoformat
    require(parse_time(meta['finished_at']) <= parse_time(proof['observed_at'])
            <= parse_time(intent['requested_after_running_at']), 'RUNNING_PRECEDES_STOP')
    require(0 <= intent['age_seconds_before_stop'] <= 1, 'FRESH_RUNNING_PROOF')
    require(native['Id'] == cid == receipt['container']['id']
            and native['State']['Running'] is True
            and native['State']['Pid'] == proof['actual_engine_pid'] > 0,
            'ACTUAL_DOCKER_RUNNING_NOT_ONLY_API_LABEL')
    require(meta['exit_code'] == 0 and meta['capture_complete']
            and meta['helper_exit_confirmed'] and not meta['output_truncated']
            and meta['arguments'] == ['container', 'inspect', cid], 'COMPLETE_NATIVE_RUNNING_RECEIPT')
    running = read(f / 'cancel/running-state.json')
    require(running['status'] == running['observed_status'] == 'running', 'REAL_API_RUNNING')
    require(native['Config']['Labels']['security.task'] == tid
            and native['Config']['Labels']['security.request'] == receipt['request_sha256'],
            'RUNNING_REQUEST_BINDING')
    require(ack['stop_requested'] and ack['exit_confirmed'] is False, 'ACK_NOT_EXIT')
    require(cancellation['running_cancel_passed'] and task['status'] == 'cancelled'
            and task['cancel_requested'] and task['stop_reason'] == 'cancelled'
            and task['analysis_state'] == 'unavailable' and task['result'] is None
            and 'result.json' not in task['artifacts'], 'CANCELLED_NOT_NORMAL_ANALYSIS')
    require(receipt['container_exit_observed'] and receipt['container_removed']
            and receipt['helpers_exit_confirmed'] and receipt['exit_confirmed']
            and not receipt['evidence_deleted'] and not management['unknown_helper'], 'RELEASE_FACTS')
    commands = management['commands']
    for args in (['container', 'stop', '--time', '5', cid], ['container', 'rm', cid]):
        require(any(x['arguments'] == args and x['exit_code'] == 0
                    and x['capture_complete'] and x['helper_exit_confirmed'] for x in commands),
                'REAL_COMPLETED_STOP_AND_REMOVE')
    for name, entry in task['artifacts'].items():
        p = f / 'cancel/artifacts' / name
        require(p.stat().st_size == entry['bytes'] and sha(p) == entry['sha256'], 'CANCEL_RAW_ARTIFACT:' + name)
    require({'stdout.json', 'stderr.log'} <= set(task['artifacts']), 'PARTIAL_RAW_LOGS_RETAINED')

    before = read(f / 'before/tasks.json')['items']
    after = read(f / 'restart/tasks-after.json')
    expected = {x['id']: x for x in before + [task]}
    require({x['id'] for x in after} == set(expected), 'NO_NEW_RESTART_TASK')
    for current in after:
        original = expected[current['id']]
        require(all(current.get(k) == original.get(k) for k in TASK_FIELDS), 'OLD_TASK_STATE_UNCHANGED')
    require(len(samples) == 5 and samples[-1]['elapsed_seconds'] >= 12
            and all(set(x['task_ids']) == set(expected) and not x['active_task_ids']
                    and not x['check_containers'] for x in samples), 'BOUNDED_NO_REPLAY_WINDOW')
    require(events['no_replay_events'] and events['events'] == [] and not events['unknown_helper'], 'NO_REPLAY_EVENTS')
    event_meta = [read(p) for p in (f / 'restart/event-history/management').glob('*.json')
                  if not p.name.endswith(('.intent.json', '.process.json'))]
    require(len(event_meta) == 1, 'ONE_EVENT_HISTORY_READ')
    em = event_meta[0]
    event_stdout = f / 'restart/event-history/management' / em['stdout']['path']
    require(em['arguments'][0] == 'events' and em['exit_code'] == 0
            and em['capture_complete'] and em['helper_exit_confirmed']
            and sha(event_stdout) == em['stdout']['sha256'] and event_stdout.stat().st_size == 0,
            'ACTUAL_EMPTY_DAEMON_EVENT_OUTPUT')
    require(restart['restart_readback_passed'] and restart['same_version'] == VERSION
            and restart['same_workspace'] and restart['old_instance_id'] != restart['new_instance_id']
            and all(exited['process_generations_absent'].values()) and exited['listener_port_free']
            and restart['original_container_absent'] and not restart['unknown_helper'], 'CONTROLLED_RESTART_RELEASE')
    rows = read(f / 'before/persistent-records.json')
    require(rows == read(f / 'restart/persistent-records-after.json'), 'OLD_DATABASE_ROWS_NO_NEW_EVALUATION')

    # Validate the actual saved HTTP bodies, including every post-restart artifact download.
    http = []
    for p in sorted((f / 'http').glob('*.receipt.json')):
        h = read(p)
        body = p.with_name(p.name.replace('.receipt.json', '.body'))
        require(body.stat().st_size == h['bytes'] and sha(body) == h['sha256'], 'HTTP_RECEIPT_BODY')
        http.append(h)
    posts = [x for x in http if x['method'] == 'POST']
    require(len(posts) == 3 and sum(x['path'] == '/api/security/v1/tasks' for x in posts) == 1
            and sum(x['path'] == '/api/security/v1/tasks/' + tid + '/stop' for x in posts) == 1,
            'ONE_TASK_ONE_STOP_NO_EXTRA_EXECUTION')
    count = 0
    for old in expected.values():
        for name, artifact in old['artifacts'].items():
            endpoint = '/api/security/v1/tasks/' + old['id'] + '/artifacts/' + name
            require(any(h['method'] == 'GET' and h['path'] == endpoint and h['status'] == 200
                        and h['sha256'] == artifact['sha256'] and h['bytes'] == artifact['bytes']
                        and parse_time(h['started_at']) >= parse_time(samples[-1]['observed_at']) for h in http),
                    'ACTUAL_POST_RESTART_ARTIFACT_READBACK:' + endpoint)
            count += 1
    require(count == restart['old_and_cancel_task_artifacts_read_back'] == 188, 'ALL_188_ARTIFACT_READBACKS')
    absent_endpoint = '/api/security/v1/tasks/' + tid + '/artifacts/result.json'
    require(sum(h['path'] == absent_endpoint and h['status'] == 409 for h in http) == 2,
            'NO_NORMAL_RESULT_BEFORE_AND_AFTER_RESTART')
    originals = read(f / 'before/originals.json')
    for old in originals:
        p = ROOT / old['path']
        require(p.stat().st_size == old['bytes'] and sha(p) == old['sha256'], 'OLD_ORIGINAL_BYTES:' + old['path'])
    require(protection['old_files_unchanged'] == len(originals) == 8949
            and protection['all_prior_references_unchanged'] == 256
            and not protection['rules_or_oracles_changed'] and not protection['remaining_three_FN_processed'],
            'HISTORICAL_FAILURES_AND_RULES_PRESERVED')

    gates = [
        'frozen_scope_and_D36_digests', 'actual_running_before_stop', 'fresh_native_running_receipt',
        'ACK_distinct_from_exit', 'cancelled_without_normal_result', 'original_container_exited_removed_absent',
        'helpers_released_and_raw_logs_retained', 'single_task_single_cancel_budget',
        'original_platform_generations_and_listener_released', 'same_version_workspace_new_instance',
        'all_188_artifacts_read_back_by_hash', 'database_rows_unchanged_no_new_evaluation',
        'bounded_no_replay_samples_and_native_event_history', 'old_8949_files_and_failures_unchanged',
    ]
    suite = ET.Element('testsuite', name='D40 lifecycle constraints; not 28-unit detection scores',
                       tests=str(len(gates)), failures='0', errors='0', skipped='0')
    for name in gates:
        ET.SubElement(suite, 'testcase', classname='D40.LifecycleConstraints', name=name)
    save(f / 'lifecycle.junit.xml', ET.tostring(suite, encoding='utf-8', xml_declaration=True))
    summary = {
        'schema': 'd40-lifecycle-summary/v1', 'sealed_utc': datetime.now(timezone.utc).isoformat(),
        'product_and_runtime_version': VERSION, 'product_code_or_rules_changed': False,
        'new_product_release': False, 'scope_sha256': PLAN_SHA,
        'D36_rule_pack_sha256': PACK_SHA, 'D36_binding_sha256': BINDING_SHA,
        'dataset_sha256': DATASET_SHA, 'snapshot_id': SNAPSHOT,
        'lifecycle_constraints_satisfied': True, 'lifecycle_constraint_cases': len(gates),
        'task_id': tid, 'container_id': cid, 'status': task['status'],
        'actual_engine_pid_at_observation': proof['actual_engine_pid'],
        'running_proof_age_seconds_before_stop': intent['age_seconds_before_stop'],
        'original_resource_exited_removed_absent': True,
        'old_instance_id': restart['old_instance_id'], 'new_instance_id': restart['new_instance_id'],
        'old_task_count': len(before), 'task_count_including_new_cancelled': len(after),
        'old_artifacts_read_back': count - len(task['artifacts']), 'cancelled_artifacts_read_back': len(task['artifacts']),
        'database_rows_unchanged': {k: len(v) for k, v in rows.items()},
        'old_files_unchanged': len(originals),
        'prior_reference_files_unchanged_before_closeout_document_updates': 256,
        'no_replay_observation_seconds': samples[-1]['elapsed_seconds'],
        'no_replay_scope': 'five API/container observations plus scoped daemon create/start event history; bounded window only',
        'daemon_event_window': {'since': events['since'], 'until': events['until'], 'create_start_events': 0},
        'execution_counts': {'new_cancelled_engine_task': 1, 'stop_request': 1, 'controlled_platform_stop_start_pair': 1,
                             'normal_28_regression': 0, 'new_evaluation': 0, 'target_apps_started': 0,
                             'automatic_retries': 0, 'additional_rule_or_FN_work': 0},
        'D39_detection_scores_reused_not_rescored': {'model16': {'TP': 8, 'TN': 8, 'FP': 0, 'FN': 0},
                                                    'upstream12': {'TP': 3, 'TN': 6, 'FP': 0, 'FN': 3}},
        'not_detection_evaluation': True, 'not_independent_second_person_review': True,
        'database_backup_restore_tested': False, 'human_person_days': None,
        'next_new_rule_or_check_authorized': False,
    }
    save(f / 'summary.json', summary)
    binding = ROOT / '规划/冻结计划/D40_生命周期执行绑定_v1.json'
    evidence_names = ['scope.json', 'cancel/running-proof.json', 'cancel/running-inspect.stdout.json',
                      'cancel/running-inspect.receipt.json', 'cancel/stop-intent.json', 'cancel/result.json',
                      'cancel/artifacts/container-receipt.json', 'restart/result.json',
                      'restart/event-history/result.json', 'preservation.json', 'lifecycle.junit.xml', 'summary.json']
    save(binding, {
        'schema': 'd40-lifecycle-execution-binding/v1', 'product_version': VERSION,
        'scope_path': PLAN, 'scope_sha256': PLAN_SHA, 'D36_rule_pack_sha256': PACK_SHA,
        'D36_binding_sha256': BINDING_SHA, 'dataset_sha256': DATASET_SHA, 'snapshot_id': SNAPSHOT,
        'task_id': tid, 'container_id': cid, 'old_results_unchanged': True,
        'documentary_record_not_runtime_admission_token': True, 'next_run_authorized': False,
        'evidence': [{'path': (f / n).relative_to(ROOT).as_posix(), 'sha256': sha(f / n)} for n in evidence_names],
    })
    old = read(ROOT / BASELINE)
    current_docs = {'DEVELOPMENT.md', '规划/路线.md'}
    unchanged = 0
    for row in old['files']:
        if row['path'] in current_docs:
            continue
        require(sha(ROOT / row['path']) == row['sha256'], 'OLD_REFERENCE_CHANGED:' + row['path'])
        unchanged += 1
    require(len((ROOT / 'DEVELOPMENT.md').read_text(encoding='utf-8').splitlines()) <= 60, 'MANUAL_LINE_BUDGET')
    names = {r['path'] for r in old['files']} | {
        PLAN, 'tools/run_d40_lifecycle.py', 'tools/finalize_d40.py', '实施记录/D40_生命周期验收任务卡.md',
        '实施记录/D40_生命周期验收记录_20261031.md', '交付文档/D40_生命周期结果与下一步.md',
        binding.relative_to(ROOT).as_posix(),
    }
    baseline = ROOT / '实施记录/D40_验收与引用基线_20261031.json'
    save(baseline, {
        'schema': 'd40-lifecycle-reference-baseline/v1', 'product_version': VERSION, 'new_product_release': False,
        'prior_baseline': BASELINE, 'prior_baseline_sha256': BASELINE_SHA,
        'unchanged_prior_references_excluding_current_documents': unchanged,
        'allowed_documentation_changes': sorted(current_docs), 'summary_sha256': sha(f / 'summary.json'),
        'execution_binding_sha256': sha(binding),
        'files': [{'path': n, 'bytes': (ROOT / n).stat().st_size, 'sha256': sha(ROOT / n)} for n in sorted(names)],
    })
    index = [{'path': p.relative_to(f).as_posix(), 'bytes': p.stat().st_size, 'sha256': sha(p)}
             for p in sorted(f.rglob('*')) if p.is_file() and p.name != 'evidence-index.json']
    save(f / 'evidence-index.json', {
        'schema': 'd40-evidence-index/v1', 'private_local_evidence_not_customer_export': True,
        'reference_baseline_sha256': sha(baseline), 'files': index,
    })
    print(json.dumps({'lifecycle_constraints_satisfied': True, 'constraint_cases': len(gates),
                      'old_files_unchanged': len(originals), 'artifacts_read_back': count,
                      'reference_files': len(names), 'evidence_files': len(index),
                      'reference_baseline_sha256': sha(baseline)}, ensure_ascii=False))


if __name__ == '__main__':
    main()
