# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Read-only actual-service evidence checks for the source-bound supplement."""
from datetime import datetime, timezone
from hashlib import sha256
from io import BytesIO
import argparse
import json
from pathlib import Path
import subprocess
import sys
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from product_console import __version__
from product_console import imported_tests as it, imported_test_runtime as rt
from product_console.supplemental_suite import CASE_IDS, SUITE_BYTES, SUITE_PATH, SUITE_SHA256
from product_console.supplemental_planning import valid_seal
from verification.d19_live_acceptance import snapshot, digest
from verification.d13_product_checks import Client
from tools.delivery_guard import scan_archive_bytes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['before', 'after', 'restart'])
    parser.add_argument('--before', type=Path)
    parser.add_argument('--job-id')
    parser.add_argument('--prior', type=Path)
    args = parser.parse_args()
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8]
    folder = ROOT / 'runtime/d20/acceptance' / stamp
    folder.mkdir(parents=True, exist_ok=False)
    value = {'schema': 'd20-acceptance/v1', 'mode': args.mode, 'started_at': datetime.now(timezone.utc).isoformat(),
             'passed': False, 'checks': [], 'target_executions': 0, 'external_requests': 0}
    client = Client(readonly=True)
    def check(name, condition):
        value['checks'].append({'name': name, 'passed': bool(condition)})
        if not condition:
            raise AssertionError(name)
    try:
        value['server'] = client.bootstrap()
        current = snapshot(client)
        if args.mode == 'before':
            value['snapshot'] = current
            protected = {}
            for relative in ('runtime/d15/imports', 'runtime/d16/environments', 'runtime/d17/planning', 'runtime/d18/jobs', 'runtime/d20/supplemental'):
                for path in (ROOT / relative).rglob('*'):
                    if path.is_file():
                        protected[path.relative_to(ROOT).as_posix()] = digest(path.read_bytes())
            value['protected_files'] = protected
            check('current_service_reachable_for_prior_snapshot', bool(value['server']['instance_id']))
        else:
            before = json.loads(args.before.read_bytes())
            check('before_receipt_matches_workspace', before['passed'] is True and before['server']['workspace'] == value['server']['workspace'])
            check('new_frozen_product_running', value['server']['version'] == __version__ == '0.12.0rc3')
            baseline_raw = (ROOT / 'runtime/d20/baselines/product-console-0.12.0rc3.json').read_bytes()
            baseline = json.loads(baseline_raw)
            check('source_matches_complete_frozen_set', all(digest((ROOT / name).read_bytes()) == expected for name, expected in baseline['files'].items()))
            value['baseline_sha256'] = digest(baseline_raw)
            check('prior_files_unchanged', all(digest((ROOT / name).read_bytes()) == expected for name, expected in before['protected_files'].items()))
            expected_prior = before['snapshot']
            for key in expected_prior:
                if key not in {'imported_job_details', 'imported_jobs_sha256'}:
                    check('history_unchanged_' + key, current[key] == expected_prior[key])
            check('prior_jobs_and_downloads_unchanged', all(current['imported_job_details'][key] == item for key, item in expected_prior['imported_job_details'].items()))
            check('one_added_real_quality_job', set(current['imported_job_details']) - set(expected_prior['imported_job_details']) == {args.job_id})
            job = client.request('/api/imported-tests/' + args.job_id)
            value['job'] = job
            check('original_and_supplemental_tests_completed', job['status'] == 'completed' and job['summary'] == {'passed': 27, 'failed': 0, 'errors': 0, 'skipped': 0, 'total': 27})
            check('three_new_cases_individually_counted', job['supplemental_summary'] == {'passed': 3, 'failed': 0, 'errors': 0, 'skipped': 0, 'total': 3})
            job_folder = ROOT / 'runtime/d18/jobs' / args.job_id
            binding = json.loads((job_folder / 'original/inputs/binding.json').read_bytes())
            detail = client.request('/api/supplemental-tests/' + job['supplemental_plan_id'])
            plan = detail['plan']
            confirmation = next(item for item in detail['confirmations'] if item['id'] == binding['supplemental']['confirmation_id'])
            value.update(plan_id=plan['id'], plan_sha256=plan['sha256'], confirmation_id=confirmation['id'], confirmation_sha256=confirmation['sha256'])
            check('exact_plan_and_confirmation_saved', json.loads((job_folder / 'original/inputs/supplemental-plan.json').read_bytes()) == plan and
                  json.loads((job_folder / 'original/inputs/supplemental-confirmation.json').read_bytes()) == confirmation and valid_seal(plan) and valid_seal(confirmation))
            check('supplemental_snapshot_binding', binding['supplemental']['plan_sha256'] == plan['sha256'] and binding['supplemental']['confirmation_sha256'] == confirmation['sha256'] and
                  confirmation['plan_id'] == plan['id'] and confirmation['case_ids'] == list(CASE_IDS) and all(binding[k] == v for k, v in plan['binding'].items()))
            check('suite_generated_separately_from_originals', (job_folder / 'original/supplemental' / SUITE_PATH).read_bytes() == SUITE_BYTES and
                  not (ROOT / 'runtime/d15/imports' / it.IMPORT_ID / 'source' / SUITE_PATH).exists() and plan['suite']['sha256'] == SUITE_SHA256)
            references = []
            for case in plan['cases']:
                for ref in case['source_refs']:
                    raw = (ROOT / 'runtime/d15/imports' / it.IMPORT_ID / 'source' / ref['path']).read_bytes()
                    references.append(digest(raw) == ref['sha256'] and '\n'.join(raw.decode('utf-8').splitlines()[ref['line_start']-1:ref['line_end']]) == ref['quote'])
            check('all_source_references_exact', references and all(references))
            check('limitations_and_declaration_oracles_preserved', len(plan['limitations']) >= 3 and all(case['oracle_kind'] == 'source_declaration' for case in plan['cases']))
            entries = json.loads((job_folder / 'original/inputs/source-files.json').read_bytes())
            expected = {item['path']: item['sha256'] for item in entries}
            check('22_original_files_unchanged', len(expected) == 22 and all(digest((job_folder / 'original/source' / name).read_bytes()) == checksum for name, checksum in expected.items()))
            expected[SUITE_PATH] = SUITE_SHA256
            worker = json.loads((job_folder / 'original/tests/worker-receipt.json').read_bytes())
            cleanup = json.loads((job_folder / 'original/tests/container-receipt.json').read_bytes())
            check('23_file_execution_before_and_after_exact', worker['source_before'] == worker['source_after'] == expected)
            check('real_origin_and_prepared_dependencies', worker['application_origin'] == '/tmp/project/flaskr/__init__.py' and worker['cwd'] == '/tmp/project' and worker['dependency_ready'] is True)
            check('actual_children_and_resource_exit_confirmed', worker['children_exit_confirmed'] is True and cleanup['cleanup_state'] == 'cleaned' and cleanup['removed'] is True
                  and cleanup['exit_confirmed'] is True and type(cleanup['actual_pid_after_exit']) is int and cleanup['actual_pid_after_exit'] == 0 and cleanup['responsibility_retained'] is False)
            check('manager_restart_ownership_validation_passes', it._terminal_cleanup(job_folder, it.event_state(job_folder)[0]))
            value['container_id'] = cleanup['container_id']
            observed = subprocess.run([str(rt.DOCKER), '--host', rt.DOCKER_HOST, 'container', 'ls', '--all', '--no-trunc', '--filter', 'id=' + cleanup['container_id'], '--format', '{{.ID}}'],
                stdin=subprocess.DEVNULL, capture_output=True, timeout=10, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            (folder / 'absence.stdout.log').write_bytes(observed.stdout)
            (folder / 'absence.stderr.log').write_bytes(observed.stderr)
            check('original_container_absent_on_later_readback', observed.returncode == 0 and not observed.stdout.strip())
            created = json.loads((job_folder / 'original/tests/container-created.json').read_bytes())
            host = created['HostConfig']
            check('actual_run_isolation', created['Image'] == binding['image_id'] and host['NetworkMode'] == 'none' and host['ReadonlyRootfs'] is True and
                  host['Memory'] == 536870912 and host['PidsLimit'] == 64 and host['NanoCpus'] == 1000000000 and not host['Binds'] and not host['PortBindings'] and host['CapDrop'] == ['ALL'])
            artifacts = {field: client.request(job[field + '_url'], raw=True) for field in ('report', 'logs', 'junit', 'package')}
            check('actual_logs_and_junit_available', b'27 passed' in artifacts['logs'] and b'27 tests collected' in artifacts['logs'] and artifacts['junit'] == (job_folder / 'original/tests/junit.xml').read_bytes())
            check('exact_three_cases_in_junit', rt.supplemental_junit(artifacts['junit']) == job['supplemental_summary'])
            check('report_counts_and_sources_visible', all(text.encode('utf-8') in artifacts['report'] for text in ['新增场景：3通过', '原有用例：24通过', '源码声明一致性', plan['cases'][0]['title']]))
            check('customer_package_path_gate', scan_archive_bytes(artifacts['package'])['portability_passed'] is True)
            with zipfile.ZipFile(BytesIO(artifacts['package'])) as archive:
                manifest = json.loads(archive.read('manifest.json'))
                members = {item['path']: item for item in manifest['files']}
                check('package_exact_members_and_digests', set(archive.namelist()) == set(members) | {'manifest.json'} and all(
                      digest(archive.read(name)) == entry['sha256'] and len(archive.read(name)) == entry['bytes'] for name, entry in members.items()))
                check('generated_tests_and_choices_in_customer_package', archive.read('generated/' + SUITE_PATH) == SUITE_BYTES and
                      json.loads(archive.read('supplemental-plan.json')) == plan and json.loads(archive.read('supplemental-confirmation.json')) == confirmation)
                check('customer_package_has_no_management_or_other_targets', not any('/management/' in name or 'container-' in name or name.endswith('worker-receipt.json') for name in members))
            if args.mode == 'restart':
                prior = json.loads(args.prior.read_bytes())
                check('new_server_generation_after_normal_restart', value['server']['instance_id'] != prior['server']['instance_id'])
                check('same_saved_plan_confirmation_job_after_restart', all(value[k] == prior[k] for k in ('plan_id', 'plan_sha256', 'confirmation_id', 'confirmation_sha256', 'job')))
            value['snapshot_sha256'] = digest(json.dumps(current, sort_keys=True, ensure_ascii=False).encode('utf-8'))
        value['passed'] = True
    except Exception as exc:
        value['error'] = type(exc).__name__ + ':' + str(exc)
    value['finished_at'] = datetime.now(timezone.utc).isoformat()
    value['check_count'] = len(value['checks'])
    destination = folder / 'result.json'
    destination.write_text(json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'passed': value['passed'], 'checks': value['check_count'], 'result': str(destination), 'error': value.get('error')}, ensure_ascii=False))
    return 0 if value['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
