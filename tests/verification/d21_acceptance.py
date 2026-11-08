# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Read-only actual-service acceptance of D21 notes and an independently run retest.

Consumes an existing D20 before receipt and a successful D21 browser create
receipt. Sends GET requests only, checks existing files and resource absence,
and appends a new verification receipt. Never starts services or target jobs.
"""
from datetime import datetime, timezone
from io import BytesIO
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from product_console import __version__, followup_evidence as fe, followups as fu
from product_console import imported_tests as it, imported_test_runtime as rt, local_projects as lp
from product_console.supplemental_suite import SUITE_BYTES, SUITE_PATH, SUITE_SHA256
from verification.d19_live_acceptance import snapshot, digest
from verification.d13_product_checks import Client, fingerprint, quoted, write_new
from tools.delivery_guard import scan_archive_bytes
from tools.delivery_guard.shape_scan import _path_kinds

VERSION = '0.13.0rc1'
PROJECT_ID = '0dd38570-a37b-514b-abdb-c613c987c050'
ASSET_ID = '489e50fb-a059-47a6-83b1-e713c6622c1c'
BASELINE_ID = 'd18-31173c77b6d044238b60c3c959cce9bb'
PROTECTED = ('runtime/d15/imports', 'runtime/d16/environments', 'runtime/d17/planning',
             'runtime/d18/jobs', 'runtime/d20/supplemental')
PASS27 = {'passed': 27, 'failed': 0, 'errors': 0, 'skipped': 0, 'total': 27}


def identities(rows):
    return sorted(({'id': row['id'], 'sha256': row['sha256']} for row in rows), key=lambda row: row['id'])


def unproject(row):
    return {key: value for key, value in row.items() if key not in {'evidence_current', 'report_url'}}


def protected_files():
    return {path.relative_to(ROOT).as_posix(): digest(lp.ordinary(path).read_bytes())
            for relative in PROTECTED for path in lp.ordinary(ROOT / relative).rglob('*') if path.is_file()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['after', 'restart'], nargs='?', default='after')
    parser.add_argument('--before', type=Path, required=True)
    parser.add_argument('--browser', type=Path, required=True)
    parser.add_argument('--prior', type=Path)
    args = parser.parse_args()
    if args.mode == 'restart' and args.prior is None:
        parser.error('restart requires --prior from a successful D21 after verification')
    started = datetime.now(timezone.utc)
    folder = ROOT / 'runtime/d21/acceptance' / (started.strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8])
    folder.mkdir(parents=True, exist_ok=False)
    value = {'schema': 'd21-acceptance/v1', 'mode': args.mode, 'started_at': started.isoformat(), 'passed': False,
        'checks': [], 'target_executions': 0, 'service_starts': 0, 'external_requests': 0,
        'scope': 'Existing local service GETs, immutable originals and one completed retest; no material-body export.'}
    client = Client(readonly=True)

    def check(name, condition):
        value['checks'].append({'name': name, 'passed': bool(condition)})
        if not condition:
            raise AssertionError(name)

    def record(rows, record_id):
        selected = [row for row in rows if row['id'] == record_id]
        check('unique_saved_record_' + record_id, len(selected) == 1)
        selected = selected[0]
        check('saved_record_seal_' + record_id, fu.valid_seal(unproject(selected)))
        return selected

    try:
        before_raw, browser_raw = args.before.read_bytes(), args.browser.read_bytes()
        before, browser = json.loads(before_raw), json.loads(browser_raw)
        value.update(before_receipt_sha256=digest(before_raw), browser_receipt_sha256=digest(browser_raw),
                     verifier_sha256=digest(Path(__file__).read_bytes()))
        check('valid_prior_snapshot', before['schema'] == 'd20-acceptance/v1' and before['mode'] == 'before' and before['passed'] is True)
        check('successful_browser_create_receipt', browser['schema'] == 'd21-real-browser-acceptance/v1' and browser['mode'] == 'create'
              and browser['passed'] is True and not browser['page_errors'] and not browser['blocked_requests'])
        check('browser_bound_to_approved_objects', browser['subject_id'] == PROJECT_ID and browser['material_subject_id'] == ASSET_ID
              and browser['import_id'] == it.IMPORT_ID and browser['baseline_job_id'] == BASELINE_ID)
        check('browser_create_has_exact_four_writes', len([row for row in browser['requests'] if row['method'] == 'POST']) == 4
              and sum(row['method'] == 'POST' and row['path'] == '/api/followups/retests' for row in browser['requests']) == 1)
        job_id = browser['job_id']
        check('new_job_identity_valid', bool(it.JOB_ID.fullmatch(job_id)) and job_id != BASELINE_ID)
        check('browser_after_before_snapshot', datetime.fromisoformat(browser['started_at'].replace('Z', '+00:00')) >= datetime.fromisoformat(before['finished_at']))
        value['server'] = client.bootstrap()
        check('same_workspace_and_frozen_running_version', value['server']['workspace'] == before['server']['workspace']
              and value['server']['version'] == __version__ == VERSION)
        baseline_path = ROOT / 'runtime/d21/baselines' / ('product-console-' + VERSION + '.json')
        baseline_raw = lp.ordinary(baseline_path).read_bytes()
        baseline = json.loads(baseline_raw)
        checksum = lp.ordinary(Path(str(baseline_path) + '.sha256')).read_text(encoding='ascii').strip()
        check('release_baseline_sealed', baseline['schema'] == 'd21-release-baseline/v1' and baseline['version'] == VERSION
              and checksum == digest(baseline_raw) + '  ' + baseline_path.name)
        release = ROOT / baseline['release_root']
        check('source_and_release_match_frozen_files', all(digest(lp.ordinary(ROOT / name).read_bytes()) == expected
              and digest(lp.ordinary(release / name).read_bytes()) == expected for name, expected in baseline['files'].items()))
        release_raw = lp.ordinary(ROOT / baseline['archive']).read_bytes()
        check('release_archive_matches_frozen_digest', digest(release_raw) == baseline['archive_sha256'])
        with zipfile.ZipFile(BytesIO(release_raw)) as archive:
            check('release_archive_has_exact_frozen_members', len(archive.namelist()) == len(set(archive.namelist()))
                  and {name: digest(archive.read(name)) for name in archive.namelist()} == baseline['files'])
        value['baseline_sha256'] = digest(baseline_raw)
        current_files = protected_files()
        check('all_prior_original_files_unchanged', all(current_files.get(name) == expected for name, expected in before['protected_files'].items()))
        added_files = set(current_files) - set(before['protected_files'])
        check('only_one_new_job_has_added_originals', bool(added_files)
              and all(name.startswith('runtime/d18/jobs/' + job_id + '/') for name in added_files))
        value.update(protected_file_count=len(current_files), protected_files_sha256=fingerprint(current_files), added_file_count=len(added_files))
        current = snapshot(client)
        for key, expected in before['snapshot'].items():
            if key not in {'imported_job_details', 'imported_jobs_sha256'}:
                check('unchanged_history_' + key, current[key] == expected)
        prior_jobs = before['snapshot']['imported_job_details']
        check('exactly_one_new_imported_job', set(current['imported_job_details']) == set(prior_jobs) | {job_id})
        check('old_jobs_and_downloads_unchanged', all(current['imported_job_details'].get(key) == row for key, row in prior_jobs.items()))

        project = client.request('/api/followups?subject_id=' + quoted(PROJECT_ID))
        material = client.request('/api/followups?subject_id=' + quoted(ASSET_ID))
        project_catalog, material_catalog = project['catalog'], material['catalog']
        check('one_project_note_one_material_note_one_comparison_one_retest', len(project['repairs']) == len(material['repairs']) == 1
              and len(project['comparisons']) == len(project['retests']) == 1
              and material['comparisons'] == [] and material['retests'] == [])
        check('both_catalogs_have_content_seals', fe.sealed({k: v for k, v in project_catalog.items() if k != 'sha256'}) == project_catalog
              and fe.sealed({k: v for k, v in material_catalog.items() if k != 'sha256'}) == material_catalog)
        check('project_original_issue_and_gaps_preserved', identities(project_catalog['issues']) == browser['project_issues']
              and identities(project_catalog['gaps']) == browser['project_gaps'] and bool(project_catalog['gaps']))
        check('material_scope_and_all_gaps_preserved', material_catalog['subject']['kind'] == 'asset_group'
              and material_catalog['import_id'] is None and material_catalog['jobs'] == [] and material_catalog['issues'] == []
              and identities(material_catalog['gaps']) == browser['material_gaps'] and len(material_catalog['gaps']) == 8)
        platform_repair = record(project['repairs'], browser['repair_id'])
        material_repair = record(material['repairs'], browser['material_repair_id'])
        check('platform_note_is_bound_and_explicitly_operator_recorded', platform_repair['sha256'] == browser['repair_sha256']
              and platform_repair['issue']['id'] == browser['issue_id'] and platform_repair['issue']['sha256'] == browser['issue_sha256']
              and platform_repair['issue']['job_id'] == BASELINE_ID and platform_repair['change_kind'] == 'platform'
              and platform_repair['notice'] == fu.NOTICE and platform_repair['evidence_current'] is True)
        check('material_note_does_not_close_gap_or_create_finding', material_repair['sha256'] == browser['material_repair_sha256']
              and material_repair['issue']['id'] == browser['material_gap_id'] and material_repair['issue']['sha256'] == browser['material_gap_sha256']
              and material_repair['change_kind'] == 'documentation' and material_repair['notice'] == fu.NOTICE
              and material_repair['evidence_current'] is True)
        links = [row for row in project['retests'] if row['intent']['id'] == browser['retest_id']]
        check('one_durable_intent_links_one_completed_new_job', len(links) == 1 and links[0]['job_id'] == job_id and links[0]['status'] == 'completed')
        intent = links[0]['intent']
        check('intent_sealed_and_bound_to_old_run_and_note', fu.valid_seal(intent) and intent['baseline']['id'] == BASELINE_ID
              and intent['repair_id'] == platform_repair['id'] and intent['repair_sha256'] == platform_repair['sha256'])
        comparison = record(project['comparisons'], browser['comparison_id'])
        check('comparison_sealed_bound_and_current', comparison['sha256'] == browser['comparison_sha256'] and comparison['evidence_current'] is True
              and comparison['baseline']['id'] == BASELINE_ID and comparison['candidate']['id'] == job_id
              and comparison['repair_id'] == platform_repair['id'] and comparison['repair_sha256'] == platform_repair['sha256'])

        job_folder = ROOT / 'runtime/d18/jobs' / job_id
        event_job = it.event_state(job_folder)[0]
        run = fe.read_run(ROOT, job_folder, event_job, value['server']['workspace'])
        old_folder = ROOT / 'runtime/d18/jobs' / BASELINE_ID
        old_run = fe.read_run(ROOT, old_folder, it.event_state(old_folder)[0], value['server']['workspace'])
        check('new_run_all_originals_and_exact_27_cases_verified', run['evidence_ready'] is True and run['report_available'] is True
              and run['producer_version'] == VERSION and run['status'] == 'completed' and run['summary'] == PASS27
              and len(run['cases']) == 27 and len({case['key'] for case in run['cases']}) == 27 and all(case['outcome'] == 'passed' for case in run['cases']))
        check('old_run_remains_error_without_report', old_run['evidence_ready'] is True and old_run['status'] == 'error'
              and old_run['summary'] == PASS27 and old_run['report_available'] is False and old_run['report_issue'] is True
              and old_run['evidence_sha256'] == browser['baseline']['evidence_sha256'])
        check('saved_comparison_contains_exact_reverified_runs', comparison['baseline'] == old_run and comparison['candidate'] == run)
        analysis = fe.compare_runs(old_run, run)
        check('comparison_is_report_recovery_only', comparison['analysis'] == analysis and analysis['classification'] == 'report_recovered'
              and '不能说明目标业务缺陷已修复' in analysis['explanation'])
        check('comparison_has_27_same_cases_no_added_removed_or_changed', len(analysis['cases']['shared']) == 27
              and analysis['cases']['added'] == [] and analysis['cases']['removed'] == [] and analysis['summary']['changed'] == 0)
        check('comparison_retains_all_coverage_gaps', identities(comparison['remaining_gaps']) == browser['project_gaps'])
        check('retest_payload_derived_from_baseline', intent['derived_payload'] == fu.FollowupRepository(ROOT, None).derive_payload(old_run)
              and event_job['request_sha256'] == lp.digest(lp.encoded(['imported-test', intent['derived_payload']])))
        job = client.request('/api/imported-tests/' + job_id)
        check('original_task_api_agrees_with_verified_facts', job['status'] == run['status'] and job['summary'] == run['summary']
              and job['cleanup'] == run['cleanup'] and job['supplemental_summary'] == {'passed': 3, 'failed': 0, 'errors': 0, 'skipped': 0, 'total': 3})
        check('ordinary_exit_and_cleanup_confirmed', it._terminal_cleanup(job_folder, event_job)
              and run['cleanup'] == {'cleanup_state': 'cleaned', 'exit_confirmed': True, 'removed': True, 'responsibility_retained': False})
        cleanup = json.loads((job_folder / 'original/tests/container-receipt.json').read_bytes())
        container_id = cleanup['container_id']
        check('actual_resource_identity_is_bounded', isinstance(container_id, str) and bool(re.fullmatch('[0-9a-f]{64}', container_id)))
        observed = subprocess.run([str(rt.DOCKER), '--host', rt.DOCKER_HOST, 'container', 'ls', '--all', '--no-trunc',
            '--filter', 'id=' + container_id, '--format', '{{.ID}}'], stdin=subprocess.DEVNULL, capture_output=True, timeout=10,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        (folder / 'absence.stdout.log').write_bytes(observed.stdout)
        (folder / 'absence.stderr.log').write_bytes(observed.stderr)
        check('resource_still_absent_on_independent_readback', observed.returncode == 0 and not observed.stdout.strip())
        created = json.loads((job_folder / 'original/tests/container-created.json').read_bytes())
        host = created['HostConfig']
        check('actual_execution_isolation_retained', created['Image'] == run['image_id'] and host['NetworkMode'] == 'none'
              and host['ReadonlyRootfs'] is True and host['Memory'] == 536870912 and host['PidsLimit'] == 64
              and host['NanoCpus'] == 1000000000 and not host['Binds'] and not host['PortBindings'] and host['CapDrop'] == ['ALL'])
        artifacts = {field: client.request(job[field + '_url'], raw=True) for field in ('report', 'logs', 'junit', 'package')}
        check('downloaded_junit_and_package_are_actual_originals', artifacts['junit'] == (job_folder / 'original/tests/junit.xml').read_bytes()
              and artifacts['package'] == (job_folder / 'customer.zip').read_bytes() and b'27 passed' in artifacts['logs'])
        check('downloaded_package_passes_delivery_check', scan_archive_bytes(artifacts['package'])['portability_passed'] is True)
        with zipfile.ZipFile(BytesIO(artifacts['package'])) as archive:
            manifest = json.loads(archive.read('manifest.json'))
            members = {row['path']: row for row in manifest['files']}
            check('customer_archive_members_and_original_digests_exact', len(archive.namelist()) == len(set(archive.namelist()))
                  and set(archive.namelist()) == set(members) | {'manifest.json'}
                  and all(digest(archive.read(name)) == row['sha256'] and len(archive.read(name)) == row['bytes'] for name, row in members.items()))
            check('generated_suite_kept_separate_and_exact', archive.read('generated/' + SUITE_PATH) == SUITE_BYTES
                  and digest(SUITE_BYTES) == run['suite_sha256'] == SUITE_SHA256)
            check('customer_archive_contains_only_allowed_observations', not any('/management/' in name or 'container-' in name
                  or name.endswith('worker-receipt.json') for name in members))
        report = client.request(comparison['report_url'], raw=True)
        report_text = report.decode('utf-8')
        check('comparison_markdown_download_matches_browser', digest(report) == browser['report_sha256']
              and digest((args.browser.parent / 'comparison.md').read_bytes()) == digest(report))
        check('comparison_markdown_explains_note_and_remaining_gaps', all(text in report_text for text in
              [comparison['id'], comparison['sha256'], BASELINE_ID, job_id, platform_repair['description'], platform_repair['revision_ref'], fu.NOTICE])
              and all(gap['title'] in report_text and gap['explanation'] in report_text for gap in comparison['remaining_gaps']))
        check('comparison_markdown_source_refs_and_portability', not _path_kinds(report_text)
              and all(ref['path'] in report_text and ref['sha256'] in report_text for row in (old_run, run) for ref in row['source_refs']))
        with (folder / 'comparison.md').open('xb') as output:
            output.write(report)
        value.update(job_id=job_id, job_sha256=fingerprint(job), run_evidence_sha256=run['evidence_sha256'],
            comparison_id=comparison['id'], comparison_sha256=comparison['sha256'], report_sha256=digest(report),
            project_catalog_sha256=project_catalog['sha256'], material_catalog_sha256=material_catalog['sha256'],
            saved_records_sha256=fingerprint([unproject(platform_repair), unproject(material_repair), intent, unproject(comparison)]),
            snapshot_sha256=fingerprint(current), artifact_sha256={key: digest(raw) for key, raw in artifacts.items()},
            project_issue_count=len(project_catalog['issues']), project_gap_count=len(project_catalog['gaps']), material_gap_count=len(material_catalog['gaps']))
        if args.mode == 'restart':
            prior_raw = args.prior.read_bytes()
            prior = json.loads(prior_raw)
            value['prior_receipt_sha256'] = digest(prior_raw)
            check('valid_previous_after_receipt', prior['schema'] == value['schema'] and prior['mode'] == 'after' and prior['passed'] is True)
            check('new_service_generation_after_normal_restart', value['server']['instance_id'] != prior['server']['instance_id'])
            stable = ('before_receipt_sha256', 'browser_receipt_sha256', 'baseline_sha256', 'job_id', 'job_sha256', 'run_evidence_sha256',
                'comparison_id', 'comparison_sha256', 'report_sha256', 'project_catalog_sha256', 'material_catalog_sha256',
                'saved_records_sha256', 'snapshot_sha256', 'artifact_sha256', 'protected_files_sha256')
            check('same_saved_notes_comparison_and_job_after_restart', all(value[key] == prior[key] for key in stable))
        check('verification_used_only_get_requests', set(client.method_counts) == {'GET'})
        value['passed'] = True
    except Exception as exc:
        value['error'] = type(exc).__name__ + ':' + str(exc)
    value.update(finished_at=datetime.now(timezone.utc).isoformat(), check_count=len(value['checks']), http_methods=dict(client.method_counts))
    destination = folder / 'result.json'
    write_new(destination, value)
    print(json.dumps({'passed': value['passed'], 'checks': value['check_count'], 'result': str(destination), 'error': value.get('error')}, ensure_ascii=False))
    return 0 if value['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
