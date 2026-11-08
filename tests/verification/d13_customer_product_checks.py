# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Switch the existing Flaskr project to a verified customer projection.

Uses only the existing authenticated loopback metadata API. It does not run
tests, contact OSV, create native Runs, or alter old history bodies/archives.
"""
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from product_console import history
from verification.d13_product_checks import Client, fingerprint, list_items, native_snapshot, public_snapshot
from verification.d13_customer_checks import check as customer_check
from tools.delivery_guard import scan_archive_bytes

BATCH = 'd13-20261026T123827Z-1c9c9b4e'


def main():
    folder = ROOT / 'runtime/d13/deliveries' / (BATCH + '-customer-v1')
    local = customer_check(ROOT, folder)
    client = Client()
    server = client.bootstrap()
    if server['version'] != '0.5.0rc2':
        raise ValueError('FROZEN_RC2_SERVER_REQUIRED')
    original = json.loads((ROOT / 'runtime/d13/product-checks/20261026T124943Z-bb99002d/result.json').read_bytes())
    project_id = original['project']['id']
    old_ids = {domain: 'd13-flaskr-' + domain + '-' + BATCH for domain in ('quality', 'security')}
    new_ids = {domain: value + '-customer-v1' for domain, value in old_ids.items()}
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8]
    output = ROOT / 'runtime/d13/customer-product-checks' / stamp
    output.mkdir(parents=True)
    checks = []
    def require(name, condition):
        checks.append({'name': name, 'passed': bool(condition)})
        if not condition:
            raise AssertionError(name)
    def write(name, value):
        with (output / name).open('x', encoding='utf-8') as stream:
            json.dump(value, stream, ensure_ascii=False, sort_keys=True, indent=2)
            stream.write('\n')
    native_before = native_snapshot(client)
    sources = set(old_ids.values()) | set(new_ids.values())
    public_before = public_snapshot(client, project_id, sources)
    subjects_before = client.request('/api/subjects')
    old_records = {}
    for domain, source_id in old_ids.items():
        record_id = original['records'][domain]['id']
        detail = client.request('/api/history/' + record_id)
        record = deepcopy(detail['record'])
        record.pop('subject_ids', None)
        old_records[domain] = {'id': record_id, 'sha256': fingerprint(record)}
        require(domain + '_retired_export_keeps_byte_integrity', detail['integrity'] == 'verified')
    write('intent.json', {'project_id': project_id, 'old_sources': old_ids, 'new_sources': new_ids,
        'native_before': native_before, 'public_before': public_before, 'old_records': old_records,
        'new_target_execution': False, 'new_source_query': False})
    current_records = {}
    for domain, source_id in new_ids.items():
        bundle = history.load_source(ROOT, source_id)
        expected = bundle['records'][0]
        imported = client.request('/api/imports', method='POST', body={'source_id': source_id},
            key='customer-import-' + fingerprint(source_id)[:40])
        require(domain + '_new_projection_imported', imported['record_ids'] == [expected['id']])
        linked = client.request('/api/subjects/' + project_id + '/history', method='POST',
            body={'record_id': expected['id']}, key='customer-link-' + fingerprint([project_id, expected['id']])[:40])
        require(domain + '_new_projection_associated', linked.get('associated') is True)
        old_record_id = old_records[domain]['id']
        unlinked = client.request('/api/subjects/' + project_id + '/history/' + old_record_id,
            method='DELETE', body={}, key='customer-retire-link-' + fingerprint(old_record_id)[:40])
        require(domain + '_old_association_removed_only', unlinked.get('associated') is False)
        detail = client.request('/api/history/' + expected['id'])
        require(domain + '_customer_policy_visible', detail['record']['details']['delivery']['audience'] == 'customer')
        require(domain + '_no_new_native_execution', detail['record']['native_platform_run'] is False
                and detail['record']['new_execution'] is False)
        raw = client.request('/api/history/' + expected['id'] + '/package', raw=True)
        require(domain + '_actual_download_matches_customer_zip', hashlib.sha256(raw).hexdigest() == local['zip']['archive_sha256'])
        scan = scan_archive_bytes(raw)
        require(domain + '_actual_download_all_json_portable', scan['portability_passed'] is True and not scan['findings'])
        report_file = next(item for item in detail['files'] if item['path'] == 'report.md')
        report = client.request('/api/history/' + expected['id'] + '/files/' + report_file['id'], raw=True)
        require(domain + '_report_is_customer_revision', report == (folder / 'report.md').read_bytes())
        blocked = client.request('/api/history/' + old_record_id + '/package', expected=422)
        require(domain + '_old_customer_download_blocked', blocked['error']['code'] == 'customer_export_blocked')
        old_after = client.request('/api/history/' + old_record_id)
        old_record = deepcopy(old_after['record'])
        old_record.pop('subject_ids', None)
        require(domain + '_old_history_body_preserved', fingerprint(old_record) == old_records[domain]['sha256'])
        current_records[domain] = {'id': expected['id'], 'source_id': source_id,
            'archive_sha256': scan['archive_sha256'], 'members': scan['members_scanned'],
            'report_sha256': hashlib.sha256(report).hexdigest()}
    linked = list_items(client.request('/api/history?subject_id=' + project_id), 'current_project_records')
    require('project_has_two_current_projection_records', {row['id'] for row in linked} == {row['id'] for row in current_records.values()})
    require('all_project_registration_data_preserved', client.request('/api/subjects') == subjects_before)
    require('other_history_plans_and_references_preserved', public_snapshot(client, project_id, sources) == public_before)
    native_after = native_snapshot(client)
    require('native_runs_and_contents_unchanged', native_after == native_before)
    result = {'schema': 'd13-customer-product-checks/v1', 'passed': all(row['passed'] for row in checks),
        'recorded_at': datetime.now(timezone.utc).isoformat(), 'checks': checks, 'check_count': len(checks),
        'project_id': project_id, 'records': current_records, 'native_before': native_before,
        'native_after': native_after, 'old_history': old_records, 'old_history_deleted': False,
        'project_associations_replaced': 2, 'target_executions': 0, 'advisory_queries': 0,
        'customer_archive_sha256': local['zip']['archive_sha256'], 'server': server}
    write('result.json', result)
    print(json.dumps({'passed': result['passed'], 'checks': len(checks), 'result': str(output / 'result.json')}, ensure_ascii=False))


if __name__ == '__main__':
    main()
