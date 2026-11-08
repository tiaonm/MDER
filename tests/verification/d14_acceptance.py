# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Read back the real browser-created project test; never submits a new job."""
from datetime import datetime, timezone
from hashlib import sha256
from io import BytesIO
import argparse
import json
from pathlib import Path
import sys
import uuid
import zipfile
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from verification.d13_product_checks import Client
from verification.d11_lifecycle_checks import snapshots
from verification.d12_lifecycle_checks import core_snapshot
from product_console.store import Store
from tools.delivery_guard import scan_archive_bytes


def write(path, value):
    with path.open('x', encoding='utf-8') as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2, sort_keys=True)
        stream.write('\n')


def preserved():
    store = Store.from_root(ROOT, 'D14验收只读回核')
    return {'product': snapshots(store), 'native': core_snapshot(store)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['before', 'after'])
    parser.add_argument('--snapshot', type=Path)
    args = parser.parse_args()
    client = Client(readonly=True)
    server = client.bootstrap()
    if server['version'] != '0.6.0rc1':
        raise ValueError('D14_FROZEN_VERSION_REQUIRED')
    jobs = client.request('/api/project-tests')['items']
    if args.action == 'before':
        stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8]
        folder = ROOT / 'runtime/d14/acceptance' / stamp
        folder.mkdir(parents=True)
        before = {'schema': 'd14-ui-acceptance-before/v1', 'server': server,
                  'created_at': datetime.now(timezone.utc).isoformat(),
                  'preserved': preserved(), 'jobs': jobs,
                  'catalog': client.request('/api/project-tests/catalog')}
        write(folder / 'before.json', before)
        print(json.dumps({'snapshot': str(folder / 'before.json'), 'existing_jobs': len(jobs)}, ensure_ascii=False))
        return
    if args.snapshot is None:
        parser.error('after requires --snapshot')
    before = json.loads(args.snapshot.read_bytes())
    folder = args.snapshot.parent
    checks = []
    def require(name, condition):
        checks.append({'name': name, 'passed': bool(condition)})
        if not condition:
            raise AssertionError(name)
    new = [job for job in jobs if job['id'] not in {row['id'] for row in before['jobs']}]
    require('exactly_one_new_browser_job', len(new) == 1)
    job = client.request('/api/project-tests/' + new[0]['id'])
    # The HTTP contract exposes a job directly, with no invented native Run.
    require('job_completed', job['status'] == 'completed')
    require('actual_24_passed', job['summary'] == {'passed': 24, 'failed': 0, 'errors': 0, 'skipped': 0, 'total': 24})
    package = client.request(job['package_url'], raw=True)
    report = client.request(job['report_url'], raw=True)
    logs = client.request(job['logs_url'], raw=True)
    scan = scan_archive_bytes(package)
    require('actual_download_json_portable', scan['portability_passed'] is True and not scan['findings'])
    with zipfile.ZipFile(BytesIO(package)) as archive:
        names = archive.namelist()
        require('no_calibration_originals', not any('positive/' in name or 'gate-django' in name for name in names))
        xmls = [name for name in names if name.endswith('.xml')]
        require('one_actual_junit_document', len(xmls) == 1)
        tree = ET.fromstring(archive.read(xmls[0]))
        cases = list(tree.iter('testcase'))
        require('junit_has_24_actual_cases', len(cases) == 24)
        require('junit_zero_failures_errors_skips', not any(
            child.tag in {'failure', 'error', 'skipped'} for case in cases for child in case))
        require('download_report_equals_archive_report', 'report.md' in names and archive.read('report.md') == report)
    require('report_and_logs_present', len(report) > 200 and len(logs) > 0)
    after = preserved()
    require('registered_projects_history_plans_native_preserved', before['preserved'] == after)
    result = {'schema': 'd14-ui-acceptance/v1', 'passed': True,
              'created_at': datetime.now(timezone.utc).isoformat(), 'checks': checks,
              'job': job, 'server': server, 'preserved': after,
              'package_sha256': sha256(package).hexdigest(), 'package_members': len(names),
              'report_sha256': sha256(report).hexdigest(), 'logs_sha256': sha256(logs).hexdigest(),
              'json_path_scan': scan, 'target_tests_submitted_by_this_script': 0,
              'new_security_checks': 0}
    write(folder / 'result.json', result)
    print(json.dumps({'passed': True, 'checks': len(checks), 'job_id': job['id'],
                      'result': str(folder / 'result.json')}, ensure_ascii=False))


if __name__ == '__main__':
    main()
