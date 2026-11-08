# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Read-only acceptance for a real browser-selected local project folder."""
from datetime import datetime, timezone
from hashlib import sha256
import argparse
import json
from pathlib import Path
import sys
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from verification.d13_product_checks import Client, public_snapshot, native_snapshot


def write(path, value):
    with path.open('x', encoding='utf-8') as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2, sort_keys=True)
        stream.write('\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['before', 'after', 'restart'])
    parser.add_argument('--snapshot', type=Path)
    args = parser.parse_args()
    client = Client(readonly=True)
    server = client.bootstrap()
    if server['version'] != '0.7.0rc1':
        raise ValueError('FROZEN_D15_VERSION_REQUIRED')
    items = client.request('/api/local-projects')['items']
    if args.action == 'before':
        stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8]
        folder = ROOT / 'runtime/d15/acceptance' / stamp
        folder.mkdir(parents=True)
        before = {'server': server, 'imports': items, 'public': public_snapshot(client, None, set()),
                  'native': native_snapshot(client), 'jobs': client.request('/api/project-tests')}
        write(folder / 'before.json', before)
        print(json.dumps({'snapshot': str(folder / 'before.json'), 'imports': len(items)}, ensure_ascii=False))
        return
    if args.snapshot is None:
        parser.error('after/restart requires --snapshot')
    folder = args.snapshot.parent
    before = json.loads(args.snapshot.read_bytes())
    checks = []
    def require(name, value):
        checks.append({'name': name, 'passed': bool(value)})
        if not value:
            raise AssertionError(name)
    new = [row for row in items if row['id'] not in {row['id'] for row in before['imports']}]
    require('one_new_browser_folder_import', len(new) == 1)
    record = new[0]
    selected_folder = ROOT / '_work/d13/flask/examples/tutorial'
    expected_files = {path.relative_to(selected_folder).as_posix(): sha256(path.read_bytes()).hexdigest()
                      for path in selected_folder.rglob('*') if path.is_file()}
    actual_files = {row['path']: row['sha256'] for row in record['files']}
    require('exact_22_selected_source_files', record['file_count'] == 22 and actual_files == expected_files)
    source = ROOT / 'runtime/d15/imports' / record['id'] / 'source'
    require('saved_copy_matches_selected_original_bytes', all(
        sha256((source / name).read_bytes()).hexdigest() == digest for name, digest in expected_files.items()))
    project = next(row for row in client.request('/api/subjects')['items'] if row['id'] == record['project_id'])
    require('real_new_project_registered', project['kind'] == 'project' and project['target'] == 'local-import:' + record['id'])
    require('pytest_detected_without_fake_execution', record['test_configuration']['method'] == 'pytest'
            and record['test_configuration']['status'] == 'needs_environment')
    catalog = client.request('/api/project-tests/catalog')['items']
    require('new_project_not_mislabelled_runnable', any(row['project_id'] == project['id'] and not row['ready'] for row in catalog))
    require('old_public_projects_history_plans_unchanged', public_snapshot(client, project['id'], set()) == before['public'])
    require('no_new_native_run', native_snapshot(client) == before['native'])
    require('no_new_project_test', client.request('/api/project-tests') == before['jobs'])
    if args.action == 'restart':
        old = json.loads((folder / 'result.json').read_bytes())
        require('new_server_generation', server['instance_id'] != old['server']['instance_id'])
        require('import_record_unchanged_after_restart', record == old['record'])
    result = {'schema': 'd15-local-folder-acceptance/v1', 'passed': True, 'checks': checks,
              'server': server, 'record': record, 'new_target_tests': 0, 'new_security_checks': 0}
    destination = folder / ('restart-result.json' if args.action == 'restart' else 'result.json')
    write(destination, result)
    print(json.dumps({'passed': True, 'checks': len(checks), 'result': str(destination),
                      'import_id': record['id'], 'project_id': record['project_id']}, ensure_ascii=False))


if __name__ == '__main__':
    main()
