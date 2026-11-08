# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Read back real page-created environment declarations without executing a project."""
from datetime import datetime, timezone
from hashlib import sha256
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from verification.d13_product_checks import Client, public_snapshot, native_snapshot, write_new
from product_console import __version__


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['after', 'restart'])
    args = parser.parse_args()
    folder = ROOT / 'runtime/d16/acceptance' / ('product-console-' + __version__)
    folder.mkdir(parents=True, exist_ok=True)
    before = json.loads((ROOT / 'runtime/d16/acceptance/before.json').read_bytes())
    client = Client(readonly=True)
    server = client.bootstrap()
    checks = []
    def require(label, value):
        checks.append({'name': label, 'passed': bool(value)})
        if not value:
            raise AssertionError(label)
    require('frozen_product_version_running', server['version'] == __version__)
    imports = client.request('/api/local-projects')['items']
    require('all_original_import_records_unchanged', imports == before['imports'])
    selected = next(item for item in imports if item['file_count'] == 22 and item['test_configuration']['method'] == 'pytest')
    source = ROOT / 'runtime/d15/imports' / selected['id'] / 'source'
    require('all_selected_source_bytes_preserved', all(sha256((source / item['path']).read_bytes()).hexdigest() == item['sha256'] for item in selected['files']))
    environment = client.request('/api/project-environments/' + selected['id'])
    config = environment['config']
    require('real_page_saved_two_configuration_revisions', environment['configuration_revision'] == 2 and len(environment['configuration_history']) == 2)
    require('configuration_bound_to_import_and_project', config['source_sha256'] == selected['source_sha256'] and config['project_id'] == selected['project_id'] and config['import_id'] == selected['id'])
    require('real_page_values_persisted', config['test_path'] == 'tests' and config['timeout_seconds'] == 180)
    require('historical_values_preserved', environment['configuration_history'][0]['timeout_seconds'] == 120)
    receipt = environment['latest_check']
    require('receipt_binds_current_configuration', receipt['configuration_revision'] == 2)
    require('actual_readonly_material_and_image_checks', [item['status'] for item in receipt['checks'][:4]] == ['passed'] * 4)
    require('three_execution_conditions_remain_explicit', [item['id'] for item in receipt['checks'][4:]] == ['dependencies', 'isolation', 'adapter'] and all(item['status'] == 'blocked' for item in receipt['checks'][4:]))
    require('environment_not_mislabelled_runnable', environment['execution_ready'] is False and receipt['source_execution'] is False)
    catalog = client.request('/api/project-tests/catalog')['items']
    require('new_import_start_still_disabled', any(item['project_id'] == selected['project_id'] and item['ready'] is False for item in catalog))
    require('old_public_objects_unchanged', public_snapshot(client, None, set()) == before['public'])
    require('native_records_unchanged', native_snapshot(client) == before['native'])
    require('original_test_jobs_unchanged', client.request('/api/project-tests') == before['jobs'])
    baseline = json.loads((ROOT / 'runtime/d16/baselines' / ('product-console-' + __version__ + '.json')).read_bytes())
    require('runtime_bytes_equal_frozen_version', all(sha256((ROOT / name).read_bytes()).hexdigest() == digest for name, digest in baseline['files'].items()))
    if args.action == 'restart':
        previous = json.loads((folder / 'result.json').read_bytes())
        require('new_server_generation', server['instance_id'] != previous['server']['instance_id'])
        require('environment_preserved_across_restart', environment == previous['environment'])
    result = {'schema': 'd16-environment-acceptance/v1', 'passed': True, 'checked_at': datetime.now(timezone.utc).isoformat(),
        'server': server, 'checks': checks, 'environment': environment, 'target_executions': 0, 'dependency_installs': 0}
    destination = folder / ('restart-result.json' if args.action == 'restart' else 'result.json')
    write_new(destination, result)
    print(json.dumps({'passed': True, 'checks': len(checks), 'result': str(destination)}, ensure_ascii=False))


if __name__ == '__main__':
    main()
