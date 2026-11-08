# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Read-only verification of profiles and plans created through the actual page."""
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
    folder = ROOT / 'runtime/d17/acceptance' / ('product-console-' + __version__)
    folder.mkdir(parents=True, exist_ok=True)
    before = json.loads((ROOT / 'runtime/d17/acceptance/before.json').read_bytes())
    client = Client(readonly=True)
    server = client.bootstrap()
    checks = []
    def require(name, value):
        checks.append({'name': name, 'passed': bool(value)})
        if not value:
            raise AssertionError(name)
    require('frozen_version_running', server['version'] == __version__)
    require('upgrade_changed_server_generation', server['instance_id'] != before['server']['instance_id'])
    imports = client.request('/api/local-projects')['items']
    require('original_import_records_preserved', imports == before['imports'])
    plans, environments = {}, {}
    for item in imports:
        plans[item['id']] = client.request('/api/project-planning/' + item['id'])
        environments[item['id']] = client.request('/api/project-environments/' + item['id'])
    require('original_environment_records_preserved', environments == before['environments'])
    tutorial = next(item for item in imports if item['file_count'] == 22 and item['test_configuration']['method'] == 'pytest')
    simple = next(item for item in imports if item['file_count'] == 1 and item['files'][0]['path'] == 'index.html')
    selected = plans[tutorial['id']]
    require('two_real_page_planning_revisions', selected['current_revision'] == 2 and len(selected['history']) == 2)
    require('plan_bindings_current', selected['binding_current'] is True and selected['source_sha256'] == tutorial['source_sha256'] and selected['current']['environment_revision'] == 2)
    history = client.request('/api/project-planning/' + tutorial['id'] + '?revision=1')
    require('history_remains_independently_readable', history['current']['revision'] == 1 and history['current_revision'] == 2)
    inventory = selected['current']['analysis']['profile']['test_inventory']
    require('static_inventory_counts_not_runtime_cases', [inventory[key] for key in ('file_count', 'definition_count', 'assertion_count', 'parameterized_definition_count')] == [4, 17, 35, 5] and inventory['actual_cases'] is None and inventory['collection_status'] == 'not_run')
    scenarios = selected['current']['analysis']['plan']['scenarios']
    require('existing_and_supplemental_scenarios_present', len(scenarios) == 7 and sum(scene['expected_status'] == 'existing_assertions' for scene in scenarios) == 4)
    require('each_scenario_has_four_questions_and_conditions', all(scene['what'] and scene['selection_reason'] and scene['expected'] and scene['conditions'] and scene['unknowns'] for scene in scenarios))
    require('candidate_expected_rules_remain_unconfirmed', all(not scene['expected_sources'] for scene in scenarios if scene['expected_status'] == 'needs_confirmation'))
    def refs(value):
        if isinstance(value, dict):
            if set(value) == {'path', 'sha256', 'line', 'end_line', 'kind'}:
                yield value
            else:
                for item in value.values():
                    yield from refs(item)
        elif isinstance(value, list):
            for item in value:
                yield from refs(item)
    for item in imports:
        entries = {entry['path']: entry for entry in item['files']}
        source = ROOT / 'runtime/d15/imports' / item['id'] / 'source'
        require('source_bytes_preserved_' + item['id'], all(sha256((source / name).read_bytes()).hexdigest() == entry['sha256'] for name, entry in entries.items()))
        references = list(refs(plans[item['id']]['current']['analysis']))
        valid = all(reference['path'] in entries and reference['sha256'] == entries[reference['path']]['sha256']
            and type(reference['line']) is int and type(reference['end_line']) is int
            and 1 <= reference['line'] <= reference['end_line'] <= max(1, len((source / reference['path']).read_bytes().splitlines())) for reference in references)
        require('references_bind_actual_files_and_ranges_' + item['id'], bool(references) and valid)
        require('all_plan_items_unexecuted_' + item['id'], plans[item['id']]['execution_ready'] is False and all(scene['status'] == 'not_executed' and scene['execution_ready'] is False for scene in plans[item['id']]['current']['analysis']['plan']['scenarios']))
    no_tests = plans[simple['id']]['current']['analysis']
    require('no_original_tests_still_has_a_plan', no_tests['profile']['test_inventory']['definition_count'] == 0 and any(scene['id'] == 'page-candidate' for scene in no_tests['plan']['scenarios']))
    require('no_test_project_has_no_invented_expected_rules', all(scene['expected_status'] == 'needs_confirmation' and not scene['expected_sources'] for scene in no_tests['plan']['scenarios']))
    require('old_public_objects_preserved', public_snapshot(client, None, set()) == before['public'])
    require('native_objects_preserved', native_snapshot(client) == before['native'])
    require('original_project_jobs_preserved', client.request('/api/project-tests') == before['jobs'])
    baseline = json.loads((ROOT / 'runtime/d17/baselines' / ('product-console-' + __version__ + '.json')).read_bytes())
    require('runtime_matches_complete_frozen_baseline', all(sha256((ROOT / name).read_bytes()).hexdigest() == digest for name, digest in baseline['files'].items()))
    if args.action == 'restart':
        prior = json.loads((folder / 'result.json').read_bytes())
        require('restart_changed_server_generation', server['instance_id'] != prior['server']['instance_id'])
        require('all_plans_preserved_after_restart', plans == prior['plans'])
        require('history_preserved_after_restart', history == prior['history'])
    value = {'schema': 'd17-planning-acceptance/v1', 'passed': True,
        'checked_at': datetime.now(timezone.utc).isoformat(), 'server': server, 'checks': checks,
        'plans': plans, 'history': history, 'target_executions': 0, 'dependency_installs': 0}
    destination = folder / ('restart-result.json' if args.action == 'restart' else 'result.json')
    write_new(destination, value)
    print(json.dumps({'passed': True, 'checks': len(checks), 'result': str(destination)}, ensure_ascii=False))


if __name__ == '__main__':
    main()
