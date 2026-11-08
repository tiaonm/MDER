# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Read-only D19 console acceptance for an explicitly labelled engineering fixture.

This tool performs GET requests only against the existing local console. It
does not create subjects, submit materials, start services, or execute targets.
Fixture data is engineering evidence, not a real customer security finding.
"""
from datetime import datetime, timezone
from hashlib import sha256
import argparse
import json
from pathlib import Path
import sys
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from product_console import __version__
from product_console import material_analysis
from verification.d13_product_checks import (
    Client, fingerprint, list_items, native_snapshot, public_snapshot, quoted, write_new,
)


def digest(raw):
    return sha256(raw).hexdigest()


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def items(client, path, label):
    return list_items(client.request(path), label)


def old_material_records(client, subjects):
    """Summarize old records per existing asset; no material contents are logged."""
    result = {}
    for subject in subjects:
        if subject['kind'] != 'asset_group':
            continue
        subject_id = subject['id']
        query = '?subject_id=' + quoted(subject_id)
        old = items(client, '/api/material-reviews' + query, 'v1-material-reviews')
        plans = items(client, '/api/material-review-plans' + query, 'v2-material-plans')
        first = {item['id']: {'list_sha256': fingerprint(item),
                              'detail_sha256': fingerprint(client.request('/api/material-reviews/' + quoted(item['id'])))}
                 for item in old}
        second = {}
        for item in plans:
            base = '/api/material-review-plans/' + quoted(item['id'])
            second[item['id']] = {'list_sha256': fingerprint(item), 'detail_sha256': fingerprint(client.request(base)),
                                  'confirmations_sha256': fingerprint(client.request(base + '/confirmations'))}
        result[subject_id] = {'v1': first, 'v2': second}
    return result


def job_details(client, base, listing):
    result = {}
    for item in list_items(listing, base):
        job_id = item['id']
        details = client.request(base + '/' + quoted(job_id))
        entry = {'detail_sha256': fingerprint(details), 'downloads': {}}
        for field in ('report_url', 'logs_url', 'junit_url', 'package_url'):
            path = details.get(field)
            if path:
                entry['downloads'][field] = digest(client.request(path, raw=True))
        result[job_id] = entry
    return result


def snapshot(client, exclude_subject=None):
    subjects = items(client, '/api/subjects', 'subjects')
    prior_subjects = [subject for subject in subjects if subject['id'] != exclude_subject]
    imports = items(client, '/api/local-projects', 'local-projects')
    project_plans = {item['id']: fingerprint(client.request('/api/project-planning/' + quoted(item['id'])))
                     for item in imports}
    environments = {item['id']: fingerprint(client.request('/api/project-environments/' + quoted(item['id'])))
                    for item in imports}
    imported_jobs = client.request('/api/imported-tests')
    fixed_jobs = client.request('/api/project-tests')
    native = native_snapshot(client)
    native['details'] = {run_id: fingerprint(client.request('/api/runs/' + quoted(run_id)))
                         for run_id in native['run_ids']}
    return {'public': public_snapshot(client, exclude_subject, set()),
            'native': native,
            'imports_sha256': fingerprint(imports),
            'project_plans': project_plans, 'environments': environments,
            'imported_jobs_sha256': fingerprint(imported_jobs),
            'fixed_jobs_sha256': fingerprint(fixed_jobs),
            'imported_job_details': job_details(client, '/api/imported-tests', imported_jobs),
            'fixed_job_details': job_details(client, '/api/project-tests', fixed_jobs),
            'old_material_records': old_material_records(client, prior_subjects),
            'scope': 'Current workspace public HTTP projections and named material records; no private data or other workspaces.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['before', 'verify', 'restart-verify'])
    parser.add_argument('--before', type=Path)
    parser.add_argument('--asset-id')
    parser.add_argument('--fixture', type=Path)
    parser.add_argument('--prior', type=Path)
    args = parser.parse_args()
    if args.mode != 'before' and (args.before is None or args.fixture is None):
        parser.error('verify and restart-verify require --before and --fixture')
    if args.mode == 'verify' and not args.asset_id:
        parser.error('verify requires --asset-id')
    if args.mode == 'restart-verify' and args.prior is None:
        parser.error('restart-verify requires --prior')

    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8]
    folder = ROOT / 'runtime/d19/live-acceptance' / stamp
    folder.mkdir(parents=True, exist_ok=False)
    client = Client(readonly=True)
    value = {'schema': 'd19-live-acceptance/v1', 'mode': args.mode, 'passed': False,
             'started_at': timestamp(), 'checks': [], 'target_executions': 0,
             'dependency_installs': 0, 'external_requests': 0, 'service_lifecycle_actions': 0,
             'fixture_scope': 'Explicit engineering fixture; no claim about a customer target or independent human review.'}

    def require(name, condition):
        value['checks'].append({'name': name, 'passed': bool(condition)})
        if not condition:
            raise AssertionError(name)

    try:
        server = client.bootstrap()
        value['server'] = server
        require('local_workspace_identified', isinstance(server.get('workspace'), str) and bool(server['workspace']))
        require('running_product_version_matches_source', server.get('version') == __version__)
        baseline_path = ROOT / 'runtime/d19/baselines' / ('product-console-' + __version__ + '.json')
        baseline_raw = baseline_path.read_bytes()
        baseline = json.loads(baseline_raw)
        require('runtime_files_match_frozen_release', all(
            digest((ROOT / name).read_bytes()) == expected for name, expected in baseline['files'].items()))
        value['baseline_sha256'] = digest(baseline_raw)
        if args.mode == 'before':
            value['snapshot'] = snapshot(client)
            value['passed'] = True
        else:
            before_raw = args.before.read_bytes()
            before = json.loads(before_raw)
            require('before_receipt_valid', before.get('schema') == value['schema'] and before.get('mode') == 'before'
                    and before.get('passed') is True and before['server']['workspace'] == server['workspace'])
            fixture_raw = args.fixture.read_bytes()
            fixture = json.loads(fixture_raw)
            require('fixture_shape_valid', type(fixture) is dict and set(fixture) == {'subject', 'materials', 'candidate_ids', 'decisions'}
                    and type(fixture['subject']) is dict and type(fixture['materials']) is list
                    and type(fixture['candidate_ids']) is list and type(fixture['decisions']) is list)
            require('fixture_explicitly_engineering', '工程' in fixture['subject'].get('name', '')
                    and fixture['subject'].get('kind') == 'asset_group')
            prior = None
            if args.mode == 'restart-verify':
                prior_raw = args.prior.read_bytes()
                prior = json.loads(prior_raw)
                require('prior_receipt_valid', prior.get('schema') == value['schema'] and prior.get('mode') == 'verify'
                        and prior.get('passed') is True and prior['server']['workspace'] == server['workspace'])
                require('restart_is_new_server_generation', prior['server']['instance_id'] != server['instance_id'])
                require('same_fixture_used_after_restart', prior['fixture_sha256'] == digest(fixture_raw))
                asset_id = prior['asset_id']
                value['prior_sha256'] = digest(prior_raw)
            else:
                asset_id = args.asset_id
            value.update(before_sha256=digest(before_raw), fixture_sha256=digest(fixture_raw), asset_id=asset_id)
            subjects = items(client, '/api/subjects', 'subjects')
            found = [item for item in subjects if item.get('id') == asset_id]
            require('one_engineering_asset_with_expected_fields', len(found) == 1 and all(
                found[0].get(field) == expected for field, expected in fixture['subject'].items()))
            require('engineering_asset_is_new', asset_id not in before['snapshot']['public']['resources']['subjects'])
            plan_list = items(client, '/api/material-review-plans?subject_id=' + quoted(asset_id), 'material-plans')
            require('one_plan_for_engineering_asset', len(plan_list) == 1)
            plan = client.request('/api/material-review-plans/' + quoted(plan_list[0]['id']))
            require('plan_list_and_detail_agree', plan == plan_list[0])
            require('plan_binds_asset_registration_version', plan['subject']['id'] == asset_id
                    and plan['subject']['row_version'] == found[0]['row_version'])
            require('submitted_materials_exactly_preserved', plan['materials'] == fixture['materials'])
            analysis = plan['analysis']
            require('analysis_rule_matches_frozen_source', analysis['rule_sha256'] == baseline['files']['product_console/material_analysis.py']
                    and analysis['rule_version'] == material_analysis.RULE_VERSION)
            require('analysis_recomputes_from_expected_material', analysis == material_analysis.analyze(fixture['materials']))
            require('expected_candidates_and_unknowns_visible', sorted(c['id'] for c in analysis['candidates']) == sorted(fixture['candidate_ids'])
                    and bool(analysis['gaps']) and bool(analysis['limitations'])
                    and all(c['status'] == 'candidate' and c['gaps'] for c in analysis['candidates']))
            original_map = {f'material-{number:03d}': item['content']
                            for number, item in enumerate(fixture['materials'], 1)}
            require('material_facts_bind_exact_utf8_bytes', len(analysis['material_facts']) == len(original_map)
                    and all(fact['id'] in original_map and fact['sha256'] == digest(original_map[fact['id']].encode('utf-8'))
                            for fact in analysis['material_facts']))
            references = [ref for candidate in analysis['candidates']
                          for field in ('source_refs', 'scope_refs', 'requirement_refs') for ref in candidate[field]]
            require('all_candidate_references_resolve_to_exact_bytes_and_lines', bool(references)
                    and all(ref['material_id'] in original_map
                            and ref['sha256'] == digest(original_map[ref['material_id']].encode('utf-8'))
                            and type(ref['line']) is int and 1 <= ref['line'] <= len(original_map[ref['material_id']].splitlines())
                            and original_map[ref['material_id']].splitlines()[ref['line'] - 1] == ref['quote']
                            for ref in references))
            confirmations = items(client, '/api/material-review-plans/' + quoted(plan['id']) + '/confirmations', 'confirmations')
            require('one_confirmation_for_engineering_plan', len(confirmations) == 1)
            confirmation = confirmations[0]
            require('confirmation_binds_plan_and_expected_choices', confirmation['plan_id'] == plan['id']
                    and confirmation['plan_sha256'] == plan['integrity_sha256']
                    and confirmation['subject_id'] == asset_id and confirmation['decisions'] == fixture['decisions'])
            require('confirmation_has_explicit_limitation', isinstance(confirmation.get('notice'), str)
                    and bool(confirmation['notice']))
            require('plan_unchanged_after_confirmation', client.request('/api/material-review-plans/' + quoted(plan['id'])) == plan)
            after = snapshot(client, asset_id)
            require('all_previous_public_objects_and_results_unchanged', after == before['snapshot'])
            value.update(plan_id=plan['id'], confirmation_id=confirmation['id'],
                         plan_sha256=fingerprint(plan), analysis_sha256=fingerprint(analysis),
                         confirmation_sha256=fingerprint(confirmation), snapshot_sha256=fingerprint(after),
                         material_sha256=[digest(item['content'].encode('utf-8')) for item in fixture['materials']],
                         candidate_ids=sorted(c['id'] for c in analysis['candidates']))
            if prior is not None:
                require('same_plan_and_confirmation_after_restart', all(value[field] == prior[field] for field in (
                    'asset_id', 'plan_id', 'confirmation_id', 'plan_sha256', 'analysis_sha256',
                    'confirmation_sha256', 'snapshot_sha256', 'material_sha256', 'candidate_ids')))
            value['passed'] = True
        require('http_methods_are_read_only', set(client.method_counts) <= {'GET'})
    except Exception as exc:
        value['passed'] = False
        value['error_type'] = type(exc).__name__
        if isinstance(exc, AssertionError):
            value['failed_check'] = str(exc)
    value.update(finished_at=timestamp(), check_count=len(value['checks']),
                 http_method_counts=dict(client.method_counts))
    destination = folder / ('before.json' if args.mode == 'before' else 'result.json')
    write_new(destination, value)
    print(json.dumps({'passed': value['passed'], 'checks': len(value['checks']), 'result': str(destination)}, ensure_ascii=False))
    return 0 if value['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
