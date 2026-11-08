"""封存E0020准确父增量：原件/来源图逐件校验，保留真实失败，不执行目标。"""
from hashlib import sha256
import difflib
import json
from pathlib import Path
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[3]
RECORD = Path(__file__).resolve().parent
DELIVERY = ROOT / '交付文档/引擎窗口/E0020_参数身份与真实求值'
REVISION = ROOT / 'engine_revisions/e0020_parameter_identity_rc1'
TESTS = ROOT / 'tests/verification/e0020_parameter_identity'
PARENT = ROOT / 'runtime/security/native-engine/v1/compositions/d146-r3-primary-r1'
PARENT_SHA = '14866e1b1197ce32626e40149b43da603274252bc8e7822dba34c1a82b1b7151'


def digest(raw):
    return sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False).encode('utf-8')


def info(path):
    raw = path.read_bytes()
    return {'path': path.relative_to(ROOT).as_posix(), 'bytes': len(raw), 'sha256': digest(raw)}


def checked(row):
    raw = (ROOT / row['path']).read_bytes()
    if (len(raw), digest(raw)) != (row['bytes'], row['sha256']):
        raise ValueError('readonly_or_verified_identity_changed:' + row['path'])
    return raw


def write(path, value):
    with path.open('x', encoding='utf-8', newline='\n') as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2, allow_nan=False)
        handle.write('\n')


def report(label, count, expected_failures=()):
    path = RECORD / ('准确源码轻量验证-' + label + '.json')
    body = json.loads(path.read_bytes())
    run_path = RECORD / ('run-' + label + '.json')
    run = json.loads(run_path.read_bytes())
    status = body['new']
    actual = sorted(row[0] for row in status['failures'])
    if (body['parent_composition_sha256'] != PARENT_SHA or body['parent_only']
            or status['run'] != count or actual != sorted(expected_failures)
            or status['errors'] or status['skipped'] or run['timed_out']
            or run['exit_code'] != int(bool(expected_failures))):
        raise ValueError('unexpected_author_result:' + label)
    return body, {'run': count, 'passed': count - len(actual), 'failures': actual, 'errors': [],
                  'source_map': info(path), 'run_record': info(run_path),
                  'log': info(RECORD / ('unit-' + label + '.log')),
                  'compatibility_passed': not bool(actual)}


def main():
    # 不覆盖已交快照或部分输出；失败记录一律另存，不回写旧结果。
    outputs = ('manifest.json', 'source.zip', 'native-materials.json', 'native-expectation-notes.json')
    if any((DELIVERY / name).exists() for name in outputs):
        raise FileExistsError('immutable_handoff_or_partial_outputs_exist')
    parent_raw = (PARENT / 'composition-manifest.json').read_bytes()
    if (len(parent_raw), digest(parent_raw)) != (62393, PARENT_SHA):
        raise ValueError('wrong_exact_parent')
    parent = json.loads(parent_raw)
    parents = {row['path']: row for row in parent['files']}
    if len(parents) != 416 or len(parent['files']) != 416:
        raise ValueError('parent_member_count_or_duplicates')
    for name, row in parents.items():
        raw = (PARENT / name).read_bytes()
        if (len(raw), digest(raw)) != (row['bytes'], row['sha256']):
            raise ValueError('parent_member_changed:' + name)
    baseline = json.loads((RECORD / 'readonly-baseline.json').read_bytes())
    for row in baseline['files']:
        checked(row)
    old = ROOT / '交付文档/引擎窗口/E0019_参数返回与索引'
    if (info(old / 'manifest.json')['sha256'] != 'ff09b9984738e2f7aa28e75963fb41ccba54683a45493f0750d4f380abb79783'
            or info(old / 'source.zip')['sha256'] != '9dbe164ec0aa97891d6999fa12115fac9f20c9930635901e1c68f2ed84a32eab'):
        raise ValueError('frozen_E19_changed')
    # 只核已披露批准Job的六个输入引用；正文不进入新包，不读独立保留评价。
    job = ROOT / 'runtime/d146/r3/run-native-targeted-5c7f00951e/projects/dsvpwa/job'
    inventory = json.loads((job / 'inventory.json').read_bytes())
    private_refs = []
    for row in inventory['files']:
        current = info(job / 'source' / row['path'])
        if (current['bytes'], current['sha256']) != (row['bytes'], row['sha256']):
            raise ValueError('approved_actual_job_input_changed')
        private_refs.append(current)
    if len(private_refs) != 6:
        raise ValueError('approved_actual_job_input_count')
    private_hashes = {row['sha256'] for row in private_refs}

    prefix = 'verification.e0016_semantics.'
    failures_16 = [prefix + 'test_python_dispatch.FiniteDispatchBindingTests.test_actual_engine_produces_candidate_only_after_known_parameter_evaluation',
        prefix + 'test_python_forward.RequestForwardingTests.test_plain_container_alias_is_not_itself_a_container_mutation',
        prefix + 'test_python_forward.RequestForwardingTests.test_future_write_does_not_remove_an_earlier_actual_sink_candidate',
        prefix + 'test_python_forward.RequestForwardingTests.test_value_actually_read_before_write_keeps_real_dataflow_not_new_capability']
    groups = {}
    bodies = []
    for key, label, count, failures in (
            ('new', 'final-author-02', 83, ()), ('prior_E0019', 'final-prior-E19-02', 57, ()),
            ('prior_E0018', 'final-prior-E18-02', 28, ()),
            ('prior_E0017', 'final-prior-E17-02', 77, ()), ('prior_E0016', 'final-prior-E16-02', 140, failures_16),
            ('prior_E0015', 'final-prior-E15-02', 77, ())):
        body, groups[key] = report(label, count, failures)
        bodies.append(body)
    production, mapping, patches = [], [], []
    for path in sorted((REVISION / 'security_engine').rglob('*.py')):
        if path.is_symlink() or not path.resolve().is_relative_to(REVISION.resolve()):
            raise ValueError('production_path_escape')
        member, row, raw = path.relative_to(REVISION).as_posix(), info(path), path.read_bytes()
        for body in bodies:
            if body['author_members'].get(member, {}).get('sha256') != row['sha256']:
                raise ValueError('production_changed_after_author_run:' + member)
        previous = parents.get(member)
        before = (PARENT / member).read_bytes() if previous else b''
        if before == raw:
            raise ValueError('unchanged_production_in_delta:' + member)
        if any(word in raw.lower() for word in (b'dsvpwa', b'nodebazaar', b'pygoat', b'nodegoat')):
            raise ValueError('target_specific_production')
        row.update(role='production', change='modified' if previous else 'new',
                   parent_member=member, parent_sha256=previous['sha256'] if previous else None,
                   parent_bytes=previous['bytes'] if previous else None)
        production.append(row)
        mapping.append({'archive_path': row['path'], 'composition_path': member, 'role': 'production',
                        'parent_sha256': row['parent_sha256'], 'parent_bytes': row['parent_bytes']})
        patches.extend(difflib.unified_diff(before.decode('utf-8').splitlines(True), raw.decode('utf-8').splitlines(True),
                       fromfile='D146-R3/' + member, tofile=row['path']))
    expected = {'bindings.py', 'engine.py', 'parameter_ops.py', 'python_slots.py', 'slot_values.py', 'library_bindings.py', 'library_values.py', 'xml_scalar_fields.py'}
    if len(production) != 8 or {Path(row['path']).name for row in production} != expected:
        raise ValueError('explicit_production_count_or_set')
    binding = {'schema': 'e0020-production-member-binding/1', 'members': [
        {key: row[key] for key in ('path', 'bytes', 'sha256')} for row in sorted(production, key=lambda r: r['path'])]}
    binding_sha = digest(canonical(binding))

    pack = PARENT / 'rules/e-development-mechanisms/0.2.4-rc1'
    rule, model = info(pack / 'rules.json'), info(pack / 'models.json')
    if (rule['sha256'] != 'ddf0cc68c96ff58c8359d4399a7644cac76882508b2cf8bfd31ff9a8bbd0a1ec'
            or model['sha256'] != '939ac3361ea43d1ca1aff37f99c0ea1532d7ccc89135734e90354c341ef94190'):
        raise ValueError('unchanged_data_pack_identity')
    sys.path.insert(0, str(ROOT / 'tests'))
    from verification.e0020_parameter_identity.prepare_identity_materials import build
    material = json.loads((TESTS / 'native-materials.json').read_bytes())
    if material != build():
        raise ValueError('original_material_differs_from_author_builder')
    counts = {purpose: sum(case['purpose'] == purpose for group in material['groups'] for case in group['cases'])
              for purpose in ('positive', 'normal', 'unsupported_guard')}
    if (len(material['groups']) != 9 or counts != {'positive': 5, 'normal': 2, 'unsupported_guard': 2}
            or any(group.get('language') != 'python' for group in material['groups'])):
        raise ValueError('native_material_count_or_language')
    for name in ('native-materials.json', 'native-expectation-notes.json'):
        with (DELIVERY / name).open('xb') as handle:
            handle.write((TESTS / name).read_bytes())
    with (RECORD / '准确父件源码差异.patch').open('x', encoding='utf-8', newline='') as handle:
        handle.writelines(patches)
    retained = []
    for path in sorted(RECORD.glob('run-*.json')):
        run = json.loads(path.read_bytes())
        if run['exit_code'] != 0 or run['timed_out']:
            label = path.stem.removeprefix('run-')
            source_map = RECORD / ('准确源码轻量验证-' + label + '.json')
            result = json.loads(source_map.read_bytes())
            retained.append({'label': label, 'run': info(path), 'source_map': info(source_map),
                             'log': info(RECORD / ('unit-' + label + '.log')), 'count': result['new']['run'],
                             'failures': len(result['new']['failures']), 'errors': len(result['new']['errors'])})
    write(RECORD / '父件与只读材料保全.json', {
        'schema': 'e0020-frozen-identity-preservation/1', 'baseline': info(RECORD / 'readonly-baseline.json'),
        'checked_file_count': len(baseline['files']), 'all_refs_rechecked': True,
        'parent_manifest': info(PARENT / 'composition-manifest.json'), 'parent_member_count': len(parents),
        'E0019_manifest': info(old / 'manifest.json'), 'E0019_archive': info(old / 'source.zip'),
        'approved_actual_input_refs': private_refs, 'private_bodies_included': False,
        'new_independent_materials_read': False, 'data_use': 'development_regression'})
    write(RECORD / '包与材料摘要.json', {'candidate_name': 'e0020-i3', 'production_binding': binding,
        'production_members_sha256': binding_sha, 'production_mapping': mapping, 'explicit_pack_inherited': [rule, model],
        'author_groups': groups, 'native_counts': counts, 'retained_failures': retained})
    members = list(production)
    for base, role in ((TESTS, 'author_verification'), (RECORD, 'author_record'), (DELIVERY, 'handoff')):
        for path in sorted(base.rglob('*')):
            if (not path.is_file() or path.suffix == '.pyc' or '__pycache__' in path.parts
                    or path.name in ('manifest.json', 'source.zip', '交接实际摘要.json')):
                continue
            if path.is_symlink() or not path.resolve().is_relative_to(base.resolve()):
                raise ValueError('archive_path_escape')
            row = info(path)
            row.update(role=role, change='new', parent_sha256=None)
            members.append(row)
    names = [row['path'] for row in members]
    if (len(names) != len(set(names)) or any(row['path'].startswith('runtime/')
            or row['sha256'] in private_hashes for row in members)):
        raise ValueError('archive_set_or_private_input')
    archive = DELIVERY / 'source.zip'
    with zipfile.ZipFile(archive, 'x', zipfile.ZIP_DEFLATED) as handle:
        for row in sorted(members, key=lambda r: r['path']):
            item = zipfile.ZipInfo(row['path'], date_time=(2026, 11, 8, 0, 0, 0))
            item.compress_type = zipfile.ZIP_DEFLATED
            handle.writestr(item, checked(row))
    with zipfile.ZipFile(archive) as handle:
        if len(handle.namelist()) != len(names) or set(handle.namelist()) != set(names):
            raise ValueError('archive_member_set')
        for row in members:
            raw = handle.read(row['path'])
            if (len(raw), digest(raw)) != (row['bytes'], row['sha256']):
                raise ValueError('archive_member_identity')
    manifest = {'schema': 'e-engine-author-increment/1', 'increment': 'E0020-I3-parameter-identity',
        'candidate_name': 'e0020-i3', 'created_date': '2026-11-08', 'timezone': 'Asia/Shanghai',
        'working_root': ROOT.as_posix(), 'immutable_after_handoff': True, 'delta_only': True,
        'parent': {'native_composition': info(PARENT / 'composition-manifest.json'),
                   'E0019_manifest_sha256': info(old / 'manifest.json')['sha256'],
                   'E0019_archive_sha256': info(old / 'source.zip')['sha256']},
        'production_count': 8, 'production_members_sha256': binding_sha,
        'production_binding_schema': binding['schema'],
        'production_binding_serialization': 'UTF-8 json.dumps(ensure_ascii=False,sort_keys=True,separators=(comma,colon),allow_nan=False); no BOM/final newline',
        'production_mapping': mapping, 'members': sorted(members, key=lambda r: r['path']), 'archive': info(archive),
        'explicit_pack': {'identity': 'e-development-mechanisms/0.2.4-rc1', 'rules': 4, 'models': 68,
            'unchanged_from_parent': True, 'new_pack_version': False, 'documents_in_archive': False,
            'rule_canonical_sha256': rule['sha256'], 'model_canonical_sha256': model['sha256'],
            'rule_document': rule, 'model_document': model, 'canonical_documents': [rule, model],
            'engine_stage_unchanged': '0.2.0-rc1', 'ABI_unchanged': 'security-native-i3-abi/1'},
        'native_materials': info(DELIVERY / 'native-materials.json'),
        'native_expectation_notes': info(DELIVERY / 'native-expectation-notes.json'),
        'native_counts': {'groups': 9, 'cases': 9, **counts},
        'validation': {'new': {'run': 83, 'passed': 83, 'failures': 0, 'errors': 0}, 'author_groups': groups,
            'retained_failures': retained, 'host_python': bodies[0]['host_python'],
            'packaging_failed_attempts': [info(RECORD / 'seal-attempt-01.log'), info(RECORD / 'seal-attempt-01.json')],
            'old_package_author_compatibility_passed': False, 'historical_E16_failures': failures_16,
            'historical_author_disposition': 'M_accepted_separate_model_assumption_incompatibility_not_native_exemption',
            'old_package_native_compatibility_executed': False, 'source_lower_runs': 0, 'native_runs': 0,
            'target_runs': 0, 'product_ai_calls': 0, 'Docker_commands': 0},
        'private_auxiliary_api': {'inherited_unchanged': True, 'entry': 'security_engine.rules.runner.analyze',
            'keyword': 'auxiliary_configs', 'type': 'tuple[AuxiliaryConfig,...]', 'automatic_path_reads': False},
        'diagnostics': {'inherited_unchanged': True, 'schema': 'e-eval-diag/1', 'events': 512,
            'bytes': 524288, 'line_bytes': 8192, 'worker_and_collector_unchanged': True},
        'semantic_decisions': [{'id': 'CR-E0020-02', 'owner': 'M',
            'state': 'accepted_historical_author_incompatibility_only', 'native25_exempted': False,
            'decision': info(RECORD / '任务卡.md')},
            {'id': 'CR-E0020-01', 'owner': 'M', 'state': 'exact_composition_and_native_pending'}],
        'public_wire_changed': False, 'source_data_use': 'development_regression', 'private_bodies_included': False,
        'new_independent_materials_read': False, 'native_acceptance_owner': 'M',
        'original_resource_standard': {'available_ram_gib': 4, 'per_file_ms': 5000},
        'remaining_gaps': ['cookie_content_provenance_unresolved', 'unproved_dynamic_or_effectful_protocol',
                           'native_three_breakpoints_and_independent_unexecuted'],
        'excluded_seal_output': (RECORD / '交接实际摘要.json').relative_to(ROOT).as_posix(),
        'handoff_note': 'Author-only; no native score inheritance; original E16 failures retained; original native25 unchanged'}
    write(DELIVERY / 'manifest.json', manifest)
    result = {'manifest': info(DELIVERY / 'manifest.json'), 'archive': info(archive),
              'handoff': info(DELIVERY / 'E0020_交接与复验说明.md'),
              'CR': info(DELIVERY / 'E0020_接口与协调说明.md'),
              'native_materials': manifest['native_materials'], 'native_expectation_notes': manifest['native_expectation_notes'],
              'production': production, 'production_members_sha256': binding_sha,
              'archive_members_verified': len(members), 'author_groups': groups,
              'readonly_refs_verified': len(baseline['files']), 'retained_failure_runs': len(retained)}
    write(RECORD / '交接实际摘要.json', result)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
