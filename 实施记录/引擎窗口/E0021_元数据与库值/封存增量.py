"""只封存E21准确增量：核全部父件/最终投影、保失败，不执行引擎或目标。"""
import argparse
import difflib
from hashlib import sha256
import json
from pathlib import Path
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[3]
RECORD = Path(__file__).resolve().parent
DELIVERY = ROOT / '交付文档/引擎窗口/E0021_元数据与库值'
REVISION = ROOT / 'engine_revisions/e0021_metadata_values_rc1'
TESTS = ROOT / 'tests/verification/e0021_metadata_values'
PARENT = ROOT / 'runtime/security/native-engine/v1/compositions/d146-e0020-primary-r1'
PARENT_SHA = '4db5e9e15d4d7667fa0c05ca7245855f11e374247525883981a91d7d9c292f61'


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
        raise ValueError('identity_changed:' + row['path'])
    return raw


def write(path, value):
    with path.open('x', encoding='utf-8', newline='\n') as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2, allow_nan=False)
        handle.write('\n')


def result(label, count, expected=()):
    source = RECORD / ('准确源码轻量验证-' + label + '.json')
    body = json.loads(source.read_bytes())
    run_path = RECORD / ('run-' + label + '.json')
    run = json.loads(run_path.read_bytes())
    new = body['new']
    if (body['parent_composition_sha256'] != PARENT_SHA or body['parent_only']
            or new['run'] != count or count < 1 or new['errors'] or new['skipped']
            or sorted(x[0] for x in new['failures']) != sorted(expected)
            or run['timed_out'] or run['exit_code'] != int(bool(expected))):
        raise ValueError('not_expected_final_run:' + label)
    return body, {'run': count, 'passed': count - len(expected), 'failures': sorted(expected),
                  'compatibility_passed': not bool(expected), 'source_map': info(source),
                  'run_record': info(run_path), 'log': info(RECORD / ('unit-' + label + '.log'))}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--new-label', required=True)
    parser.add_argument('--new-count', type=int, required=True)
    parser.add_argument('--prior-suffix', required=True)
    args = parser.parse_args()
    if any((DELIVERY / name).exists() for name in ('manifest.json', 'source.zip', 'native-materials.json')):
        raise FileExistsError('immutable_or_partial_handoff_exists')
    if not (DELIVERY / 'E0021_交接与复验说明.md').is_file():
        raise FileNotFoundError('handoff_must_exist_before_sealing')
    parent_raw = (PARENT / 'composition-manifest.json').read_bytes()
    if (len(parent_raw), digest(parent_raw)) != (63239, PARENT_SHA):
        raise ValueError('wrong_parent')
    parent = json.loads(parent_raw)
    parents = {row['path']: row for row in parent['files']}
    if len(parents) != 422 or len(parent['files']) != 422:
        raise ValueError('parent_member_set')
    for name, row in parents.items():
        raw = (PARENT / name).read_bytes()
        if (len(raw), digest(raw)) != (row['bytes'], row['sha256']):
            raise ValueError('parent_member_changed:' + name)
    parent_binding = info(ROOT / 'runtime/d146/r3/engine-continuation-e0020/actual-binding.json')
    if parent_binding['sha256'] != '3d09311315433f09eb156c2f439d76909734c9a2124512ffa485279219e0cb38':
        raise ValueError('wrong_parent_actual_binding')
    baseline = json.loads((RECORD / 'readonly-baseline.json').read_bytes())
    for row in baseline['files']:
        checked(row)
    old = ROOT / '交付文档/引擎窗口/E0020_参数身份与真实求值'
    if (info(old / 'manifest.json')['sha256'] != '4ac6b07f5f0add5f31afb86210f5e379368bfe87ae0491c691b62881a9c917db'
            or info(old / 'source.zip')['sha256'] != 'c058695d182b569be81b82c38bfe941cc306b07a5dee7fb1e845750b10e3f36d'):
        raise ValueError('frozen_E20_changed')
    prefix = 'verification.e0016_semantics.'
    old_failures = [prefix + 'test_python_dispatch.FiniteDispatchBindingTests.test_actual_engine_produces_candidate_only_after_known_parameter_evaluation',
        prefix + 'test_python_forward.RequestForwardingTests.test_plain_container_alias_is_not_itself_a_container_mutation',
        prefix + 'test_python_forward.RequestForwardingTests.test_future_write_does_not_remove_an_earlier_actual_sink_candidate',
        prefix + 'test_python_forward.RequestForwardingTests.test_value_actually_read_before_write_keeps_real_dataflow_not_new_capability']
    new, groups = result(args.new_label, args.new_count)
    bodies, validations = [new], {'new': groups}
    for key, count in (('E20', 83), ('E19', 57), ('E18', 28), ('E17', 77), ('E16', 140), ('E15', 77)):
        body, group = result('final-prior-' + key + '-' + args.prior_suffix, count, old_failures if key == 'E16' else ())
        bodies.append(body); validations['prior_' + key] = group
    production, mapping, patches = [], [], []
    for path in sorted((REVISION / 'security_engine').rglob('*.py')):
        if path.is_symlink() or not path.resolve().is_relative_to(REVISION.resolve()):
            raise ValueError('production_path_escape')
        member, row = path.relative_to(REVISION).as_posix(), info(path)
        if not member.startswith(('security_engine/rules/', 'security_engine/semantics/')):
            raise ValueError('production_scope_violation')
        raw = path.read_bytes(); previous = parents.get(member)
        for body in bodies:
            if body['author_members'].get(member, {}).get('sha256') != row['sha256']:
                raise ValueError('changed_since_final_author_run:' + member)
        before = (PARENT / member).read_bytes() if previous else b''
        if before == raw or any(word in raw.lower() for word in (b'dsvpwa', b'nodegoat', b'pygoat')):
            raise ValueError('unchanged_or_target_specific_delta:' + member)
        row.update(role='production', change='modified' if previous else 'new', parent_member=member,
                   parent_bytes=previous['bytes'] if previous else None,
                   parent_sha256=previous['sha256'] if previous else None)
        production.append(row)
        mapping.append({'archive_path': row['path'], 'composition_path': member,
                        'parent_bytes': row['parent_bytes'], 'parent_sha256': row['parent_sha256'], 'role': 'production'})
        patches.extend(difflib.unified_diff(before.decode('utf-8').splitlines(True), raw.decode('utf-8').splitlines(True),
                       fromfile='E20/' + member, tofile=row['path']))
    if not production:
        raise ValueError('empty_delta')
    # 静态增量枚举不等于实际导入。新组须真的加载每个生产成员；所有组的
    # 已加载记录都必须对应准确作者件或父件，且作者检查自身也须维持原字节。
    expected_author = {row['parent_member']: row for row in production}
    for body in bodies:
        loaded = set()
        for row in body['loaded']:
            member = row['member']
            expected = expected_author.get(member) or parents.get(member)
            owner = 'E0021_author_delta' if member in expected_author else 'D146_frozen_member'
            if expected is None or row['sha256'] != expected['sha256'] or row['owner'] != owner:
                raise ValueError('loaded_source_identity:' + member)
            loaded.add(member)
        if not loaded or body is new and not set(expected_author) <= loaded:
            raise ValueError('production_not_actually_loaded_in_final_new_group')
        test_sources = body.get('author_test_sources')
        if not test_sources:
            raise ValueError('missing_actual_author_test_sources')
        for row in test_sources.values():
            path = Path(row['path'])
            if not path.resolve().is_relative_to((ROOT / 'tests').resolve()):
                raise ValueError('test_source_path_escape')
            raw = path.read_bytes()
            if (len(raw), digest(raw)) != (row['bytes'], row['sha256']):
                raise ValueError('changed_author_test_source:' + row['path'])
    binding = {'schema': 'e0021-production-member-binding/1', 'members': [
        {key: row[key] for key in ('path', 'bytes', 'sha256')} for row in production]}
    binding_sha = digest(canonical(binding))
    pack = PARENT / 'rules/e-development-mechanisms/0.2.4-rc1'
    rule, model = info(pack / 'rules.json'), info(pack / 'models.json')
    if (rule['sha256'] != 'ddf0cc68c96ff58c8359d4399a7644cac76882508b2cf8bfd31ff9a8bbd0a1ec'
            or model['sha256'] != '939ac3361ea43d1ca1aff37f99c0ea1532d7ccc89135734e90354c341ef94190'):
        raise ValueError('data_pack_changed')
    sys.path.insert(0, str(ROOT / 'tests'))
    from verification.e0021_metadata_values.prepare_metadata_materials import build
    materials = json.loads((TESTS / 'native-materials.json').read_bytes())
    if materials != build() or materials['schema'] != 'e0016-native-materials/1':
        raise ValueError('original_material_identity')
    cases = [case for group in materials['groups'] for case in group['cases']]
    counts = {purpose: sum(case['purpose'] == purpose for case in cases)
              for purpose in ('positive', 'normal', 'unsupported_guard')}
    if not cases or any(group.get('language') != 'python' for group in materials['groups']):
        raise ValueError('material_shape')
    for name in ('native-materials.json', 'native-expectation-notes.json'):
        with (DELIVERY / name).open('xb') as handle:
            handle.write((TESTS / name).read_bytes())
    with (RECORD / '准确父件源码差异.patch').open('x', encoding='utf-8', newline='') as handle:
        handle.writelines(patches)
    failures = []
    for path in sorted(RECORD.glob('run-*.json')):
        run = json.loads(path.read_bytes())
        if run['exit_code'] != 0 or run['timed_out']:
            label = path.stem.removeprefix('run-')
            source = RECORD / ('准确源码轻量验证-' + label + '.json')
            failures.append({'label': label, 'run': info(path), 'source_map': info(source) if source.exists() else None,
                             'log': info(RECORD / ('unit-' + label + '.log'))})
    write(RECORD / '父件保全与最终源码映射.json', {
        'schema': 'e0021-preservation-and-author-sources/1', 'baseline': info(RECORD / 'readonly-baseline.json'),
        'all_refs_rechecked': True, 'checked_file_count': len(baseline['files']), 'parent_member_count': 422,
        'parent_manifest': info(PARENT / 'composition-manifest.json'),
        'old_manifest': info(old / 'manifest.json'), 'old_archive': info(old / 'source.zip'),
        'production_binding': binding, 'production_members_sha256': binding_sha, 'production_mapping': mapping,
        'author_groups': validations, 'retained_failures': failures, 'new_independent_materials_read': False})
    members = list(production)
    for base, role in ((TESTS, 'author_verification'), (RECORD, 'author_record'), (DELIVERY, 'handoff')):
        for path in sorted(base.rglob('*')):
            if (not path.is_file() or path.suffix == '.pyc' or '__pycache__' in path.parts
                    or path.name in ('manifest.json', 'source.zip', '交接实际摘要.json')):
                continue
            if path.is_symlink() or not path.resolve().is_relative_to(base.resolve()):
                raise ValueError('archive_path_escape')
            row = info(path); row.update(role=role, change='new', parent_sha256=None); members.append(row)
    names = [row['path'] for row in members]
    if len(names) != len(set(names)) or any(name.startswith('runtime/') for name in names):
        raise ValueError('archive_set')
    archive = DELIVERY / 'source.zip'
    with zipfile.ZipFile(archive, 'x', zipfile.ZIP_DEFLATED) as handle:
        for row in sorted(members, key=lambda item: item['path']):
            item = zipfile.ZipInfo(row['path'], date_time=(2026, 11, 8, 0, 0, 0)); item.compress_type = zipfile.ZIP_DEFLATED
            handle.writestr(item, checked(row))
    with zipfile.ZipFile(archive) as handle:
        if len(handle.namelist()) != len(names) or set(handle.namelist()) != set(names):
            raise ValueError('zip_member_set')
        for row in members:
            raw = handle.read(row['path'])
            if (len(raw), digest(raw)) != (row['bytes'], row['sha256']):
                raise ValueError('zip_member_identity')
    manifest = {'schema': 'e-engine-author-increment/1', 'increment': 'E0021-I3-metadata-values',
        'candidate_name': 'e0021-i3', 'created_date': '2026-11-08', 'timezone': 'Asia/Shanghai',
        'working_root': ROOT.as_posix(), 'immutable_after_handoff': True, 'delta_only': True,
        'parent': {'native_composition': info(PARENT / 'composition-manifest.json'),
                   'actual_binding': parent_binding,
                   'E0020_manifest_sha256': info(old / 'manifest.json')['sha256'],
                   'E0020_archive_sha256': info(old / 'source.zip')['sha256']},
        'production_count': len(production), 'production_members_sha256': binding_sha,
        'production_binding_schema': binding['schema'],
        'production_binding_serialization': 'UTF-8 json.dumps(ensure_ascii=False,sort_keys=True,separators=(comma,colon),allow_nan=False); no BOM/final newline',
        'production_mapping': mapping, 'members': sorted(members, key=lambda row: row['path']), 'archive': info(archive),
        'explicit_pack': {'identity': 'e-development-mechanisms/0.2.4-rc1', 'rules': 4, 'models': 68,
            'unchanged_from_parent': True, 'new_pack_version': False, 'documents_in_archive': False,
            'rule_canonical_sha256': rule['sha256'], 'model_canonical_sha256': model['sha256'],
            'rule_document': rule, 'model_document': model, 'canonical_documents': [rule, model],
            'engine_stage_unchanged': '0.2.0-rc1', 'ABI_unchanged': 'security-native-i3-abi/1'},
        'validation': {'new': {'run': args.new_count, 'passed': args.new_count, 'failures': 0, 'errors': 0},
            'author_groups': validations, 'retained_failures': failures,
            'old_package_author_compatibility_passed': False, 'old_package_native_compatibility_executed': False,
            'historical_E16_failures': old_failures, 'original_native25_exempted': False,
            'source_lower_runs': 0, 'native_runs': 0, 'target_runs': 0, 'product_ai_calls': 0, 'Docker_commands': 0},
        'native_materials': info(DELIVERY / 'native-materials.json'),
        'native_expectation_notes': info(DELIVERY / 'native-expectation-notes.json'),
        'native_counts': {'groups': len(materials['groups']), 'cases': len(cases), **counts},
        'private_auxiliary_api': {'inherited_unchanged': True, 'entry': 'security_engine.rules.runner.analyze',
            'keyword': 'auxiliary_configs', 'type': 'tuple[AuxiliaryConfig,...]', 'automatic_path_reads': False},
        'diagnostics': {'inherited_unchanged': True, 'schema': 'e-eval-diag/1', 'events': 512, 'bytes': 524288,
                        'line_bytes': 8192, 'worker_and_collector_unchanged': True},
        'semantic_decisions': [{'id': 'CR-E0021-01', 'owner': 'M', 'scope': 'exact_composition_and_actual_two_chains', 'state': 'native_pending'},
            {'id': 'CR-E0021-02', 'owner': 'M', 'scope': 'historical_E16_author_incompatibility_not_native_exemption', 'state': 'preserved'}],
        'public_wire_changed': False, 'source_data_use': 'development_regression', 'private_bodies_included': False,
        'new_independent_materials_read': False, 'native_acceptance_owner': 'M',
        'original_resource_standard': {'available_ram_gib': 4, 'per_file_ms': 5000},
        'excluded_seal_output': (RECORD / '交接实际摘要.json').relative_to(ROOT).as_posix(),
        'handoff_note': 'Author-only; actual domain/password native effect remains unexecuted by E; no inherited scores'}
    write(DELIVERY / 'manifest.json', manifest)
    summary = {'manifest': info(DELIVERY / 'manifest.json'), 'archive': info(archive),
        'handoff': info(DELIVERY / 'E0021_交接与复验说明.md'), 'production': production,
        'production_members_sha256': binding_sha, 'archive_members_verified': len(members),
        'native_materials': manifest['native_materials'], 'native_expectation_notes': manifest['native_expectation_notes'],
        'native_counts': manifest['native_counts'], 'author_groups': validations,
        'readonly_refs_verified': len(baseline['files']), 'retained_failure_runs': len(failures)}
    write(RECORD / '交接实际摘要.json', summary)
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
