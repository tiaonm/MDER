"""只封存准确D145父的E0017增量；逐件复核、保失败、不携带目标正文。"""
from pathlib import Path
from hashlib import sha256
import difflib
import json
import zipfile

ROOT = Path(__file__).resolve().parents[3]
RECORD = Path(__file__).resolve().parent
DELIVERY = ROOT / '交付文档/引擎窗口/E0017_Python真实链路'
REVISION = ROOT / 'engine_revisions/e0017_python_flow_rc1'
TESTS = ROOT / 'tests/verification/e0017_python_flow'
PARENT = ROOT / 'runtime/security/native-engine/v1/compositions/d145-primary-r1'
PARENT_SHA = '5124ef75abb73ab646b007a4a27523060a7124ce880ed8f62ce61ff50c6e401c'


def digest(raw):
    return sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False).encode('utf-8')


def info(path):
    raw = path.read_bytes()
    return {'path': path.relative_to(ROOT).as_posix(), 'bytes': len(raw), 'sha256': digest(raw)}


def checked(row):
    path = ROOT / row['path']
    raw = path.read_bytes()
    if (len(raw), digest(raw)) != (row['bytes'], row['sha256']):
        raise ValueError('readonly_or_verified_identity_changed:' + row['path'])
    return raw


def write(path, value):
    with path.open('x', encoding='utf-8', newline='\n') as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2, allow_nan=False)
        handle.write('\n')


def report(label, count):
    path = RECORD / ('准确源码轻量验证-' + label + '.json')
    body = json.loads(path.read_bytes())
    run_path = RECORD / ('run-' + label + '.json')
    run = json.loads(run_path.read_bytes())
    status = body['new']
    if (body['parent_composition_sha256'] != PARENT_SHA or body['parent_only']
            or status['run'] != count or status['failures'] or status['errors'] or status['skipped']
            or run['exit_code'] != 0 or run['timed_out']):
        raise ValueError('not_exact_passed_author_run:' + label)
    return body, {'count': count, 'source_map': info(path), 'run': info(run_path),
                  'log': info(RECORD / ('unit-' + label + '.log'))}


def main():
    if any((DELIVERY / name).exists() for name in ('manifest.json', 'source.zip',
                                                  'native-materials.json', 'native-expectation-notes.json')):
        raise FileExistsError('immutable_handoff_or_partial_outputs_exist')
    parent_raw = (PARENT / 'composition-manifest.json').read_bytes()
    if digest(parent_raw) != PARENT_SHA:
        raise ValueError('wrong_D145_parent')
    parent = json.loads(parent_raw)
    parents = {row['path']: row for row in parent['files']}
    if len(parents) != len(parent['files']):
        raise ValueError('duplicate_parent_member')
    baseline = json.loads((RECORD / 'readonly-baseline.json').read_bytes())
    for row in baseline['files']:
        checked(row)
    # 全部父成员另核，不能以旧检查或单个manifest身份替代实际文件。
    for name, row in parents.items():
        raw = (PARENT / name).read_bytes()
        if (len(raw), digest(raw)) != (row['bytes'], row['sha256']):
            raise ValueError('parent_member_changed:' + name)
    old = ROOT / '交付文档/引擎窗口/E0016_真实入口与跨文件修订'
    if (info(old / 'manifest.json')['sha256'] != '366b5ddbea50989e8468bf4ca9f265c2bf44638536c5a643a4f0463ec6b96a6e'
            or info(old / 'source.zip')['sha256'] != 'f7bceee6bb103ba43653ac1418dc07af762bf76a4d000b43edf63b4bb191ddf6'):
        raise ValueError('old_E0016_identity_changed')

    scope = json.loads((ROOT / 'runtime/d145/targeted/evaluation-scope.json').read_bytes())
    private_refs = []
    for project in scope['projects']:
        for source in (*project['files'], *project['auxiliary_files']):
            ref = source['source_ref']
            path = Path(ref['path'])
            path = path if path.is_absolute() else ROOT / path
            current = info(path)
            if (current['bytes'], current['sha256']) != (ref['bytes'], ref['sha256']):
                raise ValueError('approved_source_changed')
            private_refs.append(current)
    if len(private_refs) != 22:
        raise ValueError('explicit_approved_source_count')
    private_hashes = {row['sha256'] for row in private_refs}
    author, author_ref = report('final-author-01', 77)
    prior, prior_ref = report('final-prior-E16-01', 140)
    older, older_ref = report('prior-E15-01', 77)
    production, mapping, patches = [], [], []
    for path in sorted((REVISION / 'security_engine').rglob('*.py')):
        if path.is_symlink() or not path.resolve().is_relative_to(REVISION.resolve()):
            raise ValueError('production_path_escape')
        member, raw, row = path.relative_to(REVISION).as_posix(), path.read_bytes(), info(path)
        for result in (author, prior, older):
            if result['author_members'].get(member, {}).get('sha256') != row['sha256']:
                raise ValueError('source_changed_after_final_run:' + member)
        before_row = parents.get(member)
        before = (PARENT / member).read_bytes() if before_row else b''
        if before == raw:
            raise ValueError('unchanged_source_in_delta:' + member)
        # 生产算法不得按已披露项目名设置特例；目标正文不进入新源码。
        if any(word in raw.lower() for word in (b'dsvpwa', b'nodebazaar')) or row['sha256'] in private_hashes:
            raise ValueError('target_specific_production_delta')
        row.update(role='production', change='modified' if before_row else 'new',
                   parent_member=member, parent_sha256=before_row['sha256'] if before_row else None)
        production.append(row)
        mapping.append({'archive_path': row['path'], 'composition_path': member, 'role': 'production',
                        'parent_sha256': row['parent_sha256']})
        patches.extend(difflib.unified_diff(before.decode('utf-8').splitlines(True), raw.decode('utf-8').splitlines(True),
                       fromfile='D145/' + member, tofile=row['path']))
    if len(production) != 5:
        raise ValueError('explicit_production_count')
    pack = PARENT / 'rules/e-development-mechanisms/0.2.4-rc1'
    rule, model = info(pack / 'rules.json'), info(pack / 'models.json')
    if (rule['sha256'] != 'ddf0cc68c96ff58c8359d4399a7644cac76882508b2cf8bfd31ff9a8bbd0a1ec'
            or model['sha256'] != '939ac3361ea43d1ca1aff37f99c0ea1532d7ccc89135734e90354c341ef94190'):
        raise ValueError('unchanged_pack_identity')
    for name in ('native-materials.json', 'native-expectation-notes.json'):
        with (DELIVERY / name).open('xb') as handle:
            handle.write((TESTS / name).read_bytes())
    material = json.loads((DELIVERY / 'native-materials.json').read_bytes())
    counts = {purpose: sum(case['purpose'] == purpose for group in material['groups'] for case in group['cases'])
              for purpose in ('positive', 'normal', 'unsupported_guard')}
    if len(material['groups']) != 6 or counts != {'positive': 4, 'normal': 4, 'unsupported_guard': 4}:
        raise ValueError('original_material_counts')
    binding = {'schema': 'e0017-production-member-binding/1', 'members': [
        {key: row[key] for key in ('path', 'bytes', 'sha256')} for row in sorted(production, key=lambda row: row['path'])]}
    binding_sha = digest(canonical(binding))
    with (RECORD / '准确父件源码差异.patch').open('x', encoding='utf-8', newline='') as handle:
        handle.writelines(patches)
    failures = []
    for path in sorted(RECORD.glob('run-*.json')):
        run = json.loads(path.read_bytes())
        if run['exit_code'] != 0 or run['timed_out']:
            label = path.stem.removeprefix('run-')
            result = json.loads((RECORD / ('准确源码轻量验证-' + label + '.json')).read_bytes())
            failures.append({'label': label, 'run': info(path), 'log': info(RECORD / ('unit-' + label + '.log')),
                             'count': result['new']['run'], 'failures': len(result['new']['failures']),
                             'errors': len(result['new']['errors'])})
    write(RECORD / '父件与只读材料保全.json', {
        'schema': 'e0017-frozen-identity-preservation/1', 'checked_file_count': len(baseline['files']),
        'baseline': info(RECORD / 'readonly-baseline.json'), 'all_refs_rechecked': True,
        'parent_manifest': info(PARENT / 'composition-manifest.json'), 'parent_member_count': len(parents),
        'E0016_manifest': info(old / 'manifest.json'), 'E0016_archive': info(old / 'source.zip'),
        'approved_source_refs': private_refs, 'private_bodies_included': False,
        'new_independent_materials_read': False, 'data_use': 'development_regression'})
    write(RECORD / '包与材料摘要.json', {'candidate_name': 'e0017-i3', 'production_binding': binding,
        'production_members_sha256': binding_sha, 'production_mapping': mapping,
        'explicit_pack_inherited': [rule, model], 'final_author': author_ref,
        'prior_E0016': prior_ref, 'prior_E0015': older_ref, 'native_counts': counts, 'retained_failures': failures})
    members = list(production)
    for base, role in ((TESTS, 'author_verification'), (RECORD, 'author_record'), (DELIVERY, 'handoff')):
        for path in sorted(base.rglob('*')):
            if (not path.is_file() or path.suffix == '.pyc' or '__pycache__' in path.parts
                    or path.name in ('source.zip', 'manifest.json')):
                continue
            if path.is_symlink() or not path.resolve().is_relative_to(base.resolve()):
                raise ValueError('archive_path_escape')
            row = info(path)
            row.update(role=role, change='new', parent_sha256=None)
            members.append(row)
    names = [row['path'] for row in members]
    if (len(names) != len(set(names)) or any(row['path'].startswith('runtime/')
            or row['sha256'] in private_hashes for row in members)):
        raise ValueError('archive_set_or_private_original')
    archive = DELIVERY / 'source.zip'
    with zipfile.ZipFile(archive, 'x', zipfile.ZIP_DEFLATED) as handle:
        for row in sorted(members, key=lambda row: row['path']):
            handle.writestr(row['path'], checked(row))
    with zipfile.ZipFile(archive) as handle:
        if len(handle.namelist()) != len(names) or set(handle.namelist()) != set(names):
            raise ValueError('archive_member_set')
        for row in members:
            raw = handle.read(row['path'])
            if (len(raw), digest(raw)) != (row['bytes'], row['sha256']):
                raise ValueError('archive_member_identity')
    manifest = {'schema': 'e-engine-author-increment/1', 'increment': 'E0017-I3-python-real-flow',
        'candidate_name': 'e0017-i3', 'created_date': '2026-11-07', 'timezone': 'Asia/Shanghai',
        'immutable_after_handoff': True, 'working_root': ROOT.as_posix(), 'delta_only': True,
        'parent': {'native_composition': info(PARENT / 'composition-manifest.json'),
                   'E0016_manifest_sha256': info(old / 'manifest.json')['sha256'],
                   'E0016_archive_sha256': info(old / 'source.zip')['sha256']},
        'production_count': len(production), 'production_members_sha256': binding_sha,
        'production_binding_schema': binding['schema'],
        'production_binding_serialization': 'UTF-8 json.dumps(ensure_ascii=False,sort_keys=True,separators=(comma,colon),allow_nan=False); no BOM/final newline',
        'production_mapping': mapping, 'members': sorted(members, key=lambda row: row['path']), 'archive': info(archive),
        'explicit_pack': {'identity': 'e-development-mechanisms/0.2.4-rc1', 'rules': 4, 'models': 68,
            'unchanged_from_parent': True, 'new_pack_version': False, 'documents_in_archive': False,
            'rule_canonical_sha256': rule['sha256'], 'model_canonical_sha256': model['sha256'],
            'rule_document': rule, 'model_document': model, 'canonical_documents': [rule, model],
            'engine_stage_unchanged': '0.2.0-rc1', 'ABI_unchanged': 'security-native-i3-abi/1'},
        'native_materials': info(DELIVERY / 'native-materials.json'),
        'native_expectation_notes': info(DELIVERY / 'native-expectation-notes.json'),
        'native_counts': {'groups': 6, 'cases': 12, **counts},
        'validation': {'new': {'run': 77, 'passed': 77, 'failures': 0, 'errors': 0},
            'final_author': author_ref, 'prior_E0016': prior_ref, 'prior_E0015': older_ref,
            'retained_failures': failures, 'host_python': author['host_python'],
            'old_package_native_compatibility_executed': False, 'source_lower_runs': 0,
            'native_runs': 0, 'target_runs': 0, 'product_ai_calls': 0, 'Docker_commands': 0},
        'private_auxiliary_api': {'inherited_unchanged': True,
            'entry': 'security_engine.rules.runner.analyze', 'keyword': 'auxiliary_configs',
            'type': 'tuple[AuxiliaryConfig,...]', 'automatic_path_reads': False},
        'diagnostics': {'capture_signature_changed': False, 'schema': 'e-eval-diag/1', 'events': 512,
                        'bytes': 524288, 'line_bytes': 8192, 'first_stop_contexts_maximum': 8},
        'semantic_decisions': [{'id': 'CR-E0017-01', 'owner': 'M', 'scope': 'exact_source_composition'},
            {'id': 'CR-E0017-02', 'owner': 'M', 'scope': 'explicit_group_language_and_per_case_job_isolation',
             'state': 'M_accepted_material_mapping_not_native_pass', 'decision': info(RECORD / 'M材料接线裁定.md')},
            {'id': 'CR-E0017-03', 'owner': 'M', 'scope': 'real_five_and_original_passes_then_compatibility'}],
        'source_data_use': 'development_regression', 'private_bodies_included': False,
        'new_independent_materials_read': False, 'public_wire_changed': False,
        'native_acceptance_owner': 'M', 'original_resource_standard': {'available_ram_gib': 4, 'per_file_ms': 5000},
        'handoff_note': 'Author-only; actual original five misses, native compatibility and independent evidence remain unexecuted by E; no old score inheritance'}
    write(DELIVERY / 'manifest.json', manifest)
    print(json.dumps({'manifest': info(DELIVERY / 'manifest.json'), 'archive': info(archive),
        'handoff': info(DELIVERY / 'E0017_交接与复验说明.md'),
        'native_materials': manifest['native_materials'], 'native_expectation_notes': manifest['native_expectation_notes'],
        'production_count': len(production), 'production_members_sha256': binding_sha, 'archive_members_verified': len(members),
        'author_checks': 77, 'prior_E0016': 140, 'prior_E0015': 77, 'retained_failure_runs': len(failures)},
        ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
