"""E0016准确父增量封存；原件只读、排除私有正文、只打包本轮明确作者资料。"""
import argparse
import difflib
from hashlib import sha256
import json
from pathlib import Path
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[3]
RECORD = Path(__file__).resolve().parent
DELIVERY = ROOT / '交付文档/引擎窗口/E0016_真实入口与跨文件修订'
REVISION = ROOT / 'engine_revisions/e0016_i3_0_2_4_rc1'
PARENT = ROOT / 'runtime/security/native-engine/v1/compositions/d142-primary-r1'
PARENT_SHA = '467279f5711c0b42f4348416b64164580f13eafe6aa39d840bc46bf4dc2fab61'
OLD_MANIFEST_SHA = '89b387804d8d5ce7b2c7e0e7bc63773d37444ffb4c8738fdc92836d34dd6699f'
OLD_ZIP_SHA = 'f4d70e5422293fd2c3ba2498dd7c9247c3341f85777422a4841c20515960e538'


def digest(raw):
    return sha256(raw).hexdigest()


def canonical(body):
    return json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')


def info(path):
    raw = path.read_bytes()
    return {'path': path.relative_to(ROOT).as_posix(), 'bytes': len(raw), 'sha256': digest(raw)}


def checked(row):
    raw = (ROOT / row['path']).read_bytes()
    if (len(raw), digest(raw)) != (row['bytes'], row['sha256']):
        raise ValueError('frozen_identity_changed:' + row['path'])
    return raw


def write_json(path, body):
    with path.open('x', encoding='utf-8', newline='\n') as handle:
        json.dump(body, handle, ensure_ascii=False, indent=2, allow_nan=False)
        handle.write('\n')


def report(label):
    path = RECORD / ('准确源码轻量验证-' + label + '.json')
    result = json.loads(path.read_text('utf-8'))
    run_path = RECORD / ('run-' + label + '.json')
    run = json.loads(run_path.read_text('utf-8'))
    if (result['parent_composition_sha256'] != PARENT_SHA or result['parent_only']
            or result['new']['failures'] or result['new']['errors'] or result['new']['skipped']
            or run['exit_code'] != 0 or run['timed_out']):
        raise ValueError('not_a_passed_exact_author_report:' + label)
    return result, {'source_map': info(path), 'run': info(run_path),
                    'log': info(RECORD / ('unit-' + label + '.log')),
                    'count': result['new']['run'], 'loaded_modules': len(result['loaded'])}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--author', required=True)
    parser.add_argument('--prior', required=True)
    args = parser.parse_args()
    outputs = ('manifest.json', 'source.zip', 'rule_pack.json', 'model_pack.json',
               'native-materials.json', 'native-expectation-notes.json')
    if any((DELIVERY / name).exists() for name in outputs) or (REVISION / 'rules').exists():
        raise FileExistsError('immutable_handoff_or_partial_outputs_exist')
    parent_raw = (PARENT / 'composition-manifest.json').read_bytes()
    if digest(parent_raw) != PARENT_SHA:
        raise ValueError('exact_D142_parent_changed')
    parent = json.loads(parent_raw)
    parents = {row['path']: row for row in parent['files']}
    if len(parents) != len(parent['files']):
        raise ValueError('duplicate_parent_member')
    parent_refs = []
    for row in parent['files']:
        current = info(PARENT / row['path'])
        if (current['bytes'], current['sha256']) != (row['bytes'], row['sha256']):
            raise ValueError('parent_member_changed:' + row['path'])
        parent_refs.append(current)
    baseline = json.loads((RECORD / 'baseline.json').read_text('utf-8'))
    for ref in (*baseline['inputs'], *baseline['maintenance_read_only']):
        checked(ref)
    checked(baseline['task_card'])
    checked(baseline['transition'])
    private_refs = [row['source_ref'] for row in baseline['approved_sources']]
    for ref in private_refs:
        checked(ref)
    approval_path = ROOT / 'runtime/d145/config-evidence/approval.json'
    approval = json.loads(approval_path.read_text('utf-8'))
    checked(approval['new_ref'])
    private_refs.append(approval['new_ref'])
    private_hashes = {row['sha256'] for row in private_refs}
    old = ROOT / '交付文档/引擎窗口/E0015_真实求值链修订'
    if info(old / 'manifest.json')['sha256'] != OLD_MANIFEST_SHA or info(old / 'source.zip')['sha256'] != OLD_ZIP_SHA:
        raise ValueError('old_E0015_changed')
    author, author_ref = report(args.author)
    prior, prior_ref = report(args.prior)
    if author['new']['run'] < 121 or prior['new']['run'] != 77:
        raise ValueError('final_verification_count')

    sys.path.insert(0, str(ROOT / 'tests'))
    from verification.e0016_semantics.frozen_projection import CandidateProjection
    projection = CandidateProjection(ROOT).install()
    try:
        from security_engine.development.catalogue_i3 import documents, catalogue, VERSION
        rule, model = documents()
        cat = catalogue()
        if VERSION != 'e-development-mechanisms/0.2.4-rc1' or len(cat.rules) != 4 or len(cat.models) != 68:
            raise ValueError('explicit_pack_identity')
        production, mapping, patches = [], [], []
        for member, (path, raw, raw_sha) in sorted(projection.author_members.items()):
            if (author['author_members'].get(member, {}).get('sha256') != raw_sha
                    or prior['author_members'].get(member, {}).get('sha256') != raw_sha):
                raise ValueError('source_changed_after_final_verification:' + member)
            row, original = info(path), parents.get(member)
            before = (PARENT / member).read_bytes() if original else b''
            if original and before == raw:
                raise ValueError('unchanged_member_in_delta:' + member)
            row.update(role='production', change='modified' if original else 'new',
                       parent_member=member, parent_sha256=original['sha256'] if original else None)
            production.append(row)
            mapping.append({'archive_path': row['path'], 'composition_path': member,
                            'role': 'production', 'parent_sha256': row['parent_sha256']})
            patches.extend(difflib.unified_diff(before.decode('utf-8').splitlines(True), raw.decode('utf-8').splitlines(True),
                           fromfile='D142/' + member, tofile=row['path']))
        if len(production) != 14:
            raise ValueError('production_count')
        version, rule_sha, model_sha = VERSION, cat.rule_sha, cat.model_sha
    finally:
        projection.close()
    write_json(DELIVERY / 'rule_pack.json', rule)
    write_json(DELIVERY / 'model_pack.json', model)
    pack_members = []
    pack_root = REVISION / 'rules/e-development-mechanisms/0.2.4-rc1'
    pack_root.mkdir(parents=True)
    for name, body, expected in (('rules.json', rule, rule_sha), ('models.json', model, model_sha)):
        raw = canonical(body)
        if digest(raw) != expected:
            raise ValueError('canonical_pack_mismatch')
        path = pack_root / name
        with path.open('xb') as handle:
            handle.write(raw)
        row = info(path)
        row.update(role='development_pack', change='new', parent_sha256=None)
        pack_members.append(row)
        mapping.append({'archive_path': row['path'],
                        'composition_path': 'rules/e-development-mechanisms/0.2.4-rc1/' + name,
                        'role': 'development_pack', 'parent_sha256': None})
    tests = ROOT / 'tests/verification/e0016_semantics'
    for name in ('native-materials.json', 'native-expectation-notes.json'):
        with (DELIVERY / name).open('xb') as handle:
            handle.write((tests / name).read_bytes())
    material = json.loads((DELIVERY / 'native-materials.json').read_text('utf-8'))
    counts = [{'language': g['name'], 'source_files': len(g['files']), 'source_bytes': sum(f['bytes'] for f in g['files']),
               'context_files': len(g['context_files']), 'context_bytes': sum(f['bytes'] for f in g['context_files']),
               'cases': len(g['cases']), **{kind: sum(c['purpose'] == kind for c in g['cases'])
               for kind in ('positive', 'normal', 'unsupported_guard')}} for g in material['groups']]
    if sum(row['cases'] for row in counts) != 25:
        raise ValueError('native_material_count')
    binding = {'schema': 'e0016-production-member-binding/1', 'members': [
        {key: row[key] for key in ('path', 'bytes', 'sha256')} for row in sorted(production, key=lambda r: r['path'])]}
    production_sha = digest(canonical(binding))
    with (RECORD / '准确父件源码差异.patch').open('x', encoding='utf-8', newline='') as handle:
        handle.writelines(patches)
    failures = []
    for path in sorted(RECORD.glob('run-*.json')):
        run = json.loads(path.read_text('utf-8'))
        if run['exit_code'] != 0 or run['timed_out']:
            label = path.stem.removeprefix('run-')
            result_path = RECORD / ('准确源码轻量验证-' + label + '.json')
            result = json.loads(result_path.read_text('utf-8')) if result_path.exists() else None
            failures.append({'label': label, 'run': info(path), 'log': info(RECORD / ('unit-' + label + '.log')),
                             'run_count': result['new']['run'] if result else None,
                             'failures': len(result['new']['failures']) if result else None,
                             'errors': len(result['new']['errors']) if result else None})
    write_json(RECORD / '父件与只读材料保全.json', {
        'schema': 'e0016-frozen-identity-preservation/1', 'parent_manifest': info(PARENT / 'composition-manifest.json'),
        'parent_members': parent_refs, 'maintenance_read_only': baseline['maintenance_read_only'],
        'E0015_manifest': info(old / 'manifest.json'), 'E0015_archive': info(old / 'source.zip'),
        'approved_source_refs': [row['source_ref'] for row in baseline['approved_sources']],
        'config_approval': info(approval_path), 'approved_config_ref': approval['new_ref'],
        'data_use': 'development_regression', 'private_bodies_included': False,
        'new_independent_materials_read': False, 'target_execution': False})
    write_json(RECORD / '包与材料摘要.json', {'identity': version,
        'rule_canonical_sha256': rule_sha, 'model_canonical_sha256': model_sha,
        'production_binding': binding, 'production_members_sha256': production_sha,
        'production_mapping': mapping, 'native_counts': counts,
        'final_author': author_ref, 'prior_assertion_checks': prior_ref, 'retained_failures': failures})
    members = [*production, *pack_members]
    for base, role in ((tests, 'author_verification'), (RECORD, 'author_record'), (DELIVERY, 'handoff')):
        for path in sorted(base.rglob('*')):
            if (not path.is_file() or path.suffix == '.pyc' or '__pycache__' in path.parts
                    or path.name in ('manifest.json', 'source.zip')
                    or any(part.startswith('before') for part in path.relative_to(base).parts)):
                continue
            row = info(path)
            row.update(role=role, change='new', parent_sha256=None)
            members.append(row)
    names = [row['path'] for row in members]
    if len(names) != len(set(names)) or any(row['sha256'] in private_hashes or row['path'].startswith('runtime/') for row in members):
        raise ValueError('archive_member_set_or_private_original')
    archive = DELIVERY / 'source.zip'
    with zipfile.ZipFile(archive, 'x', zipfile.ZIP_DEFLATED) as handle:
        for row in sorted(members, key=lambda row: row['path']):
            handle.writestr(row['path'], checked({k: row[k] for k in ('path', 'bytes', 'sha256')}))
    with zipfile.ZipFile(archive) as handle:
        if set(handle.namelist()) != set(names) or len(handle.namelist()) != len(names):
            raise ValueError('archive_member_set')
        for row in members:
            raw = handle.read(row['path'])
            if (len(raw), digest(raw)) != (row['bytes'], row['sha256']):
                raise ValueError('archive_member_identity')
    manifest = {'schema': 'e-engine-author-increment/1', 'increment': 'E0016-I3-entry-and-value-flow',
        'candidate_name': 'e0016-i3', 'created_date': '2026-11-07', 'timezone': 'Asia/Shanghai',
        'immutable_after_handoff': True, 'working_root': ROOT.as_posix(), 'delta_only': True,
        'parent': {'native_composition': info(PARENT / 'composition-manifest.json'),
                   'E0015_manifest_sha256': OLD_MANIFEST_SHA, 'E0015_archive_sha256': OLD_ZIP_SHA},
        'production_count': len(production), 'production_members_sha256': production_sha,
        'production_binding_schema': binding['schema'],
        'production_binding_serialization': 'UTF-8 json.dumps(ensure_ascii=False,sort_keys=True,separators=(comma,colon),allow_nan=False); no BOM or final newline',
        'production_mapping': mapping, 'members': sorted(members, key=lambda row: row['path']), 'archive': info(archive),
        'explicit_pack': {'identity': version, 'rules': 4, 'models': 68,
            'rule_canonical_sha256': rule_sha, 'model_canonical_sha256': model_sha,
            'rule_document': info(DELIVERY / 'rule_pack.json'), 'model_document': info(DELIVERY / 'model_pack.json'),
            'canonical_documents': [info(pack_root / name) for name in ('rules.json', 'models.json')],
            'engine_stage_unchanged': '0.2.0-rc1', 'ABI_unchanged': 'security-native-i3-abi/1'},
        'native_materials': info(DELIVERY / 'native-materials.json'),
        'native_expectation_notes': info(DELIVERY / 'native-expectation-notes.json'), 'native_counts': counts,
        'validation': {'new': {'run': author_ref['count'], 'passed': author_ref['count'], 'failures': 0, 'errors': 0},
            'final_author': author_ref, 'prior_assertion_checks': prior_ref, 'retained_failures': failures,
            'old_package_native_compatibility_executed': False, 'source_lower_runs': 0, 'native_runs': 0,
            'target_runs': 0, 'product_ai_calls': 0, 'Docker_commands': 0, 'host_python': author['host_python']},
        'private_auxiliary_api': {'factory': 'security_engine.rules.config_inputs.AuxiliaryConfig(logical_path, content, sha256)',
            'entry': 'security_engine.rules.runner.analyze', 'keyword': 'auxiliary_configs', 'type': 'tuple[AuxiliaryConfig,...]',
            'default': [], 'files': 16, 'file_bytes': 65536, 'total_bytes': 1048576,
            'xml_depth': 16, 'xml_nodes': 1024, 'xml_classes': 64, 'automatic_path_reads': False},
        'diagnostics': {'capture_signature_changed': False, 'schema': 'e-eval-diag/1', 'events': 512,
                        'bytes': 524288, 'line_bytes': 8192, 'first_stop_contexts_maximum': 8},
        'semantic_decisions': [{'id': 'CR-E0016-01', 'state': 'M_approved_exact_archive_config_evidence_only',
             'approval': info(approval_path), 'unknown_is_not_unique': True,
             'possible_candidates_cannot_fill_original_misses': True}],
        'source_data_use': 'development_regression', 'private_bodies_included': False,
        'new_independent_materials_read': False, 'public_wire_changed': False, 'native_acceptance_owner': 'M',
        'handoff_note': 'Author-only checks; real original 10 misses/12 positive gates and old-pack native compatibility unexecuted by E; exact snapshot immutable after handoff'}
    write_json(DELIVERY / 'manifest.json', manifest)
    print(json.dumps({'manifest': info(DELIVERY / 'manifest.json'), 'archive': info(archive),
        'native_materials': manifest['native_materials'], 'notes': manifest['native_expectation_notes'],
        'production_count': len(production), 'production_members_sha256': production_sha,
        'members': len(members), 'author_checks': author_ref['count'], 'prior_checks': prior_ref['count'],
        'rule_canonical_sha256': rule_sha, 'model_canonical_sha256': model_sha}, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
