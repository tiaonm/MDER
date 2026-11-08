"""封存E0015准确父件增量；只打包明确作者资料，不解析/执行目标源码。"""
import difflib
from hashlib import sha256
import json
from pathlib import Path
import sys
import zipfile


ROOT = Path(__file__).resolve().parents[3]
RECORD = ROOT / '实施记录/引擎窗口/E0015_真实求值链修订'
DELIVERY = ROOT / '交付文档/引擎窗口/E0015_真实求值链修订'
PARENT = ROOT / 'runtime/security/native-engine/v1/compositions/d141-i3-r1'
PARENT_SHA = '6b5b73969264f3e9baa2a65d590385100af8a2144b457d7f9212e3214e5b50e2'
OLD_MANIFEST_SHA = '488f63a1f92c524234072f3722953d99064f4d04dfcfc6a79d495c86c90a5aeb'
OLD_ZIP_SHA = '4f34bf6896cc9cf4b043628d81386bdee7eab723fadbb2e3633455bbd49622cd'


def digest(raw):
    return sha256(raw).hexdigest()


def checked(path, expected, size=None):
    raw = path.read_bytes()
    if digest(raw) != expected or (size is not None and len(raw) != size):
        raise ValueError('frozen_identity_changed:' + path.as_posix())
    return raw


def info(path):
    raw = path.read_bytes()
    return {'path': path.relative_to(ROOT).as_posix(), 'bytes': len(raw), 'sha256': digest(raw)}


def write_json(path, body):
    # 独占创建；已交接文件不可覆盖，失败也保留现场，不自动再封一遍。
    with path.open('x', encoding='utf-8', newline='\n') as handle:
        json.dump(body, handle, ensure_ascii=False, indent=2, allow_nan=False)
        handle.write('\n')


def main():
    outputs = ('manifest.json', 'source.zip', 'rule_pack.json', 'model_pack.json',
               'native-materials.json', 'native-expectation-notes.json')
    if any((DELIVERY / name).exists() for name in outputs):
        raise FileExistsError('immutable_handoff_or_partial_output_exists')
    parent_raw = checked(PARENT / 'composition-manifest.json', PARENT_SHA)
    document = json.loads(parent_raw)
    parents = {row['path']: row for row in document['files']}
    if len(parents) != len(document['files']):
        raise ValueError('duplicate_parent_member')
    protected = []
    for name, row in sorted(parents.items()):
        if name.startswith('security_engine/') and name.endswith('.py'):
            checked(PARENT / name, row['sha256'], row['bytes'])
            protected.append(info(PARENT / name))
    if len(protected) != 77:
        raise ValueError('unexpected_parent_E_member_count')
    old = ROOT / '交付文档/引擎窗口/E0014_通用语义修订'
    checked(old / 'manifest.json', OLD_MANIFEST_SHA)
    checked(old / 'source.zip', OLD_ZIP_SHA)

    # 只按先前获准的精确source_ref重核大小与SHA，绝不打开参考标签或复制源码正文。
    source_identity = json.loads((RECORD / '获准源码身份核对.json').read_text('utf-8'))
    checked(ROOT / source_identity['scope_ref'], source_identity['scope_sha256'])
    if source_identity['source_count'] != 13 or source_identity['reference_labels_read']:
        raise ValueError('source_access_boundary_changed')
    sources = []
    for row in source_identity['files']:
        ref = row['source_ref']
        checked(ROOT / ref['path'], ref['sha256'], ref['bytes'])
        sources.append(ref)
    if len(sources) != 13:
        raise ValueError('source_count_changed')
    private_hashes = {row['sha256'] for row in sources}

    result = json.loads((RECORD / '准确源码轻量验证-author-02.json').read_text('utf-8'))
    run = json.loads((RECORD / 'run-author-02.json').read_text('utf-8'))
    if (result['parent_composition_sha256'] != PARENT_SHA or result['new']['run'] != 81
            or result['new']['failures'] or result['new']['errors'] or result['new']['skipped']
            or run['exit_code'] != 0 or run['timed_out'] or len(result['loaded']) != 89):
        raise ValueError('final_author_result_not_exact')
    sys.path.insert(0, str(ROOT / 'tests'))
    from verification.e0015_semantics.frozen_projection import CandidateProjection, AUTHORS
    projection = CandidateProjection(ROOT).install()
    try:
        from security_engine.development.catalogue_i3 import documents, VERSION, catalogue
        rule, model = documents()
        cat = catalogue()
        if VERSION != 'e-development-mechanisms/0.2.3-rc1' or len(cat.rules) != 4 or len(cat.models) != 56:
            raise ValueError('explicit_pack_identity_changed')
        production, patches = [], []
        for relative in AUTHORS:
            name = 'security_engine/' + relative
            path = ROOT / 'src' / name
            row = info(path)
            if result['author_members'][name]['sha256'] != row['sha256']:
                raise ValueError('source_changed_after_final_run:' + name)
            previous, original = '', parents.get(name)
            if original:
                before = checked(PARENT / name, original['sha256'], original['bytes'])
                if before == path.read_bytes():
                    raise ValueError('not_an_actual_delta:' + name)
                previous = before.decode('utf-8')
            row.update(role='production', change='modified' if original else 'new',
                       parent_sha256=original['sha256'] if original else None)
            production.append(row)
            patches.extend(difflib.unified_diff(previous.splitlines(True),
                           path.read_text('utf-8').splitlines(True),
                           fromfile='D141/' + name, tofile=row['path']))
        if len(production) != 12:
            raise ValueError('production_member_count')
        # 公共包仍从准确父清单导入；这里只计算封闭数据包，不调用解析器、求解器或模型服务。
        write_json(DELIVERY / 'rule_pack.json', rule)
        write_json(DELIVERY / 'model_pack.json', model)
        pack_version, rule_sha, model_sha = VERSION, cat.rule_sha, cat.model_sha
    finally:
        projection.close()

    test_root = ROOT / 'tests/verification/e0015_semantics'
    for name in ('native-materials.json', 'native-expectation-notes.json'):
        with (DELIVERY / name).open('xb') as handle:
            handle.write((test_root / name).read_bytes())
    material = json.loads((DELIVERY / 'native-materials.json').read_text('utf-8'))
    material_counts = []
    for group in material['groups']:
        counts = {kind: sum(c['purpose'] == kind for c in group['cases'])
                  for kind in ('positive', 'normal', 'unsupported_guard')}
        material_counts.append({'language': group['name'], 'files': len(group['files']),
                                'bytes': sum(f['bytes'] for f in group['files']),
                                'cases': len(group['cases']), **counts})
    if (sum(g['files'] for g in material_counts), sum(g['cases'] for g in material_counts)) != (32, 12):
        raise ValueError('author_native_material_count_changed')
    with (RECORD / '准确父件源码差异.patch').open('x', encoding='utf-8', newline='') as handle:
        handle.writelines(patches)
    body = {'schema': 'e0015-production-member-binding/1',
            'members': [{key: row[key] for key in ('path', 'bytes', 'sha256')}
                        for row in sorted(production, key=lambda row: row['path'])]}
    production_sha = digest(json.dumps(body, ensure_ascii=False, sort_keys=True,
                                      separators=(',', ':'), allow_nan=False).encode('utf-8'))
    write_json(RECORD / '父件与获准来源保全.json', {
        'schema': 'e0015-frozen-identity-preservation/1',
        'parent_manifest': info(PARENT / 'composition-manifest.json'),
        'parent_E_python_members': protected, 'parent_E_python_count': len(protected),
        'E0014_manifest': info(old / 'manifest.json'), 'E0014_archive': info(old / 'source.zip'),
        'approved_sources': sources, 'approved_source_count': len(sources),
        'reference_labels_read': False, 'private_bodies_included': False,
        'source_execution': False, 'data_use': 'development_regression'})
    write_json(RECORD / '包与材料摘要.json', {
        'identity': pack_version, 'rule_canonical_sha256': rule_sha,
        'model_canonical_sha256': model_sha, 'production_members_sha256': production_sha,
        'production_binding_schema': body['schema'], 'material_counts': material_counts,
        'native_materials': info(DELIVERY / 'native-materials.json'),
        'native_expectation_notes': info(DELIVERY / 'native-expectation-notes.json'),
        'rules': info(DELIVERY / 'rule_pack.json'), 'models': info(DELIVERY / 'model_pack.json')})

    members = list(production)
    for base, role in ((test_root, 'author_verification'), (RECORD, 'author_record'), (DELIVERY, 'handoff')):
        for path in sorted(base.rglob('*')):
            if (not path.is_file() or '__pycache__' in path.parts or path.suffix == '.pyc'
                    or any(part.startswith('before') for part in path.relative_to(base).parts)
                    or path.name in ('manifest.json', 'source.zip')):
                continue
            row = info(path)
            row.update(role=role, change='new', parent_sha256=None)
            members.append(row)
    names = [row['path'] for row in members]
    if len(names) != len(set(names)):
        raise ValueError('duplicate_archive_member')
    # SHA原件相同与runtime路径均拒入；元数据引用不等于复制被引用正文。
    if any(row['sha256'] in private_hashes or row['path'].startswith('runtime/') for row in members):
        raise ValueError('private_original_must_not_be_packaged')
    archive = DELIVERY / 'source.zip'
    with zipfile.ZipFile(archive, 'x', zipfile.ZIP_DEFLATED) as handle:
        for row in sorted(members, key=lambda row: row['path']):
            raw = checked(ROOT / row['path'], row['sha256'], row['bytes'])
            handle.writestr(row['path'], raw)
    with zipfile.ZipFile(archive) as handle:
        if set(handle.namelist()) != set(names) or len(handle.namelist()) != len(names):
            raise ValueError('archive_member_set')
        for row in members:
            raw = handle.read(row['path'])
            if (len(raw), digest(raw)) != (row['bytes'], row['sha256']):
                raise ValueError('archive_member_identity')
    manifest = {
        'schema': 'e-engine-author-increment/1', 'increment': 'E0015-I3-evaluation-chains',
        'candidate_name': 'e0015-i3', 'created_date': '2026-11-07', 'timezone': 'Asia/Shanghai',
        'immutable_after_handoff': True, 'working_root': ROOT.as_posix(),
        'parent': {'E0014_manifest_sha256': OLD_MANIFEST_SHA, 'E0014_archive_sha256': OLD_ZIP_SHA,
                   'native_composition': info(PARENT / 'composition-manifest.json')},
        'delta_only': True, 'production_count': len(production),
        'production_members_sha256': production_sha, 'production_binding_schema': body['schema'],
        'production_binding_serialization': 'UTF-8 json.dumps(ensure_ascii=False,sort_keys=True,separators=(comma,colon),allow_nan=False); no BOM or final newline',
        'members': sorted(members, key=lambda row: row['path']), 'archive': info(archive),
        'explicit_pack': {'identity': pack_version, 'rules': 4, 'models': 56,
                         'rule_canonical_sha256': rule_sha, 'model_canonical_sha256': model_sha,
                         'rule_document': info(DELIVERY / 'rule_pack.json'),
                         'model_document': info(DELIVERY / 'model_pack.json'),
                         'engine_stage_unchanged': '0.2.0-rc1'},
        'native_materials': info(DELIVERY / 'native-materials.json'),
        'native_expectation_notes': info(DELIVERY / 'native-expectation-notes.json'),
        'native_case_isolation': 'each_case_files_is_a_separate_job_project',
        'native_material_counts': material_counts,
        'validation': {'new': {'run': 81, 'passed': 81, 'failures': 0, 'errors': 0},
                       'legacy_reexecuted': False, 'compatibility_claim': False,
                       'log': info(RECORD / 'unit-author-02.log'),
                       'run': info(RECORD / 'run-author-02.json'),
                       'source_map': info(RECORD / '准确源码轻量验证-author-02.json'),
                       'loaded_modules': 89, 'source_lower_runs': 0, 'native_runs': 0,
                       'target_runs': 0, 'product_ai_calls': 0, 'host_python': result['host_python']},
        'public_cr': [], 'semantic_decisions': [{
            'id': 'CR-E0015-01', 'state': 'user_and_M_approved_possible_receiver_candidate',
            'model_id': 'e-i3.possible-sequelize-query',
            'target': 'hypothesis.sequelize.instance.query',
            'summary_and_reason_prefix': '可能接收者身份未证明；',
            'public_resolution': 'unknown', 'evidence_state': 'partial_static',
            'old_descriptor_absent_disables_all_possible_behavior': True}],
        'source_data_use': 'development_regression', 'private_bodies_included': False,
        'reference_labels_read': False, 'native_acceptance_owner': 'M',
        'handoff_note': '81 author-only checks; no native/source lower/real three/old-pack full compatibility execution; targeted before full regression; do not inherit old results'}
    write_json(DELIVERY / 'manifest.json', manifest)
    print(json.dumps({'manifest': info(DELIVERY / 'manifest.json'), 'archive': info(archive),
          'native_materials': manifest['native_materials'],
          'native_expectation_notes': manifest['native_expectation_notes'],
          'production_count': len(production), 'production_members_sha256': production_sha,
          'members': len(members), 'rule_canonical_sha256': rule_sha,
          'model_canonical_sha256': model_sha}, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
