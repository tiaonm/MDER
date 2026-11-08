"""E0014作者制品封存：只读准确父/作者文件，另写delta与摘要，不运行项目。"""
import difflib
from hashlib import sha256
import json
from pathlib import Path
import sys
import zipfile


ROOT = Path(__file__).resolve().parents[3]
RECORD = ROOT / '实施记录/引擎窗口/E0014_通用语义修订'
DELIVERY = ROOT / '交付文档/引擎窗口/E0014_通用语义修订'
PARENT = ROOT / 'runtime/security/native-engine/v1/compositions/d140-i3-r1'
PARENT_SHA = '973e67478e66ca0c87d5416a0893264c157e46604608b973dc9cf557619ea69a'
OLD_MANIFEST_SHA = '6905742753bcf1d6539c2eee8ab6cff18517b2703bc2d939178a451542feaa3e'
OLD_ZIP_SHA = '6ab4d73faf5f145d95279210d9a6c6ff92e7ea988eae0d90161221599727a36a'


def hash_bytes(raw):
    return sha256(raw).hexdigest()


def checked(path, digest):
    raw = path.read_bytes()
    if hash_bytes(raw) != digest:
        raise ValueError('frozen_source_changed:' + str(path))
    return raw


def write_json(path, document):
    with path.open('x', encoding='utf-8', newline='\n') as handle:
        json.dump(document, handle, ensure_ascii=False, indent=2, allow_nan=False)
        handle.write('\n')


def info(path):
    raw = path.read_bytes()
    return {'path': path.relative_to(ROOT).as_posix(), 'bytes': len(raw), 'sha256': hash_bytes(raw)}


def main():
    if any((DELIVERY / name).exists() for name in ('manifest.json', 'source.zip', 'rule_pack.json')):
        raise FileExistsError('handoff_is_immutable_do_not_overwrite')
    parent_raw = checked(PARENT / 'composition-manifest.json', PARENT_SHA)
    parent = json.loads(parent_raw)
    parents = {r['path']: r for r in parent['files']}
    if len(parents) != len(parent['files']):
        raise ValueError('duplicate_parent')
    old = ROOT / '交付文档/引擎窗口/E0013_通用流水线修订'
    checked(old / 'manifest.json', OLD_MANIFEST_SHA)
    checked(old / 'source.zip', OLD_ZIP_SHA)
    result = json.loads((RECORD / '准确源码轻量验证-author-04.json').read_text('utf-8'))
    if (result['parent_composition_sha256'] != PARENT_SHA or result['new']['run'] != 84
            or result['new']['errors'] or result['new']['failures'] or result['new']['skipped']):
        raise ValueError('final_author_checks_not_passed')
    sys.path.insert(0, str(ROOT / 'tests'))
    from verification.e0014_semantics.frozen_projection import CandidateProjection, AUTHORS
    projection = CandidateProjection(ROOT).install()
    from security_engine.development.catalogue_i3 import documents, VERSION, catalogue
    rule, model = documents()
    cat = catalogue()
    if VERSION != 'e-development-mechanisms/0.2.2-rc1' or len(cat.rules) != 4 or len(cat.models) != 55:
        raise ValueError('new_pack_identity')
    write_json(DELIVERY / 'rule_pack.json', rule)
    write_json(DELIVERY / 'model_pack.json', model)
    for name in ('native-materials.json', 'native-expectation-notes.json'):
        raw = (ROOT / 'tests/verification/e0014_semantics' / name).read_bytes()
        with (DELIVERY / name).open('xb') as handle:
            handle.write(raw)

    members, patches, production = [], [], []
    for relative in AUTHORS:
        name = 'security_engine/' + relative
        path = ROOT / 'src' / name
        raw, original = path.read_bytes(), parents.get(name)
        row = info(path)
        if result['author_members'][name]['sha256'] != row['sha256']:
            raise ValueError('author_source_changed_after_final_run:' + name)
        parent_text = ''
        if original:
            previous = checked(PARENT / name, original['sha256'])
            if len(previous) != original['bytes'] or previous == raw:
                raise ValueError('not_an_actual_delta:' + name)
            parent_text = previous.decode('utf-8')
        row.update(role='production', change='modified' if original else 'new',
                   parent_sha256=original['sha256'] if original else None)
        production.append(row)
        patches.extend(difflib.unified_diff(parent_text.splitlines(True), raw.decode('utf-8').splitlines(True),
                       fromfile='D140/' + name, tofile=row['path']))
    projection.close()
    with (RECORD / '准确父件源码差异.patch').open('x', encoding='utf-8', newline='') as handle:
        handle.writelines(patches)

    canonical_members = [{k: row[k] for k in ('path', 'bytes', 'sha256')}
                         for row in sorted(production, key=lambda r: r['path'])]
    body = {'schema': 'e0014-production-member-binding/1', 'members': canonical_members}
    production_sha = hash_bytes(json.dumps(body, ensure_ascii=False, sort_keys=True,
                                         separators=(',', ':'), allow_nan=False).encode('utf-8'))
    write_json(RECORD / '包与材料摘要.json', {
        'identity': VERSION, 'rule_canonical_sha256': cat.rule_sha,
        'model_canonical_sha256': cat.model_sha, 'production_members_sha256': production_sha,
        'native_materials': info(DELIVERY / 'native-materials.json'),
        'rules': info(DELIVERY / 'rule_pack.json'), 'models': info(DELIVERY / 'model_pack.json')})

    # 仅新增资料/记录及明确生产成员，绝不把before备份或整棵父工程重复塞入制品。
    members.extend(production)
    for base, role in ((ROOT / 'tests/verification/e0014_semantics', 'author_verification'),
                       (RECORD, 'author_record'), (DELIVERY, 'handoff')):
        for path in sorted(base.rglob('*')):
            if not path.is_file() or '__pycache__' in path.parts or 'before' in path.relative_to(base).parts:
                continue
            if path.suffix == '.pyc' or path.name in ('manifest.json', 'source.zip'):
                continue
            row = info(path)
            row.update(role=role, change='new', parent_sha256=None)
            members.append(row)
    names = [r['path'] for r in members]
    if len(names) != len(set(names)):
        raise ValueError('duplicate_archive_member')
    archive = DELIVERY / 'source.zip'
    with zipfile.ZipFile(archive, 'x', zipfile.ZIP_DEFLATED) as handle:
        for row in sorted(members, key=lambda r: r['path']):
            raw = checked(ROOT / row['path'], row['sha256'])
            if len(raw) != row['bytes']:
                raise ValueError('author_member_size')
            handle.writestr(row['path'], raw)
    with zipfile.ZipFile(archive) as handle:
        if set(handle.namelist()) != set(names) or len(handle.namelist()) != len(names):
            raise ValueError('archive_member_set')
        for row in members:
            raw = handle.read(row['path'])
            if (len(raw), hash_bytes(raw)) != (row['bytes'], row['sha256']):
                raise ValueError('archive_member_changed')
    manifest = {
        'schema': 'e-engine-author-increment/1', 'increment': 'E0014-I3-conditional-relations',
        'candidate_name': 'e0014-i3', 'created_date': '2026-11-07', 'timezone': 'Asia/Shanghai',
        'immutable_after_handoff': True, 'working_root': ROOT.as_posix(),
        'parent': {'E0013_manifest_sha256': OLD_MANIFEST_SHA, 'E0013_archive_sha256': OLD_ZIP_SHA,
                   'native_composition': info(PARENT / 'composition-manifest.json')},
        'delta_only': True, 'production_count': len(production),
        'production_members_sha256': production_sha,
        'production_binding_schema': body['schema'],
        'production_binding_serialization': 'UTF-8 json.dumps(ensure_ascii=False,sort_keys=True,separators=(comma,colon),allow_nan=False); no BOM or final newline',
        'members': sorted(members, key=lambda r: r['path']), 'archive': info(archive),
        'explicit_pack': {'identity': VERSION, 'rules': 4, 'models': 55,
                         'rule_canonical_sha256': cat.rule_sha, 'model_canonical_sha256': cat.model_sha,
                         'rule_document': info(DELIVERY / 'rule_pack.json'),
                         'model_document': info(DELIVERY / 'model_pack.json'),
                         'engine_stage_unchanged': '0.2.0-rc1'},
        'native_materials': info(DELIVERY / 'native-materials.json'),
        'validation': {'new': {'run': 84, 'passed': 84, 'failures': 0, 'errors': 0},
                       'legacy_reexecuted': False, 'compatibility_claim': False,
                       'log': info(RECORD / 'unit-author-04.log'),
                       'source_map': info(RECORD / '准确源码轻量验证-author-04.json'),
                       'source_lower_runs': 0, 'native_runs': 0, 'target_runs': 0,
                       'product_ai_calls': 0, 'host_python': result['host_python']},
        'public_cr': [],
        'semantic_decisions': [{'id': 'CR-E0014-01', 'state': 'M_approved_conditional_DBAPI_with_gaps'},
                               {'id': 'CR-E0014-02', 'state': 'real_C_dynamic_prefix_unresolved_preserve_gap'}],
        'native_acceptance_owner': 'M',
        'handoff_note': '84 author checks only; real three targets/native not executed; actual C prefix remains unresolved; do not proceed blindly to full regression'}
    write_json(DELIVERY / 'manifest.json', manifest)
    print(json.dumps({'manifest': info(DELIVERY / 'manifest.json'), 'archive': info(archive),
          'native_materials': manifest['native_materials'], 'production_count': len(production),
          'production_members_sha256': production_sha, 'members': len(members),
          'rule_canonical_sha256': cat.rule_sha, 'model_canonical_sha256': cat.model_sha}, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
