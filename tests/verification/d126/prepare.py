"""D126封存输入另版投影；只读父与E归档，继承文件硬链接去重、不编辑其字节。"""
from pathlib import Path
import hashlib
import json
import os
import re
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[3]
HOME = ROOT / 'runtime/d126'
PARENT = ROOT / 'runtime/security/native-engine/v1/compositions/d120-i2-r1'
PARENT_SHA = '4f6e4125c59d3188e5da1cd1c4e17b4904f38ae9fcbaf028221203ba7a59c010'
E_DIR = ROOT / '交付文档/引擎窗口/E0008_I3'
E_MANIFEST = '1e760cecd9494bb71dec62e42782081e2298725540bef7ffb5d9c248efff0a77'
E_ARCHIVE = '43984aea0e3547480e8f03ff860e1350b9c9e32844d1b4157f4119c291306adf'
WORKSPACE = hashlib.sha256(str(HOME / 'platform-workspace').casefold().encode()).hexdigest()
REAL_WORKSPACE = '5f32a1881c97b9a2c8bde43261c948ac6419941cceb60df9f9c29a6ebf85dff0'
LIMITS = {'docker_commands_maximum': 1200, 'cleanup_reserve': 40, 'image_builds': 0,
          'host_minimum_bytes': 4294967296, 'linux_minimum_bytes': 2147483648,
          'file_deadline_ms': 5000, 'disk_reserve_bytes': 2147483648,
          'same_scope_revision_batches_maximum': 4, 'wall_seconds_maximum': 21600}


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf8')


def sha(raw): return hashlib.sha256(raw).hexdigest()


def put(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream: stream.write(value if type(value) is bytes else encoded(value))


def reference(path):
    raw = path.read_bytes()
    return {'path': path.relative_to(ROOT).as_posix(), 'bytes': len(raw), 'sha256': sha(raw)}


def safe_relative(value):
    if (type(value) is not str or value.startswith('/') or '\\' in value or ':' in value
            or any(part in ('', '.', '..') for part in value.split('/'))):
        raise ValueError('D126_MEMBER_PATH')
    return value


def overlay(destination, name, raw):
    path = destination / safe_relative(name)
    if not path.absolute().is_relative_to(destination.absolute()): raise ValueError('D126_DESTINATION')
    # 只能解除本次新投影的硬链接；禁止对继承硬链接直接write，避免改变父原件。
    if path.exists(): path.unlink()
    put(path, raw)


def main():
    revision_suffix = sys.argv[1] if len(sys.argv) == 2 else 'r1'
    if not re.fullmatch(r'r[1-4]', revision_suffix): raise ValueError('D126_PREPARE_REVISION')
    HOME.mkdir(parents=True, exist_ok=True)
    if (HOME / 'frozen-inputs.json').exists():
        raise ValueError('D126_ALREADY_FROZEN_USE_EXISTING_SCOPE_OR_EXPLICIT_REVISION')
    parent_raw = (PARENT / 'composition-manifest.json').read_bytes()
    if sha(parent_raw) != PARENT_SHA: raise ValueError('D126_PARENT_CHANGED')
    parent = json.loads(parent_raw)
    e_raw = (E_DIR / 'manifest.json').read_bytes()
    if sha(e_raw) != E_MANIFEST or sha((E_DIR / 'source.zip').read_bytes()) != E_ARCHIVE:
        raise ValueError('D126_E_IDENTITY')
    e = json.loads(e_raw)
    contents = {}
    with zipfile.ZipFile(E_DIR / 'source.zip') as z:
        if set(z.namelist()) != {r['path'] for r in e['members']}:
            raise ValueError('D126_ARCHIVE_MEMBERS')
        for row in e['members']:
            safe_relative(row['path']); raw = z.read(row['path'])
            if len(raw) != row['bytes'] or sha(raw) != row['sha256']: raise ValueError('D126_E_MEMBER')
            if row['role'] == 'production':
                name = row['path'].removeprefix('src/')
            elif row['role'] == 'development_test_or_material':
                name = row['path'].removeprefix('tests/')
            else: continue
            contents[name] = raw
    production = [r for r in e['members'] if r['role'] == 'production']
    if len(production) != 9: raise ValueError('D126_PRODUCTION_SCOPE')
    for row in production:
        name = row['path'].removeprefix('src/'); before = PARENT / name
        if row['change'] == 'modified':
            if not before.is_file() or sha(before.read_bytes()) != row['parent_sha256']:
                raise ValueError('D126_FRONT_IMAGE_CHANGED')
        elif row['change'] != 'new' or before.exists(): raise ValueError('D126_NEW_MEMBER_EXISTS')
    rules = json.loads((E_DIR / 'rule_pack.json').read_bytes())
    models = json.loads((E_DIR / 'model_pack.json').read_bytes())
    if (rules['id'] + '/' + rules['version'] != 'e-development-mechanisms/0.2.0-rc1'
            or len(rules['rules']) != 4 or len(models['models']) != 46): raise ValueError('D126_PACK_IDENTITY')
    material_name = 'verification/security_engine_v2/e0008/native_cases.json'
    new_material = json.loads(contents[material_name])
    old_name = 'verification/security_engine_v2/e0007/native_cases.json'
    old_material = json.loads((PARENT / old_name).read_bytes())
    if len(new_material['cases']) != 23 or len(old_material['cases']) != 15: raise ValueError('D126_CASE_SCOPE')
    worker = (ROOT / 'tools/native_i3_v1/worker.py').read_bytes()
    base_install = json.loads((ROOT / 'runtime/security/native-engine/v1/installation.json').read_bytes())
    candidates = json.loads((ROOT / 'config/security-native-candidates.json').read_bytes())
    groups = []
    for stratum, revision, pack, entrypoint, cases, material in (
        ('compatibility', 'e0008-i3-compat', 'e-development-mechanisms/0.1.0-rc1', 'tools/native_i2_v1/worker.py', old_material['cases'], old_name),
        ('strict', 'e0008-i3', 'e-development-mechanisms/0.2.0-rc1', 'tools/native_i3_v1/worker.py', new_material['cases'], material_name)):
        destination = ROOT / ('runtime/security/native-engine/v1/compositions/d126-i3-' + stratum + '-' + revision_suffix)
        destination.mkdir(parents=True, exist_ok=False)
        for row in parent['files']:
            name = safe_relative(row['path']); source = PARENT / name; raw = source.read_bytes()
            if len(raw) != row['bytes'] or sha(raw) != row['sha256'] or source.is_symlink():
                raise ValueError('D126_PARENT_MEMBER_CHANGED')
            target = destination / name; target.parent.mkdir(parents=True, exist_ok=True)
            os.link(source, target)
        for name, raw in contents.items(): overlay(destination, name, raw)
        if stratum == 'strict':
            overlay(destination, 'rules/' + pack + '/rules.json', encoded(rules))
            overlay(destination, 'rules/' + pack + '/models.json', encoded(models))
            overlay(destination, entrypoint, worker)
            rule_doc, model_doc = rules, models
        else:
            rule_doc = json.loads((destination / 'rules' / pack / 'rules.json').read_bytes())
            model_doc = json.loads((destination / 'rules' / pack / 'models.json').read_bytes())
        manifest = {k: v for k, v in parent.items() if k != 'files'}
        manifest.update(version='m-d126-i3-' + stratum + '-' + revision_suffix, rule_pack=pack,
            parent_composition_sha256=PARENT_SHA, e_increment_manifest_sha256=E_MANIFEST,
            e_increment_archive_sha256=E_ARCHIVE)
        manifest['files'] = [{'path': p.relative_to(destination).as_posix(), 'bytes': p.stat().st_size,
                              'sha256': sha(p.read_bytes())} for p in sorted(destination.rglob('*')) if p.is_file()]
        put(destination / 'composition-manifest.json', manifest)
        descriptor = {'revision': revision, 'composition_path': destination.relative_to(ROOT).as_posix(),
            'composition_sha256': sha(encoded(manifest)), 'rule_pack': pack, 'rule_pack_sha256': sha(encoded(rule_doc)),
            'model_pack_sha256': sha(encoded(model_doc)), 'image_id': base_install['image_id'],
            'docker_sha256': base_install['docker_sha256'], 'engineering_workspaces': [WORKSPACE, REAL_WORKSPACE],
            'worker_path': entrypoint, 'admission': 'engineering_only'}
        if revision in candidates['candidates']: raise ValueError('D126_CANDIDATE_ALREADY_EXISTS')
        candidates['candidates'][revision] = descriptor
        groups.append({'stratum': stratum, 'candidate': descriptor, 'material': reference(destination / material),
            'cases': [{'id': r['id'], 'case_sha256': sha(encoded(r)), 'expected_rules': r['expected_rules'],
                       'expected_basis': r['expected_basis'], 'required_gap_reasons': r.get('required_gap_reasons', [])} for r in cases]})
    # 旧registry行和默认安装不改；根小型备份已在D126开工时保存。
    (ROOT / 'config/security-native-candidates.json').write_bytes(encoded(candidates))
    real_ids = ('st-110d194d1d855af8993407b9281274a2', 'st-2483915bc9f05a898bb5f9549b101142', 'st-0aaf11c975875add8a354d5f13ffaaf2')
    real = []
    for tid in real_ids:
        directory = ROOT / 'runtime/security/v1/tasks' / tid
        request = json.loads((directory / 'request.json').read_bytes())
        real.append({'task_id': tid, 'snapshot_id': request['snapshot']['id'], 'name': request['snapshot']['name'],
            'request_ref': reference(directory / 'request.json'), 'result_ref': reference(directory / 'result.json'),
            'inputs': request['specification']['inputs'], 'source_execution': False})
    scope = {'schema': 'd126-i3-frozen-inputs/1', 'groups': groups, 'real_sources': real, 'budget': LIMITS,
        'default_installation_ref': reference(ROOT / 'runtime/security/native-engine/v1/installation.json'),
        'E_manifest_ref': reference(E_DIR / 'manifest.json'), 'E_archive_ref': reference(E_DIR / 'source.zip'),
        'source_execution': False, 'model_calls': 0, 'production_admission': False,
        'independent_holdout': False, 'legacy_expected_unchanged': True}
    put(HOME / 'frozen-inputs.json', scope)
    print(json.dumps({'groups': [(g['stratum'], len(g['cases']), g['candidate']['composition_sha256']) for g in groups],
                      'real_projects': 3, 'new_dependencies': 0, 'image_builds': 0}, ensure_ascii=False))


if __name__ == '__main__': main()
