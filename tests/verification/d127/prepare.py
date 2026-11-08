"""以E不可变单文件增量生成I3修订投影；规则、模型、资料及运行范围保持不变。"""
from pathlib import Path
from copy import deepcopy
import json
import os
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tests'))
from verification.d126.prepare import encoded, sha, put, reference, safe_relative, overlay

HOME = ROOT / 'runtime/d127'
BASE_SCOPE = ROOT / 'runtime/d126/frozen-inputs.json'
BASE_ORACLES = ROOT / 'runtime/d126/grading-oracles.json'


def main():
    approved = json.loads((HOME / 'repair-inputs.json').read_bytes())
    contents = {}
    for row in (approved['manifest'], approved['archive']):
        path = ROOT / safe_relative(row['path'])
        if reference(path) != row: raise ValueError('D127_REPAIR_BYTES_CHANGED')
    manifest = json.loads((ROOT / approved['manifest']['path']).read_bytes())
    with zipfile.ZipFile(ROOT / approved['archive']['path']) as archive:
        if len(archive.namelist()) != len(manifest['members']) or set(archive.namelist()) != {r['path'] for r in manifest['members']}:
            raise ValueError('D127_REPAIR_MEMBERS_CHANGED')
        for row in manifest['members']:
            name = safe_relative(row['path']); raw = archive.read(name)
            if len(raw) != row['bytes'] or sha(raw) != row['sha256']: raise ValueError('D127_REPAIR_MEMBER_CHANGED')
            if row['role'] == 'production': contents[name] = (raw,row)
    # 本次实据只有缺口投影提前continue；不能借修复偷偷换规则、模型或更多算法。
    if set(contents) != {'src/security_engine/rules/evidence.py'}: raise ValueError('D127_PRODUCTION_SCOPE_CHANGED')
    old = json.loads(BASE_SCOPE.read_bytes()); scope = deepcopy(old)
    if (HOME / 'frozen-inputs.json').exists(): raise ValueError('D127_ALREADY_FROZEN')
    registry_path = ROOT / 'config/security-native-candidates.json'
    registry = json.loads(registry_path.read_bytes()); groups = []
    for previous in old['groups']:
        group = deepcopy(previous); stratum = group['stratum']; original = previous['candidate']
        parent = ROOT / original['composition_path']; raw_parent = (parent / 'composition-manifest.json').read_bytes()
        if sha(raw_parent) != original['composition_sha256']: raise ValueError('D127_PARENT_CHANGED')
        parent_doc = json.loads(raw_parent)
        destination = ROOT / ('runtime/security/native-engine/v1/compositions/d127-i3-' + stratum + '-r1')
        destination.mkdir(parents=True,exist_ok=False)
        for row in parent_doc['files']:
            name = safe_relative(row['path']); source = parent / name
            raw = source.read_bytes()
            if source.is_symlink() or len(raw) != row['bytes'] or sha(raw) != row['sha256']:
                raise ValueError('D127_PARENT_MEMBER_CHANGED')
            target = destination / name; target.parent.mkdir(parents=True,exist_ok=True); os.link(source,target)
        for name,(raw,row) in contents.items():
            destination_name = name.removeprefix('src/')
            if sha((parent/destination_name).read_bytes()) != row['parent_sha256']:
                raise ValueError('D127_REPAIR_FRONT_IMAGE_CHANGED')
            overlay(destination,destination_name,raw)
        document = {k:v for k,v in parent_doc.items() if k != 'files'}
        document.update(version='m-d127-i3-' + stratum + '-r1',
            parent_composition_sha256=original['composition_sha256'],
            e_increment_manifest_sha256=approved['manifest']['sha256'],
            e_increment_archive_sha256=approved['archive']['sha256'])
        document['files'] = [{'path':p.relative_to(destination).as_posix(),'bytes':p.stat().st_size,
                              'sha256':sha(p.read_bytes())} for p in sorted(destination.rglob('*')) if p.is_file()]
        put(destination/'composition-manifest.json',document)
        revision = 'e0010-i3' + ('-compat' if stratum == 'compatibility' else '')
        descriptor = {**original,'revision':revision,'composition_path':destination.relative_to(ROOT).as_posix(),
                      'composition_sha256':sha(encoded(document))}
        if revision in registry['candidates']: raise ValueError('D127_REVISION_EXISTS')
        registry['candidates'][revision] = descriptor; group['candidate'] = descriptor
        material_name = Path(group['material']['path']).relative_to(Path(original['composition_path']))
        group['material'] = reference(destination/material_name)
        groups.append(group)
    scope.update(groups=groups,original_scope_ref=reference(BASE_SCOPE),original_oracles_ref=reference(BASE_ORACLES),
        repair_manifest_ref=approved['manifest'],repair_archive_ref=approved['archive'])
    put(HOME/'frozen-inputs.json',scope)
    oracles = json.loads(BASE_ORACLES.read_bytes()); oracles['original_scope_sha256'] = sha(encoded(scope))
    put(HOME/'grading-oracles.json',oracles)
    # 两投影及新范围都完成后才登记新候选；旧行和默认安装不修改。
    before = HOME/'before/config/security-native-candidates.json'; before.parent.mkdir(parents=True,exist_ok=True)
    with before.open('xb') as stream: stream.write(registry_path.read_bytes())
    registry_path.write_bytes(encoded(registry))
    print(json.dumps({'scope_sha256':sha(encoded(scope)), 'groups':[
        {'stratum':g['stratum'],'candidate':g['candidate']} for g in groups],
        'original_expectations_changed':False,'image_builds':0},ensure_ascii=False))


if __name__ == '__main__': main()
