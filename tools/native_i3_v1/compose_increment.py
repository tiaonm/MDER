"""把获准增量叠加到封存投影；不执行源码、不改变规则、资料或验收预期。"""
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import zipfile


COMPOSITIONS = 'runtime/security/native-engine/v1/compositions'
REGISTRY = 'config/security-native-candidates.json'
MAX_MEMBERS = 4096
MAX_MEMBER_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024


def _encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False).encode('utf-8')


def _sha(raw):
    return sha256(raw).hexdigest()


def _json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('COMPOSE_DUPLICATE_JSON_KEY')
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError('COMPOSE_JSON_CONSTANT')))


def _relative(value):
    # 不让 POSIX 归档成员在 Windows 上被解释成 ADS、保留设备名或另一条路径。
    if (type(value) is not str or not value or '\\' in value or ':' in value
            or any(ord(c) < 32 for c in value)):
        raise ValueError('COMPOSE_RELATIVE_PATH')
    for part in value.split('/'):
        if (part in ('', '.', '..') or part[-1:] in (' ', '.')
                or re.fullmatch(r'(?i:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?', part)):
            raise ValueError('COMPOSE_RELATIVE_PATH')
    return value


def _reparse(path):
    info = path.lstat()
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, 'st_file_attributes', 0) & 0x400)


def _path(root, value):
    path = Path(value)
    if not path.is_absolute():
        path = root / _relative(path.as_posix())
    try:
        relative = path.relative_to(root)
    except ValueError as exc:
        raise ValueError('COMPOSE_ROOT_ESCAPE') from exc
    _relative(relative.as_posix())
    current = root
    for part in relative.parts:
        current = current / part
        if current.exists() or current.is_symlink():
            if _reparse(current):
                raise ValueError('COMPOSE_REPARSE_PATH')
            if current != path and not current.is_dir():
                raise ValueError('COMPOSE_NON_DIRECTORY_PARENT')
    if not path.resolve().is_relative_to(root):
        raise ValueError('COMPOSE_ROOT_ESCAPE')
    return path


def _ref(root, path):
    path = _path(root, path)
    raw = path.read_bytes()
    return {'path': path.relative_to(root).as_posix(), 'bytes': len(raw), 'sha256': _sha(raw)}


def _identity(root, row):
    if (type(row) is not dict or set(row) != {'path', 'bytes', 'sha256'}
            or type(row['bytes']) is not int or row['bytes'] < 0
            or type(row['sha256']) is not str or not re.fullmatch('[0-9a-f]{64}', row['sha256'])):
        raise ValueError('COMPOSE_REFERENCE_SHAPE')
    path = _path(root, _relative(row['path']))
    if _ref(root, path) != row:
        raise ValueError('COMPOSE_REFERENCE_CHANGED')
    return path


def _rows(rows):
    if type(rows) is not list or not rows or len(rows) > MAX_MEMBERS:
        raise ValueError('COMPOSE_MEMBER_LIST')
    result = {}
    total = 0
    for row in rows:
        if (type(row) is not dict or not {'path', 'bytes', 'sha256'} <= row.keys()
                or type(row['bytes']) is not int or not 0 <= row['bytes'] <= MAX_MEMBER_BYTES
                or type(row['sha256']) is not str or not re.fullmatch('[0-9a-f]{64}', row['sha256'])):
            raise ValueError('COMPOSE_MEMBER_SHAPE')
        name = _relative(row['path'])
        if name.casefold() in result:
            raise ValueError('COMPOSE_MEMBER_COLLISION')
        result[name.casefold()] = row
        total += row['bytes']
    if total > MAX_TOTAL_BYTES:
        raise ValueError('COMPOSE_MEMBER_BUDGET')
    return {row['path']: row for row in result.values()}


def _tree(root, directory):
    result = set()
    for entry in directory.iterdir():
        _path(root, entry)
        if entry.is_dir():
            result.update(_tree(root, entry))
        elif stat.S_ISREG(entry.stat().st_mode):
            result.add(entry)
        else:
            raise ValueError('COMPOSE_SPECIAL_FILE')
    return result


def _parent(root, descriptor):
    directory = _path(root, _relative(descriptor['composition_path']))
    if directory.parent != _path(root, COMPOSITIONS):
        raise ValueError('COMPOSE_PARENT_LOCATION')
    manifest_path = directory / 'composition-manifest.json'
    raw = manifest_path.read_bytes()
    if _sha(raw) != descriptor['composition_sha256']:
        raise ValueError('COMPOSE_PARENT_CHANGED')
    manifest = _json(raw)
    if (manifest.get('schema') != 'native-source-composition/1'
            or manifest.get('source_execution') is not False
            or manifest.get('rule_pack') != descriptor['rule_pack']):
        raise ValueError('COMPOSE_PARENT_CONTRACT')
    members = _rows(manifest['files'])
    expected = {directory / name for name in members} | {manifest_path}
    if _tree(root, directory) != expected:
        raise ValueError('COMPOSE_PARENT_MEMBER_SET')
    for name, row in members.items():
        if _ref(root, directory / name) != {**row, 'path': (directory / name).relative_to(root).as_posix()}:
            raise ValueError('COMPOSE_PARENT_MEMBER_CHANGED')
    return directory, manifest, members


def _increment(root, approved_path):
    approved = _json(approved_path.read_bytes())
    if set(approved) != {'manifest', 'archive', 'allowed_production_paths'}:
        raise ValueError('COMPOSE_APPROVAL_SHAPE')
    allowed = approved['allowed_production_paths']
    if (type(allowed) is not list or not allowed or len(allowed) != len(set(allowed))
            or any(not _relative(name).startswith('src/security_engine/') for name in allowed)):
        raise ValueError('COMPOSE_PRODUCTION_ALLOWLIST')
    manifest = _json(_identity(root, approved['manifest']).read_bytes())
    archive_path = _identity(root, approved['archive'])
    if (manifest.get('schema') != 'e-engine-author-increment/1'
            or manifest.get('immutable_after_handoff') is not True
            or manifest.get('delta_only') is not True
            or manifest.get('archive') != approved['archive']):
        raise ValueError('COMPOSE_INCREMENT_CONTRACT')
    members = _rows(manifest['members'])
    production = {}
    with zipfile.ZipFile(archive_path) as archive:
        infos = archive.infolist()
        names = [info.filename for info in infos]
        if len(names) != len(members) or set(names) != set(members):
            raise ValueError('COMPOSE_ARCHIVE_MEMBER_SET')
        for info in infos:
            mode = info.external_attr >> 16
            if (info.is_dir() or info.flag_bits & 1 or stat.S_ISLNK(mode)
                    or (stat.S_IFMT(mode) and not stat.S_ISREG(mode))):
                raise ValueError('COMPOSE_ARCHIVE_MEMBER_TYPE')
            row = members[info.filename]
            if info.file_size != row['bytes']:
                raise ValueError('COMPOSE_ARCHIVE_MEMBER_CHANGED')
            raw = archive.read(info)
            if len(raw) != row['bytes'] or _sha(raw) != row['sha256']:
                raise ValueError('COMPOSE_ARCHIVE_MEMBER_CHANGED')
            if row.get('role') == 'production':
                if (row.get('change') not in ('modified', 'new')
                        or (row['change'] == 'modified' and not re.fullmatch('[0-9a-f]{64}', str(row.get('parent_sha256'))))
                        or (row['change'] == 'new' and row.get('parent_sha256') is not None)):
                    raise ValueError('COMPOSE_PRODUCTION_PREIMAGE')
                production[info.filename] = (raw, row)
    if set(production) != set(allowed) or manifest.get('production_count') != len(production):
        raise ValueError('COMPOSE_PRODUCTION_SCOPE')
    return approved, production


def _baseline(root, scope_path, oracles_path):
    scope = _json(scope_path.read_bytes())
    oracles = _json(oracles_path.read_bytes())
    if oracles.get('original_scope_sha256') != _ref(root, scope_path)['sha256']:
        raise ValueError('COMPOSE_SCOPE_ORACLE_BINDING')
    # 二次修订继续指向最初冻结预期，不能把上一轮修订冒充原始判据。
    scope_ref = scope.get('original_scope_ref', _ref(root, scope_path))
    oracle_ref = scope.get('original_oracles_ref', _ref(root, oracles_path))
    original = _json(_identity(root, scope_ref).read_bytes())
    first_oracles = _json(_identity(root, oracle_ref).read_bytes())
    if first_oracles.get('original_scope_sha256') != scope_ref['sha256']:
        raise ValueError('COMPOSE_ORIGINAL_ORACLE_BINDING')
    without_hash = lambda value: {k: v for k, v in value.items() if k != 'original_scope_sha256'}
    if without_hash(oracles) != without_hash(first_oracles):
        raise ValueError('COMPOSE_EXPECTATIONS_CHANGED')
    excluded = {'groups', 'original_scope_ref', 'original_oracles_ref', 'repair_manifest_ref', 'repair_archive_ref'}
    if {k: v for k, v in scope.items() if k not in excluded} != {k: v for k, v in original.items() if k not in excluded}:
        raise ValueError('COMPOSE_SCOPE_CHANGED')
    if len(scope['groups']) != len(original['groups']):
        raise ValueError('COMPOSE_GROUPS_CHANGED')
    variable_candidate = {'revision', 'composition_path', 'composition_sha256'}
    for group, before in zip(scope['groups'], original['groups']):
        if {k: v for k, v in group.items() if k not in ('candidate', 'material')} != {k: v for k, v in before.items() if k not in ('candidate', 'material')}:
            raise ValueError('COMPOSE_CASES_CHANGED')
        if {k: v for k, v in group['candidate'].items() if k not in variable_candidate} != {k: v for k, v in before['candidate'].items() if k not in variable_candidate}:
            raise ValueError('COMPOSE_CANDIDATE_CONTRACT_CHANGED')
        if {k: v for k, v in group['material'].items() if k != 'path'} != {k: v for k, v in before['material'].items() if k != 'path'}:
            raise ValueError('COMPOSE_MATERIAL_CHANGED')
    return scope, oracles, scope_ref, oracle_ref


def _put(root, path, raw):
    path = _path(root, path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw)


def compose_increment(root, *, base_scope_path, base_oracles_path, approved_path,
                      out_home, destination_prefix, revisions):
    """生成 prefix-<stratum>-r1 两类新投影并追加登记；返回引用，不执行任何验收。

    revisions 是 {stratum: 新revision}；out_home 可已有其他记录，但三个本次输出必须不存在。
    所有输入先核身份，失败留下新建诊断投影，不覆盖或删除既有输出。
    """
    root = Path(root).absolute()
    if not root.is_dir() or _reparse(root):
        raise ValueError('COMPOSE_ROOT')
    root = root.resolve()
    scope_path = _path(root, base_scope_path)
    oracles_path = _path(root, base_oracles_path)
    approved_path = _path(root, approved_path)
    home = _path(root, out_home)
    if not home.is_relative_to(root / 'runtime') or home.is_relative_to(root / COMPOSITIONS):
        raise ValueError('COMPOSE_OUTPUT_LOCATION')
    if type(destination_prefix) is not str or not re.fullmatch('[a-z0-9][a-z0-9-]{0,79}', destination_prefix):
        raise ValueError('COMPOSE_DESTINATION_PREFIX')
    scope, oracles, first_scope_ref, first_oracles_ref = _baseline(root, scope_path, oracles_path)
    approved, production = _increment(root, approved_path)
    strata = [group['stratum'] for group in scope['groups']]
    if (type(revisions) is not dict or set(revisions) != set(strata) or len(strata) != len(set(strata))
            or any(type(value) is not str or not re.fullmatch('[a-z0-9][a-z0-9.-]{0,79}', value) for value in revisions.values())
            or len(set(revisions.values())) != len(revisions)):
        raise ValueError('COMPOSE_REVISIONS')
    registry_path = _path(root, REGISTRY)
    registry_raw = registry_path.read_bytes()
    registry = _json(registry_raw)
    if registry.get('schema') != 'security-native-candidates/1' or type(registry.get('candidates')) is not dict:
        raise ValueError('COMPOSE_REGISTRY_SHAPE')
    outputs = [home / 'frozen-inputs.json', home / 'grading-oracles.json', home / 'before' / REGISTRY]
    prepared = []
    for group in scope['groups']:
        stratum, original = group['stratum'], group['candidate']
        _relative(stratum)
        if not re.fullmatch('[a-z0-9-]+', stratum):
            raise ValueError('COMPOSE_STRATUM')
        if revisions[stratum] in registry['candidates']:
            raise ValueError('COMPOSE_REVISION_EXISTS')
        if registry['candidates'].get(original['revision']) != original:
            raise ValueError('COMPOSE_PARENT_REGISTRY_CHANGED')
        parent, manifest, members = _parent(root, original)
        material = _identity(root, group['material'])
        if not material.is_relative_to(parent) or material.relative_to(parent).as_posix() not in members:
            raise ValueError('COMPOSE_MATERIAL_LOCATION')
        destination = _path(root, COMPOSITIONS + '/' + destination_prefix + '-' + stratum + '-r1')
        outputs.append(destination)
        for name, (_, row) in production.items():
            inherited = members.get(name.removeprefix('src/'))
            if ((row['change'] == 'modified' and (inherited is None or inherited['sha256'] != row['parent_sha256']))
                    or (row['change'] == 'new' and inherited is not None)):
                raise ValueError('COMPOSE_FRONT_IMAGE_CHANGED')
        prepared.append((group, parent, manifest, members, material, destination))
    for output in outputs:
        if _path(root, output).exists():
            raise ValueError('COMPOSE_OUTPUT_EXISTS')
    lock = _path(root, 'config/.security-native-candidates.compose.lock')
    # 锁只保护本次登记事务；不窃取旧锁，不把并行新增行覆盖回旧快照。
    with lock.open('xb') as stream:
        stream.write(str(os.getpid()).encode('ascii'))
    try:
        if registry_path.read_bytes() != registry_raw:
            raise ValueError('COMPOSE_REGISTRY_RACE')
        groups = []
        for group, parent, manifest, members, material, destination in prepared:
            destination.mkdir(parents=True, exist_ok=False)
            for name in members:
                target = _path(root, destination / name)
                target.parent.mkdir(parents=True, exist_ok=True)
                os.link(_path(root, parent / name), target)
            for name, (raw, _) in production.items():
                target = _path(root, destination / name.removeprefix('src/'))
                # 必须先解除新投影这一端的硬链接，绝不能 write 继承文件而污染父原件。
                if target.exists():
                    target.unlink()
                _put(root, target, raw)
            document = {key: deepcopy(value) for key, value in manifest.items() if key != 'files'}
            document.update(version='m-' + destination.name,
                            parent_composition_sha256=group['candidate']['composition_sha256'],
                            e_increment_manifest_sha256=approved['manifest']['sha256'],
                            e_increment_archive_sha256=approved['archive']['sha256'])
            document['files'] = [_ref(root, path) | {'path': path.relative_to(destination).as_posix()}
                                 for path in sorted(_tree(root, destination))]
            _put(root, destination / 'composition-manifest.json', _encoded(document))
            descriptor = {**group['candidate'], 'revision': revisions[group['stratum']],
                          'composition_path': destination.relative_to(root).as_posix(),
                          'composition_sha256': _sha(_encoded(document))}
            updated = deepcopy(group)
            updated['candidate'] = descriptor
            updated['material'] = _ref(root, destination / material.relative_to(parent))
            groups.append(updated)
            registry['candidates'][descriptor['revision']] = descriptor
            # 继承端和父端都复核；仅通过链接数不能证明父字节没被改。
            _parent(root, group['candidate'])
            _parent(root, descriptor)
        scope.update(groups=groups, original_scope_ref=first_scope_ref, original_oracles_ref=first_oracles_ref,
                     repair_manifest_ref=approved['manifest'], repair_archive_ref=approved['archive'])
        oracles['original_scope_sha256'] = _sha(_encoded(scope))
        _put(root, outputs[0], _encoded(scope))
        _put(root, outputs[1], _encoded(oracles))
        if registry_path.read_bytes() != registry_raw:
            raise ValueError('COMPOSE_REGISTRY_RACE')
        _put(root, outputs[2], registry_raw)
        staged = home / 'registry.next.json'
        _put(root, staged, _encoded(registry))
        os.replace(staged, registry_path)
        return {'scope_ref': _ref(root, outputs[0]), 'oracles_ref': _ref(root, outputs[1]),
                'registry_before_ref': _ref(root, outputs[2]), 'groups': groups,
                'original_expectations_changed': False, 'image_builds': 0}
    finally:
        lock.unlink()
