"""D146 r3 另版组合入口：固定E0018父，仅叠加明确批准的E0019增量。

复用已验v1的ZIP、前像、成员及硬链接内核，不修改旧工具或已有组成。
本模块不运行引擎、不生成规则包、不复制worker，也不迁移默认配置。
"""
from copy import deepcopy
import ast
import hashlib
import importlib.util
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'tools/native_i3_followup_v1/compose.py'
SOURCE_SHA = 'fbcabd8dc575b103140f2b972d982a6afc53060e55f65f2a9c742bf192b609a4'
SOURCE_BYTES = 20769
PARENT_SHA = '8ef32ddc1e12fb245db876efbbc4ad6dc447f751036bab4b8fd629aca1ce545b'
PARENT_REF = {'path': 'runtime/security/native-engine/v1/compositions/d146-r2-primary-r1/composition-manifest.json',
              'bytes': 62106, 'sha256': PARENT_SHA}
PARENT_MEMBERS = 414
PACK = 'e-development-mechanisms/0.2.4-rc1'
WORKER = 'tools/native_i3_v5/worker.py'
ROLES = {'primary': ('e0019-i3', PACK),
         'compat15': ('e0019-i3-compat15', 'e-development-mechanisms/0.2.3-rc1'),
         'compat14': ('e0019-i3-compat14', 'e-development-mechanisms/0.2.2-rc1'),
         'compat13': ('e0019-i3-compat13', 'e-development-mechanisms/0.2.1-rc1')}
REVISIONS = dict(ROLES.values())


def _source_identity():
    """旧实现也是冻结依赖；不能因宿主文件被改而静默采用另一份组合语义。"""
    raw = SOURCE.read_bytes()
    if len(raw) != SOURCE_BYTES or hashlib.sha256(raw).hexdigest() != SOURCE_SHA:
        raise ValueError('NATIVE_FOLLOWUP_V3_HELPER_CHANGED')
    return raw


# 独立模块实例的全局常量只服务r3；不改import缓存里的v1，也不回写其源码。
_spec = importlib.util.spec_from_file_location('_native_followup_v3_frozen_core', SOURCE)
_impl = importlib.util.module_from_spec(_spec)
exec(compile(_source_identity(), str(SOURCE), 'exec'), _impl.__dict__)
base, require = _impl.base, _impl.require
IMAGE, DOCKER_SHA = _impl.IMAGE, _impl.DOCKER_SHA
PACKS, WORKER_MEMBERS = deepcopy(_impl.PACKS), deepcopy(_impl.WORKER_MEMBERS)
_impl.PARENT_SHA, _impl.PARENT_REF = PARENT_SHA, deepcopy(PARENT_REF)
_impl.ROLES, _impl.REVISIONS = deepcopy(ROLES), deepcopy(REVISIONS)


_legacy_mapping_rows = _impl._mapping_rows


def _mapping_rows(manifest, approved_mapping, members, contract, parent_members):
    """E19精确5/8字段门；先核新增字节前像，再委托原4/6/7字段的全部旧约束。"""
    rows = manifest.get('production_mapping')
    require(type(rows) is list and 1 <= len(rows) <= base.MAX_MEMBERS, 'PRODUCER_MAPPING_LIST')
    mapping_fields = {'archive_path', 'composition_path', 'role', 'parent_sha256'}
    member_fields = {'path', 'bytes', 'sha256', 'role', 'change', 'parent_sha256', 'parent_member', 'parent_bytes'}
    legacy_manifest, legacy_members = deepcopy(manifest), deepcopy(members)
    for row in rows:
        require(type(row) is dict and set(row) in (mapping_fields, mapping_fields | {'parent_bytes'}), 'PRODUCER_MAPPING_FIELDS')
        source = base._relative(row['archive_path']); target = base._relative(row['composition_path'])
        require(source in members, 'PRODUCER_MAPPING_COLLISION')
        member = members[source]
        if 'parent_bytes' in row:
            # 此扩展只属于production，非生产记录仍按原exact6，绝不能借扩展藏控制字段。
            require(row['role'] == member.get('role') == 'production' and set(member) == member_fields, 'INCREMENT_MEMBER_FIELDS')
            require(member['parent_member'] == target, 'PRODUCER_PARENT_MEMBER')
            previous = parent_members.get(target)
            if member.get('change') == 'modified':
                require(previous is not None and type(row['parent_bytes']) is int and type(member['parent_bytes']) is int
                        and row['parent_bytes'] == member['parent_bytes'] == previous['bytes'], 'PRODUCER_PARENT_BYTES')
            else:
                require(member.get('change') == 'new' and previous is None and row['parent_bytes'] is None
                        and member['parent_bytes'] is None, 'PRODUCER_PARENT_BYTES')
        else:
            require('parent_bytes' not in member, 'PRODUCER_PARENT_BYTES_PAIR')
    # 只有新增字段全闭合后，才在私有副本上去掉扩展，复用旧role/SHA/完整映射/前像门。
    legacy_manifest['production_mapping'] = [{key: value for key, value in row.items() if key != 'parent_bytes'} for row in rows]
    for row in legacy_members.values(): row.pop('parent_bytes', None)
    _legacy_mapping_rows(legacy_manifest, approved_mapping, legacy_members, contract, parent_members)
    return {row['archive_path']: row for row in rows}


def _install_increment_gate():
    """只在准确旧AST的一个闭合字段节点增加exact8；ZIP/role/SHA/硬链接原逻辑不复制不删改。"""
    tree = ast.parse(_source_identity(), filename=str(SOURCE))
    functions = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == '_increment']
    require(len(functions) == 1, 'V3_INCREMENT_AST_FUNCTION')
    function = functions[0]
    expected = ast.parse("set(row) in (fields, fields | {'parent_member'})", mode='eval').body
    matches = [node for node in ast.walk(function) if isinstance(node, ast.Compare)
               and ast.dump(node, include_attributes=False) == ast.dump(expected, include_attributes=False)]
    require(len(matches) == 1, 'V3_INCREMENT_AST_GATE')
    node = matches[0]
    node.comparators[0].elts.append(ast.parse("fields | {'parent_member', 'parent_bytes'}", mode='eval').body)
    patched = ast.fix_missing_locations(ast.Module(body=[function], type_ignores=[]))
    _impl._mapping_rows = _mapping_rows
    exec(compile(patched, str(SOURCE), 'exec'), _impl.__dict__)


_install_increment_gate()


def parent_contract():
    """公开生产入口只接受D146准确父；返回副本防止调用方污染后续角色。"""
    _source_identity()
    return {'manifest_ref': deepcopy(PARENT_REF), 'member_count': PARENT_MEMBERS, 'worker': WORKER,
            'worker_members': deepcopy(WORKER_MEMBERS),
            'packs': {pack: _impl._pack_rows(pack, values) for pack, values in PACKS.items()},
            'parent_revision': 'e0018-i3', 'parent_pack': PACK,
            'image_id': IMAGE, 'docker_sha256': DOCKER_SHA, 'revisions': deepcopy(REVISIONS)}


_impl.parent_contract = parent_contract


def _compose(root, *, parent, approved_path, out_home, name, revision, pack, parent_contract):
    """只供良性工程例传入闭合合成合同；公开入口没有合同替换参数。"""
    _source_identity()
    return _impl._compose(root, parent=parent, approved_path=approved_path, out_home=out_home,
                          name=name, revision=revision, pack=pack, parent_contract=parent_contract)


def compose(root, *, parent, approved_path, out_home, name, revision='e0019-i3', pack=PACK):
    """新增一个组成；准确父/增量映射及所有worker、旧包字节门沿原内核完整核验。"""
    return _compose(root, parent=parent, approved_path=approved_path, out_home=out_home,
                    name=name, revision=revision, pack=pack, parent_contract=parent_contract())


def compose_roles(root, *, parent, approved_path, out_home, roles=tuple(ROLES), name_prefix='d146-r3'):
    """四角色先共同检查输出占用，再串行生成新目录；不覆盖旧r1或失败原件。"""
    _source_identity()
    return _impl.compose_roles(root, parent=parent, approved_path=approved_path, out_home=out_home,
                               roles=roles, name_prefix=name_prefix)


def profile_proposals(receipts):
    """只给准确新profile提案；不把提案当作宿主已接线或已运行。"""
    _source_identity()
    rows = _impl.profile_proposals(receipts)
    for row, role in zip(rows, receipts):
        row['label'] = 'D146 r3 Python来源与实例链路／' + role + '（工程候选）'
    return rows


def register(root, descriptor, *, before_path):
    """只有M另行批准且真实宿主profile/完整validator均闭合后才可能登记。"""
    _source_identity()
    return _impl.register(root, descriptor, before_path=before_path)
