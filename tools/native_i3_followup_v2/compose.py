"""D146 r2 另版组合入口：固定E0017父，仅叠加明确批准的E0018增量。

复用已验v1的ZIP、前像、成员及硬链接内核，不修改旧工具或已有组成。
本模块不运行引擎、不生成规则包、不复制worker，也不迁移默认配置。
"""
from copy import deepcopy
import hashlib
import importlib.util
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'tools/native_i3_followup_v1/compose.py'
SOURCE_SHA = 'fbcabd8dc575b103140f2b972d982a6afc53060e55f65f2a9c742bf192b609a4'
SOURCE_BYTES = 20769
PARENT_SHA = '92966d1a13f51184916a5f084b22aaaffc42be1223f19c165c7c03c68f1f2576'
PARENT_REF = {'path': 'runtime/security/native-engine/v1/compositions/d146-primary-r1/composition-manifest.json',
              'bytes': 62103, 'sha256': PARENT_SHA}
PARENT_MEMBERS = 414
PACK = 'e-development-mechanisms/0.2.4-rc1'
WORKER = 'tools/native_i3_v5/worker.py'
ROLES = {'primary': ('e0018-i3', PACK),
         'compat15': ('e0018-i3-compat15', 'e-development-mechanisms/0.2.3-rc1'),
         'compat14': ('e0018-i3-compat14', 'e-development-mechanisms/0.2.2-rc1'),
         'compat13': ('e0018-i3-compat13', 'e-development-mechanisms/0.2.1-rc1')}
REVISIONS = dict(ROLES.values())


def _source_identity():
    """旧实现也是冻结依赖；不能因宿主文件被改而静默采用另一份组合语义。"""
    raw = SOURCE.read_bytes()
    if len(raw) != SOURCE_BYTES or hashlib.sha256(raw).hexdigest() != SOURCE_SHA:
        raise ValueError('NATIVE_FOLLOWUP_V2_HELPER_CHANGED')
    return raw


# 独立模块实例的全局常量只服务r2；不改import缓存里的v1，也不回写其源码。
_spec = importlib.util.spec_from_file_location('_native_followup_v2_frozen_core', SOURCE)
_impl = importlib.util.module_from_spec(_spec)
exec(compile(_source_identity(), str(SOURCE), 'exec'), _impl.__dict__)
base, require = _impl.base, _impl.require
IMAGE, DOCKER_SHA = _impl.IMAGE, _impl.DOCKER_SHA
PACKS, WORKER_MEMBERS = deepcopy(_impl.PACKS), deepcopy(_impl.WORKER_MEMBERS)
_impl.PARENT_SHA, _impl.PARENT_REF = PARENT_SHA, deepcopy(PARENT_REF)
_impl.ROLES, _impl.REVISIONS = deepcopy(ROLES), deepcopy(REVISIONS)


def parent_contract():
    """公开生产入口只接受D146准确父；返回副本防止调用方污染后续角色。"""
    _source_identity()
    return {'manifest_ref': deepcopy(PARENT_REF), 'member_count': PARENT_MEMBERS, 'worker': WORKER,
            'worker_members': deepcopy(WORKER_MEMBERS),
            'packs': {pack: _impl._pack_rows(pack, values) for pack, values in PACKS.items()},
            'parent_revision': 'e0017-i3', 'parent_pack': PACK,
            'image_id': IMAGE, 'docker_sha256': DOCKER_SHA, 'revisions': deepcopy(REVISIONS)}


_impl.parent_contract = parent_contract


def _compose(root, *, parent, approved_path, out_home, name, revision, pack, parent_contract):
    """只供良性工程例传入闭合合成合同；公开入口没有合同替换参数。"""
    _source_identity()
    return _impl._compose(root, parent=parent, approved_path=approved_path, out_home=out_home,
                          name=name, revision=revision, pack=pack, parent_contract=parent_contract)


def compose(root, *, parent, approved_path, out_home, name, revision='e0018-i3', pack=PACK):
    """新增一个组成；准确父/增量映射及所有worker、旧包字节门沿原内核完整核验。"""
    return _compose(root, parent=parent, approved_path=approved_path, out_home=out_home,
                    name=name, revision=revision, pack=pack, parent_contract=parent_contract())


def compose_roles(root, *, parent, approved_path, out_home, roles=tuple(ROLES), name_prefix='d146-r2'):
    """四角色先共同检查输出占用，再串行生成新目录；不覆盖旧r1或失败原件。"""
    _source_identity()
    return _impl.compose_roles(root, parent=parent, approved_path=approved_path, out_home=out_home,
                               roles=roles, name_prefix=name_prefix)


def profile_proposals(receipts):
    """只给准确新profile提案；不把提案当作宿主已接线或已运行。"""
    _source_identity()
    rows = _impl.profile_proposals(receipts)
    for row, role in zip(rows, receipts):
        row['label'] = 'D146 r2 Python来源与实例链路／' + role + '（工程候选）'
    return rows


def register(root, descriptor, *, before_path):
    """只有M另行批准且真实宿主profile/完整validator均闭合后才可能登记。"""
    _source_identity()
    return _impl.register(root, descriptor, before_path=before_path)
