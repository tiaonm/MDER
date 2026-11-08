"""E20另版组合：只叠加准确父E19与明确批准增量，旧ZIP/前像/硬链接门保持。"""
from copy import deepcopy
import hashlib
import importlib.util
from pathlib import Path
import uuid

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ('tools/native_i3_followup_v3/compose.py', '70b6ed08235cfb13287d1da177743dec537fb6a7a9af99f136d6f5d97c02e9c9')
PARENT_SHA = '14866e1b1197ce32626e40149b43da603274252bc8e7822dba34c1a82b1b7151'
PARENT_REF = {'path': 'runtime/security/native-engine/v1/compositions/d146-r3-primary-r1/composition-manifest.json',
              'bytes': 62393, 'sha256': PARENT_SHA}
PARENT_MEMBERS = 416
PACK = 'e-development-mechanisms/0.2.4-rc1'
WORKER = 'tools/native_i3_v5/worker.py'
AUTHOR_PREFIX = 'engine_revisions/e0020_parameter_identity_rc1/'
ROLES = {'primary': ('e0020-i3', PACK), **{'compat' + n: ('e0020-i3-compat' + n,
    'e-development-mechanisms/' + p) for n, p in (('15', '0.2.3-rc1'), ('14', '0.2.2-rc1'), ('13', '0.2.1-rc1'))}}
REVISIONS = dict(ROLES.values())


def _load():
    path = ROOT / SOURCE[0]; raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != SOURCE[1]:
        raise ValueError('NATIVE_FOLLOWUP_V4_PARENT_TOOL_CHANGED')
    spec = importlib.util.spec_from_file_location('_followup_v4_' + uuid.uuid4().hex, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


_impl = _load()
base, require = _impl.base, _impl.require
PACKS, WORKER_MEMBERS = deepcopy(_impl.PACKS), deepcopy(_impl.WORKER_MEMBERS)
IMAGE, DOCKER_SHA = _impl.IMAGE, _impl.DOCKER_SHA
for module in (_impl, _impl._impl):
    module.PARENT_SHA, module.PARENT_REF = PARENT_SHA, deepcopy(PARENT_REF)
    module.ROLES, module.REVISIONS = deepcopy(ROLES), deepcopy(REVISIONS)


def parent_contract():
    """父引用已知，E20实际manifest/ZIP仍必须由调用方提供，绝不虚填未来摘要。"""
    return {'manifest_ref': deepcopy(PARENT_REF), 'member_count': PARENT_MEMBERS, 'worker': WORKER,
        'worker_members': deepcopy(WORKER_MEMBERS), 'packs': {
            pack: _impl._impl._pack_rows(pack, values) for pack, values in PACKS.items()},
        'parent_revision': 'e0019-i3', 'parent_pack': PACK, 'image_id': IMAGE,
        'docker_sha256': DOCKER_SHA, 'revisions': deepcopy(REVISIONS)}


_impl._impl.parent_contract = parent_contract
_impl.parent_contract = parent_contract


def _compose(root, *, parent, approved_path, out_home, name, revision, pack, parent_contract):
    """仅良性工程例可传自有闭合合同；正式入口固定E19父与E20生产前缀。"""
    return _impl._compose(root, parent=parent, approved_path=approved_path, out_home=out_home,
        name=name, revision=revision, pack=pack, parent_contract=parent_contract)


def _approved(root, approved_path):
    # 旧内核继续核完整closed批准结构；这里只补本轮作者范围，不改生产者映射语义。
    row = base._json(base._path(Path(root), Path(approved_path)).read_bytes())
    names = row.get('allowed_production_paths')
    require(type(names) is list and names and all(type(name) is str and name.startswith(AUTHOR_PREFIX) for name in names), 'V4_AUTHOR_PREFIX')


def compose(root, *, parent, approved_path, out_home, name, revision='e0020-i3', pack=PACK):
    _approved(root, approved_path)
    return _compose(root, parent=parent, approved_path=approved_path, out_home=out_home,
        name=name, revision=revision, pack=pack, parent_contract=parent_contract())


def compose_roles(root, *, parent, approved_path, out_home, roles=tuple(ROLES), name_prefix='d146-e0020'):
    _approved(root, approved_path)
    return _impl.compose_roles(root, parent=parent, approved_path=approved_path, out_home=out_home,
        roles=roles, name_prefix=name_prefix)


def profile_proposals(receipts):
    rows = _impl.profile_proposals(receipts)
    for row, role in zip(rows, receipts):
        row['label'] = 'E20参数与实例身份／' + role + '（工程候选）'
    return rows


def register(root, descriptor, *, before_path):
    """仍须M准确宿主接线及前像后显式调用；本模块导入不登记或迁移默认值。"""
    return _impl.register(root, descriptor, before_path=before_path)
