"""E21准确父组合薄层：复用冻结ZIP/前像/硬链接内核，不创建未来制品或迁移默认。"""
from copy import deepcopy
import hashlib
import importlib.util
from pathlib import Path
import uuid

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ('tools/native_i3_followup_v4/compose.py', 'e8096668dbb3a35c79474dec74db6a8005f6c4c1d4962155d998f535aa854f37')
PARENT_SHA = '4db5e9e15d4d7667fa0c05ca7245855f11e374247525883981a91d7d9c292f61'
PARENT_REF = {'path': 'runtime/security/native-engine/v1/compositions/d146-e0020-primary-r1/composition-manifest.json',
              'bytes': 63239, 'sha256': PARENT_SHA}
PARENT_MEMBERS = 422
PARENT_REVISION = 'e0020-i3'
AUTHOR_PREFIX = 'engine_revisions/e0021_metadata_values_rc1/'
PACK = 'e-development-mechanisms/0.2.4-rc1'
WORKER = 'tools/native_i3_v5/worker.py'
ROLES = {'primary': ('e0021-i3', PACK), **{'compat' + n: ('e0021-i3-compat' + n,
    'e-development-mechanisms/' + p) for n, p in (('15', '0.2.3-rc1'), ('14', '0.2.2-rc1'), ('13', '0.2.1-rc1'))}}
REVISIONS = dict(ROLES.values())


def _load():
    path = ROOT / SOURCE[0]; raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != SOURCE[1]:
        raise ValueError('NATIVE_FOLLOWUP_V5_PARENT_TOOL_CHANGED')
    spec = importlib.util.spec_from_file_location('_followup_v5_' + uuid.uuid4().hex, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


_impl = _load()
base, require = _impl.base, _impl.require
PACKS, WORKER_MEMBERS = deepcopy(_impl.PACKS), deepcopy(_impl.WORKER_MEMBERS)
IMAGE, DOCKER_SHA = _impl.IMAGE, _impl.DOCKER_SHA
# 每层都是私有模块；显式更新到底层，不污染sys.modules里的任何旧版入口。
_chain = []
_node = _impl
while hasattr(_node, '_impl'):
    _chain.append(_node); _node = _node._impl
_chain.append(_node)
for _node in _chain:
    _node.PARENT_SHA, _node.PARENT_REF = PARENT_SHA, deepcopy(PARENT_REF)
    _node.PARENT_MEMBERS, _node.AUTHOR_PREFIX = PARENT_MEMBERS, AUTHOR_PREFIX
    _node.ROLES, _node.REVISIONS = deepcopy(ROLES), deepcopy(REVISIONS)


def parent_contract():
    """只有准确E20父已知；E21必须另交实际manifest/ZIP，不能从版本名补摘要。"""
    return {'manifest_ref': deepcopy(PARENT_REF), 'member_count': PARENT_MEMBERS, 'worker': WORKER,
        'worker_members': deepcopy(WORKER_MEMBERS), 'packs': {
            pack: _chain[-1]._pack_rows(pack, values) for pack, values in PACKS.items()},
        'parent_revision': PARENT_REVISION, 'parent_pack': PACK, 'image_id': IMAGE,
        'docker_sha256': DOCKER_SHA, 'revisions': deepcopy(REVISIONS)}


for _node in _chain:
    _node.parent_contract = parent_contract


def increment(root, approved_path, contract, parent_members):
    """公开给M预检使用的原准确ZIP消费者；不以目录扫描替代archive/role/前像门。"""
    return _chain[-1]._increment(root, approved_path, contract, parent_members)


def _compose(root, *, parent, approved_path, out_home, name, revision, pack, parent_contract):
    """仅工程fixture可传自有合同；正式入口不提供放宽父合同的参数。"""
    return _impl._compose(root, parent=parent, approved_path=approved_path, out_home=out_home,
        name=name, revision=revision, pack=pack, parent_contract=parent_contract)


def _approved(root, approved_path):
    value = base._json(base._path(Path(root), Path(approved_path)).read_bytes())
    names = value.get('allowed_production_paths')
    require(type(names) is list and names and all(type(p) is str and p.startswith(AUTHOR_PREFIX) for p in names),
            'V5_AUTHOR_PREFIX')


def compose(root, *, parent, approved_path, out_home, name, revision='e0021-i3', pack=PACK):
    _approved(root, approved_path)
    return _compose(root, parent=parent, approved_path=approved_path, out_home=out_home,
        name=name, revision=revision, pack=pack, parent_contract=parent_contract())


def compose_roles(root, *, parent, approved_path, out_home, roles=tuple(ROLES), name_prefix='d146-e0021'):
    _approved(root, approved_path)
    return _impl.compose_roles(root, parent=parent, approved_path=approved_path, out_home=out_home,
        roles=roles, name_prefix=name_prefix)


def profile_proposals(receipts):
    rows = _impl.profile_proposals(receipts)
    for row, role in zip(rows, receipts):
        row['label'] = 'E21元数据与库值／' + role + '（工程候选）'
    return rows


def register(root, descriptor, *, before_path):
    """必须已有M真实profile与准确制品；导入或生成提案本身绝不登记。"""
    return _impl.register(root, descriptor, before_path=before_path)
