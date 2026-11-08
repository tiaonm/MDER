"""E21仅另绑具体SQLite API合同；准确E20父和旧证据语义均由冻结实现核验。"""
import hashlib
import importlib.util
from pathlib import Path
import sys
import uuid

ROOT = Path(__file__).resolve().parents[4]
sys.path[:0] = [str(ROOT), str(ROOT / 'src'), str(ROOT / 'tests')]
SOURCE = ('tests/verification/d146/engine_continuation_v1/api_mapping.py',
          '2e28b46763cc76c94fa35b8ef6148a65f0f799216b0b28a9ff0d317e411643a6')
METHOD = 'sqlite-cursor-acceptance/0.1.2-rc1'
CONTRACT_PATH = 'tests/verification/d146/engine_continuation_v2/api-contract.json'
CONTRACT_SHA = 'aa9a1ad9dfef25570e3af3451d71886d0e2942680068b983f9171bf69649ceac'
_CACHE = {}


def _implementation(root=ROOT):
    """私有加载已冻结适配器；每次核SHA，只改变版本配置，不复制或放宽来源判据。"""
    root = Path(root).resolve()
    path = root / SOURCE[0]
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != SOURCE[1]:
        raise ValueError('D146_E21_API_PARENT_CHANGED')
    if hashlib.sha256((root / CONTRACT_PATH).read_bytes()).hexdigest() != CONTRACT_SHA:
        raise ValueError('D146_E21_API_CONTRACT_CHANGED')
    key = str(root)
    if key not in _CACHE:
        spec = importlib.util.spec_from_file_location('_e21_api_' + uuid.uuid4().hex, path)
        module = importlib.util.module_from_spec(spec)
        exec(compile(raw, str(path), 'exec'), module.__dict__)
        module.ROOT = root
        module.METHOD = METHOD
        module.CONTRACT_PATH = CONTRACT_PATH
        module.CONTRACT_SHA = CONTRACT_SHA
        _CACHE[key] = module
    # 返回旧证据实现；新live仍要求真实登记，不用宽松dict或旧成绩替代新组成。
    return _CACHE[key]._implementation(root)


def contract_reference(root=ROOT):
    """返回新合同的实际字节引用，未到齐的引擎摘要不在本合同内猜填。"""
    return _implementation(root).contract_reference(root)


def load_contract(root=ROOT, contract_ref=None):
    """旧六项来源及语义实现引用由消费者与冻结闭包共同核验。"""
    return _implementation(root).load_contract(root, contract_ref)


def read_ref(root, row):
    return _implementation(root).read_ref(root, row)


def legacy(root=ROOT):
    return _implementation(root).legacy(root)


def target_observations(project, report, normalized, requirements, *, phase, root=ROOT, contract_ref=None):
    """仅原两SQL与targeted/full-effect另列API解释，不改变其余原观察或正式unknown。"""
    return _implementation(root).target_observations(project, report, normalized, requirements,
        phase=phase, root=root, contract_ref=contract_ref)
