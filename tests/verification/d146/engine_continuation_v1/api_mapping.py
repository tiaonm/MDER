"""E20接续仅另绑合同和准确父；SQL证据判据逐SHA复用既有实现，不重写。"""
import hashlib
import importlib.util
from pathlib import Path
import sys
import uuid

ROOT = Path(__file__).resolve().parents[4]
sys.path[:0] = [str(ROOT), str(ROOT / 'src'), str(ROOT / 'tests')]
from product_console.local_projects import ordinary

METHOD = 'sqlite-cursor-acceptance/0.1.1-rc1'
CONTRACT_PATH = 'tests/verification/d146/engine_continuation_v1/api-contract.json'
CONTRACT_SHA = 'f076d065a541ceca779dd394c51bb1b988f4183a785252228b916084cb49e64b'
SEMANTIC_IMPLEMENTATION_REF = {
    'path': 'tests/verification/d146/r3/api_mapping.py', 'bytes': 11000,
    'sha256': 'b1fd3e852de32e9cb4bf4235293400514e68f1655b52fde6c2cb4bd07969d3d2',
}
_CACHE = {}


def _implementation(root):
    """每次先核实际原像，独立实例只改配置，不改父模块或其精确证据逻辑。

    新live路径仍执行父_context中的native_candidate.load实际登记及父组成门；
    未交付E20组成时拒绝，不自造字典profile或把E19回放当E20成绩。
    """
    root = ordinary(Path(root)).resolve()
    path = ordinary(root / SEMANTIC_IMPLEMENTATION_REF['path'])
    contract = ordinary(root / CONTRACT_PATH)
    if not path.resolve().is_relative_to(root) or not contract.resolve().is_relative_to(root):
        raise ValueError('D146_E20_API_REFERENCE_PATH')
    raw, contract_raw = path.read_bytes(), contract.read_bytes()
    if (len(raw) != SEMANTIC_IMPLEMENTATION_REF['bytes']
            or hashlib.sha256(raw).hexdigest() != SEMANTIC_IMPLEMENTATION_REF['sha256']):
        raise ValueError('D146_E20_API_SEMANTICS_CHANGED')
    if hashlib.sha256(contract_raw).hexdigest() != CONTRACT_SHA:
        raise ValueError('D146_E20_API_CONTRACT_CHANGED')
    key = str(root)
    if key not in _CACHE:
        spec = importlib.util.spec_from_file_location('_d146_e20_exact_sql_mapping_' + uuid.uuid4().hex, path)
        module = importlib.util.module_from_spec(spec)
        exec(compile(raw, str(path), 'exec'), module.__dict__)
        # 仅独立模块参数化；其证据解析、位置/模型/实际登记校验保持原函数体。
        module.ROOT = root
        module.CONTRACT_PATH = CONTRACT_PATH
        module.CONTRACT_SHA = CONTRACT_SHA
        module.METHOD = METHOD
        _CACHE[key] = module
    return _CACHE[key]


def contract_reference(root=ROOT):
    """供计划与冻结消费者取得准确合同引用，不产生未来制品占位摘要。"""
    return _implementation(root).contract_reference(root)


def load_contract(root=ROOT, contract_ref=None):
    """六份原来源依赖仍由准确旧消费者逐件校验，不能只核新合同本身。"""
    return _implementation(root).load_contract(root, contract_ref)


def read_ref(root, row):
    return _implementation(root).read_ref(root, row)


def legacy(root=ROOT):
    return _implementation(root).legacy(root)


def target_observations(project, report, normalized, requirements, *, phase, root=ROOT, contract_ref=None):
    """沿旧签名接M协调器；只限两SQL/targeted-full，其余原样返回旧判据。"""
    return _implementation(root).target_observations(project, report, normalized, requirements,
        phase=phase, root=root, contract_ref=contract_ref)
