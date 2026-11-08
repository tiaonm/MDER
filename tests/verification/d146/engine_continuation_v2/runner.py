"""E21薄接续：复用冻结E20协调器，只转换精确方法身份和已证宿主前像。

执行HOME及原资源/预算权威不变。父E20绑定是不可变历史叶，不要求它记录的旧宿主
路径在E21仍有旧字节；当前成员只接受本轮逐件CAS转换，其他成员全部保持。
"""
import ast
from copy import deepcopy
import hashlib
import importlib.util
from pathlib import Path
import sys
import uuid

ROOT = Path(__file__).resolve().parents[4]
SOURCE = ('tests/verification/d146/engine_continuation_v1/runner.py',
          'ecfd94b90d6bd93f2d4923edc761f6066aedb7313111647ee9e225fe22ea9316')
HOME_REL = 'runtime/d146/r3'
STORE_REL = HOME_REL + '/engine-continuation-e0021'
BINDING_REL, PLAN_REL = STORE_REL + '/actual-binding.json', STORE_REL + '/phase-plan.json'
TOOL_VERSION = 'd146-engine-continuation/0.2.0-rc1'
BINDING_SCHEMA = 'd146-engine-acceptance-binding/1'
VERSION, REVISION, PACK = '0.36.0rc6', 'e0021-i3', 'e-development-mechanisms/0.2.4-rc1'
PRIOR_RESOURCE = (HOME_REL + '/engine-continuation-e0020/actual-binding.json',
                  '3d09311315433f09eb156c2f439d76909734c9a2124512ffa485279219e0cb38')
MAPPING_PATH = 'tests/verification/d146/engine_continuation_v2/api_mapping.py'
MAPPING_SOURCE = (MAPPING_PATH, 'b51e6edd5a654be3da82b3fbc56b0757a6e3133d3e9b1c071d037d58c085f7df')
PARENT_COMPOSITION = '4db5e9e15d4d7667fa0c05ca7245855f11e374247525883981a91d7d9c292f61'
PHASES = ('targeted', 'new-models', 'e0020-models', 'e0019-models', 'e0018-models',
          'e0017-models', 'e0016-models', 'compat15', 'compat14', 'compat13', 'full-effect', 'independent')
ROLES = {'primary': (REVISION, PACK), **{'compat' + n: ('e0021-i3-compat' + n,
    'e-development-mechanisms/' + p) for n, p in (('15', '0.2.3-rc1'), ('14', '0.2.2-rc1'), ('13', '0.2.1-rc1'))}}
METHODS = {name: ROLES[name] if name in ROLES else ROLES['primary'] for name in PHASES}
HOST_PATHS = frozenset(('src/product_console/__init__.py', 'src/product_console/security/native_candidate.py',
    'config/security-native-candidates.json', 'apps/frontend/src/security/native-selection-state.mjs',
    'apps/frontend/build-meta.json', 'src/product_console/static/security.js'))

# 准确旧AST中的有限身份点；锚点数量变化直接失败，不宽松替换所有相似文本。
STRING_EDITS = {
    'd146-e20-host-transition/1': ('d146-e21-host-transition/1', 1),
    'd146-e20-phase-plan/1': ('d146-e21-phase-plan/1', 1),
    'tests/verification/d146/engine_continuation_v1/': ('tests/verification/d146/engine_continuation_v2/', 1),
    'tools/native_i3_followup_v4/compose.py': ('tools/native_i3_followup_v5/compose.py', 2),
    '14866e1b1197ce32626e40149b43da603274252bc8e7822dba34c1a82b1b7151': (PARENT_COMPOSITION, 1),
    'engine-continuation-e0020/actual-binding.json': ('engine-continuation-e0021/actual-binding.json', 1),
}


def require(value, code):
    if not value:
        raise ValueError('D146_ENGINE_V2_' + code)


def refs(value):
    """只识别闭合的三字段引用；描述性字段不自动获得当前文件读取语义。"""
    if type(value) is dict:
        if set(value) == {'path', 'bytes', 'sha256'}:
            yield value
        else:
            for child in value.values(): yield from refs(child)
    elif type(value) is list:
        for child in value: yield from refs(child)


def private_implementation(root=ROOT):
    """加载准确冻结父代码到私有名字空间；旧文件、模块缓存和默认配置均不修改。"""
    root = Path(root).resolve(); path = ROOT / SOURCE[0]; raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == SOURCE[1], 'PARENT_TOOL_CHANGED')
    tree = ast.parse(raw, filename=str(path)); counts = {key: 0 for key in STRING_EDITS}
    class Identities(ast.NodeTransformer):
        def visit_Constant(self, node):
            if type(node.value) is str and node.value in STRING_EDITS:
                counts[node.value] += 1
                return ast.copy_location(ast.Constant(STRING_EDITS[node.value][0]), node)
            return node
    tree = Identities().visit(tree)
    require(all(counts[key] == row[1] for key, row in STRING_EDITS.items()), 'PARENT_AST_ANCHOR')
    spec = importlib.util.spec_from_file_location('_e21_coordinator_' + uuid.uuid4().hex, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(ast.fix_missing_locations(tree), str(path), 'exec'), module.__dict__)
    for name in ('HOME_REL', 'STORE_REL', 'BINDING_REL', 'PLAN_REL', 'TOOL_VERSION', 'BINDING_SCHEMA',
                 'VERSION', 'REVISION', 'PACK', 'PRIOR_RESOURCE', 'MAPPING_PATH', 'MAPPING_SOURCE',
                 'PHASES', 'ROLES', 'METHODS', 'HOST_PATHS'):
        setattr(module, name, deepcopy(globals()[name]))
    module.ROOT = root
    # 父make_coordinator的项目签名也必须记录本轮准确实现，而非仅记录E20旧文件SHA。
    module.__file__ = __file__
    original_transition, original_preserve = module.validate_transition, module.preserve_authority

    def transition(current_root, row, prior, listed, resource):
        direct = original_transition(current_root, row, prior, listed, resource)
        cumulative = {}
        previous = resource.members(prior)
        for name in HOST_PATHS:
            if name not in previous: continue
            final = direct.get(name, previous[name])
            require(listed.get(name) == final, 'INHERITED_HOST_CHANGED_WITHOUT_TRANSITION')
            cumulative[name] = final
        # E20完整父已由硬编码SHA授权；只在六条HOST范围累计，绝不把普通代码/规则加入例外。
        resource._e21_cumulative_host_transitions = cumulative
        return direct

    def preserve(resource, direct):
        cumulative = getattr(resource, '_e21_cumulative_host_transitions', None)
        require(type(cumulative) is dict and set(cumulative) <= HOST_PATHS
                and all(cumulative.get(name) == row for name, row in direct.items()), 'HOST_CHAIN_NOT_VALIDATED')
        original_preserve(resource, cumulative)

    module.validate_transition, module.preserve_authority = transition, preserve
    return module


def resource_module(root=ROOT):
    """原89aa、准确五项启动责任与233计量仍来自原资源模块，不叠第二个协调器。"""
    return private_implementation(root).resource_module(root)


def validate_transition(root, row, prior, listed, resource):
    return private_implementation(root).validate_transition(root, row, prior, listed, resource)


def validate_engine_addon(root, expected, resource):
    return private_implementation(root).validate_engine_addon(root, expected, resource)


def validate_plan(plan, coordinator):
    return private_implementation(coordinator.ROOT).validate_plan(plan, coordinator)


def composition_origin(composition, engine_ref, archive_ref):
    return private_implementation().composition_origin(composition, engine_ref, archive_ref)


def make_coordinator(root=ROOT):
    """只有这一层调用父工厂一次，故HOME、全部旧运行wall和233管理占用各累计一次。"""
    return private_implementation(root).make_coordinator(root)


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description=TOOL_VERSION)
    parser.add_argument('--binding-sha256', required=True); parser.add_argument('--agent', action='store_true')
    args = parser.parse_args(argv)
    return make_coordinator().execute(args.binding_sha256)


if __name__ == '__main__':
    raise SystemExit(main())
