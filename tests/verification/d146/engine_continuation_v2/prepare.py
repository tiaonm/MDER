"""E21计划生产薄层：E20分母原样另绑，作者9资料另列，不读取未曝光源码正文。"""
import argparse
import ast
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import uuid

ROOT = Path(__file__).resolve().parents[4]
sys.path[:0] = [str(ROOT), str(ROOT / 'src'), str(ROOT / 'tests')]
from verification.d146.engine_continuation_v2 import runner

SOURCE = ('tests/verification/d146/engine_continuation_v1/prepare.py', 'b8dff397160d36d0cbee49f70f4d82e3978a178bb5aa1f7615ae4839184cd827')
PARENT_STORE = 'runtime/d146/r3/engine-continuation-e0020'
OLD_GROUPS = {'targeted': 'targeted', 'e0020-models': 'new-models', 'e0019-models': 'e0019-models',
    'e0018-models': 'e0018-models', 'e0017-models': 'e0017-models', 'e0016-models': 'e0016-models',
    'compat15': 'compat15', 'compat14': 'compat14', 'compat13': 'compat13', 'independent': 'independent'}


def _load():
    path = ROOT / SOURCE[0]; raw = path.read_bytes()
    runner.require(hashlib.sha256(raw).hexdigest() == SOURCE[1], 'PREPARE_SOURCE_CHANGED')
    spec = importlib.util.spec_from_file_location('_e21_prepare_' + uuid.uuid4().hex, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    module.runner, module.PARENT_STORE, module.OLD_GROUPS = runner, PARENT_STORE, dict(OLD_GROUPS)
    tree = ast.parse(raw)
    functions = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in ('main', 'independent_seal')]
    runner.require(len(functions) == 2, 'PREPARE_AST_FUNCTIONS')
    anchor = ast.parse("root / runner.HOME_REL / old_name / 'evaluation-scope.json'", mode='eval').body
    replacements = {62393: 63239,
        '14866e1b1197ce32626e40149b43da603274252bc8e7822dba34c1a82b1b7151':
            '4db5e9e15d4d7667fa0c05ca7245855f11e374247525883981a91d7d9c292f61',
        'd146-e20-unused-holdout-seal/1': 'd146-e21-unused-holdout-seal/1',
        'd146-e20-task-inputs/1': 'd146-e21-task-inputs/1', 'd146-e20-phase-plan/1': 'd146-e21-phase-plan/1'}
    count = [0]
    class Bind(ast.NodeTransformer):
        def visit_BinOp(self, node):
            if ast.dump(node, include_attributes=False) == ast.dump(anchor, include_attributes=False):
                count[0] += 1
                return ast.copy_location(ast.parse("root / PARENT_STORE / old_name / 'evaluation-scope.json'", mode='eval').body, node)
            return self.generic_visit(node)
        def visit_Constant(self, node):
            if type(node.value) in (str, int) and node.value in replacements:
                return ast.copy_location(ast.Constant(replacements[node.value]), node)
            return node
    functions = [Bind().visit(n) for n in functions]
    runner.require(count == [1], 'PREPARE_PARENT_SCOPE_ANCHOR')
    exec(compile(ast.fix_missing_locations(ast.Module(body=functions, type_ignores=[])), str(path), 'exec'), module.__dict__)
    return module


_impl = _load()
RULE_SHA, MODEL_SHA = _impl.RULE_SHA, _impl.MODEL_SHA


def load_base(root=ROOT):
    """沿冻结生产链，仅私有材料HOME改新STORE；执行账仍由runner守原R3 HOME。"""
    return _impl.load_base(root)


def method_inputs(root, methods, resource):
    return _impl.method_inputs(root, methods, resource)


def independent_seal(root, base, scope, methods, engine_ref):
    """旧seal只当metadata来源；不读materials/oracle正文，已执行标记仍拒。"""
    return _impl.independent_seal(root, base, scope, methods, engine_ref)


def main(engine_manifest_ref, method_refs, *, root=ROOT):
    """实际制品和全部真实方法未到齐就失败；不拼装未来摘要或静默删组。"""
    return _impl.main(engine_manifest_ref, method_refs, root=root)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(); parser.add_argument('--engine-manifest-ref', required=True)
    parser.add_argument('--method-refs', required=True); args = parser.parse_args()
    print(json.dumps(main(json.loads(Path(args.engine_manifest_ref).read_bytes()),
        json.loads(Path(args.method_refs).read_bytes())), ensure_ascii=False))
