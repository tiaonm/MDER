"""E21冻结薄层：复用准确E20闭包及CAS门，备份并原地更新现有唯一CMD。"""
import ast
import hashlib
import importlib.util
from pathlib import Path
import sys
import uuid

ROOT = Path(__file__).resolve().parents[4]
sys.path[:0] = [str(ROOT), str(ROOT / 'src'), str(ROOT / 'tests')]
from verification.d146.engine_continuation_v2 import runner

SOURCE = ('tests/verification/d146/engine_continuation_v1/freeze.py',
          'd2a20033bd590bae29f19c2b8237275ec78b58df3e34699f6632749cebb90eb2')
EDITS = {
    b'tests\\verification\\d146\\resource_resume_v1\\runner.py':
        (b'tests\\verification\\d146\\engine_continuation_v1\\runner.py', 1),
    b'tests\\verification\\d146\\engine_continuation_v1\\runner.py':
        (b'tests\\verification\\d146\\engine_continuation_v2\\runner.py', 1),
    'tests/verification/d146/engine_continuation_v1': ('tests/verification/d146/engine_continuation_v2', 1),
    'tools/native_i3_followup_v4': ('tools/native_i3_followup_v5', 1),
}


def private_implementation():
    """只转换已核旧AST的四个入口/目录常量；实际封存、前像和旧成员门完全沿父实现。"""
    path = ROOT / SOURCE[0]; raw = path.read_bytes()
    runner.require(hashlib.sha256(raw).hexdigest() == SOURCE[1], 'PARENT_FREEZER_CHANGED')
    tree = ast.parse(raw, filename=str(path)); counts = {key: 0 for key in EDITS}
    class Identities(ast.NodeTransformer):
        def visit_Constant(self, node):
            if type(node.value) in (str, bytes) and node.value in EDITS:
                counts[node.value] += 1
                return ast.copy_location(ast.Constant(EDITS[node.value][0]), node)
            return node
    tree = Identities().visit(tree)
    runner.require(all(counts[key] == row[1] for key, row in EDITS.items()), 'FREEZER_AST_ANCHOR')
    spec = importlib.util.spec_from_file_location('_e21_freezer_' + uuid.uuid4().hex, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(ast.fix_missing_locations(tree), str(path), 'exec'), module.__dict__)
    module.runner = runner
    return module


def launcher_template(raw, prior):
    return private_implementation().launcher_template(raw, prior)


def closed_inputs(root, seeds, inputs, resource):
    """旧绑定/历史VersionStore正文为叶；当前STORE的显式引用才递归闭合。"""
    return private_implementation().closed_inputs(root, seeds, inputs, resource)


def main(host_transition_ref, *, root=ROOT):
    """有封存/更新CMD副作用，作者工程用例不调用实际工作根的此函数。"""
    return private_implementation().main(host_transition_ref, root=root)


if __name__ == '__main__':
    import argparse
    import json
    parser = argparse.ArgumentParser(); parser.add_argument('--host-transition-ref', required=True)
    args = parser.parse_args()
    print(json.dumps(main(json.loads(Path(args.host_transition_ref).read_bytes())), ensure_ascii=False))
