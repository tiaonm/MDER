"""E21集成薄层：固定旧工具字节，只另绑作者身份、准确父和输出位置。"""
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

SOURCE = ('tests/verification/d146/engine_continuation_v1/integrate.py', '2cda138951621cba706ee0a616ae189218ab2402383d41b69e71c9435bf4d2d2')
PARENT_STORE = 'runtime/d146/r3/engine-continuation-e0020'
PREFIX = 'engine_revisions/e0021_metadata_values_rc1/'


def require(value, code):
    if not value:
        raise ValueError('D146_E21_INTEGRATE_' + code)


def _load():
    path = ROOT / SOURCE[0]; raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == SOURCE[1], 'FROZEN_TOOL_CHANGED')
    spec = importlib.util.spec_from_file_location('_e21_integrate_' + uuid.uuid4().hex, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    module.runner, module.PREFIX, module.PARENT_STORE = runner, PREFIX, PARENT_STORE
    module.require = require
    # AST只更换已核版本/父常量和父安装路径；不复制或删除任何ZIP/成员/profile门。
    replacements = {'e0020-i3': 'e0021-i3', 'e0019-i3': 'e0020-i3', 416: 422,
        'd146-e0020': 'd146-e0021', 'd146-e20-registration-readback/1': 'd146-e21-registration-readback/1',
        'd146-e20-task-inputs/1': 'd146-e21-task-inputs/1',
        '/run-20261108-024109-f4d9ab/result.json': '/run-20261108-031526-e86651/result.json',
        '/readback-20261108-024109-01/resource-verification.json':
            '/engine-continuation-e0020/readback-20261108-031526-01/resource-verification.json'}
    tree = ast.parse(raw)
    functions = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in ('preflight', 'main')]
    require(len(functions) == 2, 'AST_FUNCTIONS')
    parent_expr = ast.parse("root / runner.HOME_REL / 'primary/candidate-install.json'", mode='eval').body
    consumer_expr = ast.parse('composer._impl._impl._increment', mode='eval').body
    counts = {'parent': 0, 'consumer': 0}
    class Bind(ast.NodeTransformer):
        def visit_BinOp(self, node):
            if ast.dump(node, include_attributes=False) == ast.dump(parent_expr, include_attributes=False):
                counts['parent'] += 1
                return ast.copy_location(ast.parse("root / PARENT_STORE / 'primary/candidate-install.json'", mode='eval').body, node)
            return self.generic_visit(node)
        def visit_Attribute(self, node):
            if ast.dump(node, include_attributes=False) == ast.dump(consumer_expr, include_attributes=False):
                counts['consumer'] += 1
                return ast.copy_location(ast.parse('composer.increment', mode='eval').body, node)
            return self.generic_visit(node)
        def visit_Constant(self, node):
            if type(node.value) in (str, int) and node.value in replacements:
                return ast.copy_location(ast.Constant(replacements[node.value]), node)
            return node
    functions = [Bind().visit(n) for n in functions]
    require(counts == {'parent': 1, 'consumer': 1}, 'AST_PARENT_CONSUMER_ANCHORS')
    exec(compile(ast.fix_missing_locations(ast.Module(body=functions, type_ignores=[])), str(path), 'exec'), module.__dict__)
    return module


_impl = _load()
APPROVAL_FIELDS, TARGET, SHA = _impl.APPROVAL_FIELDS, _impl.TARGET, _impl.SHA
_preflight = _impl.preflight


def dependencies(root):
    """新组合器、真实宿主profile及新生产器都只在显式调用时装配。"""
    from tools.native_i3_followup_v5 import compose
    from product_console.security import native_candidate
    from verification.d146.engine_continuation_v2 import prepare
    resource, _, _, base = prepare.load_base(root)
    return {'composer': compose, 'native': native_candidate, 'resource': resource, 'base': base}


def production_mapping(value):
    return _impl.production_mapping(value)


def checked_profiles(native, composer, manifest_sha, archive_sha):
    return _impl.checked_profiles(native, composer, manifest_sha, archive_sha)


def preflight(expected_manifest_sha, expected_archive_sha, *, root=ROOT):
    return _preflight(expected_manifest_sha, expected_archive_sha, root=root)


def ensure_new_outputs(home):
    return _impl.ensure_new_outputs(home)


# 间接入口保留动态绑定，纯工程替身能验证真正的“预检先于副作用”，而非测试另一套实现。
_impl.dependencies = lambda root: dependencies(root)
_impl.preflight = lambda manifest, archive, **kwargs: preflight(manifest, archive, **kwargs)


def main(expected_manifest_sha, expected_archive_sha, *, root=ROOT):
    """唯一有真实组合/登记副作用的显式入口；本轮作者准备不调用它。"""
    return _impl.main(expected_manifest_sha, expected_archive_sha, root=root)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(); parser.add_argument('--manifest-sha256', required=True)
    parser.add_argument('--archive-sha256', required=True); args = parser.parse_args()
    print(json.dumps(main(args.manifest_sha256, args.archive_sha256), ensure_ascii=False))
