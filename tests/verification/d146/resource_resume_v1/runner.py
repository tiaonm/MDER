"""D146资源接续工具：只纠正启动管理责任归属，不改变任何分析方法或原判据。"""
import argparse
import ast
from copy import deepcopy
from datetime import datetime
import hashlib
import importlib.util
import json
import math
from pathlib import Path
import re
import sys
import uuid


ROOT = Path(__file__).resolve().parents[4]
HOME_REL = 'runtime/d146/r3'
BINDING_REL = HOME_REL + '/resource-continuation/actual-binding.json'
BINDING_SCHEMA = 'd146-resource-acceptance-binding/1'
TOOL_VERSION = 'd146-resource-resume/0.1.0-rc1'
PARENT = ('tests/verification/d146/r3/runner.py', '0a83041c6f016b1ead5370ab80ae6edfd684c02ba43f1a9140b4625c88fa294b')
PRIOR_BINDING = (HOME_REL + '/actual-binding.json', '89aaad3e0ab5d852d8998e82031261cbfd3f0134288e51bbad3f2e1712090be9')
UTILITY = ('tests/verification/d144/runner.py', '8247b37ccf1593853d99dd1ec149a3c78bdb59a3423260823476ca68e7979d5a')
ADAPTER_REL = 'tests/verification/d146/resource_resume_v1/admin_resolution.py'
FAILED_REL = HOME_REL + '/run-20261108-023048-6026f7'
STARTUP_REL = HOME_REL + '/docker-start-20261108-013346/management'
ADDON_FIELDS = {'schema', 'tool_version', 'prior_binding_ref', 'admin_resolution_ref', 'adapter_ref',
                'prior_failed_result_ref', 'prior_failed_wall_ref', 'startup_intent_count', 'admin_wall_charge_seconds'}
REQUIRED_TOOLS = tuple('tests/verification/d146/resource_resume_v1/' + name for name in
                       ('runner.py', 'freeze.py', 'test_runner.py', 'README.md', 'admin_resolution.py'))
REF_FIELDS = {'path', 'bytes', 'sha256'}


def require(value, code):
    if not value:
        raise ValueError('D146_RESOURCE_' + code)


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')


def checked_ref(root, row):
    """引用必须绑定根内普通文件的实际原字节；bool不能冒充文件长度。"""
    require(type(row) is dict and set(row) == REF_FIELDS, 'REF_FIELDS')
    require(type(row['path']) is str and '\\' not in row['path'] and ':' not in row['path'], 'REF_PATH')
    path = Path(row['path'])
    require(not path.is_absolute() and path.as_posix() == row['path'] and '..' not in path.parts, 'REF_PATH')
    require(type(row['bytes']) is int and row['bytes'] >= 0 and type(row['sha256']) is str
            and re.fullmatch('[0-9a-f]{64}', row['sha256']), 'REF_IDENTITY')
    root = Path(root).resolve(); target = root / path
    require(target.resolve().is_relative_to(root) and not target.is_symlink() and target.is_file(), 'REF_OUTSIDE_OR_MISSING')
    raw = target.read_bytes()
    require(len(raw) == row['bytes'] and hashlib.sha256(raw).hexdigest() == row['sha256'], 'REF_CHANGED')
    return target


def reference(root, path):
    root = Path(root).resolve(); path = Path(path).resolve()
    require(path.is_relative_to(root), 'REF_OUTSIDE_OR_MISSING')
    raw = path.read_bytes()
    row = {'path': path.relative_to(root).as_posix(), 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
    checked_ref(root, row)
    return row


def private_module(root, relative, expected):
    """每次创建私有模块实例；不修改已冻结父模块或全局模块缓存。"""
    path = Path(root) / relative; raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == expected, 'PRIVATE_SOURCE_CHANGED')
    spec = importlib.util.spec_from_file_location('_resource_resume_' + uuid.uuid4().hex, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def binding_verifier(parent, raw):
    """只扩展父核验函数的三处身份常量，原LAUNCHER_CHANGED与全部旧门完整保留。"""
    tree = ast.parse(raw)
    function = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'verify_binding')
    replacements = {'actual-binding.json': 'resource-continuation/actual-binding.json',
                    'd146-r3-acceptance-binding/1': BINDING_SCHEMA,
                    'runtime/d146/r3/actual-binding.json': BINDING_REL}
    counts = {key: 0 for key in replacements}
    class Extend(ast.NodeTransformer):
        def visit_Constant(self, node):
            if type(node.value) is str and node.value in replacements:
                counts[node.value] += 1
                return ast.copy_location(ast.Constant(replacements[node.value]), node)
            return node
    function = Extend().visit(function)
    require(all(value == 1 for value in counts.values()), 'VERIFIER_AST_ANCHOR')
    exec(compile(ast.fix_missing_locations(ast.Module(body=[function], type_ignores=[])), str(parent.__file__), 'exec'), parent.__dict__)
    return parent.verify_binding


def release_verifier(utility, raw, approved_paths):
    """仅在原门最终集合加入获准的准确五项；原任务/健康回执任何失败仍立即返回False。"""
    tree = ast.parse(raw)
    function = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'released')
    returns = [node for node in ast.walk(function) if isinstance(node, ast.Return) and isinstance(node.value, ast.Compare)]
    require(len(returns) == 1, 'RELEASE_AST_ANCHOR')
    final = returns[0]
    anchor = ast.parse("known == {p for p in HOME.rglob('*.intent.json') if p.parent.name == 'management'}", mode='eval').body
    require(ast.dump(final.value, include_attributes=False) == ast.dump(anchor, include_attributes=False), 'RELEASE_AST_ANCHOR')
    final.value.left = ast.BinOp(left=final.value.left, op=ast.BitOr(),
                                right=ast.Call(func=ast.Name(id='_approved_admin_paths', ctx=ast.Load()), args=[], keywords=[]))
    utility.__dict__['_approved_admin_paths'] = approved_paths
    exec(compile(ast.fix_missing_locations(ast.Module(body=[function], type_ignores=[])), str(utility.__file__), 'exec'), utility.__dict__)
    return utility.released


def load_adapter(root, row):
    require(row['path'] == ADAPTER_REL, 'ADAPTER_PATH')
    checked_ref(root, row)
    return private_module(root, row['path'], row['sha256'])


def admin_wall_charge(root):
    """原启动器缺完整逐命令wall，按首末意图加末条30秒期限向上收费，不伪称实际耗时。"""
    times = []
    for index in range(1, 6):
        row = json.loads((Path(root) / STARTUP_REL / ('%02d.intent.json' % index)).read_bytes())
        require(type(row.get('started_at')) is str, 'ADMIN_WALL_TIMESTAMP')
        instant = datetime.fromisoformat(row['started_at'])
        require(instant.tzinfo is not None and instant.utcoffset() is not None, 'ADMIN_WALL_TIMEZONE')
        times.append(instant.timestamp())
    return math.ceil(max(times) - min(times) + 30)


def members(value):
    result = {}
    for key in ('files', 'inputs'):
        require(type(value.get(key)) is list, 'BINDING_MEMBERS')
        seen = set()
        for row in value[key]:
            require(type(row) is dict and set(row) == REF_FIELDS and row['path'] not in seen, 'DUPLICATE_MEMBER')
            seen.add(row['path'])
            require(row['path'] not in result or result[row['path']] == row, 'MIXED_MEMBER')
            result[row['path']] = row
    return result


def validate_addon(root, expected):
    """先验证新工具授权与旧失败责任证据，再进入父版本全量核验；不修改旧失败结论。"""
    root = Path(root).resolve(); path = root / BINDING_REL
    require(type(expected) is str and re.fullmatch('[0-9a-f]{64}', expected), 'BINDING_SHA')
    raw = path.read_bytes(); require(hashlib.sha256(raw).hexdigest() == expected, 'BINDING_CHANGED')
    value = json.loads(raw); require(value.get('schema') == BINDING_SCHEMA, 'BINDING_SCHEMA')
    addon = value.get('resource_continuation')
    require(type(addon) is dict and set(addon) == ADDON_FIELDS and addon['schema'] == 'd146-resource-continuation/1'
            and addon['tool_version'] == TOOL_VERSION and type(addon['startup_intent_count']) is int
            and addon['startup_intent_count'] == 5, 'ADDON_FIELDS')
    require(type(addon['admin_wall_charge_seconds']) is int
            and addon['admin_wall_charge_seconds'] == admin_wall_charge(root), 'ADMIN_WALL_CHARGE')
    listed = members(value)
    prior_ref = addon['prior_binding_ref']
    require((prior_ref.get('path'), prior_ref.get('sha256')) == PRIOR_BINDING, 'PRIOR_BINDING_IDENTITY')
    prior = json.loads(checked_ref(root, prior_ref).read_bytes())
    require(prior.get('schema') == 'd146-r3-acceptance-binding/1', 'PRIOR_SCHEMA')
    # 不能删掉旧300源码/2282输入中的任一项；旧binding本体仅作为不可变叶文件。
    for name, row in members(prior).items():
        require(listed.get(name) == row, 'OLD_MEMBER_NOT_PRESERVED')
    require(listed.get(prior_ref['path']) == prior_ref, 'PRIOR_NOT_BOUND')
    for name in REQUIRED_TOOLS:
        require(name in listed, 'TOOL_NOT_BOUND'); checked_ref(root, listed[name])
    for key in ('admin_resolution_ref', 'adapter_ref', 'prior_failed_result_ref', 'prior_failed_wall_ref'):
        row = addon[key]; checked_ref(root, row)
        require(listed.get(row['path']) == row, 'ADDON_REF_NOT_BOUND')
    require(addon['prior_failed_result_ref']['path'] == FAILED_REL + '/result.json'
            and addon['prior_failed_wall_ref']['path'] == FAILED_REL + '/wall-accounting.json', 'FAILED_RUN_SCOPE')
    failed = json.loads((root / addon['prior_failed_result_ref']['path']).read_bytes())
    wall = json.loads((root / addon['prior_failed_wall_ref']['path']).read_bytes())
    require(failed.get('schema') == 'd146-r3/1' and failed.get('binding_sha256') == PRIOR_BINDING[1]
            and failed.get('error') == 'D145_PRIOR_RESOURCE_UNKNOWN' and failed.get('phases') == []
            and failed.get('resources_released') is False and failed.get('Docker_commands_D145_D146_cumulative') == 47,
            'FAILED_RUN_CHANGED')
    require(type(wall.get('seconds')) in (int, float) and wall['seconds'] == 6.172000000020489, 'FAILED_WALL_CHANGED')
    adapter = load_adapter(root, addon['adapter_ref'])
    dependencies = adapter.dependency_refs(root, addon['admin_resolution_ref'])
    for row in dependencies:
        checked_ref(root, row); require(listed.get(row['path']) == row, 'RESOLUTION_DEPENDENCY_NOT_BOUND')
    approved = tuple(adapter.validate(root, addon['admin_resolution_ref']))
    exact = tuple(root / STARTUP_REL / ('%02d.intent.json' % i) for i in range(1, 6))
    require(len(approved) == 5 and len(set(approved)) == 5 and set(approved) == set(exact), 'STARTUP_INTENT_SET')
    require(adapter.charge_seconds(root, addon['admin_resolution_ref']) == addon['admin_wall_charge_seconds'], 'ADMIN_WALL_CHARGE')
    for path in approved:
        row = reference(root, path)
        require(listed.get(row['path']) == row, 'STARTUP_INTENT_NOT_BOUND')
    return value, frozenset(approved)


def make_coordinator(root=ROOT):
    root = Path(root).resolve(); sys.path[:0] = [str(root), str(root / 'src'), str(root / 'tests')]
    parent = private_module(root, *PARENT)
    binding_verifier(parent, (root / PARENT[0]).read_bytes())
    coordinator = parent.make_coordinator(root)
    original = coordinator.verify_binding
    active_binding = {'sha256': None}
    def verify(expected):
        validate_addon(root, expected)
        result = original(expected)
        active_binding['sha256'] = expected
        return result
    coordinator.verify_binding = verify
    utility = coordinator.utility()
    require(hashlib.sha256((root / UTILITY[0]).read_bytes()).hexdigest() == UTILITY[1], 'UTILITY_CHANGED')
    def approved_paths():
        # 终态复核再次读取准确原件；首次验证失败时绝不靠空默认值释放管理责任。
        require(active_binding['sha256'] is not None, 'AUTHORITY_NOT_VALIDATED')
        return set(validate_addon(root, active_binding['sha256'])[1])
    release_verifier(utility, (root / UTILITY[0]).read_bytes(), approved_paths)
    original_wall = utility.wall_spent
    # 每个私有协调器只包装一次；原carry与本HOME失败wall照常累计，绝不重置或重复收费。
    utility.wall_spent = lambda current: original_wall(current) + admin_wall_charge(root)
    coordinator.resource_parent = parent
    return coordinator


def main(argv=None):
    parser = argparse.ArgumentParser(description=TOOL_VERSION)
    parser.add_argument('--binding-sha256', required=True)
    parser.add_argument('--agent', action='store_true')
    args = parser.parse_args(argv)
    return make_coordinator().execute(args.binding_sha256)


if __name__ == '__main__':
    raise SystemExit(main())
