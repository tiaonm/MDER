"""E20连续协调器：方法另绑、宿主逐项前像转换，执行HOME与管理责任账保持。"""
import argparse
import ast
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[4]
HOME_REL = 'runtime/d146/r3'
STORE_REL = HOME_REL + '/engine-continuation-e0020'
BINDING_REL = STORE_REL + '/actual-binding.json'
PLAN_REL = STORE_REL + '/phase-plan.json'
TOOL_VERSION = 'd146-engine-continuation/0.1.0-rc1'
BINDING_SCHEMA = 'd146-engine-acceptance-binding/1'
VERSION, REVISION, PACK = '0.36.0rc5', 'e0020-i3', 'e-development-mechanisms/0.2.4-rc1'
RESOURCE_SOURCE = ('tests/verification/d146/resource_resume_v1/runner.py', '388ae8f52f30bc4c37feaccade24cce9c787a1ad44bd97efd8e579da258c7beb')
PARENT = ('tests/verification/d146/r3/runner.py', '0a83041c6f016b1ead5370ab80ae6edfd684c02ba43f1a9140b4625c88fa294b')
PRIOR_RESOURCE = (HOME_REL + '/resource-continuation/actual-binding.json', '991fa5baa833c7f803662e6775c95c3c16dbbd462fc0754e1b901f708c00d186')
MAPPING_PATH = 'tests/verification/d146/engine_continuation_v1/api_mapping.py'
MAPPING_SOURCE = (MAPPING_PATH, '2e28b46763cc76c94fa35b8ef6148a65f0f799216b0b28a9ff0d317e411643a6')
PHASES = ('targeted', 'new-models', 'e0019-models', 'e0018-models', 'e0017-models', 'e0016-models',
          'compat15', 'compat14', 'compat13', 'full-effect', 'independent')
ROLES = {'primary': (REVISION, PACK), **{'compat' + n: ('e0020-i3-compat' + n,
    'e-development-mechanisms/' + p) for n, p in (('15', '0.2.3-rc1'), ('14', '0.2.2-rc1'), ('13', '0.2.1-rc1'))}}
METHODS = {name: ROLES[name] if name in ROLES else ROLES['primary'] for name in PHASES}
HOST_PATHS = frozenset(('src/product_console/__init__.py', 'src/product_console/security/native_candidate.py',
    'config/security-native-candidates.json', 'apps/frontend/src/security/native-selection-state.mjs',
    'apps/frontend/build-meta.json', 'src/product_console/static/security.js'))
TRANSITION_FIELDS = {'schema', 'tool_version', 'before_snapshot_ref', 'changes', 'historical_grades_rewritten'}
ENGINE_FIELDS = {'schema', 'tool_version', 'prior_resource_binding_ref', 'host_transition_ref', 'mapper_ref'}


def require(value, code):
    if not value:
        raise ValueError('D146_ENGINE_' + code)


def resource_module(root=ROOT):
    """资源代码作为准确依赖私有加载；不把内部89aa来源误替换成外层991fa来源。"""
    import importlib.util
    path = Path(root) / RESOURCE_SOURCE[0]; raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == RESOURCE_SOURCE[1], 'RESOURCE_TOOL_CHANGED')
    spec = importlib.util.spec_from_file_location('_e20_resource_private', path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def refs(value):
    if type(value) is dict:
        if set(value) == {'path', 'bytes', 'sha256'}:
            yield value
        else:
            for child in value.values(): yield from refs(child)
    elif type(value) is list:
        for child in value: yield from refs(child)


def validate_transition(root, row, prior, listed, resource):
    """只接受M六条准确宿主路径；每个改变必须同时证明CAS原字节和当前新字节。"""
    value = json.loads(resource.checked_ref(root, row).read_bytes())
    require(type(value) is dict and set(value) == TRANSITION_FIELDS and value['schema'] == 'd146-e20-host-transition/1'
            and value['tool_version'] == TOOL_VERSION and value['historical_grades_rewritten'] is False, 'TRANSITION_SCHEMA')
    snapshot = json.loads(resource.checked_ref(root, value['before_snapshot_ref']).read_bytes())
    require(type(snapshot.get('preimages')) is list, 'PREIMAGE_SET')
    preimages = {}
    for item in snapshot['preimages']:
        require(type(item) is dict and set(item) == {'path', 'before_ref'} and item['path'] not in preimages, 'PREIMAGE_FIELDS')
        resource.checked_ref(root, item['before_ref']); preimages[item['path']] = item['before_ref']
    changes = value['changes']; require(type(changes) is list and len(changes) <= len(HOST_PATHS), 'TRANSITION_COUNT')
    old = resource.members(prior); accepted = {}
    for item in changes:
        require(type(item) is dict and set(item) == {'path', 'before_ref', 'after_ref'}, 'TRANSITION_FIELDS')
        name = item['path']; require(name in HOST_PATHS and name not in accepted and name in old, 'TRANSITION_PATH')
        before, after = item['before_ref'], item['after_ref']
        require(before == preimages.get(name) and before['path'] != name
                and (before['bytes'], before['sha256']) == (old[name]['bytes'], old[name]['sha256']), 'TRANSITION_PREIMAGE')
        require(after.get('path') == name and listed.get(name) == after and after != old[name], 'TRANSITION_CURRENT')
        resource.checked_ref(root, before); resource.checked_ref(root, after)
        accepted[name] = after
    # 前像清单及其VersionStore manifest/CAS引用都必须作为新绑定依赖，不只写一个承诺字样。
    for dependency in [row, *refs(value), *refs(snapshot)]:
        resource.checked_ref(root, dependency)
        require(listed.get(dependency['path']) == dependency, 'TRANSITION_DEPENDENCY_NOT_BOUND')
    return accepted


def preserve_authority(resource, transitions):
    """只扩展资源授权中一个旧成员比较，允许已核的逐路径after；其余授权门不变。"""
    raw = (Path(resource.__file__)).read_bytes(); tree = ast.parse(raw)
    fn = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'validate_addon')
    anchor = ast.parse('listed.get(name) == row', mode='eval').body
    matches = [node for node in ast.walk(fn) if isinstance(node, ast.Compare)
               and ast.dump(node, include_attributes=False) == ast.dump(anchor, include_attributes=False)]
    require(len(matches) == 1, 'PRESERVATION_AST_ANCHOR')
    class Extend(ast.NodeTransformer):
        def visit_Compare(self, node):
            if node is matches[0]:
                return ast.copy_location(ast.Call(func=ast.Name(id='_accepted_member', ctx=ast.Load()),
                    args=[ast.Name(id='name', ctx=ast.Load()), ast.Name(id='row', ctx=ast.Load()),
                          ast.Name(id='listed', ctx=ast.Load())], keywords=[]), node)
            return self.generic_visit(node)
    fn = Extend().visit(fn)
    resource._accepted_member = lambda name, old, listed: listed.get(name) == transitions.get(name, old)
    exec(compile(ast.fix_missing_locations(ast.Module(body=[fn], type_ignores=[])), str(resource.__file__), 'exec'), resource.__dict__)


def validate_engine_addon(root, expected, resource):
    root = Path(root).resolve(); raw = (root / BINDING_REL).read_bytes()
    require(type(expected) is str and re.fullmatch('[0-9a-f]{64}', expected)
            and hashlib.sha256(raw).hexdigest() == expected, 'BINDING_CHANGED')
    value = json.loads(raw); addon = value.get('engine_continuation')
    require(value.get('schema') == BINDING_SCHEMA and value.get('version') == VERSION and value.get('revision') == REVISION
            and type(addon) is dict and set(addon) == ENGINE_FIELDS and addon['schema'] == 'd146-engine-continuation/1'
            and addon['tool_version'] == TOOL_VERSION, 'ADDON_SCHEMA')
    prior_ref = addon['prior_resource_binding_ref']
    require((prior_ref.get('path'), prior_ref.get('sha256')) == PRIOR_RESOURCE, 'PRIOR_RESOURCE_IDENTITY')
    prior = json.loads(resource.checked_ref(root, prior_ref).read_bytes()); listed = resource.members(value)
    require(listed.get(prior_ref['path']) == prior_ref, 'PRIOR_RESOURCE_NOT_BOUND')
    require(value.get('prior_binding_ref') == prior_ref, 'PRIOR_RESOURCE_METADATA')
    require(value.get('resource_continuation') == prior.get('resource_continuation'), 'RESOURCE_AUTHORITY_CHANGED')
    accepted = validate_transition(root, addon['host_transition_ref'], prior, listed, resource)
    for name, old in resource.members(prior).items():
        require(listed.get(name) == accepted.get(name, old), 'OLD_MEMBER_NOT_PRESERVED')
    for name in ('runner.py', 'prepare.py', 'freeze.py', 'README.md', 'api_mapping.py'):
        path = 'tests/verification/d146/engine_continuation_v1/' + name
        require(path in listed, 'TOOL_NOT_BOUND'); resource.checked_ref(root, listed[path])
    require((addon['mapper_ref']['path'], addon['mapper_ref']['sha256']) == MAPPING_SOURCE
            and listed.get(MAPPING_PATH) == addon['mapper_ref'], 'MAPPER_NOT_BOUND')
    require('tools/native_i3_followup_v4/compose.py' in listed, 'COMPOSER_NOT_BOUND')
    resource.checked_ref(root, listed['tools/native_i3_followup_v4/compose.py'])
    # 内层仍核准确89aa首跑、exact5管理闭合、233收费及全部工具，不向它改写外层991fa。
    resource.BINDING_REL, resource.BINDING_SCHEMA = BINDING_REL, BINDING_SCHEMA
    preserve_authority(resource, accepted)
    return resource.validate_addon(root, expected)


def validate_plan(plan, coordinator):
    require(plan.get('schema') == 'd146-e20-phase-plan/1' and plan.get('version') == VERSION
        and coordinator.encoded(plan.get('budget')) == coordinator.encoded(coordinator.BUDGET)
        and plan.get('python_before_other_targets') is True, 'PLAN_IDENTITY')
    require(plan.get('carry_budget_ref', {}).get('path') == HOME_REL + '/carry-budget.json', 'CARRY_PATH')
    coordinator.c.fields(plan.get('task_inputs_ref'), {'path', 'bytes', 'sha256'})
    require(plan.get('task_inputs_ref', {}).get('path') == STORE_REL + '/task-inputs.json', 'TASK_INPUTS_PATH')
    phases = plan.get('phases'); require(type(phases) is list, 'PHASES')
    require([row.get('id') for row in phases] in (list(PHASES), [n for n in PHASES if n != 'new-models']), 'PHASE_ORDER')
    for phase in phases:
        require((phase.get('revision'), phase.get('rule_pack')) == METHODS[phase['id']], 'PHASE_METHOD')
        kind = 'reference_reuse' if phase['id'] == 'full-effect' else 'reference' if phase['id'] in ('targeted', 'independent') else 'model'
        require(phase.get('kind') == kind, 'PHASE_KIND')
        coordinator.c.fields(phase.get('scope_ref'), {'path', 'bytes', 'sha256'})
    by_id = {row['id']: row for row in phases}
    require(by_id['full-effect'].get('reuse_phase') == 'targeted'
        and by_id['full-effect']['scope_ref'] == by_id['targeted']['scope_ref'], 'FULL_EFFECT_SAME_JOB')
    coordinator.c.fields(plan.get('api_mapping_contract_ref'), {'path', 'bytes', 'sha256'})
    return plan


def composition_origin(composition, engine_ref, archive_ref):
    """组成必须来自本轮批准的准确作者manifest/ZIP，不只碰巧具有同一revision标签。"""
    require(composition.get('parent_composition_sha256') == '14866e1b1197ce32626e40149b43da603274252bc8e7822dba34c1a82b1b7151'
        and composition.get('e_increment_manifest_sha256') == engine_ref['sha256']
        and composition.get('e_increment_archive_sha256') == archive_ref['sha256'], 'COMPOSITION_ORIGIN')


def extend_binding_verifier(parent, raw):
    """只改新绑定与新plan四处身份常量；原schema/来源/工件/CMD/规则及scope门沿用。"""
    fn = next(n for n in ast.parse(raw).body if isinstance(n, ast.FunctionDef) and n.name == 'verify_binding')
    replacements = {'actual-binding.json': 'engine-continuation-e0020/actual-binding.json',
        'd146-r3-acceptance-binding/1': BINDING_SCHEMA,
        'runtime/d146/r3/actual-binding.json': BINDING_REL,
        'runtime/d146/r3/phase-plan.json': PLAN_REL}
    counts = {key: 0 for key in replacements}
    class Extend(ast.NodeTransformer):
        def visit_Constant(self, node):
            if type(node.value) is str and node.value in replacements:
                counts[node.value] += 1
                return ast.copy_location(ast.Constant(replacements[node.value]), node)
            return node
    fn = Extend().visit(fn)
    require(all(count == 1 for count in counts.values()), 'BINDING_AST_ANCHOR')
    exec(compile(ast.fix_missing_locations(ast.Module(body=[fn], type_ignores=[])), str(parent.__file__), 'exec'), parent.__dict__)


def make_coordinator(root=ROOT):
    root = Path(root).resolve(); sys.path[:0] = [str(root), str(root / 'src'), str(root / 'tests')]
    resource = resource_module(root); parent = resource.private_module(root, *PARENT)
    parent.VERSION, parent.REVISION, parent.PACK = VERSION, REVISION, PACK
    parent.PHASES, parent.METHODS, parent.MAPPING_PATH = PHASES, dict(METHODS), MAPPING_PATH
    parent.validate_plan = validate_plan
    extend_binding_verifier(parent, (root / PARENT[0]).read_bytes())
    coordinator = parent.make_coordinator(root)
    original_verify = coordinator.verify_binding; verified = {'sha': None}
    def verify(expected):
        validate_engine_addon(root, expected, resource)
        value, plan, scopes = original_verify(expected)
        mapper = parent.load_mapping(root); contract, _ = mapper.load_contract(root, plan['api_mapping_contract_ref'])
        listed = resource.members(value)
        for row in refs(contract):
            resource.checked_ref(root, row); require(listed.get(row['path']) == row, 'MAPPING_DEPENDENCY_NOT_BOUND')
        approval = json.loads(resource.checked_ref(root, plan['approved_increment_ref']).read_bytes())
        require(approval.get('manifest') == plan['engine_manifest_ref'], 'APPROVAL_IDENTITY')
        seen = set()
        for scope in scopes.values():
            key = scope['method_ref']['path']
            if key in seen: continue
            seen.add(key); installation = coordinator.document(coordinator.read_ref(scope['method_ref']))
            composition = coordinator.document((root / installation['composition_path'] / 'composition-manifest.json').read_bytes())
            composition_origin(composition, plan['engine_manifest_ref'], approval['archive'])
        verified['sha'] = expected
        return value, plan, scopes
    coordinator.verify_binding = verify
    utility = coordinator.utility()
    require(hashlib.sha256((root / resource.UTILITY[0]).read_bytes()).hexdigest() == resource.UTILITY[1], 'UTILITY_CHANGED')
    def approved():
        require(verified['sha'] is not None, 'AUTHORITY_NOT_VALIDATED')
        return set(validate_engine_addon(root, verified['sha'], resource)[1])
    resource.release_verifier(utility, (root / resource.UTILITY[0]).read_bytes(), approved)
    original_wall = utility.wall_spent
    utility.wall_spent = lambda current: original_wall(current) + resource.admin_wall_charge(root)
    original_load = coordinator.load_core
    def load_core(scope, deadline=None):
        core = original_load(scope, deadline); original_signature = core.project_signature
        core.project_signature = lambda project, scope, install: {**original_signature(project, scope, install),
            'engine_continuation_coordinator_sha256': coordinator.sha(Path(__file__))}
        return core
    coordinator.load_core = load_core
    coordinator.engine_parent, coordinator.engine_resource = parent, resource
    return coordinator


def main(argv=None):
    parser = argparse.ArgumentParser(description=TOOL_VERSION)
    parser.add_argument('--binding-sha256', required=True); parser.add_argument('--agent', action='store_true')
    args = parser.parse_args(argv)
    return make_coordinator().execute(args.binding_sha256)


if __name__ == '__main__':
    raise SystemExit(main())
