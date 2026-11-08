"""D146-R3薄接续：E19方法另绑，SQL解释映射另列，旧成绩与原件不改。"""
import argparse
from contextlib import contextmanager
from copy import deepcopy
import hashlib
import importlib.util
from pathlib import Path
import re
import sys
import uuid

ROOT = Path(__file__).resolve().parents[4]
sys.path[:0] = [str(ROOT), str(ROOT / 'src'), str(ROOT / 'tests')]
HOME = ROOT / 'runtime/d146/r3'
VERSION, REVISION, PACK = '0.36.0rc4', 'e0019-i3', 'e-development-mechanisms/0.2.4-rc1'
PARENT = ('tests/verification/d146/r2/runner.py', 'd7ca3ee3cc0baf40444b15d8232e28dde0182f2a84354cd2b19c50706a51f81d')
MAPPING_PATH = 'tests/verification/d146/r3/api_mapping.py'
PHASES = ('targeted', 'new-models', 'e0018-models', 'e0017-models', 'e0016-models', 'compat15', 'compat14', 'compat13', 'full-effect', 'independent')
METHODS = {name: (REVISION, PACK) for name in PHASES if not name.startswith('compat')}
METHODS.update({'compat' + n: ('e0019-i3-compat' + n, 'e-development-mechanisms/' + p)
               for n, p in (('15', '0.2.3-rc1'), ('14', '0.2.2-rc1'), ('13', '0.2.1-rc1'))})
CARRY_FIELDS = {'schema', 'source_homes', 'excluded_homes', 'frozen_Docker_commands', 'frozen_wall_seconds',
                'intent_refs', 'wall_refs', 'closed_result_refs', 'maximum_Docker_cumulative',
                'maximum_wall_cumulative_seconds', 'cleanup_reserve', 'reset_allowed'}
RUN_PATTERN = r'run-\d{8}-\d{6}-[0-9a-f]{6}'


def require(value, code):
    if not value: raise ValueError('D146_R3_' + code)


def _module(path, name):
    raw = Path(path).read_bytes()
    spec = importlib.util.spec_from_file_location(name + uuid.uuid4().hex, path)
    result = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), 'exec'), result.__dict__)
    return result


def load_parent(root=ROOT):
    path = Path(root) / PARENT[0]
    require(hashlib.sha256(path.read_bytes()).hexdigest() == PARENT[1], 'PARENT_COORDINATOR_CHANGED')
    return _module(path, '_d146_r3_parent_')


def load_mapping(root=ROOT):
    return _module(Path(root) / MAPPING_PATH, '_d146_r3_mapping_')


def verify_mapping_dependencies(r, contract, members):
    """合同本体已封存仍不等于读取依赖已入输入闭包；不能等真实Job结束才发现漏件。"""
    for key in ('parent_composition_ref', 'requirements_ref', 'dataset_ref', 'rules_ref', 'models_ref', 'legacy_comparator_ref'):
        row = contract[key]; r.c.fields(row, {'path', 'bytes', 'sha256'})
        require(members.get(row['path']) == row, 'API_DEPENDENCY_NOT_BOUND')


def validate_plan(plan, r):
    require(plan.get('schema') == 'd146-r3-phase-plan/1' and plan.get('version') == VERSION
            and r.encoded(plan.get('budget')) == r.encoded(r.BUDGET) and plan.get('python_before_other_targets') is True, 'PLAN_IDENTITY')
    require(type(plan.get('carry_budget_ref')) is dict and plan['carry_budget_ref'].get('path') == 'runtime/d146/r3/carry-budget.json', 'PLAN_CARRY')
    r.c.fields(plan.get('api_mapping_contract_ref'), {'path', 'bytes', 'sha256'})
    phases = plan.get('phases'); require(type(phases) is list, 'PHASES')
    require([row.get('id') for row in phases] in (list(PHASES), [name for name in PHASES if name != 'new-models']), 'PHASE_ORDER')
    for phase in phases:
        require((phase.get('revision'), phase.get('rule_pack')) == METHODS[phase['id']], 'PHASE_METHOD')
        kind = 'reference_reuse' if phase['id'] == 'full-effect' else 'reference' if phase['id'] in ('targeted', 'independent') else 'model'
        require(phase.get('kind') == kind, 'PHASE_KIND'); r.c.fields(phase.get('scope_ref'), {'path', 'bytes', 'sha256'})
    by_id = {row['id']: row for row in phases}; target, full = by_id['targeted'], by_id['full-effect']
    require(full.get('reuse_phase') == 'targeted' and full['scope_ref'] == target['scope_ref'], 'FULL_EFFECT_SAME_JOB')
    require('target_requirements_ref' in target or 'target_requirements_ref' in plan, 'TARGET_REQUIREMENTS')
    return plan


def _old_runs(root):
    excluded = root / 'runtime/d146/r3'
    # D146下含r2，按实际run目录去重；不能只扫旧顶层，也不能把r2再加第二遍。
    return sorted({path for home in ('runtime/d145', 'runtime/d146') for path in (root / home).rglob('run-*')
        if path.is_dir() and re.fullmatch(RUN_PATTERN, path.name) and not path.is_relative_to(excluded)})


def validate_carry(r):
    value = r.document((r.HOME / 'carry-budget.json').read_bytes())
    require(type(value) is dict and set(value) == CARRY_FIELDS and value['schema'] == 'd146-r3-carry-budget/1'
        and value['source_homes'] == ['runtime/d145', 'runtime/d146'] and value['excluded_homes'] == ['runtime/d146/r3']
        and value['reset_allowed'] is False, 'CARRY_SCHEMA')
    require(type(value['frozen_Docker_commands']) is int and value['frozen_Docker_commands'] == 42
        and type(value['frozen_wall_seconds']) in (int, float) and value['frozen_wall_seconds'] == 100.70200000004843
        and r.encoded([value['maximum_Docker_cumulative'], value['cleanup_reserve'], value['maximum_wall_cumulative_seconds']]) == r.encoded([1600, 120, 14400]), 'CARRY_BUDGET')
    require(type(value['intent_refs']) is list and len(value['intent_refs']) == 42, 'CARRY_INTENTS')
    excluded = r.ROOT / 'runtime/d146/r3'
    actual = {p.relative_to(r.ROOT).as_posix() for home in ('runtime/d145', 'runtime/d146')
        for p in (r.ROOT / home).rglob('*.intent.json') if p.parent.name == 'management' and not p.is_relative_to(excluded)}
    recorded = set()
    for item in value['intent_refs']:
        r.read_ref(item, 1024**2); require(item['path'] not in recorded, 'CARRY_DUPLICATE_INTENT'); recorded.add(item['path'])
    require(recorded == actual, 'CARRY_INTENT_SET_CHANGED')
    runs = _old_runs(r.ROOT)
    for field, leaf in (('wall_refs', 'wall-accounting.json'), ('closed_result_refs', 'result.json')):
        require(type(value[field]) is list and len(value[field]) == len(runs), 'CARRY_RUN_SET')
        paths = [item['path'] for item in value[field]]
        require(len(set(paths)) == len(paths) and set(paths) == {(run / leaf).relative_to(r.ROOT).as_posix() for run in runs}, 'CARRY_RUN_SET')
    seconds = []
    for item in value['wall_refs']:
        number = r.document(r.read_ref(item)).get('seconds')
        require(type(number) in (int, float) and number >= 0, 'CARRY_WALL_TYPE'); seconds.append(number)
    require(sum(seconds) == value['frozen_wall_seconds'], 'CARRY_WALL_CHANGED')
    for item in value['closed_result_refs']:
        old = r.document(r.read_ref(item))
        require(old.get('resources_released') is True and old.get('evidence_saved') is True
            and ('scratch' not in old or old.get('scratch_cleanup', {}).get('deleted') is True), 'CARRY_CLOSURE')
        revision, version = ('e0016-i3', '0.36.0rc1') if item['path'].startswith('runtime/d145/') else (
            ('e0018-i3', '0.36.0rc3') if item['path'].startswith('runtime/d146/r2/') else ('e0017-i3', '0.36.0rc2'))
        require((old.get('revision'), old.get('version')) == (revision, version), 'CARRY_RESULT_IDENTITY')
    return value


def verify_binding(expected, r, continuation, original):
    require(type(expected) is str and re.fullmatch('[0-9a-f]{64}', expected), 'BINDING_SHA')
    path = r.HOME / 'actual-binding.json'; require(r.sha(path) == expected, 'BINDING_CHANGED')
    value = r.document(path.read_bytes())
    require(value.get('schema') == 'd146-r3-acceptance-binding/1' and value.get('version') == VERSION
        and value.get('revision') == REVISION and value.get('rule_pack') == PACK, 'BINDING_IDENTITY')
    members = {}
    for row in value['files'] + value['inputs']:
        require(row['path'] not in ('Run-Semantic-Acceptance.cmd', 'runtime/d146/r3/actual-binding.json'), 'SELF_REFERENCE')
        require(row['path'] not in members or members[row['path']] == row, 'MIXED_IDENTITY')
        r.utility().check_ref(row); members[row['path']] = row
    for relative, digest in [PARENT, continuation.PARENT, *original.FROZEN.values()]:
        require(relative in members and members[relative]['sha256'] == digest, 'PARENT_METHOD_NOT_BOUND')
    require(all(name in members for name in ('tests/verification/d146/r3/runner.py', MAPPING_PATH, 'runtime/d146/r3/carry-budget.json')), 'AUTHORITY_NOT_BOUND')
    plan_ref = value.get('phase_plan_ref')
    require(type(plan_ref) is dict and plan_ref['path'] == 'runtime/d146/r3/phase-plan.json' and members.get(plan_ref['path']) == plan_ref, 'PLAN_NOT_BOUND')
    plan = validate_plan(r.document(r.read_ref(plan_ref)), r)
    for item in r.utility().references(plan): require(members.get(item['path']) == item, 'PLAN_REF_NOT_BOUND')
    mapper = load_mapping(r.ROOT); mapping_ref = mapper.contract_reference(r.ROOT)
    require(plan['api_mapping_contract_ref'] == mapping_ref and members.get(mapping_ref['path']) == mapping_ref, 'API_CONTRACT_NOT_BOUND')
    contract, _ = mapper.load_contract(r.ROOT, mapping_ref)
    verify_mapping_dependencies(r, contract, members)
    scopes = {}
    for phase in plan['phases']:
        scope = r.validate_scope(r.document(r.read_ref(phase['scope_ref'])))
        require(scope['primary_revision'] == phase['revision'], 'SCOPE_METHOD')
        for item in r.utility().references(scope): require(members.get(item['path']) == item, 'SCOPE_REF_NOT_BOUND')
        original.validate_installation(r.document(r.read_ref(scope['method_ref'])), phase)
        if phase['id'] in ('targeted', 'full-effect'): require(scope.get('api_mapping_contract_ref') == mapping_ref, 'TARGET_MAPPING_REQUIRED')
        else: require('api_mapping_contract_ref' not in scope, 'MAPPING_OUTSIDE_TARGET')
        scopes[phase['id']] = scope
    carry = validate_carry(r)
    for item in r.utility().references(carry): require(members.get(item['path']) == item, 'CARRY_REF_NOT_BOUND')
    raw = (r.ROOT / 'Run-Semantic-Acceptance.cmd').read_bytes(); slot = expected.encode('ascii')
    require(raw.count(slot) == 1 and hashlib.sha256(raw.replace(slot, b'0' * 64)).hexdigest() == value.get('launcher_masked_sha256'), 'LAUNCHER_CHANGED')
    return value, plan, scopes


def project_top_result(r, path, value):
    path = Path(path)
    if (path.name != 'result.json' or path.parent.parent.resolve() != r.HOME.resolve() or not re.fullmatch(RUN_PATTERN, path.parent.name)
        or type(value) is not dict or value.get('schema') != 'd145-continuous-acceptance/1'): return value
    result, used = deepcopy(value), r.count()
    result.update(schema='d146-r3/1', Docker_commands_D145_D146_cumulative=used, Docker_commands_D145_cumulative=used,
        cumulative_shared_budget_alias='Docker_commands_D145_cumulative', shared_budget_homes=['runtime/d145', 'runtime/d146'], continuation='r3')
    return result


def make_coordinator(root=ROOT):
    root = Path(root).resolve(); continuation = load_parent(root)
    continuation.VERSION, continuation.REVISION, continuation.PACK = VERSION, REVISION, PACK
    continuation.PHASES, continuation.METHODS = PHASES, dict(METHODS)
    continuation.validate_plan, continuation.validate_carry, continuation.project_top_result = validate_plan, validate_carry, project_top_result
    continuation.verify_binding = lambda expected, r, original: verify_binding(expected, r, continuation, original)
    r = continuation.make_coordinator(root)
    # 两层父make都有旧HOME字面量；返回后真正执行/资源/prepare统一指向r3。
    r.HOME = root / 'runtime/d146/r3'; r.prepare_parent.HOME = r.HOME; r.utility()
    old_load, old_phase, old_observations = r.load_core, r.execute_phase, r.comparator.target_observations
    context = {'phase': None, 'contract_ref': None}
    @contextmanager
    def mapping_context(phase, contract_ref):
        before = dict(context); context.update(phase=phase, contract_ref=contract_ref)
        try: yield
        finally: context.clear(); context.update(before)
    def observations(project, report, normalized, requirements):
        if context['phase'] not in ('targeted', 'full-effect'): return old_observations(project, report, normalized, requirements)
        return load_mapping(r.ROOT).target_observations(project, report, normalized, requirements,
            phase=context['phase'], root=r.ROOT, contract_ref=context['contract_ref'])
    r.comparator.target_observations = observations
    def load_core(scope, deadline=None):
        core = old_load(scope, deadline); signature, validate = core.project_signature, core.validate_project
        contract_ref = scope.get('api_mapping_contract_ref')
        def identity(project, scope, install):
            value = {**signature(project, scope, install), 'd146_r3_coordinator_sha256': r.sha(Path(__file__))}
            if contract_ref is not None:
                r.utility().check_ref(contract_ref)
                value.update(api_mapping_contract_ref=contract_ref, api_mapping_implementation_ref=r.ref(r.ROOT / MAPPING_PATH))
            return value
        core.project_signature = identity
        def validate_project(*args, **kwargs):
            if contract_ref is None: return validate(*args, **kwargs)
            # 直接复用读回也必须按新获准映射核早效果，不依赖外层phase曾设过上下文。
            with mapping_context(context['phase'] or 'targeted', contract_ref): return validate(*args, **kwargs)
        core.validate_project = validate_project
        return core
    def execute_phase(phase, scope, out, deadline, **kwargs):
        if phase['id'] not in ('targeted', 'full-effect'): return old_phase(phase, scope, out, deadline, **kwargs)
        contract_ref = scope.get('api_mapping_contract_ref'); require(contract_ref is not None, 'TARGET_MAPPING_REQUIRED')
        # full-effect复用原Job，但仍使用相同requirements和相同映射解释，不降成宽松bool命中。
        if kwargs.get('requirements') is None: kwargs['requirements'] = r.document(r.read_ref(scope['target_requirements_ref']))
        with mapping_context(phase['id'], contract_ref): return old_phase(phase, scope, out, deadline, **kwargs)
    r.load_core, r.execute_phase, r.r3_parent_continuation = load_core, execute_phase, continuation
    return r


def main(argv=None):
    parser = argparse.ArgumentParser(); parser.add_argument('--binding-sha256', required=True); parser.add_argument('--agent', action='store_true')
    return make_coordinator().execute(parser.parse_args(argv).binding_sha256)


if __name__ == '__main__': raise SystemExit(main())
