"""D146薄接续：准确复用D145方法，先Python效果门，再完整回归，共用原累计资源账。"""
import argparse
from copy import deepcopy
import hashlib
import importlib.util
from pathlib import Path
import re
import sys
import uuid

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT), str(ROOT / 'src'), str(ROOT / 'tests')]
VERSION, REVISION, PACK = '0.36.0rc2', 'e0017-i3', 'e-development-mechanisms/0.2.4-rc1'
HOME = ROOT / 'runtime/d146'
FROZEN = {
    'runner': ('tests/verification/d145/runner.py', 'a4c1356dfeba203f543dc3610777a41e47f571961488c018bcc91cad65cebb2b'),
    'comparator': ('tests/verification/d145/comparator.py', '3ec8a584836c2a1d3fb6ee7d804e755f02d8d1037d108048e3945141d7e80ef3'),
    'prepare': ('tests/verification/d145/prepare.py', 'd445b7515131a71b6fa223e369f3d774068ebf283759ebf8d3c12f661d1aebfd'),
    'model_schema': ('tests/verification/d145/model_schema.py', '2529399a477439a687e786c4ef0d48a69137321c46c2cbc2f0daa8114e026c01')}
PHASES = ('targeted', 'new-models', 'e0016-models', 'compat15', 'compat14', 'compat13', 'full-effect', 'independent')
METHODS = {name: (REVISION, PACK) for name in ('targeted', 'new-models', 'e0016-models', 'full-effect', 'independent')}
METHODS.update({'compat' + key: ('e0017-i3-compat' + key, 'e-development-mechanisms/' + pack)
                for key, pack in (('15', '0.2.3-rc1'), ('14', '0.2.2-rc1'), ('13', '0.2.1-rc1'))})
PRIMARY_DIGESTS = ('ddf0cc68c96ff58c8359d4399a7644cac76882508b2cf8bfd31ff9a8bbd0a1ec',
                   '939ac3361ea43d1ca1aff37f99c0ea1532d7ccc89135734e90354c341ef94190')
PACK_DIGESTS = {PACK: PRIMARY_DIGESTS,
    'e-development-mechanisms/0.2.3-rc1': ('bfd4e31e5fe2c7ce1f306b7987d89a4e91d66af8d8a2301298c640de4c20644e', '93043a61f4ca57a27f60bad8b24ad737c8b9a2c8a8e2a708ae69093625783527'),
    'e-development-mechanisms/0.2.2-rc1': ('2d56fcf8ff661f1427fdb2b5175066a7bc0c33d00a818bab5faa6975faea2cce', 'e414267c382a571ac8fe26948f4ed5015e567caa817fa912a8040300bafcd97d'),
    'e-development-mechanisms/0.2.1-rc1': ('c31c223f1353a05b5c31ccbe34fc4c85c178468a4c655b552e159cab4f2ccc57', '1724303e01ccef151e91ef7637a7111bad0d8a9b6ec8db3e5868f9ff4a105b4e')}
CARRY_FIELDS = {'schema', 'source_home', 'frozen_Docker_commands', 'frozen_wall_seconds', 'intent_refs', 'wall_refs',
                'closed_result_ref', 'maximum_Docker_cumulative', 'maximum_wall_cumulative_seconds', 'cleanup_reserve', 'reset_allowed'}


def require(value, code):
    if not value:
        raise ValueError('D146_' + code)


def load_frozen(name, root=ROOT):
    relative, digest = FROZEN[name]; path = Path(root) / relative; raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == digest, 'FROZEN_' + name.upper() + '_CHANGED')
    spec = importlib.util.spec_from_file_location('_d146_parent_' + name + '_' + uuid.uuid4().hex, path)
    result = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), 'exec'), result.__dict__)
    result.ROOT = Path(root)
    return result


def validate_plan(plan, coordinator):
    r = coordinator
    require(plan.get('schema') == 'd146-phase-plan/1' and plan.get('version') == VERSION
            and r.encoded(plan.get('budget')) == r.encoded(r.BUDGET)
            and plan.get('python_before_other_targets') is True, 'PLAN_IDENTITY')
    require(type(plan.get('carry_budget_ref')) is dict and plan['carry_budget_ref'].get('path') == 'runtime/d146/carry-budget.json', 'PLAN_CARRY')
    phases = plan.get('phases'); require(type(phases) is list, 'PHASES')
    order = [row.get('id') for row in phases]
    require(order in (list(PHASES), [name for name in PHASES if name != 'new-models']), 'PHASE_ORDER')
    by_id = {row['id']: row for row in phases}
    for row in phases:
        require((row.get('revision'), row.get('rule_pack')) == METHODS[row['id']], 'PHASE_METHOD')
        kind = 'reference_reuse' if row['id'] == 'full-effect' else 'reference' if row['id'] in ('targeted', 'independent') else 'model'
        require(row.get('kind') == kind, 'PHASE_KIND'); r.c.fields(row.get('scope_ref'), {'path', 'bytes', 'sha256'})
    reuse, target = by_id['full-effect'], by_id['targeted']
    require(reuse.get('reuse_phase') == 'targeted' and reuse['scope_ref'] == target['scope_ref'], 'FULL_EFFECT_SAME_JOB')
    require('target_requirements_ref' in target or 'target_requirements_ref' in plan, 'TARGET_REQUIREMENTS')
    return plan


def validate_carry(r):
    """旧20条先行意图和38.75秒必须原件闭合，不能只在新文件上写一个起始数字。"""
    carry = r.document((r.HOME / 'carry-budget.json').read_bytes())
    require(type(carry) is dict and set(carry) == CARRY_FIELDS and carry['schema'] == 'd146-carry-budget/1'
            and carry['source_home'] == 'runtime/d145' and carry['reset_allowed'] is False, 'CARRY_SCHEMA')
    require(type(carry['frozen_Docker_commands']) is int and carry['frozen_Docker_commands'] == 20
            and type(carry['frozen_wall_seconds']) in (int, float) and carry['frozen_wall_seconds'] == 38.75
            and (carry['maximum_Docker_cumulative'], carry['cleanup_reserve'], carry['maximum_wall_cumulative_seconds']) == (1600, 120, 14400), 'CARRY_BUDGET')
    require(type(carry['intent_refs']) is list and len(carry['intent_refs']) == 20 and type(carry['wall_refs']) is list and carry['wall_refs'], 'CARRY_SET')
    paths = set()
    for item in carry['intent_refs']:
        r.read_ref(item, 1024**2); require(item['path'].startswith('runtime/d145/') and item['path'].endswith('.intent.json')
            and item['path'] not in paths, 'CARRY_INTENT'); paths.add(item['path'])
    actual = {path.relative_to(r.ROOT).as_posix() for path in (r.ROOT / 'runtime/d145').rglob('*.intent.json') if path.parent.name == 'management'}
    require(paths == actual, 'CARRY_INTENT_SET_CHANGED')
    wall_paths = [item['path'] for item in carry['wall_refs']]
    require(len(set(wall_paths)) == len(wall_paths) and all(path.startswith('runtime/d145/') and path.endswith('/wall-accounting.json') for path in wall_paths), 'CARRY_WALL_SET')
    require(set(wall_paths) == {path.relative_to(r.ROOT).as_posix() for path in (r.ROOT / 'runtime/d145').glob('run-*/wall-accounting.json')
            if re.fullmatch(r'run-\d{8}-\d{6}-[0-9a-f]{6}', path.parent.name)}, 'CARRY_WALL_SET_CHANGED')
    seconds = sum(r.document(r.read_ref(item))['seconds'] for item in carry['wall_refs'])
    require(seconds == carry['frozen_wall_seconds'], 'CARRY_WALL_CHANGED')
    old = r.document(r.read_ref(carry['closed_result_ref']))
    require(old.get('Docker_commands_D145_cumulative') == 20 and old.get('resources_released') is True
            and old.get('evidence_saved') is True and old.get('scratch_cleanup', {}).get('deleted') is True, 'CARRY_CLOSURE')
    require(old.get('binding_sha256') == 'e2825821093776a6ffcea7fb2cdd6e70075919337c3f7f4f85f53e3f9761511c'
            and old.get('version') == '0.36.0rc1' and old.get('revision') == 'e0016-i3', 'CARRY_RESULT_IDENTITY')
    return carry


def verify_binding(expected, r):
    require(type(expected) is str and re.fullmatch('[0-9a-f]{64}', expected), 'BINDING_SHA')
    path = r.HOME / 'actual-binding.json'; require(r.sha(path) == expected, 'BINDING_CHANGED')
    value = r.document(path.read_bytes())
    require(value.get('schema') == 'd146-acceptance-binding/1' and value.get('version') == VERSION
            and value.get('revision') == REVISION and value.get('rule_pack') == PACK, 'BINDING_IDENTITY')
    members = {}
    for row in value['files'] + value['inputs']:
        require(row['path'] not in ('Run-Semantic-Acceptance.cmd', 'runtime/d146/actual-binding.json'), 'SELF_REFERENCE')
        require(row['path'] not in members or members[row['path']] == row, 'MIXED_IDENTITY')
        r.utility().check_ref(row); members[row['path']] = row
    for name, (relative, digest) in FROZEN.items():
        require(relative in members and members[relative]['sha256'] == digest, 'PARENT_METHOD_NOT_BOUND')
    require('tests/verification/d146/runner.py' in members and 'runtime/d146/carry-budget.json' in members, 'AUTHORITY_NOT_BOUND')
    plan_ref = value.get('phase_plan_ref')
    require(type(plan_ref) is dict and plan_ref['path'] == 'runtime/d146/phase-plan.json' and members.get(plan_ref['path']) == plan_ref, 'PLAN_NOT_BOUND')
    plan = validate_plan(r.document(r.read_ref(plan_ref)), r)
    for item in r.utility().references(plan): require(members.get(item['path']) == item, 'PLAN_REF_NOT_BOUND')
    scopes = {}
    for phase in plan['phases']:
        scope = r.validate_scope(r.document(r.read_ref(phase['scope_ref'])))
        require(scope['primary_revision'] == phase['revision'], 'SCOPE_METHOD')
        for item in r.utility().references(scope): require(members.get(item['path']) == item, 'SCOPE_REF_NOT_BOUND')
        install = r.document(r.read_ref(scope['method_ref']))
        require((install['revision'], install['rule_pack']) == METHODS[phase['id']], 'INSTALL_METHOD')
        validate_installation(install, phase)
        scopes[phase['id']] = scope
    carry = validate_carry(r)
    for item in r.utility().references(carry): require(members.get(item['path']) == item, 'CARRY_REF_NOT_BOUND')
    raw = (r.ROOT / 'Run-Semantic-Acceptance.cmd').read_bytes(); slot = expected.encode('ascii')
    require(raw.count(slot) == 1 and hashlib.sha256(raw.replace(slot, b'0' * 64)).hexdigest() == value.get('launcher_masked_sha256'), 'LAUNCHER_CHANGED')
    return value, plan, scopes


def validate_installation(install, phase):
    """四包都保留已冻结原字节；不能只检查名称而让旧兼容包换内容继续派发。"""
    require((install.get('revision'), install.get('rule_pack')) == METHODS[phase['id']], 'INSTALL_METHOD')
    require(tuple(install.get(key) for key in ('rule_pack_sha256', 'model_pack_sha256')) == PACK_DIGESTS[phase['rule_pack']], 'RETAINED_PACK_CHANGED')
    return install


def project_top_result(r, path, value):
    """仅新HOME的最终协调结果另名；绝不改raw、phase、diagnostics或其他目录的字节。"""
    path = Path(path)
    is_top = (path.name == 'result.json' and path.parent.parent.resolve() == r.HOME.resolve()
              and re.fullmatch(r'run-\d{8}-\d{6}-[0-9a-f]{6}', path.parent.name))
    if not is_top or type(value) is not dict or value.get('schema') != 'd145-continuous-acceptance/1':
        return value
    result = deepcopy(value)
    used = r.count()
    result.update(schema='d146-continuous-acceptance/1', Docker_commands_D145_D146_cumulative=used,
                  Docker_commands_D145_cumulative=used, cumulative_shared_budget_alias='Docker_commands_D145_cumulative',
                  shared_budget_homes=['runtime/d145', 'runtime/d146'])
    return result


class EarlyEffectGate(ValueError):
    """Python实际执行成功但参考效果未齐；不是scanner崩溃/超时或假资源失败。"""


def early_effect(r, directory, project, scope, actual):
    """沿同一真实Job原件核Python原10项，准确API/来源链不由unknown可能关系补齐。"""
    r.comparator.ROOT = r.ROOT
    report = r.comparator.compare_project(directory, project, r.WORKSPACE)
    requirements = r.document(r.read_ref(scope['target_requirements_ref']))
    normalized = r.document((directory / 'normalized.json').read_bytes())
    rows = r.comparator.target_observations(project, report, normalized, requirements)
    require(len(rows) == 10 and {kind: sum(row['expected'] == kind for row in rows) for kind in ('positive', 'normal', 'gap')} ==
            {'positive': 6, 'normal': 3, 'gap': 1}, 'EARLY_DENOMINATOR')
    result = {'schema': 'd146-python-early-effect/1', 'scope_sha256': r.c.digest(r.c.encoded(scope)),
        'task_id': actual['task_id'], 'snapshot_id': actual['snapshot_id'], 'source_identity': report['source_identity'],
        'method': report['method'], 'checks': rows, 'reference_case_count': 10,
        'passed': all(row['observation_matches'] is True for row in rows), 'native_execution_passed': True,
        'formal_verdict': 'unknown', 'precision': None, 'recall': None, 'source_execution': False, 'model_calls': 0}
    path = directory / 'early-effect.json'
    if path.exists(): require(path.read_bytes() == r.encoded(result), 'EARLY_READBACK_CHANGED')
    else: r.put(path, result)
    return result, r.ref(path)


def make_coordinator(root=ROOT):
    """只建立私有实例，不篡改冻结D145模块；返回可由M冻结/纯校验调用的完整接口。"""
    root = Path(root).resolve()
    for name in FROZEN: load_frozen(name, root)
    r = load_frozen('runner', root); q = load_frozen('comparator', root)
    r.ROOT, r.HOME, r.VERSION, r.REVISION, r.PACK = root, root / 'runtime/d146', VERSION, REVISION, PACK
    r.PHASES, r.METHODS, r.comparator = PHASES, dict(METHODS), q
    r.prepare_parent = load_frozen('prepare', root)
    r.prepare_parent.HOME, r.prepare_parent.VERSION = r.HOME, VERSION
    r.prepare_parent.ROLES = {'primary': METHODS['targeted'], **{name: METHODS[name] for name in ('compat15', 'compat14', 'compat13')}}
    r.validate_plan = lambda plan: validate_plan(plan, r)
    r.verify_binding = lambda expected: verify_binding(expected, r)
    r.count = lambda: len({path for home in ('d145', 'd146') for path in (root / 'runtime' / home).rglob('*.intent.json') if path.parent.name == 'management'})
    original_put = r.put
    r.put = lambda path, value: original_put(path, project_top_result(r, path, value))
    utility = r.utility(); original_wall = utility.wall_spent
    utility.wall_spent = lambda current: validate_carry(r)['frozen_wall_seconds'] + original_wall(current)
    base_load, base_run = r.load_core, r.run_projects
    def load_core(scope, deadline=None):
        core = base_load(scope, deadline); signature = core.project_signature
        core.project_signature = lambda project, scope, install: {**signature(project, scope, install),
            'd146_coordinator_sha256': r.sha(Path(__file__)), 'entry_phase_scope_sha256': r.c.digest(r.c.encoded(scope))}
        if 'target_requirements_ref' not in scope or not any(project.get('name') == 'dsvpwa' for project in scope.get('projects', [])):
            return core
        require([project['name'] for project in scope['projects']] == ['dsvpwa', 'nodebazaar'], 'EARLY_PROJECT_ORDER')
        validate, prior = core.validate_project, core.prior_project
        state = {'python_passed': None}
        def validate_project(directory, project, scope, request, job, install, *, reuse=False):
            actual = validate(directory, project, scope, request, job, install, reuse=reuse)
            if project['name'] == 'dsvpwa':
                effect, reference = early_effect(r, directory, project, scope, actual)
                state['python_passed'] = effect['passed']; actual['early_effect_ref'] = reference
            return actual
        def prior_project(project, scope, install):
            if project['name'] != 'dsvpwa' and state['python_passed'] is not True:
                raise EarlyEffectGate('D146_PYTHON_EFFECT_INCOMPLETE_NO_NODE_DISPATCH')
            return prior(project, scope, install)
        core.validate_project, core.prior_project = validate_project, prior_project
        return core
    r.load_core = load_core
    def run_projects(out, scope, deadline, *, reuse_only=False):
        actual = base_run(out, scope, deadline, reuse_only=reuse_only)
        if actual.get('error_type') == 'EarlyEffectGate':
            # generic协调器门失败原件不改；另投影清楚区分实际Job成功与参考效果不符。
            actual = deepcopy(actual)
            actual.update(schema='d146-execution-projection/1', status='early_effect_mismatch', execution_failure=False,
                native_jobs_completed=len(actual['projects']), native_jobs_passed=all(row['passed'] for row in actual['projects']),
                node_dispatched=False, generic_coordinator_ref=r.ref(Path(out) / 'result.json'))
            r.put(Path(out) / 'd146-execution-projection.json', actual)
        return actual
    r.run_projects = run_projects
    return r


def main(argv=None):
    parser = argparse.ArgumentParser(); parser.add_argument('--binding-sha256', required=True); parser.add_argument('--agent', action='store_true')
    args = parser.parse_args(argv)
    return make_coordinator().execute(args.binding_sha256)


if __name__ == '__main__': raise SystemExit(main())
