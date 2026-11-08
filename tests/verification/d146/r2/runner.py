"""D146-R2：只重绑已冻结协调器到E0018；旧任务、真实预期和资源账均不回写。"""
import argparse
from copy import deepcopy
import hashlib
import importlib.util
from pathlib import Path
import re
import sys
import uuid

ROOT = Path(__file__).resolve().parents[4]
sys.path[:0] = [str(ROOT), str(ROOT / 'src'), str(ROOT / 'tests')]
HOME = ROOT / 'runtime/d146/r2'
VERSION, REVISION, PACK = '0.36.0rc3', 'e0018-i3', 'e-development-mechanisms/0.2.4-rc1'
PARENT = ('tests/verification/d146/runner.py', '1aa4e5ec61cb01577471e08327b5bf3dcd05adcd524f59931c071fe46bdd48f4')
PHASES = ('targeted', 'new-models', 'e0017-models', 'e0016-models', 'compat15', 'compat14', 'compat13', 'full-effect', 'independent')
METHODS = {name: (REVISION, PACK) for name in ('targeted', 'new-models', 'e0017-models', 'e0016-models', 'full-effect', 'independent')}
METHODS.update({'compat' + key: ('e0018-i3-compat' + key, 'e-development-mechanisms/' + version)
               for key, version in (('15', '0.2.3-rc1'), ('14', '0.2.2-rc1'), ('13', '0.2.1-rc1'))})
CARRY_FIELDS = {'schema', 'source_homes', 'excluded_homes', 'frozen_Docker_commands', 'frozen_wall_seconds',
                'intent_refs', 'wall_refs', 'closed_result_refs', 'maximum_Docker_cumulative',
                'maximum_wall_cumulative_seconds', 'cleanup_reserve', 'reset_allowed'}
RUN_PATTERN = r'run-\d{8}-\d{6}-[0-9a-f]{6}'


def require(value, code):
    if not value:
        raise ValueError('D146_R2_' + code)


def load_parent(root=ROOT):
    """编译前固定父文件原字节，不改__file__或旧文件，不靠名称相似寻找其他副本。"""
    path = Path(root) / PARENT[0]; raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == PARENT[1], 'PARENT_COORDINATOR_CHANGED')
    spec = importlib.util.spec_from_file_location('_d146_r2_parent_' + uuid.uuid4().hex, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def validate_plan(plan, r):
    require(plan.get('schema') == 'd146-r2-phase-plan/1' and plan.get('version') == VERSION
            and r.encoded(plan.get('budget')) == r.encoded(r.BUDGET) and plan.get('python_before_other_targets') is True, 'PLAN_IDENTITY')
    carry = plan.get('carry_budget_ref')
    require(type(carry) is dict and carry.get('path') == 'runtime/d146/r2/carry-budget.json', 'PLAN_CARRY')
    phases = plan.get('phases'); require(type(phases) is list, 'PHASES')
    ids = [row.get('id') for row in phases]
    require(ids in (list(PHASES), [name for name in PHASES if name != 'new-models']), 'PHASE_ORDER')
    for phase in phases:
        require((phase.get('revision'), phase.get('rule_pack')) == METHODS[phase['id']], 'PHASE_METHOD')
        expected = 'reference_reuse' if phase['id'] == 'full-effect' else 'reference' if phase['id'] in ('targeted', 'independent') else 'model'
        require(phase.get('kind') == expected, 'PHASE_KIND'); r.c.fields(phase.get('scope_ref'), {'path', 'bytes', 'sha256'})
    by_id = {row['id']: row for row in phases}; target, reuse = by_id['targeted'], by_id['full-effect']
    require(reuse.get('reuse_phase') == 'targeted' and reuse['scope_ref'] == target['scope_ref'], 'FULL_EFFECT_SAME_JOB')
    require('target_requirements_ref' in target or 'target_requirements_ref' in plan, 'TARGET_REQUIREMENTS')
    return plan


def _old_runs(root):
    """只取两个旧HOME真实运行目录；R2的账交原方法另计，不重复递归求和。"""
    return sorted(path for home in ('runtime/d145', 'runtime/d146') for path in (root / home).glob('run-*')
                  if path.is_dir() and re.fullmatch(RUN_PATTERN, path.name))


def validate_carry(r):
    value = r.document((r.HOME / 'carry-budget.json').read_bytes())
    require(type(value) is dict and set(value) == CARRY_FIELDS and value['schema'] == 'd146-r2-carry-budget/1'
            and value['source_homes'] == ['runtime/d145', 'runtime/d146']
            and value['excluded_homes'] == ['runtime/d146/r2'] and value['reset_allowed'] is False, 'CARRY_SCHEMA')
    require(type(value['frozen_Docker_commands']) is int and value['frozen_Docker_commands'] == 31
            and type(value['frozen_wall_seconds']) in (int, float) and value['frozen_wall_seconds'] == 72.35899999993853
            and r.encoded([value['maximum_Docker_cumulative'], value['cleanup_reserve'], value['maximum_wall_cumulative_seconds']]) == r.encoded([1600, 120, 14400]), 'CARRY_BUDGET')
    require(type(value['intent_refs']) is list and len(value['intent_refs']) == 31, 'CARRY_INTENTS')
    excluded = r.ROOT / 'runtime/d146/r2'
    actual = {path.relative_to(r.ROOT).as_posix() for home in ('runtime/d145', 'runtime/d146')
              for path in (r.ROOT / home).rglob('*.intent.json') if path.parent.name == 'management' and not path.is_relative_to(excluded)}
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
        original = r.document(r.read_ref(item))
        require(original.get('resources_released') is True and original.get('evidence_saved') is True
                and ('scratch' not in original or original.get('scratch_cleanup', {}).get('deleted') is True), 'CARRY_CLOSURE')
        revision, version = ('e0016-i3', '0.36.0rc1') if item['path'].startswith('runtime/d145/') else ('e0017-i3', '0.36.0rc2')
        require(original.get('revision') == revision and original.get('version') == version, 'CARRY_RESULT_IDENTITY')
    return value


def verify_binding(expected, r, parent):
    require(type(expected) is str and re.fullmatch('[0-9a-f]{64}', expected), 'BINDING_SHA')
    path = r.HOME / 'actual-binding.json'; require(r.sha(path) == expected, 'BINDING_CHANGED')
    value = r.document(path.read_bytes())
    require(value.get('schema') == 'd146-r2-acceptance-binding/1' and value.get('version') == VERSION
            and value.get('revision') == REVISION and value.get('rule_pack') == PACK, 'BINDING_IDENTITY')
    members = {}
    for row in value['files'] + value['inputs']:
        require(row['path'] not in ('Run-Semantic-Acceptance.cmd', 'runtime/d146/r2/actual-binding.json'), 'SELF_REFERENCE')
        require(row['path'] not in members or members[row['path']] == row, 'MIXED_IDENTITY')
        r.utility().check_ref(row); members[row['path']] = row
    for relative, digest in [PARENT, *parent.FROZEN.values()]:
        require(relative in members and members[relative]['sha256'] == digest, 'PARENT_METHOD_NOT_BOUND')
    require('tests/verification/d146/r2/runner.py' in members and 'runtime/d146/r2/carry-budget.json' in members, 'AUTHORITY_NOT_BOUND')
    plan_ref = value.get('phase_plan_ref')
    require(type(plan_ref) is dict and plan_ref['path'] == 'runtime/d146/r2/phase-plan.json' and members.get(plan_ref['path']) == plan_ref, 'PLAN_NOT_BOUND')
    plan = validate_plan(r.document(r.read_ref(plan_ref)), r)
    for item in r.utility().references(plan): require(members.get(item['path']) == item, 'PLAN_REF_NOT_BOUND')
    scopes = {}
    for phase in plan['phases']:
        scope = r.validate_scope(r.document(r.read_ref(phase['scope_ref'])))
        require(scope['primary_revision'] == phase['revision'], 'SCOPE_METHOD')
        for item in r.utility().references(scope): require(members.get(item['path']) == item, 'SCOPE_REF_NOT_BOUND')
        parent.validate_installation(r.document(r.read_ref(scope['method_ref'])), phase)
        scopes[phase['id']] = scope
    carry = validate_carry(r)
    for item in r.utility().references(carry): require(members.get(item['path']) == item, 'CARRY_REF_NOT_BOUND')
    raw = (r.ROOT / 'Run-Semantic-Acceptance.cmd').read_bytes(); slot = expected.encode('ascii')
    require(raw.count(slot) == 1 and hashlib.sha256(raw.replace(slot, b'0' * 64)).hexdigest() == value.get('launcher_masked_sha256'), 'LAUNCHER_CHANGED')
    return value, plan, scopes


def project_top_result(r, path, value):
    """只另名R2顶层协调结果；raw/phase/诊断正文和旧HOME都不加字段。"""
    path = Path(path)
    if (path.name != 'result.json' or path.parent.parent.resolve() != r.HOME.resolve()
            or not re.fullmatch(RUN_PATTERN, path.parent.name) or type(value) is not dict
            or value.get('schema') != 'd145-continuous-acceptance/1'):
        return value
    result, used = deepcopy(value), r.count()
    result.update(schema='d146-r2/1', Docker_commands_D145_D146_cumulative=used,
        Docker_commands_D145_cumulative=used, cumulative_shared_budget_alias='Docker_commands_D145_cumulative',
        shared_budget_homes=['runtime/d145', 'runtime/d146'], continuation='r2')
    return result


def make_coordinator(root=ROOT):
    """只参数化私有父模块；保留实际监督/早效果/typed/notes，不抄写另一套执行框架。"""
    root = Path(root).resolve(); parent = load_parent(root)
    parent.VERSION, parent.REVISION, parent.PACK = VERSION, REVISION, PACK
    parent.PHASES, parent.METHODS = PHASES, dict(METHODS)
    parent.validate_plan = validate_plan
    parent.validate_carry = validate_carry
    parent.project_top_result = project_top_result
    parent.verify_binding = lambda expected, r: verify_binding(expected, r, parent)
    r = parent.make_coordinator(root)
    # 父make内部有准确旧HOME字面量：必须在返回后同时重绑这两个新实例入口。
    r.HOME = root / 'runtime/d146/r2'; r.prepare_parent.HOME = r.HOME; r.utility()
    old_load_core = r.load_core
    def load_core(scope, deadline=None):
        core = old_load_core(scope, deadline); signature = core.project_signature
        core.project_signature = lambda project, scope, install: {**signature(project, scope, install),
            'd146_r2_coordinator_sha256': r.sha(Path(__file__))}
        return core
    r.load_core = load_core
    r.parent_continuation = parent
    return r


def main(argv=None):
    parser = argparse.ArgumentParser(); parser.add_argument('--binding-sha256', required=True); parser.add_argument('--agent', action='store_true')
    return make_coordinator().execute(parser.parse_args(argv).binding_sha256)


if __name__ == '__main__': raise SystemExit(main())
