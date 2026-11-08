"""准确复用D142真实任务的薄接续入口；只补typed断言，不重新派发已完成任务。"""
import argparse
import hashlib
import importlib.util
from pathlib import Path
import re
import sys
import time

ROOT = Path(__file__).resolve().parents[3]
for _part in ('', 'src', 'tests', 'tests/verification'):
    sys.path.insert(0, str(ROOT / _part))
HOME = ROOT / 'runtime/d143'
METHOD = 'possible-static-acceptance/0.1.0-rc1'
PARENT_ENTRY = {'path': 'tests/verification/d142/entry.py', 'bytes': 29228,
    'sha256': 'c663588083655dffc1c901c64b502b2379140a586f0fb8550383f81ccec1ae26'}
PARENT_BINDING = {'path': 'runtime/d142/actual-binding.json', 'bytes': 535358,
    'sha256': 'f2c487eb63baffcb75758739e057477665daebdeef5a8b799e99b81d8df58bae'}
PRIOR_RUN = 'runtime/d142/run-20261107-151236-104536'


def require(value, code):
    if not value:
        raise ValueError('D143_' + code)


def load_parent(root=ROOT):
    path = Path(root) / PARENT_ENTRY['path']
    raw = path.read_bytes()
    require(len(raw) == PARENT_ENTRY['bytes'] and hashlib.sha256(raw).hexdigest() == PARENT_ENTRY['sha256'],
            'FROZEN_PARENT_ENTRY_CHANGED')
    spec = importlib.util.spec_from_file_location('_d143_frozen_d142_entry', path)
    value = importlib.util.module_from_spec(spec)
    # __file__保持原D142路径，原输入/协调签名不因验收续跑换版而失效。
    exec(compile(raw, str(path), 'exec'), value.__dict__)
    return value


def launcher_matches(raw, binding_sha256, expected_mask):
    slot = binding_sha256.encode('ascii')
    return raw.count(slot) == 1 and hashlib.sha256(raw.replace(slot, b'0' * 64)).hexdigest() == expected_mask


def validate_plan(r, home, value):
    require(type(value) is dict and value.get('schema') == 'd143-possible-risk-continuation-plan/1'
            and value.get('method') == METHOD, 'PLAN_IDENTITY')
    require(value.get('parent_binding') == PARENT_BINDING and value.get('parent_entry') == PARENT_ENTRY,
            'PARENT_IDENTITY')
    parent = r.document(r.read_ref(PARENT_BINDING))
    r.read_ref(PARENT_ENTRY)
    # 父CMD已经获准换槽；核修改前的完整原像，不能降低父files/inputs的逐字节门。
    for item in parent['files'] + parent['inputs']:
        require(item['path'] != 'Run-Semantic-Acceptance.cmd', 'PARENT_RAW_SELF_REFERENCE')
        r.read_ref(item)
    before = r.read_ref(value['parent_launcher_ref'])
    require(value['parent_launcher_ref']['path'] != 'Run-Semantic-Acceptance.cmd'
            and launcher_matches(before, PARENT_BINDING['sha256'], parent['launcher_masked_sha256']),
            'PARENT_LAUNCHER_CHANGED')
    refs = {'parent_phase_plan_ref': 'runtime/d142/phase-plan.json',
            'prior_run_ref': PRIOR_RUN + '/result.json', 'prior_wall_ref': PRIOR_RUN + '/wall-accounting.json',
            'budget_ref': 'runtime/d142/approved-budget.json'}
    for key, path in refs.items():
        require(value[key]['path'] == path, 'PRIOR_REFERENCE_LOCATION')
        r.read_ref(value[key])
    budgets = [row for row in parent['inputs'] if row['path'] == refs['budget_ref']]
    require(budgets == [value['budget_ref']], 'PARENT_BUDGET_REFERENCE_CHANGED')
    parent_plan = r.validate_plan(r.document(r.read_ref(value['parent_phase_plan_ref'])))
    prior_result = r.document(r.read_ref(value['prior_run_ref']))
    require(prior_result.get('Docker_commands_D142_cumulative') == 130
            and prior_result.get('resources_released') is True and prior_result.get('evidence_saved') is True,
            'PRIOR_RESULT_CONTRACT')
    wall = r.document(r.read_ref(value['prior_wall_ref']))
    require(type(wall.get('seconds')) in (int, float) and wall['seconds'] == 149.76600000006147,
            'PRIOR_WALL_CHANGED')
    require(set(value['prior_phases']) == {'targeted', 'mechanisms'}, 'PRIOR_PHASES')
    for phase in ('targeted', 'mechanisms'):
        record = value['prior_phases'][phase]
        base = 'runtime/d142/phase-state/' + PARENT_BINDING['sha256'] + '/' + phase + '/'
        require(record['execution_ref']['path'] == base + 'execution.json', 'PRIOR_EXECUTION_LOCATION')
        execution = r.document(r.read_ref(record['execution_ref']))
        require(execution.get('passed') is True and execution.get('resources_released') is True
                and len(execution['projects']) == (2 if phase == 'targeted' else 12), 'PRIOR_EXECUTION_FACTS')
        if phase == 'targeted':
            require(record['completed_ref']['path'] == base + 'completed.json'
                    and record['checks_ref']['path'] == base + 'checks.json', 'PRIOR_COMPLETED_LOCATION')
            completed = r.document(r.read_ref(record['completed_ref']))
            require(completed.get('passed') is True and completed['identity'] == {
                'binding_sha256': PARENT_BINDING['sha256'], 'phase': phase, 'scope': parent_plan['scopes'][phase]}
                and completed['execution_ref'] == record['execution_ref']
                and completed['checks_ref'] == record['checks_ref'], 'PRIOR_COMPLETED_IDENTITY')
            r.read_ref(record['checks_ref'])
    from verification.d143.possible_checks import sidecar_document
    require(r.document(r.read_ref(value['possible_contract_ref'])) == sidecar_document(root=r.ROOT),
            'POSSIBLE_CONTRACT_CHANGED')
    return value, parent_plan


def verify_binding(r, home, expected_sha256):
    require(type(expected_sha256) is str and re.fullmatch('[0-9a-f]{64}', expected_sha256), 'BINDING_SHA')
    path = home / 'actual-binding.json'
    require(r.sha(path) == expected_sha256, 'BINDING_CHANGED')
    value = r.document(path.read_bytes())
    require(value.get('schema') == 'd143-possible-risk-continuation-binding/1' and value.get('method') == METHOD
            and value.get('parent_binding') == PARENT_BINDING and value.get('parent_entry') == PARENT_ENTRY,
            'BINDING_IDENTITY')
    identities = {}
    for row in value['files'] + value['inputs']:
        require(row['path'] not in ('Run-Semantic-Acceptance.cmd', 'runtime/d143/actual-binding.json'),
                'RAW_SELF_REFERENCE')
        require(row['path'] not in identities or identities[row['path']] == row, 'MIXED_IDENTITIES')
        identities[row['path']] = row; r.read_ref(row)
    require({'runtime/d143/continuation-plan.json', 'tests/verification/d143/entry.py',
             'tests/verification/d143/possible_checks.py'} <= identities.keys(), 'AUTHORITY_NOT_BOUND')
    require(launcher_matches((r.ROOT / 'Run-Semantic-Acceptance.cmd').read_bytes(), expected_sha256,
                             value['launcher_masked_sha256']), 'NEW_LAUNCHER_CHANGED')
    validate_plan(r, home, r.document((home / 'continuation-plan.json').read_bytes()))
    return value


def revalidated_phase(parent, r, a, phase, plan, binding, continuation, *, deadline):
    """只允许严格prior；任何原件/任务/ABI失效均拒绝，绝无run回退路径。"""
    a.verify_binding(binding)
    module, scope = r.core(r.scope_path(phase), deadline=deadline)
    module.validate_scope(scope)
    install, _, _, _ = module.checked_method(scope)
    source_phase = 'targeted' if phase == 'regression' else phase
    source = continuation['prior_phases'][source_phase]['execution_ref']
    original = r.document(r.read_ref(source))
    fresh = a._strict_prior(module, scope, install)
    def identity(row):
        # 锁住原14个实际目录/来源快照，不只比较可在另一目录出现的task集合。
        require(all(type(row.get(key)) is str and bool(row[key]) for key in
                    ('name', 'directory', 'task_id', 'snapshot_id')), 'PRIOR_ROW_IDENTITY')
        directory = r.ordinary(Path(row['directory'])).resolve()
        require(Path(row['directory']).is_absolute() and directory.is_relative_to(r.ROOT.resolve()),
                'PRIOR_DIRECTORY_BOUNDARY')
        return row['name'], str(directory), row['task_id'], row['snapshot_id']
    expected = {identity(row) for row in original['projects']}
    require(len(fresh) == (12 if phase == 'mechanisms' else 2)
            and all(row.get('passed') is True and row.get('completed') is True and row.get('reused') is True
                    for row in fresh)
            and len(expected) == len(fresh) and {identity(row) for row in fresh} == expected,
            'EXACT_PRIOR_TASKS_REQUIRED')
    state = a.phase_state(phase, binding); state.mkdir(parents=True, exist_ok=True)
    signature = {'binding_sha256': binding, 'scope': r.ref(r.scope_path(phase)), 'phase': phase}
    completed = state / 'completed.json'
    if completed.exists():
        saved = r.document(completed.read_bytes())
        require(saved.get('passed') is True and saved['identity'] == signature
                and saved['parent_execution_ref'] == source, 'COMPLETED_IDENTITY')
        observed = a.phase_checks(phase, {**original, 'projects': fresh}, scope, state, plan, reuse=True)
        require(observed['passed'] is True and r.read_ref(saved['checks_ref']) == r.encoded(observed),
                'COMPLETED_CHECKS_CHANGED')
        return {**saved, 'reused': True, 'newly_executed': 0, 'reused_projects': len(fresh)}
    require(not (state / 'attempt.json').exists(), 'NO_UNCHANGED_CHECK_RETRY')
    require(time.monotonic() < deadline, 'WALL_BUDGET_EXHAUSTED')
    r.put(state / 'attempt.json', {'schema': 'd143-revalidation-attempt/1', 'identity': signature,
                                  'native_dispatch_forbidden': True, 'method': METHOD})
    execution = {**original, 'projects': fresh, 'parent_execution_ref': source,
                 'native_dispatches_this_phase': 0}
    r.put(state / 'execution.json', execution)
    checks = a.phase_checks(phase, execution, scope, state, plan)
    r.put(state / 'checks.json', checks)
    require(checks['passed'] is True, 'REVALIDATED_EXPECTATIONS_NOT_MET')
    require(time.monotonic() <= deadline, 'WALL_BUDGET_EXHAUSTED')
    result = {'schema': 'd143-revalidated-phase/1', 'identity': signature, 'passed': True,
              'execution_ref': r.ref(state / 'execution.json'), 'checks_ref': r.ref(state / 'checks.json'),
              'parent_execution_ref': source, 'reused': True, 'newly_executed': 0,
              'reused_projects': len(fresh), 'method': METHOD, 'revalidated_from_originals': True,
              'native_dispatch_forbidden': True}
    r.put(completed, result)
    return result


def inherited_wall(r, continuation):
    value = r.document(r.read_ref(continuation['prior_wall_ref']))
    return value['seconds']


def runtime(root=ROOT):
    root, parent = Path(root).resolve(), load_parent(root)
    r, a = parent.runtime(root)
    home = root / 'runtime/d143'
    # native仍归D142，包含130既有调用；只把验收状态/失败说明写入新namespace。
    a.HOME = home
    original_phase = a.phase
    original_wall, original_save = a.wall_spent, a.save_diagnostics
    old_put = r.put

    def continuation():
        return validate_plan(r, home, r.document((home / 'continuation-plan.json').read_bytes()))

    def put(path, value):
        path = Path(path)
        if not path.resolve().is_relative_to(home.resolve()):
            return old_put(path, value)
        if type(value) is dict and 'schema' in value:
            value = {**value, 'authority': 'D143', 'acceptance_method': METHOD,
                     'native_execution_authority': 'D142', 'product_version': parent.VERSION}
            if value['schema'] == 'd141-targeted-regression-result/1':
                value.update(schema='d143-possible-risk-continuation-result/1', D141_Docker_audit_only_not_reset=40)
                value.pop('D140_Docker_audit_only_not_reset', None)
                if 'Docker_commands_D141_cumulative' in value:
                    value['Docker_commands_D142_cumulative'] = value.pop('Docker_commands_D141_cumulative')
        # 同一CreateNew/ordinary原语，避免把新验收sidecar又标成D142。
        r.save_new(r.ordinary(path), value if type(value) is bytes else r.encoded(value))

    def phase(name, plan, binding, **kwargs):
        if name not in ('targeted', 'mechanisms', 'regression'):
            return original_phase(name, plan, binding, **kwargs)
        cont, _ = continuation()
        return parent.with_phase_identity(r, name, lambda selected, *args, **kw:
            revalidated_phase(parent, r, a, selected, *args, continuation=cont, **kw), plan, binding, **kwargs)

    def typed(execution, scope):
        from verification.d143.possible_checks import typed_model_expectations
        # 原D142模型入口已包过隔离；这里取其原D140谓词，再按实际逐case目录适配一次。
        from verification.d140.acceptance import model_expectations
        cont, _ = continuation()
        sidecar = r.document(r.read_ref(cont['possible_contract_ref']))
        return parent.isolated_checks(lambda one, selected: typed_model_expectations(
            model_expectations, one, selected, root=root, sidecar=sidecar), execution, scope)

    def save_diagnostics(out, result, lease):
        # 原helper只扫a.HOME；原生实际目录仍在D142，必须另存全原件索引再准许清temp。
        files = {}
        for directory in r.HOME.glob('**/run-native-*'):
            if directory.is_dir():
                for path in directory.rglob('*'):
                    if path.is_file():
                        identity = r.ref(path); files[identity['path']] = identity
        for identity in files.values():
            r.read_ref(identity)
        index = out / 'native-evidence-index.json'
        r.put(index, {'schema': 'd143-native-evidence-index/1', 'native_authority': 'D142',
                      'files': [files[name] for name in sorted(files)],
                      'Docker_commands_cumulative': r.count(), 'budget_reset': False})
        r.read_ref(r.ref(index))
        return original_save(out, result, lease)

    r.put = put
    a.phase, a.model_expectations = phase, typed
    a.verify_binding = lambda sha: verify_binding(r, home, sha)
    a.load_plan = lambda: continuation()[1]
    a.wall_spent = lambda current: inherited_wall(r, continuation()[0]) + original_wall(current)
    a.save_diagnostics = save_diagnostics
    # 可在RAM不足时先只读重验14个既有任务；此入口没有新native派发或资源门降级。
    a.strict_retained = lambda binding, deadline=None: [
        a.phase(phase, a.load_plan(), binding,
                deadline=time.monotonic() + 10800 if deadline is None else deadline)
        for phase in ('targeted', 'mechanisms')]
    return r, a


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--binding-sha256', required=True)
    parser.add_argument('--agent', action='store_true')
    args = parser.parse_args()
    _, a = runtime()
    return a.run('all', args.binding_sha256)


if __name__ == '__main__':
    raise SystemExit(main())
