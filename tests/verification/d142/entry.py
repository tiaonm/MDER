"""真实三处先行的新版本薄入口；旧监督/判据按准确SHA复用，不继承成绩。"""
import argparse
from copy import deepcopy
import hashlib
import importlib.util
from pathlib import Path
import re
import sys
import threading
import time
from unittest.mock import patch
import uuid

ROOT = Path(__file__).resolve().parents[3]
for _part in ('', 'src', 'tests', 'tests/verification'):
    sys.path.insert(0, str(ROOT / _part))
VERSION, REVISION, PACK = '0.35.0rc4', 'e0015-i3', 'e-development-mechanisms/0.2.3-rc1'
PHASES = ('targeted', 'mechanisms', 'compatibility', 'models', 'regression')
PHASE_METHODS = {name: ('e0015-i3', 'e-development-mechanisms/0.2.3-rc1')
                 for name in ('targeted', 'mechanisms', 'regression')}
PHASE_METHODS.update(compatibility=('e0015-i3-compat14', 'e-development-mechanisms/0.2.2-rc1'),
                     models=('e0015-i3-compat13', 'e-development-mechanisms/0.2.1-rc1'))
BUDGET = {'docker_commands_maximum': 720, 'cleanup_reserve': 60,
          'wall_seconds_maximum': 10800, 'host_minimum_bytes': 4294967296,
          'C_reserve_bytes': 2147483648, 'D_reserve_bytes': 2147483648, 'file_deadline_ms': 5000}
FROZEN = {
    'runner': ('tests/verification/d141/runner.py', 'a1965eac3d97f67dae2b38c777c29272662f892365b99685eda65c07f8d85f5f'),
    'acceptance': ('tests/verification/d141/acceptance.py', 'e4b990ee873368c1921ce5347df98621c06c32897ba78cea5f1fa575119abb50')}
PARENT_BINDING = {'path': 'runtime/d141/actual-binding.json', 'bytes': 147702,
    'sha256': '9704d3c26d10a356f61dbbbe6dd858a2e1ee42b5c84beb9d0e7db3d77cd2f0f1'}
ORIGINAL_SCOPES = {
    'targeted': {'path': 'runtime/d141/targeted/evaluation-scope.json', 'bytes': 7265,
                'sha256': '2a376c73f7323f6244978f45198239fb9cf04d0fd68f9cbfa95e6312043e4f96'},
    'regression': {'path': 'runtime/d141/regression/evaluation-scope.json', 'bytes': 7265,
                  'sha256': '2a376c73f7323f6244978f45198239fb9cf04d0fd68f9cbfa95e6312043e4f96'},
    'compatibility': {'path': 'runtime/d141/targeted-models/evaluation-scope.json', 'bytes': 22898,
                      'sha256': '3299c07e3e8e54931206a365fa7e1ca292827e51613a82975ba89f3cc577e050'},
    'models': {'path': 'runtime/d141/models/evaluation-scope.json', 'bytes': 17951,
               'sha256': '9b6bad1539d41573245585bdc416039a603e26b922421876e0908ea824e04324'}}


def require(value, code):
    if not value:
        raise ValueError('D142_' + code)


def load_frozen(root, name):
    relative, expected = FROZEN[name]
    path = Path(root) / relative
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == expected, 'FROZEN_IMPLEMENTATION_CHANGED:' + name)
    spec = importlib.util.spec_from_file_location('_d142_frozen_' + name, path)
    module = importlib.util.module_from_spec(spec)
    # 编译刚核过的内存原字节；不修改旧文件，也不在校验后另读一份活动源码。
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def validate_plan(r, plan):
    require(type(plan) is dict and plan.get('schema') == 'd142-targeted-regression-plan/1'
            and plan.get('version') == VERSION and plan.get('revision') == REVISION
            and plan.get('rule_pack') == PACK and r.encoded(plan.get('budget')) == r.encoded(BUDGET), 'PLAN_IDENTITY')
    require(type(plan.get('scopes')) is dict and set(plan['scopes']) == set(PHASES), 'PLAN_PHASES')
    require(plan.get('target_case_ids') == list(r.TARGET_CASE_IDS), 'ORIGINAL_TARGETS_CHANGED')
    require(plan.get('original_scopes') == ORIGINAL_SCOPES, 'ORIGINAL_SCOPE_REFERENCES')
    scopes = {}
    for phase, identity in plan['scopes'].items():
        require(r.location(identity['path']).resolve() == r.scope_path(phase).resolve(), 'SCOPE_LOCATION')
        current = r.document(r.read_ref(identity))
        scopes[phase] = current
        method = r.document(r.read_ref(current['method_ref']))
        revision, pack = PHASE_METHODS[phase]
        require(current.get('primary_revision') == revision and method.get('revision') == revision
                and method.get('rule_pack') == pack, 'PHASE_METHOD_IDENTITY')
        if phase in ORIGINAL_SCOPES:
            old = r.document(r.read_ref(ORIGINAL_SCOPES[phase]))
            allowed = {'budget', 'method_ref', 'primary_revision'}
            require({k: v for k, v in old.items() if k not in allowed}
                    == {k: v for k, v in current.items() if k not in allowed}, 'ORIGINAL_SCOPE_CHANGED')
    require(r.scope_path('targeted').read_bytes() == r.scope_path('regression').read_bytes(), 'REAL_SCOPE_NOT_IDENTICAL')
    r.read_ref(plan['compatibility_condition_notes_ref'])
    isolation, staged = isolation_documents(r, scopes, plan['scopes'])
    identity = plan.get('case_isolation_ref')
    require(type(identity) is dict and r.location(identity['path']).resolve()
            == (r.HOME / 'case-isolation-plan.json').resolve()
            and r.read_ref(identity) == r.encoded(isolation), 'CASE_ISOLATION_PLAN_CHANGED')
    for path, raw in staged:
        require(path.read_bytes() == raw, 'CASE_ISOLATION_SCOPE_CHANGED')
    return plan


def verify_binding(r, expected_sha256):
    path = r.HOME / 'actual-binding.json'
    require(type(expected_sha256) is str and re.fullmatch('[0-9a-f]{64}', expected_sha256)
            and r.sha(path) == expected_sha256, 'BINDING_CHANGED')
    value = r.document(path.read_bytes())
    require(value.get('schema') == 'd142-targeted-regression-binding/1' and value.get('version') == VERSION,
            'BINDING_IDENTITY')
    require(value.get('parent_binding') == PARENT_BINDING, 'PARENT_BINDING')
    r.read_ref(PARENT_BINDING)
    identities = {}
    for row in value['files'] + value['inputs']:
        require(row['path'] != 'Run-Semantic-Acceptance.cmd', 'LAUNCHER_SELF_REFERENCE')
        require(row['path'] not in identities or identities[row['path']] == row, 'MIXED_BOUND_IDENTITIES')
        identities[row['path']] = row
        r.read_ref(row)
    require('runtime/d142/phase-plan.json' in identities
            and 'tests/verification/d142/entry.py' in identities, 'NEW_AUTHORITY_NOT_BOUND')
    raw = (r.ROOT / 'Run-Semantic-Acceptance.cmd').read_bytes()
    slot = expected_sha256.encode('ascii')
    require(raw.count(slot) == 1 and hashlib.sha256(raw.replace(slot, b'0' * 64)).hexdigest()
            == value['launcher_masked_sha256'], 'ROOT_ENTRY_CHANGED')
    return value


def execute_mode(a, mode, plan, binding, *, deadline, progress=None):
    require(mode in ('targeted', 'regression', 'all'), 'MODE')
    rows = [] if progress is None else progress
    if mode == 'regression':
        require((a.phase_state('targeted', binding) / 'completed.json').is_file(), 'TARGETED_PREREQUISITE')
    # 真实三处必须第一项；异常即退出，不能用模型通过掩盖真实求值链失败。
    rows.append(a.phase('targeted', plan, binding, deadline=deadline))
    if mode != 'targeted':
        for name in ('mechanisms', 'compatibility', 'models', 'regression'):
            rows.append(a.phase(name, plan, binding, deadline=deadline))
    return rows


MODEL_PHASES = ('mechanisms', 'compatibility', 'models')


def case_definitions(scope):
    """case_files就是独立Job输入边界，不因同语言属于一组而合并API变更域。"""
    result, seen = [], set()
    for group in scope['projects']:
        files = {row['path']: row for row in group['files']}
        for case in group['model_cases']:
            selected = case.get('case_files')
            require(type(selected) is list and bool(selected) and len(selected) == len(set(selected))
                    and case['path'] in selected and set(selected) <= files.keys()
                    and case['id'] not in seen, 'CASE_ISOLATION_INPUT')
            seen.add(case['id'])
            tag = hashlib.sha256((group['name'] + '\x00' + case['id']).encode('utf-8')).hexdigest()[:16]
            project = {'name': 'case-' + tag,
                       'files': [deepcopy(row) for row in group['files'] if row['path'] in selected],
                       'model_cases': [deepcopy(case)]}
            result.append({'case_id': case['id'], 'original_group': group['name'], 'tag': tag, 'project': project})
    require(len(result) >= 2 and len(result) == scope['expected_case_count']
            and len({row['tag'] for row in result}) == len(result), 'CASE_ISOLATION_COUNT')
    return result


def isolation_documents(r, scopes, scope_refs):
    """冻结派生输入计划；另一真实case只作旧2项目schema校验上下文，从不派发或计分。"""
    worlds, staged = {}, []
    for phase in MODEL_PHASES:
        cases = case_definitions(scopes[phase]); rows = []
        for index, case in enumerate(cases):
            companion = cases[(index + 1) % len(cases)]
            value = deepcopy(scopes[phase])
            value.update(projects=[case['project'], companion['project']], expected_case_count=2,
                         isolated_case={'case_id': case['case_id'], 'original_group': case['original_group'],
                             'parent_scope_ref': scope_refs[phase], 'selected_only_executed': True,
                             'context_case_not_dispatched': companion['case_id']})
            path = r.HOME / phase / 'ci' / case['tag'] / 'j/evaluation-scope.json'
            raw = r.encoded(value)
            reference = {'path': path.relative_to(r.ROOT).as_posix(), 'bytes': len(raw),
                         'sha256': hashlib.sha256(raw).hexdigest()}
            rows.append({**case, 'scope_ref': reference}); staged.append((path, raw))
        worlds[phase] = rows
    count = sum(len(rows) for rows in worlds.values())
    # 当前12现实形状+原28+原20=60模型Job；9条/Job+3组健康6条+真实两项目20条=566。
    value = {'schema': 'd142-case-isolation-plan/1', 'model_job_count': count, 'worlds': worlds,
             'real_project_jobs': 2, 'regression_additional_real_jobs': 0,
             'normal_Docker_estimate': count * 9 + len(MODEL_PHASES) * 2 + 20,
             'budget_maximum': BUDGET['docker_commands_maximum'], 'cleanup_reserve': BUDGET['cleanup_reserve'],
             'case_files_are_execution_boundary': True, 'source_or_expectation_changed': False}
    return value, staged


def case_module(r, phase, definition, *, deadline):
    child = load_frozen(r.ROOT, 'runner')
    child.ROOT = r.ROOT
    path = r.location(definition['scope_ref']['path'])
    child.HOME, child.PHASES = path.parent.parent, ('j',)
    child.REVISION, child.PACK = PHASE_METHODS[phase]
    child.VERSION, child.BUDGET, child.count = VERSION, dict(BUDGET), r.count
    child.require = require
    r.read_ref(definition['scope_ref'])
    module, scope = child.core(path, deadline=deadline)
    signature = module.project_signature
    module.project_signature = lambda project, value, install: {
        **signature(project, value, install), 'd142_entry_sha256': r.sha(Path(__file__)),
        'case_id': definition['case_id'], 'authority': 'D142'}
    module.d142_case_id = definition['case_id']
    return module, scope


def single_case(r, module, scope, project, *, deadline, health_state):
    """只复用已验具名单项目接口；不调用要求两项目都执行的原run，不伪造context成绩。"""
    module.validate_scope(scope)
    install, composition, rules, _ = module.checked_method(scope)
    prior = module.prior_project(project, scope, install)
    if prior is not None:
        health_state.setdefault('reused_proofs', []).append(prior['resource_proof'])
        return prior
    out = module.ordinary(module.HOME / ('run-native-' + health_state['phase'] + '-' + uuid.uuid4().hex[:8])).resolve()
    require(out.parent == module.HOME.resolve() and re.fullmatch('run-[A-Za-z0-9-]+', out.name), 'CASE_OUTPUT_BOUNDARY')
    out.mkdir(parents=True, exist_ok=False)
    module.put(out / 'frozen-scope-ref.json', module.ref(module.HOME / 'evaluation-scope.json'))
    preflight = module.gate(scope); module.put(out / 'preflight.json', preflight)
    require(preflight['state'] == 'ready', 'CASE_RESOURCE_GATE')
    meter = module.Meter(scope); meter.deadline = min(meter.deadline, deadline)
    counted = meter.cli_class()
    with module.execution_lock(), patch.object(module.native_container, 'DockerCommands', counted):
        if not health_state.get('checked'):
            directory = out / 'health'; directory.mkdir()
            health_state.setdefault('health_directories', []).append((module, directory))
            cli = counted(r.ROOT, directory, install['docker_sha256'])
            try:
                engine = module.strict_json(cli.require(cli.command(['info', '--format', '{{json .}}']))['out'])
                require(engine.get('OSType') == 'linux' and type(engine.get('MemTotal')) is int
                        and engine['MemTotal'] >= 2147483648, 'CASE_LINUX_RESOURCE')
                image = module.strict_json(cli.require(cli.command(['image', 'inspect', module.IMAGE]))['out'])
                require(type(image) is list and len(image) == 1 and image[0].get('Id') == module.IMAGE, 'CASE_FIXED_IMAGE')
            finally:
                module.put(directory / 'management-index.json', {'commands': cli.index, 'unknown_helper': cli.unknown})
            module.validate_helpers(directory, success_required=True)
            health_state['checked'] = True
        directory = out / 'projects' / project['name']
        request, job = module.prepare_job(directory, project, scope, install, rules)
        module.put(directory / 'launch-intent.json', {'scope_sha256': module.digest(scope), 'task_id': request['id'],
            'request_ref': module.ref(directory / 'request.json'), 'execution_confirmation': False,
            'case_id': scope['isolated_case']['case_id'], 'selected_only_executed': True})
        health_state.setdefault('dispatched', []).append((module, directory, request))
        module.native_container.execute(r.ROOT, directory, composition, request, cancel=threading.Event())
        observed = module.validate_project(directory, project, scope, request, job, install)
        module.put(directory / 'execution-result.json', observed)
        module.checked_method(scope)
        return observed


def isolated_execution(r, phase, scope, out, *, deadline, reuse_only=False):
    plan = r.document(r.read_ref(r.document((r.HOME / 'phase-plan.json').read_bytes())['case_isolation_ref']))
    definitions = plan['worlds'][phase]
    require([{key: row[key] for key in ('case_id', 'original_group', 'tag', 'project')} for row in definitions]
            == case_definitions(scope), 'CASE_ISOLATION_PLAN_CHANGED')
    rows, health, interrupted = [], {'phase': phase}, False
    if not reuse_only:
        out = r.ordinary(Path(out)).resolve()
        require(out.parent == (r.HOME / phase).resolve() and re.fullmatch('run-[A-Za-z0-9-]+', out.name),
                'CASE_AGGREGATE_OUTPUT_BOUNDARY')
        out.mkdir(parents=True, exist_ok=False)
    result = {'schema': 'd142-isolated-model-execution/1', 'passed': False, 'projects': rows,
              'case_definitions': definitions, 'case_isolated': True, 'resources_released': False}
    try:
        for definition in definitions:
            module, child_scope = case_module(r, phase, definition, deadline=deadline)
            project = definition['project']
            if reuse_only:
                install, _, _, _ = module.checked_method(child_scope)
                row = module.prior_project(project, child_scope, install)
                require(row is not None and row.get('passed') is True and row.get('reused') is True, 'CASE_SUCCESS_REQUIRED')
            else:
                row = single_case(r, module, child_scope, project, deadline=deadline, health_state=health)
            rows.append({**row, 'case_id': definition['case_id'], 'original_group': definition['original_group'],
                         'case_scope_ref': definition['scope_ref']})
        result.update(passed=len(rows) == scope['expected_case_count'],
                      status='case_isolated_execution_completed')
    except Exception as error:
        if reuse_only:
            raise
        result.update(status='case_execution_failed', error_type=type(error).__name__, error=str(error))
        if isinstance(error, getattr(locals().get('module'), 'PriorProjectHeld', ())):
            health.setdefault('held_proofs', []).append(error.proof)
    except BaseException as error:
        interrupted = True
        result.update(status='interrupted', error_type=type(error).__name__)
    finally:
        resources = list(health.get('reused_proofs', [])) + list(health.get('held_proofs', []))
        resources += [module.release_proof(directory, request)
                      for module, directory, request in health.get('dispatched', [])]
        # strict prior已重验release；没有派发也不是已成功，passed仍独立记录。
        if reuse_only:
            resources += [row['resource_proof'] for row in rows]
        helpers_released = True
        for health_module, health_dir in health.get('health_directories', []):
            try:
                health_module.validate_helpers(health_dir, success_required=False)
            except Exception:
                helpers_released = False
        result.update(resources=resources, health_helpers_released=helpers_released,
                      resources_released=helpers_released and all(row['released'] for row in resources),
                      Docker_commands_D142_cumulative=r.count())
        if not result['resources_released']:
            result.update(passed=False, status='resource_unknown')
        if not reuse_only:
            r.put(out / 'result.json', result)
    if interrupted:
        raise KeyboardInterrupt('D142 isolated case interrupted; original result retained')
    return result


def isolated_checks(original, execution, scope):
    if execution.get('case_isolated') is not True:
        return original(execution, scope)
    expected = case_definitions(scope)
    rows = execution['projects']
    require(len(rows) == len(expected) and len({row['case_id'] for row in rows}) == len(rows), 'CASE_RESULTS_INCOMPLETE')
    checks = []
    for definition in expected:
        matches = [row for row in rows if row['case_id'] == definition['case_id']
                   and row['original_group'] == definition['original_group'] and row['name'] == definition['project']['name']]
        require(len(matches) == 1, 'CASE_RESULT_IDENTITY')
        value = {**scope, 'projects': [definition['project']], 'expected_case_count': 1}
        checks.extend(original({'projects': matches}, value))
    require(len(checks) == scope['expected_case_count'], 'CASE_CHECK_COUNT')
    return checks


def with_phase_identity(r, phase, callback, *args, **kwargs):
    """仅临时重绑本入口的独立实例；旧包校验不被主包身份永久覆盖。"""
    require(phase in PHASE_METHODS, 'PHASE')
    before = r.REVISION, r.PACK
    r.REVISION, r.PACK = PHASE_METHODS[phase]
    try:
        return callback(phase, *args, **kwargs)
    finally:
        r.REVISION, r.PACK = before


def read_project_diagnostics(r, directory):
    """只读该任务登记源码与原stderr；位置按真实字节校验，不执行源码。"""
    from tools.native_i3_v4.diagnostics import parse_eval_diagnostics, MAX_STDERR_BYTES
    directory = r.ordinary(Path(directory))
    directory = r.location(directory.resolve().relative_to(r.ROOT.resolve()).as_posix())
    request_ref, stderr_ref = r.ref(directory / 'request.json'), r.ref(directory / 'stderr.log')
    require(stderr_ref['bytes'] <= MAX_STDERR_BYTES, 'DIAGNOSTIC_STDERR_LIMIT')
    request = r.document(r.read_ref(request_ref))
    files = request.get('specification', {}).get('inputs')
    require(type(files) is list and bool(files), 'DIAGNOSTIC_SOURCE_INVENTORY')
    inventory = {}
    for row in files:
        require(type(row) is dict and {'path', 'bytes', 'sha256'} <= set(row)
                and type(row['path']) is str and row['path'] not in inventory, 'DIAGNOSTIC_SOURCE_INVENTORY')
        inventory[row['path']] = {key: row[key] for key in ('path', 'bytes', 'sha256')}

    def source_reader(value):
        # 当前Verifier传三字段entry；字符串兼容也只能读同一份封闭登记清单。
        name = value.get('path') if type(value) is dict else value
        require(type(name) is str and name in inventory, 'DIAGNOSTIC_UNREGISTERED_SOURCE')
        identity = inventory[name]
        require(type(value) is str or value == identity, 'DIAGNOSTIC_SOURCE_REFERENCE_CHANGED')
        relative = directory.relative_to(r.ROOT).as_posix() + '/job/source/' + name
        path = r.location(relative)
        observed = r.ref(path)
        require(type(identity['bytes']) is int and observed['bytes'] == identity['bytes']
                and observed['sha256'] == identity['sha256'], 'DIAGNOSTIC_SOURCE_BYTES_CHANGED')
        return r.read_ref(observed)

    parsed = parse_eval_diagnostics(r.read_ref(stderr_ref), request, source_reader=source_reader)
    require(r.ref(directory / 'request.json') == request_ref and r.ref(directory / 'stderr.log') == stderr_ref,
            'DIAGNOSTIC_RAW_CHANGED')
    return {**parsed, 'request_ref': request_ref}


def save_diagnostics(a, phase, projects, directory, diagnostic_reader, *, name='evaluation-diagnostics.json', reuse=False):
    rows = []
    for project in projects:
        path, before = Path(project['directory']), None
        try:
            before = a.r.ref(path / 'stderr.log')
            derived = diagnostic_reader(path)
            require(type(derived) is dict, 'DIAGNOSTIC_DOCUMENT')
            require(a.r.ref(path / 'stderr.log') == before, 'DIAGNOSTIC_RAW_CHANGED')
            record = {'state': derived.get('state', 'unknown'), 'document': derived}
        except Exception as error:
            record = {'state': 'unknown', 'error_type': type(error).__name__}
        rows.append({'project': project['name'], 'stderr_ref': before, **record})
    value = {'schema': 'd142-evaluation-diagnostics/1', 'phase': phase, 'projects': rows,
             'state': ('complete' if rows and all(row['state'] == 'complete' for row in rows)
                       else 'partial_or_missing' if rows else 'missing'),
             'events_observed': sum(len(row.get('document', {}).get('events', [])) for row in rows),
             'auxiliary_only': True,
             'candidate_evidence_substituted': False}
    output = directory / name
    if reuse:
        require(output.read_bytes() == a.r.encoded(value), 'DIAGNOSTIC_REPLAY_CHANGED')
    else:
        a.r.put(output, value)


def phase_checks(a, original, phase, execution, scope, directory, plan, *, reuse=False, diagnostic_reader=None):
    if diagnostic_reader is not None:
        save_diagnostics(a, phase, execution['projects'], directory, diagnostic_reader, reuse=reuse)
    if phase == 'mechanisms':
        return {'passed': True, 'cases': a.model_expectations(execution, scope), 'kind': 'new_realistic_mechanisms'}
    if phase == 'compatibility':
        require(scope.get('expected_case_count') == 28, 'ORIGINAL_TWENTYEIGHT_REQUIRED')
        # 原28的逐例断言与2项条件留存均复用原判据；不冒充新模型或新成绩。
        copied = {**plan, 'model_condition_notes_ref': plan['compatibility_condition_notes_ref']}
        result = original('targeted-models', execution, scope, directory, copied, reuse=reuse)
        result['kind'] = 'compatibility_original_28'
        return result
    return original(phase, execution, scope, directory, plan, reuse=reuse)


def runtime(root=ROOT, *, diagnostic_reader=None):
    """只重绑独立实例；创建本对象不安装、不运行任何分析/容器或服务。"""
    root = Path(root).resolve()
    prior = load_frozen(root, 'runner')
    r, a = load_frozen(root, 'runner'), load_frozen(root, 'acceptance')
    r.ROOT, r.HOME = root, root / 'runtime/d142'
    r.VERSION, r.REVISION, r.PACK, r.PHASES, r.BUDGET = VERSION, REVISION, PACK, PHASES, dict(BUDGET)
    r.PHASE_METHODS = PHASE_METHODS
    r.ORIGINAL_SCOPES, r.require = ORIGINAL_SCOPES, require
    base_core, base_released, base_put = r.core, r.released, r.put
    authority = {'schema': 'd142-frozen-implementation-authority/1', 'authority': 'D142',
                 'implementation': {key: {'path': row[0], 'sha256': row[1]} for key, row in FROZEN.items()},
                 'old_results_reused_as_new_grades': False}

    def core(path, *, deadline=None):
        phase = Path(path).parent.name
        module, scope = base_core(path, deadline=deadline)
        module.REVISION = PHASE_METHODS[phase][0]
        signature = module.project_signature

        def bound_signature(project, value, install):
            return {**signature(project, value, install), 'd142_entry_sha256': r.sha(Path(__file__)),
                    'authority': 'D142'}

        module.project_signature = bound_signature
        if phase in MODEL_PHASES:
            module.d142_case_phase = phase
            module.run = lambda out, value: isolated_execution(r, phase, value, out, deadline=deadline)
        return module, scope

    def put(path, value):
        if type(value) is dict and str(value.get('schema', '')).startswith('d141-'):
            value = {**value, 'authority': 'D142', 'implementation_authority': authority}
            if value['schema'] == 'd141-targeted-regression-result/1':
                value.update(schema='d142-targeted-regression-result/1', D141_Docker_audit_only_not_reset=40)
                value.pop('D140_Docker_audit_only_not_reset', None)
                if 'Docker_commands_D141_cumulative' in value:
                    value['Docker_commands_D142_cumulative'] = value.pop('Docker_commands_D141_cumulative')
        return base_put(path, value)

    r.core, r.put = core, put
    r.validate_plan = lambda value: validate_plan(r, value)
    r.released = lambda: prior.released() and base_released()
    a.ROOT, a.HOME, a.r = root, r.HOME, r
    if diagnostic_reader is None:
        diagnostic_reader = lambda directory: read_project_diagnostics(r, directory)
    original_checks = a.phase_checks
    original_phase = a.phase
    original_prior, original_models = a._strict_prior, a.model_expectations

    def strict_prior(module, scope, install):
        phase = getattr(module, 'd142_case_phase', None)
        if phase is None:
            return original_prior(module, scope, install)
        # 完成后逐case原件重验，禁止以语言组目录或上轮汇总代替实际Job。
        return isolated_execution(r, phase, scope, None, deadline=time.monotonic(), reuse_only=True)['projects']

    a._strict_prior = strict_prior
    a.model_expectations = lambda execution, scope: isolated_checks(original_models, execution, scope)

    def wrapped_phase(phase, plan, binding, **kwargs):
        try:
            return with_phase_identity(r, phase, original_phase, plan, binding, **kwargs)
        except BaseException:
            # 原执行/校验/效果首因照抛；尽力派生已有失败stderr，不启动补跑或补造空日志。
            state = None
            try:
                state = a.phase_state(phase, binding)
                projects = []
                for path in (r.HOME / r.canonical_phase(phase)).glob('**/run-native-' + phase + '-*/projects/*'):
                    if (path / 'request.json').is_file():
                        projects.append({'name': path.name, 'directory': str(path)})
                filename = 'failure-evaluation-diagnostics.json'
                if state.exists():
                    save_diagnostics(a, phase, projects, state, diagnostic_reader, name=filename,
                                     reuse=(state / filename).exists())
            except Exception as error:
                # 诊断留存本身失败也只添独立回执，不覆盖phase的真实异常。
                if state is not None and state.exists() and not (state / 'diagnostic-save-error.json').exists():
                    try:
                        r.put(state / 'diagnostic-save-error.json', {'schema': 'd142-diagnostic-save-error/1',
                            'error_type': type(error).__name__, 'auxiliary_only': True})
                    except Exception:
                        pass
            raise

    a.phase = wrapped_phase
    a.verify_binding = lambda sha: verify_binding(r, sha)
    a.execute_mode = lambda mode, plan, binding, **kw: execute_mode(a, mode, plan, binding, **kw)
    a.phase_checks = lambda *args, **kw: phase_checks(a, original_checks, *args, **kw, diagnostic_reader=diagnostic_reader)
    a.implementation_authority = authority
    return r, a


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--mode', choices=('targeted', 'regression', 'all'), default='all')
    parser.add_argument('--binding-sha256', required=True)
    parser.add_argument('--agent', action='store_true')
    args = parser.parse_args()
    _, a = runtime()
    return a.run(args.mode, args.binding_sha256)


if __name__ == '__main__':
    raise SystemExit(main())
