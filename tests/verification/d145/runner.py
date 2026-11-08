"""D145连续工程验收：完整Job、旧语义另绑新身份、独立新账；不执行目标或调用AI。"""
import argparse
from copy import deepcopy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import threading
import time
import traceback
import uuid
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
for _part in ('', 'src', 'tests', 'tests/verification'):
    sys.path.insert(0, str(ROOT / _part))
import psutil
from product_console.security import contracts as c
from product_console.security.engine_evaluation import validate_dataset_manifest
from engine_protocol.rules import RuleJob
from verification.d132.scratch import ScratchLease
from verification.d132.acceptance import process_observer
from verification.d145 import comparator, model_schema

HOME = ROOT / 'runtime/d145'
VERSION, REVISION, PACK = '0.36.0rc1', 'e0016-i3', 'e-development-mechanisms/0.2.4-rc1'
WORKSPACE = '5f32a1881c97b9a2c8bde43261c948ac6419941cceb60df9f9c29a6ebf85dff0'
BUDGET = {'docker_commands_maximum': 1600, 'cleanup_reserve': 120, 'wall_seconds_maximum': 14400,
          'host_minimum_bytes': 4294967296, 'C_reserve_bytes': 2147483648,
          'D_reserve_bytes': 2147483648, 'file_deadline_ms': 5000}
PHASES = ('targeted', 'new-models', 'compat15', 'compat14', 'compat13', 'full-effect', 'independent')
METHODS = {'targeted': (REVISION, PACK), 'new-models': (REVISION, PACK),
           'full-effect': (REVISION, PACK), 'independent': (REVISION, PACK),
           **{'compat' + key: ('e0016-i3-compat' + key, 'e-development-mechanisms/' + version)
              for key, version in (('15', '0.2.3-rc1'), ('14', '0.2.2-rc1'), ('13', '0.2.1-rc1'))}}
FROZEN = {
    'utility': ('tests/verification/d144/runner.py', '8247b37ccf1593853d99dd1ec149a3c78bdb59a3423260823476ca68e7979d5a'),
    'core': ('tests/verification/d134/runner.py', 'dcfe633e16f5f975d3f822a197d44f3cad60263bb054b51317049730a460fe55')}
_UTILITY = None


def require(value, code):
    if not value: raise ValueError('D145_' + code)


def load_frozen(name):
    relative, expected = FROZEN[name]; raw = (ROOT / relative).read_bytes()
    require(hashlib.sha256(raw).hexdigest() == expected, 'FROZEN_' + name.upper() + '_CHANGED')
    spec = importlib.util.spec_from_file_location('_d145_' + name + '_' + uuid.uuid4().hex, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(ROOT / relative), 'exec'), module.__dict__)
    module.ROOT, module.HOME = ROOT, HOME
    return module


def utility():
    global _UTILITY
    if _UTILITY is None: _UTILITY = load_frozen('utility')
    _UTILITY.ROOT, _UTILITY.HOME = ROOT, HOME
    return _UTILITY


def encoded(value): return utility().encoded(value)
def document(raw): return utility().document(raw)
def ref(path): return utility().ref(path)
def read_ref(value, maximum=32 * 1024**2): return utility().read_ref(value, maximum)
def put(path, value): return utility().put(path, value)
def sha(path): return utility().sha(path)


def count():
    """独立D145账跨阶段/续跑累加；失败先行意图也计，不借旧D142余量。"""
    return len({path for path in HOME.rglob('*.intent.json') if path.parent.name == 'management'})


def validate_scope(scope):
    require(type(scope) is dict and scope.get('schema') in ('d145-native-phase-scope/1', 'd134-independent-scope/1'), 'SCOPE_SCHEMA')
    require(scope.get('workspace') == WORKSPACE and scope.get('primary_revision') in {value[0] for value in METHODS.values()}, 'SCOPE_METHOD')
    require(encoded(scope.get('budget')) == encoded(BUDGET), 'BUDGET_CHANGED')
    projects = scope.get('projects'); require(type(projects) is list and 1 <= len(projects) <= 512, 'PROJECT_SET')
    names = set()
    for project in projects:
        name = project.get('name')
        require(type(name) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,79}', name) and name.casefold() not in names, 'PROJECT_NAME')
        names.add(name.casefold()); files, auxiliary = project.get('files'), project.get('auxiliary_files', [])
        require(type(files) is list and 1 <= len(files) <= comparator.MAX_SOURCE_FILES, 'SOURCE_COUNT_64')
        require(type(auxiliary) is list and len(auxiliary) <= 16, 'AUX_COUNT')
        selected, total, aux_total = set(), 0, 0
        for group, supported in ((files, True), (auxiliary, False)):
            require(group == sorted(group, key=lambda row: row['path']), 'SOURCE_ORDER')
            for row in group:
                # 模型组可先登记多份同逻辑路径的配置变体；隔离到单case后才改成真实Job路径。
                logical_field = {'logical_path'} if not supported and 'model_cases' in project and 'logical_path' in row else set()
                c.fields(row, {'path', 'bytes', 'sha256', 'source_ref'} | ({'language'} if supported else logical_field))
                path = c.relative_path(row['path'])
                require(path.casefold() not in selected and type(row['bytes']) is int and 0 <= row['bytes'] <= (2 * 1024**2 if supported else 262144), 'SOURCE_IDENTITY')
                c.sha(row['sha256']); c.fields(row['source_ref'], {'path', 'bytes', 'sha256'}); c.relative_path(row['source_ref']['path'])
                require(encoded({key: row[key] for key in ('bytes', 'sha256')}) == encoded({key: row['source_ref'][key] for key in ('bytes', 'sha256')}), 'SOURCE_REF')
                if supported:
                    language = 'python' if path.lower().endswith('.py') else 'javascript' if path.lower().endswith(('.js', '.mjs', '.cjs')) else None
                    require(language is not None and row['language'] == language, 'SOURCE_LANGUAGE'); total += row['bytes']
                else:
                    logical = c.relative_path(row.get('logical_path', path))
                    require(logical.lower().endswith('.xml'), 'AUX_NOT_XML'); aux_total += row['bytes']
                selected.add(path.casefold())
        require(total <= 1024**2 and aux_total <= 1024**2, 'PROJECT_SIZE')
    c.fields(scope.get('method_ref'), {'path', 'bytes', 'sha256'})
    return scope


def validate_plan(plan):
    require(plan.get('schema') == 'd145-phase-plan/1' and plan.get('version') == VERSION and encoded(plan.get('budget')) == encoded(BUDGET), 'PLAN_IDENTITY')
    phases = plan.get('phases'); require(type(phases) is list and [row.get('id') for row in phases] == list(PHASES), 'PHASE_ORDER')
    for row in phases:
        require((row.get('revision'), row.get('rule_pack')) == METHODS[row['id']], 'PHASE_METHOD')
        expected = 'reference_reuse' if row['id'] == 'full-effect' else 'reference' if row['id'] in ('targeted', 'independent') else 'model'
        require(row.get('kind') == expected, 'PHASE_KIND'); c.fields(row['scope_ref'], {'path', 'bytes', 'sha256'})
    require(phases[5].get('reuse_phase') == 'targeted' and phases[5]['scope_ref'] == phases[0]['scope_ref'], 'FULL_EFFECT_SAME_JOB')
    require('target_requirements_ref' in phases[0] or 'target_requirements_ref' in plan, 'TARGET_REQUIREMENTS_MISSING')
    return plan


def verify_binding(expected):
    require(type(expected) is str and re.fullmatch('[0-9a-f]{64}', expected), 'BINDING_SHA')
    path = HOME / 'actual-binding.json'; require(sha(path) == expected, 'BINDING_CHANGED'); value = document(path.read_bytes())
    require(value.get('schema') == 'd145-acceptance-binding/1' and value.get('version') == VERSION and value.get('revision') == REVISION and value.get('rule_pack') == PACK, 'BINDING_IDENTITY')
    members = {}
    for row in value['files'] + value['inputs']:
        require(row['path'] not in ('Run-Semantic-Acceptance.cmd', 'runtime/d145/actual-binding.json'), 'SELF_REFERENCE')
        require(row['path'] not in members or members[row['path']] == row, 'MIXED_IDENTITY'); utility().check_ref(row); members[row['path']] = row
    plan_ref = value.get('phase_plan_ref')
    require(type(plan_ref) is dict and plan_ref['path'] == 'runtime/d145/phase-plan.json' and members.get(plan_ref['path']) == plan_ref
            and 'tests/verification/d145/runner.py' in members and 'tests/verification/d145/comparator.py' in members
            and 'tests/verification/d145/model_schema.py' in members, 'BOUND_AUTHORITY')
    plan = validate_plan(document(read_ref(plan_ref)))
    for item in utility().references(plan): require(members.get(item['path']) == item, 'PLAN_REF_NOT_BOUND')
    scopes = {}
    for phase in plan['phases']:
        scope = validate_scope(document(read_ref(phase['scope_ref']))); require(scope['primary_revision'] == phase['revision'], 'PHASE_SCOPE_METHOD')
        for item in utility().references(scope): require(members.get(item['path']) == item, 'SCOPE_REF_NOT_BOUND')
        scopes[phase['id']] = scope
    raw = (ROOT / 'Run-Semantic-Acceptance.cmd').read_bytes(); slot = expected.encode('ascii')
    require(raw.count(slot) == 1 and hashlib.sha256(raw.replace(slot, b'0' * 64)).hexdigest() == value.get('launcher_masked_sha256'), 'LAUNCHER_CHANGED')
    return value, plan, scopes


def freeze_oracles(plan, scopes):
    """先核完整来源与先冻结oracle；旧资料已用于开发，独立资料禁止混用。"""
    for phase in plan['phases']:
        scope = scopes[phase['id']]; total = 0
        if phase['kind'] == 'model':
            model_schema.validate_model_scope(scope)
        for project in scope['projects']:
            for source in project['files'] + project.get('auxiliary_files', []) + project.get('context_files', []):
                body = read_ref(source['source_ref']); require(len(body) == source['bytes'] and hashlib.sha256(body).hexdigest() == source['sha256'], 'SOURCE_BYTES')
                if source in project.get('auxiliary_files', []) + project.get('context_files', []):
                    text = body.decode('utf-8', errors='strict')
                    require('<!DOCTYPE' not in text.upper() and '<!ENTITY' not in text.upper(), 'AUX_DTD_ENTITY')
            if phase['kind'] == 'model':
                cases = project.get('model_cases'); require(type(cases) is list and cases, 'MODEL_CASES')
                for case in cases: validate_scope(comparator.isolated_scope(scope, project, case))
                total += len(cases)
            else:
                dataset = validate_dataset_manifest(document(read_ref(project['dataset_ref'])), workspace=WORKSPACE)
                known = {row['path']: row for row in project['files']}
                for row in dataset['manifest']['files']:
                    require(row['path'] in known and all(row[key] == known[row['path']][key] for key in ('path', 'bytes', 'sha256', 'language')), 'DATASET_OUTSIDE_JOB')
                if phase['id'] == 'independent': require(dataset['manifest']['separation']['used_for_development'] is False, 'HOLDOUT_USED_FOR_DEVELOPMENT')
                total += len(dataset['manifest']['cases'])
        require(type(scope.get('expected_case_count')) is int and scope['expected_case_count'] == total, 'CASE_COUNT')


def prepare_job(core, directory, project, scope, install, rules):
    """支持源码与XML同入只读快照；XML只入清单/私有材料，不冒充RuleJob源码。"""
    validate_scope(scope); require(project in scope['projects'], 'PROJECT_NOT_IN_SCOPE')
    require(install['revision'] == scope['primary_revision'] and c.digest(c.encoded(rules)) == install['rule_pack_sha256'], 'JOB_METHOD')
    require(WORKSPACE in install['engineering_workspaces'], 'ENGINEERING_WORKSPACE')
    rows = [{key: entry[key] for key in ('path', 'bytes', 'sha256', 'language')} for entry in project['files']]
    auxiliary = project.get('auxiliary_files', [])
    all_entries = sorted(project['files'] + auxiliary, key=lambda row: row['path'])
    inventory = [{key: entry[key] for key in ('path', 'bytes', 'sha256')} for entry in all_entries]
    source_sha, scope_sha = c.digest(c.encoded(inventory)), c.digest(c.encoded(scope))
    snapshot = 'd134-source-' + source_sha[:32]
    project_id = str(uuid.uuid5(uuid.NAMESPACE_URL, WORKSPACE + ':' + project['name'] + ':' + source_sha)); task_id = 'st-' + uuid.uuid4().hex
    spec = {key: install[key] for key in ('composition_sha256', 'composition_path', 'rule_pack_sha256', 'model_pack_sha256', 'image_id', 'docker_sha256', 'worker_path')}
    selected = sorted(row['id'] for row in rules['rules'])
    spec.update(schema='security-native-specification/v1', engine='native-sast', engine_revision=scope['primary_revision'],
        rule_pack=install['rule_pack'], adapter_version=install['adapter_version'], project_id=project_id,
        inputs=rows, project_inventory=inventory, project_source_sha256=source_sha, selected_rules=selected,
        container_profile=core.PROFILE, excluded_count=0, unsupported_file_count=len(auxiliary),
        source_execution=False, security_confirmation=False,
        gaps=['本轮仅支持清单源码静态分析；auxiliary仅配置，不执行源码，不颁发确认或生产准入。'])
    job = {'schema': 'se.rule_job/1', 'task_id': task_id, 'workspace': WORKSPACE, 'snapshot_id': snapshot,
        'project_id': project_id, 'files': rows, 'selected_rules': selected, 'source_execution': False,
        **{key: spec[key] for key in core._SHA_FIELDS}}
    RuleJob.parse(job)
    request = {'schema': 'd134-native-evaluation-request/1', 'id': task_id, 'workspace': WORKSPACE,
        'snapshot': {'id': snapshot, 'project_id': project_id}, 'specification': spec,
        'plan_sha256': scope_sha, 'scope_sha256': scope_sha, 'source_identity_kind': 'non_platform_source_identity', 'platform_registered': False}
    directory.mkdir(parents=True, exist_ok=False); (directory / 'job/source').mkdir(parents=True); (directory / 'control').mkdir()
    for entry in all_entries:
        raw = read_ref(entry['source_ref']); require(len(raw) == entry['bytes'] and hashlib.sha256(raw).hexdigest() == entry['sha256'], 'SOURCE_BYTES')
        if entry in auxiliary:
            text = raw.decode('utf-8', errors='strict'); require('<!DOCTYPE' not in text.upper() and '<!ENTITY' not in text.upper(), 'AUX_DTD_ENTITY')
        put(directory / 'job/source' / c.relative_path(entry['path']), raw)
    values = [('job/job.json', job), ('job/inventory.json', {'schema': 'se.project_inventory/1', 'workspace': WORKSPACE,
        'snapshot_id': snapshot, 'project_id': project_id, 'source_sha256': source_sha, 'files': inventory}),
        ('request.json', request), ('source-provenance.json', {'schema': 'd145-source-provenance/1', 'project_name': project['name'],
         'scope_sha256': scope_sha, 'files': project['files'], 'auxiliary_files': auxiliary, 'non_platform_source_identity': True,
         'platform_registered': False}), ('project-signature.json', core.project_signature(project, scope, install))]
    if auxiliary:
        values.append(('job/static-context-inputs.json', {'schema': 'd145-static-context-inputs/1', 'workspace': WORKSPACE,
            'project_id': project_id, 'snapshot_id': snapshot, 'task_id': task_id, 'inventory_sha256': source_sha,
            'files': [{**{key: entry[key] for key in ('path', 'bytes', 'sha256')}, 'role': 'xml_static_context'} for entry in auxiliary]}))
    for name, value in values: put(directory / name, value)
    return request, job


def load_core(scope, deadline=None):
    core = load_frozen('core')
    core.REVISION, core.WORKSPACE, core.BUDGET, core.docker_count = scope['primary_revision'], WORKSPACE, dict(BUDGET), count
    core.validate_scope = validate_scope
    signature, validate, meter = core.project_signature, core.validate_project, core.Meter
    core.project_signature = lambda project, scope, install: {**signature(project, scope, install),
        'd145_coordinator_sha256': sha(Path(__file__)), 'approved_scope_sha256': c.digest(c.encoded(scope)),
        'auxiliary_files': project.get('auxiliary_files', [])}
    core.prepare_job = lambda directory, project, scope, install, rules: prepare_job(core, directory, project, scope, install, rules)
    def validate_current(directory, project, scope, request, job, install, *, reuse=False):
        # 旧validator已核raw/span/ABI/CID；另核新descriptor和manifest-only材料身份。
        for key in ('engine_revision', 'rule_pack', 'composition_sha256', 'rule_pack_sha256', 'model_pack_sha256'):
            require(request['specification'].get(key) == install['revision' if key == 'engine_revision' else key], 'CURRENT_METHOD')
        inventory = sorted([{key: entry[key] for key in ('path', 'bytes', 'sha256')}
            for entry in project['files'] + project.get('auxiliary_files', [])], key=lambda row: row['path'])
        require(request['specification']['project_inventory'] == inventory and request['specification']['project_source_sha256'] == c.digest(c.encoded(inventory)), 'COMPLETE_INVENTORY')
        for entry in project.get('auxiliary_files', []):
            require(core.read(directory / 'job/source' / c.relative_path(entry['path'])) == read_ref(entry['source_ref']), 'AUX_BYTES_CHANGED')
        if project.get('auxiliary_files'):
            sidecar = core.strict_json(core.read(directory / 'job/static-context-inputs.json'))
            expected = {'schema': 'd145-static-context-inputs/1', 'workspace': WORKSPACE, 'project_id': request['specification']['project_id'],
                'snapshot_id': request['snapshot']['id'], 'task_id': request['id'], 'inventory_sha256': c.digest(c.encoded(inventory)),
                'files': [{**{key: entry[key] for key in ('path', 'bytes', 'sha256')}, 'role': 'xml_static_context'} for entry in project['auxiliary_files']]}
            require(sidecar == expected, 'AUX_MANIFEST_CHANGED')
        else: require(not (directory / 'job/static-context-inputs.json').exists(), 'UNDECLARED_AUX')
        actual = validate(directory, project, scope, request, job, install, reuse=reuse)
        if project.get('auxiliary_files'):
            actual['evidence_refs']['job/static-context-inputs.json'] = ref(directory / 'job/static-context-inputs.json')
        return actual
    core.validate_project = validate_current
    class SharedMeter(meter):
        def __init__(self, value):
            super().__init__(value)
            if deadline is not None: self.deadline = min(self.deadline, deadline)
    core.Meter = SharedMeter
    return core


def run_projects(out, scope, deadline, *, reuse_only=False):
    """每例独立/每项目完整Job；两项目均执行后再评效果，不因第一个漏报丢分母。"""
    validate_scope(scope); core = load_core(scope, deadline); out.mkdir(parents=True, exist_ok=False)
    result = {'schema': 'd145-native-execution/1', 'scope_sha256': c.digest(c.encoded(scope)), 'projects': [],
        'resources': [], 'passed': False, 'status': 'not_started', 'model_calls': 0, 'target_starts': 0, 'image_builds': 0, 'image_pulls': 0}
    dispatched, health = [], None
    try:
        with core.execution_lock():
            install, composition, rules, _ = core.checked_method(scope); counted = core.Meter(scope).cli_class()
            with patch.object(core.native_container, 'DockerCommands', counted):
                for project in scope['projects']:
                    previous = core.prior_project(project, scope, install)
                    if previous is not None: result['projects'].append(previous); continue
                    require(not reuse_only, 'REUSE_REQUIRED_NO_DISPATCH_FALLBACK')
                    current = core.gate(scope); put(out / ('gate-' + project['name'] + '.json'), current)
                    if current['state'] != 'ready': result['status'] = current['state']; break
                    if health is None:
                        directory = out / 'health'; directory.mkdir(); health = counted(ROOT, directory, install['docker_sha256'])
                        try:
                            linux = core.strict_json(health.require(health.command(['info', '--format', '{{json .}}']))['out'])
                            require(linux.get('OSType') == 'linux' and type(linux.get('MemTotal')) is int and linux['MemTotal'] >= 2147483648, 'LINUX_ENGINE_RESOURCE')
                            image = core.strict_json(health.require(health.command(['image', 'inspect', core.IMAGE]))['out'])
                            require(type(image) is list and len(image) == 1 and image[0].get('Id') == core.IMAGE, 'FIXED_IMAGE')
                        finally: put(directory / 'management-index.json', {'commands': health.index, 'unknown_helper': health.unknown})
                        core.validate_helpers(directory, success_required=True)
                    core.checked_method(scope); directory = out / 'projects' / project['name']
                    request, job = core.prepare_job(directory, project, scope, install, rules)
                    put(directory / 'launch-intent.json', {'scope_sha256': result['scope_sha256'], 'task_id': request['id'], 'request_ref': ref(directory / 'request.json'), 'execution_confirmation': False})
                    dispatched.append((directory, request)); core.native_container.execute(ROOT, directory, composition, request, cancel=threading.Event())
                    actual = core.validate_project(directory, project, scope, request, job, install)
                    put(directory / 'execution-result.json', actual); result['projects'].append(actual)
            if len(result['projects']) == len(scope['projects']): result.update(passed=True, status='execution_completed_not_accuracy_verdict')
    except core.PriorProjectHeld as error: result.update(status='prior_project_held', error=str(error), held_proof=error.proof)
    except BaseException as error: result.update(status='failed', error_type=type(error).__name__, error=str(error), traceback=traceback.format_exc())
    finally:
        proofs = [row['resource_proof'] for row in result['projects']] + [core.release_proof(directory, request) for directory, request in dispatched]
        if 'held_proof' in result: proofs.append(result['held_proof'])
        try:
            if health is not None: core.validate_helpers(out / 'health', success_required=False)
            health_released = health is None or not health.unknown
        except Exception: health_released = False
        result.update(resources=proofs, resources_released=health_released and all(row['released'] for row in proofs), Docker_commands_D145_cumulative=count())
        if not result['resources_released']: result.update(passed=False, status='resource_unknown')
        put(out / 'result.json', result)
    return result


def evaluate_references(execution, scope, out, *, requirements=None, usage='development_regression'):
    """观察计数不授予正式TP/FN/TN；unknown、执行缺失和额外候选分列。"""
    comparator.ROOT = ROOT; groups = {row['name']: row for row in execution.get('projects', [])}
    counts = dict.fromkeys(('positive_reported', 'positive_not_reported', 'normal_with_candidate', 'normal_without_candidate', 'gap_observed', 'gap_not_observed', 'execution_incomplete'), 0)
    projects, all_rows, extras = [], [], []
    for project in scope['projects']:
        actual, report, failure = groups.get(project['name']), None, None
        try:
            if actual is not None and actual.get('passed') is True: report = comparator.compare_project(Path(actual['directory']), project, WORKSPACE)
        except Exception as error: failure = {'type': type(error).__name__, 'message': str(error)}
        if report is None:
            dataset = validate_dataset_manifest(document(read_ref(project['dataset_ref'])), workspace=WORKSPACE)
            rows = [{'project': project['name'], 'case_id': case['id'], 'expected': case['expected'], 'observation': 'execution_incomplete',
                'observation_matches': None, 'formal_outcome': 'unknown'} for case in dataset['manifest']['cases']]
            counts['execution_incomplete'] += len(rows); projects.append({'project': project['name'], 'state': 'execution_incomplete', 'error': failure, 'cases': rows})
        else:
            put(out / ('reference-' + project['name'] + '.json'), report)
            rows = comparator.target_observations(project, report, document((Path(actual['directory']) / 'normalized.json').read_bytes()), requirements) if requirements else []
            for case in report['cases']:
                expected, hit = case['expected'], case['candidate_observed']
                observed = ('positive_reported' if hit else 'positive_not_reported') if expected == 'positive' else (
                    ('normal_with_candidate' if hit else 'normal_without_candidate') if expected == 'normal' else ('gap_observed' if case['gap_observed'] else 'gap_not_observed'))
                if requirements:
                    row = next(row for row in rows if row['case_id'] == case['case_id']); row['observation'] = observed
                else:
                    rows.append({'project': project['name'], 'case_id': case['case_id'], 'expected': expected, 'observation': observed,
                        'observation_matches': hit if expected == 'positive' else not hit if expected == 'normal' else case['gap_observed'],
                        'candidate_observed': hit, 'formal_outcome': case['outcome'], 'evidence': case['evidence']})
                counts[observed] += 1
            extras += [{'project': project['name'], 'candidate_id': identity, 'state': 'unlabelled_pending_review'} for identity in report['unlabelled_candidate_ids']]
            projects.append({'project': project['name'], 'state': 'reference_readback_completed', 'cases': rows, 'report_ref': ref(out / ('reference-' + project['name'] + '.json'))})
        all_rows += rows
    observed = sum(row['observation_matches'] is not None for row in all_rows); matched = sum(row['observation_matches'] is True for row in all_rows)
    return {'schema': 'd145-source-reference-effect/1', 'projects': projects, 'counts': counts, 'reference_case_count': len(all_rows),
        'observed_case_count': observed, 'matched_case_count': matched, 'observations_all_matched': bool(all_rows) and matched == observed == len(all_rows),
        'observation_match_rate': matched / observed if observed else None, 'data_use': usage,
        'observation_match_rate_notice': '仅对冻结源码预期的观察匹配率，不是漏洞准确率。',
        'unlabelled_extra_candidates': extras, 'precision': None, 'recall': None, 'formal_verdict': 'unknown', 'trusted_human_review': False,
        'independent_accuracy_accepted': False, 'production_admission': False}


def phase_jobs(scope, kind):
    if kind != 'model': return [scope]
    return [comparator.isolated_scope(scope, group, case) for group in scope['projects'] for case in group['model_cases']]


def execute_phase(phase, scope, out, deadline, *, requirements=None, prior_targeted=None):
    out.mkdir(parents=True, exist_ok=False); executions, checks, errors = [], [], []
    original_ref = phase.get('original_scope_ref', scope.get('original_scope_ref'))
    notes_ref = phase.get('notes_ref', scope.get('notes_ref'))
    require(phase['id'] != 'compat14' or notes_ref is not None, 'COMPAT14_NOTES_REQUIRED')
    original_scope = document(read_ref(original_ref)) if original_ref else None
    notes = document(read_ref(notes_ref)) if notes_ref else None
    jobs = phase_jobs(scope, phase['kind'])
    for job_scope in jobs:
        core = load_core(job_scope, deadline); install, _, _, _ = core.checked_method(job_scope)
        native_out = HOME / ('run-native-' + phase['id'] + '-' + uuid.uuid4().hex[:10])
        execution = run_projects(native_out, job_scope, deadline, reuse_only=phase['kind'] == 'reference_reuse'); executions.append(execution)
        if phase['kind'] == 'reference_reuse':
            require(prior_targeted is not None, 'TARGETED_REQUIRED'); before = {row['name']: row for row in prior_targeted['projects']}
            require(len(execution['projects']) == len(before) and all(row.get('reused') is True and
                (row['task_id'], row['snapshot_id'], row['directory']) == (before[row['name']]['task_id'], before[row['name']]['snapshot_id'], before[row['name']]['directory'])
                for row in execution['projects']), 'FULL_EFFECT_TASK_CHANGED')
        if not execution['passed']: break
        if phase['kind'] == 'model':
            try:
                comparator.ROOT = ROOT
                checks += comparator.model_observations(execution, job_scope, install, original_scope=original_scope, notes=notes)
            except Exception as error: errors.append({'case_id': job_scope['projects'][0]['case_id'], 'type': type(error).__name__, 'message': str(error)})
        else:
            effect = evaluate_references(execution, scope, out, requirements=requirements,
                usage='independent_fixed_source_observation' if phase['id'] == 'independent' else 'development_regression')
            put(out / 'effect-comparison.json', effect); checks = [row for group in effect['projects'] for row in group['cases']]
    complete = len(executions) == len(jobs) and all(row['passed'] for row in executions)
    matched = complete and (not errors and len(checks) == scope['expected_case_count'] if phase['kind'] == 'model' else bool(checks) and all(row['observation_matches'] is True for row in checks))
    result = {'schema': 'd145-phase-result/1', 'phase': phase['id'], 'scope_sha256': c.digest(c.encoded(scope)),
        'execution_complete': complete, 'passed': matched, 'status': 'matched' if matched else 'effect_mismatch' if complete else executions[-1]['status'],
        'checks': checks, 'errors': errors, 'executions': executions, 'resources_released': all(row['resources_released'] for row in executions),
        'Docker_commands_D145_cumulative': count(), 'source_execution': False, 'model_calls': 0, 'target_starts': 0}
    put(out / 'result.json', result); return result


def execute(binding_sha256):
    started, lease, core, evidence_saved = time.monotonic(), None, None, False
    out = HOME / ('run-' + time.strftime('%Y%m%d-%H%M%S-') + uuid.uuid4().hex[:6])
    result = {'schema': 'd145-continuous-acceptance/1', 'version': VERSION, 'revision': REVISION,
        'rule_pack': PACK, 'binding_sha256': binding_sha256, 'passed': False, 'primary_passed': False,
        'status': 'not_started', 'phases': [], 'old_D142_Docker_audit_only': 568, 'model_calls': 0, 'target_starts': 0,
        'image_builds': 0, 'image_pulls': 0, 'production_admission': False}
    code = 1
    with utility().launcher_lock():
        out.mkdir(parents=True, exist_ok=False)
        try:
            binding, plan, scopes = verify_binding(binding_sha256); freeze_oracles(plan, scopes)
            deadline = started + BUDGET['wall_seconds_maximum'] - utility().wall_spent(out)
            require(deadline > time.monotonic(), 'WALL_EXHAUSTED'); core = load_core(scopes['targeted'], deadline)
            require(utility().released(core), 'PRIOR_RESOURCE_UNKNOWN')
            preflight = core.gate(scopes['targeted']); put(out / 'resource-preflight.json', preflight)
            if preflight['state'] != 'ready': result['status'], code = preflight['state'], 2
            else:
                lease = ScratchLease(ROOT, observer=process_observer(time.time(), set(psutil.pids()), {thread.ident for thread in threading.enumerate()}))
                result['scratch'] = {'path': str(lease.path), 'run_id': lease.run_id}; target_execution = None
                with lease.environment():
                    for phase in plan['phases']:
                        scope = scopes[phase['id']]
                        reference = phase.get('target_requirements_ref', plan.get('target_requirements_ref')) if phase['id'] == 'targeted' else None
                        requirements = document(read_ref(reference)) if reference else None
                        phase_result = execute_phase(phase, scope, out / phase['id'], deadline, requirements=requirements, prior_targeted=target_execution)
                        result['phases'].append({'id': phase['id'], 'result_ref': ref(out / phase['id'] / 'result.json'), 'passed': phase_result['passed'], 'status': phase_result['status']})
                        if phase['id'] == 'targeted' and phase_result['execution_complete']: target_execution = phase_result['executions'][0]
                        if not phase_result['passed']: result['status'] = phase['id'] + ':' + phase_result['status']; break
                    else: result.update(primary_passed=True, status='all_frozen_phases_matched'); code = 0
        except BaseException as error: result.update(status='failed', error_type=type(error).__name__, error=str(error), traceback=traceback.format_exc())
        finally:
            try: result['resources_released'] = utility().released(core or load_core({'primary_revision': REVISION}))
            except Exception as error: result.update(resources_released=False, resource_error_type=type(error).__name__)
            result['Docker_commands_D145_cumulative'] = count()
            try: evidence_saved = utility().save_evidence(out, lease, result)
            except Exception as error: result['evidence_error_type'] = type(error).__name__
            result['evidence_saved'] = evidence_saved
            if lease is not None:
                try: result['scratch_cleanup'] = lease.cleanup(resources_released=result['resources_released'], evidence_saved=evidence_saved)
                except Exception as error: result['scratch_cleanup'] = {'deleted': False, 'error_type': type(error).__name__}
            clean = lease is None or result['scratch_cleanup'].get('deleted') is True
            result['passed'] = result['primary_passed'] and result.get('resources_released') is True and evidence_saved and clean
            if result['primary_passed'] and not result['passed']: result['status'], code = 'primary_matched_closure_pending', 3
            result['launcher_exit_code'] = code
            put(out / 'wall-accounting.json', {'schema': 'd145-wall-accounting/1', 'seconds': max(0, time.monotonic() - started)})
            put(out / 'result.json', result)
            print(json.dumps({'passed': result['passed'], 'status': result['status'], 'result': str(out / 'result.json')}, ensure_ascii=False), flush=True)
    return code


def main(argv=None):
    parser = argparse.ArgumentParser(); parser.add_argument('--binding-sha256', required=True); parser.add_argument('--agent', action='store_true')
    return execute(parser.parse_args(argv).binding_sha256)


if __name__ == '__main__': raise SystemExit(main())
