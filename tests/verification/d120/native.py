"""D120固定15份良性源码的真实原生验收；不执行项目、不调用模型、不改预期。"""
from pathlib import Path
import argparse
import hashlib
import json
import re
import shutil
import sys
import threading
import time
import traceback
import uuid
import xml.etree.ElementTree as ET
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests', 'tests/verification'):
    sys.path.insert(0, str(ROOT / part))

import psutil
from engine_protocol.rules import digest, RuleJob
from engine_protocol.project import unbundle, validate_bound
from product_console.local_projects import ordinary, save_new
from product_console.security import contracts as c, native_container
from product_console.security.adapters.osv import strict_json
from product_console.security.native_adapter import NativeAdapter, validate_raw
from product_console.security.native_candidate import load, REVISION, PACK, ADAPTER, WORKER
from product_console.security.docker_cli import DockerCommands, executable_sha
from verification.d120.prepare import HOME, WORKSPACE

FROZEN = HOME / 'frozen-inputs.json'
LIMITS = {'native_cases': 15, 'platform_source_controls': 2,
          'docker_commands_maximum': 500, 'image_builds': 0,
          'host_minimum_bytes': 4294967296, 'linux_minimum_bytes': 2147483648,
          'file_deadline_ms': 5000, 'disk_reserve_bytes': 2147483648}
UNKNOWN_CASES = {'py-outbound-shadow', 'js-outbound-dynamic-export'}


def put(path, value):
    # 每批/每case目录带随机身份，只新增原件；旧失败、旧grade和输入不覆盖。
    save_new(path, value if type(value) is bytes else c.encoded(value))


def read(path, maximum=32 * 1024 * 1024):
    path = ordinary(path)
    if path.stat().st_size > maximum:
        raise ValueError('D120_ARTIFACT_SIZE_LIMIT')
    raw = path.read_bytes()
    if len(raw) > maximum:
        raise ValueError('D120_ARTIFACT_SIZE_LIMIT')
    return raw


def ref(path):
    raw = read(path)
    return {'path': path.relative_to(ROOT).as_posix(), 'bytes': len(raw),
            'sha256': hashlib.sha256(raw).hexdigest()}


def verify_ref(row):
    if type(row) is not dict or set(row) != {'path', 'bytes', 'sha256'}:
        raise ValueError('D120_ARTIFACT_REFERENCE')
    path = ordinary(ROOT / c.relative_path(row['path']))
    if not path.resolve().is_relative_to(ROOT.resolve()) or ref(path) != row:
        raise ValueError('D120_ARTIFACT_CHANGED')
    return path


def frozen_inputs():
    raw = read(FROZEN, 1024 * 1024)
    frozen = strict_json(raw)
    fields = {'schema', 'candidate', 'case_material', 'expected_rules', 'budget',
              'independent_holdout', 'source_execution', 'model_calls', 'production_admission'}
    if (type(frozen) is not dict or set(frozen) != fields
            or frozen['schema'] != 'd120-i2-frozen-inputs/1'
            or frozen['budget'] != LIMITS or frozen['independent_holdout'] is not False
            or frozen['source_execution'] is not False or frozen['production_admission'] is not False
            or type(frozen['model_calls']) is not int or frozen['model_calls'] != 0):
        raise ValueError('D120_FROZEN_SCOPE_CHANGED')
    value, directory, rules, models = load(ROOT, REVISION)
    # load补充字段只描述工程候选，不把它们冒充配置原件的一部分。
    if any(value.get(k) != v for k, v in frozen['candidate'].items()):
        raise ValueError('D120_EXPLICIT_CANDIDATE_CHANGED')
    if WORKSPACE not in value['engineering_workspaces']:
        raise ValueError('D120_WORKSPACE_NOT_ADMITTED')
    material_path = verify_ref(frozen['case_material'])
    if material_path != directory / 'verification/security_engine_v2/e0007/native_cases.json':
        raise ValueError('D120_MATERIAL_NOT_IN_COMPOSITION')
    material = strict_json(read(material_path, 1024 * 1024))
    if (material.get('version') != 'e0007-native-development/1'
            or material.get('independent_holdout') is not False
            or material.get('source_execution') is not False or material.get('license') != 'CC0-1.0'
            or type(material.get('cases')) is not list or len(material['cases']) != 15
            or len({row['id'] for row in material['cases']}) != 15
            or sum(len(row['files']) for row in material['cases']) != 21):
        raise ValueError('D120_MATERIAL_SCOPE_CHANGED')
    expected = [{'id': row['id'], 'rules': row['expected_rules'], 'basis': row['expected_basis']}
                for row in material['cases']]
    if expected != frozen['expected_rules']:
        raise ValueError('D120_EXPECTATIONS_CHANGED')
    return frozen, material['cases'], value, directory, rules, models


def docker_commands():
    """累计本轮原生管理索引；尚未收尾的当前helper按已落意图计，不丢在途计量。"""
    total, indexed = 0, set()
    for run in HOME.glob('run-native-*'):
        for path in run.rglob('management-index.json'):
            value = strict_json(read(path, 4 * 1024 * 1024))
            if type(value.get('commands')) is not list:
                raise ValueError('D120_MANAGEMENT_INDEX_CHANGED')
            total += len(value['commands']); indexed.add((path.parent / 'management').resolve())
        for folder in run.rglob('management'):
            if folder.resolve() not in indexed:
                total += len(list(folder.glob('*.intent.json')))
    # 平台两任务由M最终汇总时与此计数合并；原生单组从不消耗那部分预算证明。
    return total


class CountedDocker(DockerCommands):
    """仍用原有Job/helper与原输出；仅为本批500调用上限保留20条收尾额度。"""
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.cleanup_only = False

    def command(self, args, **kwargs):
        count = docker_commands()
        if count >= LIMITS['docker_commands_maximum']:
            raise RuntimeError('D120_DOCKER_HARD_BUDGET')
        if not self.cleanup_only and count >= LIMITS['docker_commands_maximum'] - 20:
            # 首次耗尽工作额度即使正在tick也中断；execute的finally仍可核原CID并收尾。
            self.cleanup_only = True
            raise RuntimeError('D120_DOCKER_CLEANUP_RESERVE')
        if self.cleanup_only and list(args[:2]) not in (
                ['container', 'inspect'], ['container', 'stop'], ['container', 'rm'], ['container', 'ls']):
            raise RuntimeError('D120_ONLY_OWNED_CLEANUP_REMAINS')
        starting = list(args[:2]) == ['container', 'start']
        try:
            return super().command(args, **kwargs)
        finally:
            # attach返回或异常后只能核清本容器，不新增分析/镜像/运行。
            if starting:
                self.cleanup_only = True


def preflight():
    available = psutil.virtual_memory().available
    free = shutil.disk_usage(ROOT).free
    commands = docker_commands()
    state = ('blocked_resource' if available < LIMITS['host_minimum_bytes']
             or free < LIMITS['disk_reserve_bytes'] else
             'blocked_budget' if commands + 40 > LIMITS['docker_commands_maximum'] else 'ready')
    return {'state': state, 'available_memory_bytes': available, 'minimum_memory_bytes': 4294967296,
            'free_disk_bytes': free, 'minimum_disk_reserve_bytes': 2147483648,
            'docker_commands_used': commands, 'docker_commands_maximum': 500,
            'per_case_admission_reserve': 40, 'cleanup_reserve': 20,
            'source_execution': False, 'model_calls': 0}


def abi_from_stderr(path, composition_sha):
    lines = read(path, 4 * 1024 * 1024).decode('utf8', errors='strict').splitlines()
    found = [strict_json(line[len('NATIVE_I2_ABI '):].encode('utf8'))
             for line in lines if line.startswith('NATIVE_I2_ABI ')]
    if len(found) != 1:
        raise ValueError('D120_ONE_ACTUAL_ABI_REQUIRED')
    value = found[0]
    expected = {'schema': 'security-native-i2-abi/1', 'python': [3, 12, 16], 'platform': 'linux',
                'tree_sitter': '0.25.2', 'javascript_grammar': '0.25.0', 'grammar_abi': 15,
                'binding_min_abi': 13, 'binding_max_abi': 15,
                'composition_sha256': composition_sha, 'status': 'passed'}
    if (set(value) != set(expected) | {'machine'} or value['machine'] not in ('x86_64', 'AMD64')
            or any(value.get(k) != v for k, v in expected.items())):
        raise ValueError('D120_ACTUAL_ABI_CHANGED')
    return value


def source_rows(case):
    if (type(case['id']) is not str or not re.fullmatch('[a-z0-9-]{1,80}', case['id'])
            or case['language'] not in ('python', 'javascript')):
        raise ValueError('D120_CASE_ID_OR_LANGUAGE')
    files, rows = {}, []
    for row in case['files']:
        path = c.relative_path(row['path'])
        if path in files or type(row['text']) is not str:
            raise ValueError('D120_CASE_SOURCE')
        raw = row['text'].encode('utf8'); files[path] = raw
        rows.append({'path': path, 'bytes': len(raw), 'sha256': digest(raw),
                     'language': case['language']})
    return files, sorted(rows, key=lambda row: row['path'])


def prepare_case(directory, case, frozen, install, rules):
    files, rows = source_rows(case)
    directory.mkdir(parents=True, exist_ok=False)
    (directory / 'job/source').mkdir(parents=True); (directory / 'control').mkdir()
    for path, raw in files.items(): put(directory / 'job/source' / path, raw)
    inventory = [{k: row[k] for k in ('path', 'bytes', 'sha256')} for row in rows]
    snapshot = 'd120-native-' + case['id']
    project = str(uuid.uuid5(uuid.NAMESPACE_URL, WORKSPACE + ':' + case['id'] + ':' + digest(case)))
    task = 'st-' + uuid.uuid4().hex
    spec = {k: install[k] for k in ('composition_sha256', 'composition_path', 'rule_pack_sha256',
                                    'model_pack_sha256', 'image_id', 'docker_sha256', 'worker_path')}
    spec.update(engine='native-sast', engine_revision=REVISION, rule_pack=PACK,
                adapter_version=ADAPTER, project_id=project, inputs=rows,
                project_inventory=inventory, project_source_sha256=digest(inventory),
                selected_rules=sorted(row['id'] for row in rules['rules']),
                excluded_count=0, unsupported_file_count=0,
                gaps=['仅为15份已公开开发回归资料；候选不是漏洞确认，partial不是安全证明。'])
    job = {'schema': 'se.rule_job/1', 'task_id': task, 'workspace': WORKSPACE,
           'snapshot_id': snapshot, 'project_id': project, 'files': rows,
           'source_execution': False, 'selected_rules': spec['selected_rules'],
           **{k: spec[k] for k in ('composition_sha256', 'rule_pack_sha256', 'model_pack_sha256')}}
    request = {'id': task, 'workspace': WORKSPACE,
               'snapshot': {'id': snapshot, 'project_id': project},
               'specification': spec, 'plan_sha256': digest(frozen['expected_rules'])}
    put(directory / 'input-case.json', case)
    put(directory / 'expected.json', {'case_id': case['id'], 'case_sha256': digest(case),
        'expected_rules': case['expected_rules'], 'expected_basis': case['expected_basis'],
        'independent_holdout': False, 'unknown_case': case['id'] in UNKNOWN_CASES})
    put(directory / 'job/job.json', job)
    put(directory / 'job/inventory.json', {'schema': 'se.project_inventory/1',
        'workspace': WORKSPACE, 'snapshot_id': snapshot, 'project_id': project,
        'source_sha256': digest(inventory), 'files': inventory})
    put(directory / 'request.json', request)
    return request, job


def validate_case(directory, case, frozen, install):
    """真实输出按生产适配器逐点核字节；复用旧通过时也重新核原件，绝不另跑分析。"""
    saved_case = strict_json(read(directory / 'input-case.json', 1024 * 1024))
    if saved_case != case: raise ValueError('D120_CASE_ORIGINAL_CHANGED')
    request = strict_json(read(directory / 'request.json', 4 * 1024 * 1024))
    job = strict_json(read(directory / 'job/job.json', 4 * 1024 * 1024))
    RuleJob.parse(job)
    spec = request['specification']
    if (request['workspace'] != WORKSPACE or request['id'] != job['task_id']
            or request['snapshot']['id'] != job['snapshot_id'] or spec['engine_revision'] != REVISION
            or request['plan_sha256'] != digest(frozen['expected_rules'])
            or any(spec[k] != install[k] for k in ('composition_sha256', 'rule_pack_sha256',
                'model_pack_sha256', 'image_id', 'docker_sha256', 'worker_path'))):
        raise ValueError('D120_REQUEST_BINDING_CHANGED')
    original, rows = source_rows(case)
    if job['files'] != rows or spec['inputs'] != rows:
        raise ValueError('D120_INPUT_SET_CHANGED')
    for row in rows:
        if read(directory / 'job/source' / row['path'], 2097152) != original[row['path']]:
            raise ValueError('D120_INPUT_BYTES_CHANGED')
    stdout = read(directory / 'stdout.json')
    raw, analysis = unbundle(strict_json(stdout))
    reader = lambda entry: read(directory / 'job/source' / entry['path'], 2097152)
    validate_raw(raw, spec, reader, task_id=request['id'], workspace=WORKSPACE,
                 snapshot_id=request['snapshot']['id'])
    validate_bound(analysis, job, reader, spec['project_inventory'])
    normalized = NativeAdapter().parse({'stdout': stdout, 'request': request, 'reader': reader})
    abi = abi_from_stderr(directory / 'stderr.log', install['composition_sha256'])
    actual = sorted({row['rule_id'] for row in raw['observations']})
    expected = sorted(case['expected_rules'])
    cleanup = strict_json(read(directory / 'container-receipt.json', 1024 * 1024))
    checks = []
    def check(name, ok, details=None):
        checks.append({'name': name, 'ok': bool(ok), 'details': details})
    check('exact_original_expected_rules', actual == expected, {'expected': expected, 'actual': actual})
    check('every_original_file_analyzed', len(raw['coverage']) == len(rows)
          and not any(row['state'] in ('failed', 'not_run') for row in raw['coverage']), raw['coverage'])
    check('original_file_deadline', raw['limits'].get('file_ms') == 5000)
    check('actual_ABI_bound_to_composition', abi['composition_sha256'] == install['composition_sha256'])
    check('no_source_or_model_execution', raw['source_execution'] is False
          and raw['security_confirmation'] is False and analysis['model_calls'] == 0
          and analysis['source_execution'] is False and analysis['dispatch_allowed'] is False)
    check('original_container_and_helpers_released', cleanup.get('create_intent') is True
          and cleanup.get('container_exit_observed') is True and cleanup.get('container_removed') is True
          and cleanup.get('helpers_exit_confirmed') is True and cleanup.get('exit_confirmed') is True
          and cleanup.get('cleanup_state') == 'released_evidence_retained'
          and cleanup.get('error') is None and cleanup.get('stop_reason') is None
          and cleanup.get('exit_code') == 0 and cleanup.get('capture_complete') is True, cleanup)
    # 只认本样例真实关联的未知事实；末尾通用免责声明不能替代实际缺口。
    unknown_evidence = []
    if case['id'] == 'py-outbound-shadow':
        unknown_evidence = [row for row in analysis['gaps'] if row.get('path') == 'views.py'
            and row.get('kind') == 'binding_ambiguity'
            and 'framework_parameter_' in row.get('reason', '')]
    elif case['id'] == 'js-outbound-dynamic-export':
        unknown_evidence = [row for row in analysis['gaps'] if (
            row.get('path') == 'helper.js' and row.get('kind') == 'syntax_or_model'
            and 'spread' in row.get('reason', '')) or (
            row.get('path') == 'routes.js' and row.get('kind') == 'unresolved_call'
            and row.get('span') is not None)]
    if case['id'] in UNKNOWN_CASES:
        check('unsupported_relation_keeps_actual_gap', not actual and bool(unknown_evidence), unknown_evidence)
    return {'ok': all(row['ok'] for row in checks), 'checks': checks,
            'expected_rules': expected, 'actual_rules': actual,
            'analysis_state': raw['analysis_state'], 'candidate_count': len(raw['observations']),
            'coverage': raw['coverage'], 'unknown_evidence': unknown_evidence,
            'not_a_safety_verdict': True}, normalized, raw, analysis, abi


def junit(path, name, cases):
    unrun = {'not_run','blocked_resource','blocked_budget'}
    # 资源阻断与真正执行失败分开；CI仍因批次未完成返回非0，不伪造15项效果失败。
    suite = ET.Element('testsuite', name=name, tests=str(len(cases)),
                       failures=str(sum(not row['ok'] and row.get('state') not in unrun for row in cases)),
                       skipped=str(sum(row.get('state') in unrun for row in cases)))
    for row in cases:
        item = ET.SubElement(suite, 'testcase', name=row['name'])
        if row.get('state') in unrun:
            ET.SubElement(item,'skipped').text = row['state']
        elif not row['ok']:
            ET.SubElement(item, 'failure').text = json.dumps(row.get('details'), ensure_ascii=False)
    put(path, ET.tostring(suite, encoding='utf8', xml_declaration=True))


def identity(case, frozen, install):
    # M验证器/管理接线变化也使复用身份失效，不只比较E组合与测试驱动。
    validators = {name: digest(read(ROOT / name, 2 * 1024 * 1024)) for name in (
        'src/product_console/security/native_adapter.py', 'src/product_console/security/native_container.py',
        'src/product_console/security/native_candidate.py', 'src/product_console/security/native_tool.py')}
    return {'case_id': case['id'], 'case_sha256': digest(case),
            'case_material_sha256': frozen['case_material']['sha256'],
            'frozen_inputs_sha256': digest(read(FROZEN, 1024 * 1024)),
            'composition_sha256': install['composition_sha256'],
            'rule_pack_sha256': install['rule_pack_sha256'], 'model_pack_sha256': install['model_pack_sha256'],
            'driver_sha256': digest(read(Path(__file__), 1024 * 1024)), 'M_validators_sha256': digest(validators)}


def prior_grade(case, frozen, install, *, passed):
    wanted = identity(case, frozen, install)
    for path in sorted(HOME.glob('run-native-*/case-*/grade.json'), reverse=True):
        value = strict_json(read(path, 4 * 1024 * 1024))
        if value.get('identity') == wanted and value.get('ok') is passed:
            return path, value
    return None


def run_case(directory, case, frozen, install, composition, rules):
    request, job = prepare_case(directory, case, frozen, install, rules)
    grade = {'schema': 'd120-native-case-grade/1', 'identity': identity(case, frozen, install),
             'ok': False, 'source_execution': False, 'model_calls': 0,
             'production_admission': False, 'independent_holdout': False}
    try:
        before = preflight(); put(directory / 'preflight.json', before)
        if before['state'] != 'ready':
            grade.update(state=before['state'], checks=[{'name': 'resource_or_budget_gate', 'ok': False,
                                                       'details': before}])
        else:
            if executable_sha() != install['docker_sha256']:
                raise ValueError('D120_DOCKER_EXECUTABLE_CHANGED')
            # 不换管理器、不省略隔离/收尾；仅在原管理helper前叠加本批计量门。
            with patch.object(native_container, 'DockerCommands', CountedDocker):
                receipt = native_container.execute(ROOT, directory, composition, request,
                                                    cancel=threading.Event())
            put(directory / 'cleanup.json', {'container_receipt': ref(directory / 'container-receipt.json'),
                 'observed': receipt, 'source_or_evidence_deleted': False})
            # 即使引擎失败也把已有ABI行分列保存；缺行不补通过，stderr原件仍完整保留。
            observed_abi = []
            if (directory / 'stderr.log').is_file():
                for line in read(directory / 'stderr.log', 4 * 1024 * 1024).splitlines():
                    if line.startswith(b'NATIVE_I2_ABI '):
                        observed_abi.append(strict_json(line[len(b'NATIVE_I2_ABI '):]))
            put(directory / 'abi-observed.json', {'observations': observed_abi,
                                                 'original_stderr_present': (directory / 'stderr.log').is_file()})
            if receipt.get('error') or receipt.get('stop_reason') or not receipt.get('exit_confirmed'):
                raise RuntimeError('D120_CONTAINER_EXECUTION_FAILED:' + str(receipt))
            result, normalized, raw, analysis, abi = validate_case(directory, case, frozen, install)
            put(directory / 'normalized.json', normalized); put(directory / 'rule-result.json', raw)
            put(directory / 'project-analysis.json', analysis); put(directory / 'abi.json', abi)
            put(directory / 'unknown-evidence.json', result['unknown_evidence'])
            grade.update(result, state='passed' if result['ok'] else 'failed')
    except Exception as exc:
        put(directory / 'failure.txt', traceback.format_exc().encode('utf8'))
        grade.update(state='failed', error=type(exc).__name__ + ':' + str(exc),
                     checks=[{'name': 'native_execution_and_validation', 'ok': False,
                              'details': type(exc).__name__ + ':' + str(exc)}])
    grade['docker_commands_used_total'] = docker_commands()
    artifacts = [path for path in directory.rglob('*') if path.is_file()
                 and path.name not in ('grade.json', 'junit.xml')]
    grade['artifacts'] = [ref(path) for path in sorted(artifacts)]
    put(directory / 'grade.json', grade)
    junit(directory / 'junit.xml', 'D120 ' + case['id'], grade['checks'])
    return grade


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reuse-passed', action='store_true',
                        help='明确复用同driver/组合/模型/原case通过原件，重新核原件但不派发')
    args = parser.parse_args(argv)
    HOME.mkdir(parents=True, exist_ok=True)
    output = HOME / ('run-native-' + time.strftime('%Y%m%d-%H%M%S') + '-' + uuid.uuid4().hex[:6])
    output.mkdir(exist_ok=False)
    receipt = {'schema': 'd120-native-acceptance/1', 'status': 'failed', 'passed': False,
               'cases': [], 'native_cases_expected': 15, 'source_execution': False,
               'target_applications_started': False, 'model_calls': 0, 'image_builds': 0,
               'production_admission': False, 'independent_holdout': False,
               'automatic_retries': 0, 'reuse_passed_explicit': args.reuse_passed}
    try:
        frozen, cases, install, composition, rules, _ = frozen_inputs()
        put(output / 'frozen-inputs-ref.json', ref(FROZEN))
        put(output / 'expected.json', frozen['expected_rules'])
        stop_reason = None
        for ordinal, case in enumerate(cases, 1):
            if stop_reason:
                receipt['cases'].append({'id': case['id'], 'state': 'not_run', 'reason': stop_reason})
                continue
            frozen_now, _, current, _, _, _ = frozen_inputs()
            if frozen_now != frozen or current != install:
                raise ValueError('D120_FROZEN_INPUTS_CHANGED_DURING_BATCH')
            prior = prior_grade(case, frozen, install, passed=True) if args.reuse_passed else None
            if prior:
                path, previous = prior
                for artifact in previous['artifacts']: verify_ref(artifact)
                checked, *_ = validate_case(path.parent, case, frozen, install)
                if not checked['ok']: raise ValueError('D120_PRIOR_CASE_NO_LONGER_VALID')
                row = {'id': case['id'], 'state': 'passed', 'execution': 'reused_exact_accepted_original',
                       'grade': ref(path), 'identity': previous['identity']}
                put(output / ('reuse-' + str(ordinal).zfill(2) + '.json'), row)
                receipt['cases'].append(row)
                continue
            previous_failure = prior_grade(case, frozen, install, passed=False)
            if previous_failure and previous_failure[1].get('state') == 'failed':
                # 同实现同材料失败不会因双击入口悄悄重跑；须先有实际修订及新的绑定。
                receipt['cases'].append({'id': case['id'], 'state': 'failed',
                    'execution': 'previous_failure_retained_no_redispatch', 'grade': ref(previous_failure[0])})
                continue
            gate = preflight()
            put(output / ('preflight-' + str(ordinal).zfill(2) + '.json'), gate)
            if gate['state'] != 'ready':
                receipt['cases'].append({'id': case['id'], 'state': gate['state'], 'dispatch': False})
                stop_reason = gate['state']; receipt['status'] = gate['state']
                continue
            directory = output / ('case-' + str(ordinal).zfill(2) + '-' + case['id'])
            grade = run_case(directory, case, frozen, install, composition, rules)
            receipt['cases'].append({'id': case['id'], 'state': grade['state'],
                                     'execution': 'new_real_native_run', 'grade': ref(directory / 'grade.json')})
            print(json.dumps({'case': case['id'], 'state': grade['state'],
                              'result': str(directory / 'grade.json')}, ensure_ascii=False), flush=True)
            cleanup = directory / 'container-receipt.json'
            if cleanup.is_file() and strict_json(read(cleanup)).get('exit_confirmed') is not True:
                stop_reason = 'retained_resource_responsibility'
            if grade['state'].startswith('blocked_'):
                stop_reason = grade['state']; receipt['status'] = grade['state']
        receipt['passed_cases'] = sum(row['state'] == 'passed' for row in receipt['cases'])
        receipt['passed'] = len(receipt['cases']) == 15 and receipt['passed_cases'] == 15
        if receipt['passed']: receipt['status'] = 'passed'
        elif stop_reason and stop_reason.startswith('blocked_'): receipt['status'] = stop_reason
        else: receipt['status'] = 'failed'
    except Exception as exc:
        put(output / 'failure.txt', traceback.format_exc().encode('utf8'))
        receipt['error'] = type(exc).__name__ + ':' + str(exc)
    cleanup_rows = []
    for row in receipt['cases']:
        row['ok'] = row['state'] == 'passed'
        row['reused'] = row.get('execution') == 'reused_exact_accepted_original'
        grade_ref = row.get('grade')
        row['path'] = str((ROOT / grade_ref['path']).parent) if grade_ref else None
        if grade_ref:
            cleanup_path = (ROOT / grade_ref['path']).parent / 'container-receipt.json'
            if cleanup_path.is_file():
                cleanup = strict_json(read(cleanup_path, 1024 * 1024))
                cleanup_rows.append({'case_id': row['id'], 'receipt': ref(cleanup_path),
                    'exit_confirmed': cleanup.get('exit_confirmed') is True,
                    'container_removed': cleanup.get('container_removed') is True,
                    'helpers_exit_confirmed': cleanup.get('helpers_exit_confirmed') is True,
                    'create_intent': cleanup.get('create_intent') is True})
    receipt['cleanup'] = {'receipts': cleanup_rows,
        'all_dispatched_resources_released': all(row['exit_confirmed'] and row['helpers_exit_confirmed']
            and (not row['create_intent'] or row['container_removed']) for row in cleanup_rows),
        'old_results_or_failures_deleted': False}
    receipt['resource_blocked'] = receipt['status'] == 'blocked_resource'
    receipt['docker_commands_used_total'] = docker_commands()
    put(output / 'result.json', receipt)
    junit(output / 'junit.xml', 'D120 fifteen native source projects',
          [{'name': row['id'], 'ok': row['state'] == 'passed', 'state': row['state'], 'details': row}
           for row in receipt['cases']])
    print(json.dumps({'status': receipt['status'], 'passed': receipt['passed'],
                      'result': str(output / 'result.json')}, ensure_ascii=False), flush=True)
    return 0 if receipt['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
