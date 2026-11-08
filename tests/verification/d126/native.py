"""I3真实原生执行与分层判定；旧15预期不变，新23按冻结定位/缺口另验。"""
from pathlib import Path
from contextlib import contextmanager
import json
import re
import shutil
import sys
import threading
import time
import traceback
import uuid
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests', 'tests/verification'): sys.path.insert(0, str(ROOT / part))
import psutil
from product_console.security import contracts as c, native_container, native_candidate
from product_console.security.docker_cli import DockerCommands
from product_console.security.adapters.osv import strict_json
from verification.d120 import native as inherited
from verification.d126.prepare import HOME, WORKSPACE, LIMITS

put, read, ref, verify_ref = inherited.put, inherited.read, inherited.ref, inherited.verify_ref
FROZEN = HOME / 'frozen-inputs.json'
ORACLES = HOME / 'grading-oracles.json'
_old_prepare = inherited.prepare_case
_old_validate = inherited.validate_case


def require(ok, code):
    if not ok: raise ValueError('D126_' + code)


def docker_count():
    # 管理意图每命令一份，最终index不重复计；平台真实任务也纳入本轮统一计量。
    paths = set(HOME.glob('run-*/**/management/*.intent.json'))
    for p in HOME.glob('platform-run-*/dispatched-task-*.json'):
        value = strict_json(read(p, 65536))
        directory = ROOT / 'runtime/security/v1/tasks' / value['task_id']
        paths.update(directory.glob('**/management/*.intent.json'))
    return len(paths)


class MeteredDocker(DockerCommands):
    """叠加本轮计量，不替换实际helper/Windows Job/隔离与收尾。"""
    deadline = None

    def command(self, args, **kwargs):
        if MeteredDocker.deadline is None:
            MeteredDocker.deadline = time.monotonic() + LIMITS['wall_seconds_maximum']
        used = docker_count(); cleanup = list(args[:2]) in (
            ['container', 'inspect'], ['container', 'stop'], ['container', 'rm'], ['container', 'ls'])
        require(used < LIMITS['docker_commands_maximum'], 'DOCKER_HARD_LIMIT')
        require(cleanup or used < LIMITS['docker_commands_maximum'] - LIMITS['cleanup_reserve'], 'DOCKER_CLEANUP_RESERVE')
        require(cleanup or time.monotonic() < MeteredDocker.deadline, 'RUN_WALL_BUDGET')
        tick = kwargs.get('tick')
        if not cleanup:
            def budget_tick():
                require(time.monotonic() < MeteredDocker.deadline, 'RUN_WALL_BUDGET')
                if tick: tick()
            kwargs['tick'] = budget_tick
        return super().command(args, **kwargs)


def gate():
    memory, disk = psutil.virtual_memory().available, shutil.disk_usage(ROOT).free
    return {'state': 'blocked_resource' if memory < 4294967296 or disk < 2147483648 else
            'blocked_budget' if docker_count() + 40 > LIMITS['docker_commands_maximum'] else 'ready',
            'available_memory_bytes': memory, 'minimum_memory_bytes': 4294967296,
            'free_disk_bytes': disk, 'minimum_disk_reserve_bytes': 2147483648,
            'Docker_commands': docker_count(), 'Docker_maximum': LIMITS['docker_commands_maximum']}


def resource_state(directory):
    """原生工程任务不在数据库中；所有旧版本责任仍须按原请求/原回执单独核清。"""
    path = directory / 'container-receipt.json'
    if not path.is_file():
        return 'unknown' if any((directory / 'management').glob('*.intent.json')) else 'not_dispatched'
    try:
        receipt = strict_json(read(path, 2 * 1024 * 1024))
        request = strict_json(read(directory / 'request.json', 4 * 1024 * 1024))
        released = (receipt.get('schema') == 'security-native-container-receipt/v1'
            and receipt.get('task_id') == request.get('id')
            and receipt.get('request_sha256') == c.digest(c.encoded(request))
            and receipt.get('exit_confirmed') is True
            and receipt.get('helpers_exit_confirmed') is True
            and receipt.get('cleanup_state') == 'released_evidence_retained'
            and type(receipt.get('create_intent')) is bool
            and (not receipt['create_intent'] or receipt.get('container_removed') is True))
        return 'released' if released else 'unknown'
    except (OSError, ValueError, KeyError, TypeError):
        return 'unknown'


def assert_native_resources_released():
    # 与case签名/当前算法无关：换版或旧failed也不能掩盖上次容器/helper责任。
    for directory in HOME.glob('run-*/native/*/case-*'):
        require(resource_state(directory) != 'unknown',
                'RETAINED_NATIVE_RESOURCE_UNKNOWN:' + directory.relative_to(ROOT).as_posix())


def scope():
    value = strict_json(read(FROZEN, 2 * 1024 * 1024))
    require(value.get('schema') == 'd126-i3-frozen-inputs/1' and value['budget'] == LIMITS, 'SCOPE_CHANGED')
    for key in ('default_installation_ref', 'E_manifest_ref', 'E_archive_ref'): verify_ref(value[key])
    grading = strict_json(read(ORACLES, 2 * 1024 * 1024))
    require(grading['original_scope_sha256'] == c.digest(read(FROZEN)), 'ORACLE_SCOPE')
    return value, grading


def load_group(group):
    install, directory, rules, _ = native_candidate.load(ROOT, group['candidate']['revision'])
    require(all(install.get(k) == v for k, v in group['candidate'].items()), 'CANDIDATE_CHANGED')
    material = strict_json(read(verify_ref(group['material']), 2 * 1024 * 1024))
    cases = material['cases']
    require(len(cases) == (15 if group['stratum'] == 'compatibility' else 23), 'CASE_COUNT')
    for case, expected in zip(cases, group['cases']):
        require(case['id'] == expected['id'] and c.digest(c.encoded(case)) == expected['case_sha256']
            and case['expected_rules'] == expected['expected_rules'] and case['expected_basis'] == expected['expected_basis'], 'ORIGINAL_CASE_CHANGED')
    return install, directory, rules, cases


def abi(path, composition_sha, *, strict):
    prefix = 'NATIVE_I3_ABI ' if strict else 'NATIVE_I2_ABI '
    values = [strict_json(line[len(prefix):].encode('utf8')) for line in read(path, 4 * 1024 * 1024).decode('utf8').splitlines() if line.startswith(prefix)]
    require(len(values) == 1, 'ONE_ACTUAL_ABI')
    observed = values[0]
    expected = {'schema': 'security-native-i3-abi/1' if strict else 'security-native-i2-abi/1',
        'python': [3, 12, 16], 'platform': 'linux', 'tree_sitter': '0.25.2', 'javascript_grammar': '0.25.0',
        'grammar_abi': 15, 'binding_min_abi': 13, 'binding_max_abi': 15,
        'composition_sha256': composition_sha, 'status': 'passed'}
    require(set(observed) == set(expected) | {'machine'} and observed['machine'] in ('x86_64', 'AMD64')
        and all(observed.get(k) == v for k, v in expected.items()), 'ACTUAL_ABI_CHANGED')
    return observed


@contextmanager
def legacy_validation_context(group):
    """原D120准备/校验函数只复用算法；作用域来自新冻结组，旧文件与旧预期不改。"""
    descriptor = group['candidate']; strict = group['stratum'] == 'strict'
    adapter = 'native-i3-adapter/0.1.0-rc1' if strict else 'native-i2-adapter/0.1.0-rc1'
    with patch.multiple(inherited, HOME=HOME, WORKSPACE=WORKSPACE, REVISION=descriptor['revision'],
                        PACK=descriptor['rule_pack'], ADAPTER=adapter,
                        abi_from_stderr=lambda p, s: abi(p, s, strict=strict)):
        yield


def point_matches(location, sink):
    return (type(location) is dict and location.get('path') == sink['path']
            and location.get('start', {}).get('line') == sink['line'])


def reason_code(text, expected):
    """原因码可带本地化前缀，但必须是完整标识符，不能把相似子串当同一缺口。"""
    return type(text) is str and bool(re.search(r'(?<![A-Za-z0-9_])' + re.escape(expected) + r'(?![A-Za-z0-9_])', text))


def grade_strict(case, raw, analysis, oracle):
    """模型、真实接收点、原字节路径与定位缺口一起核，不只比较候选数量。"""
    checks = []; candidates = raw['observations']; sink = oracle['sink']
    add = lambda name, ok, details=None: checks.append({'name': name, 'ok': bool(ok), 'details': details})
    matches = []
    for row in candidates:
        nodes = [node for path in row['evidence']['paths'] for node in path]
        direct = sink is not None and point_matches(row.get('sink_location'), sink)
        witness = sink is not None and any(node.get('operation') == 'rule_sink' and point_matches(node.get('location'), sink) for node in nodes)
        if sink is not None and row.get('sink_model', {}).get('target') == sink['model_target'] and (direct or witness):
            matches.append(row)
    if case['expected_rules']:
        add('frozen_actual_sink_and_model', bool(matches) and len(matches) == len(candidates),
            {'expected': sink, 'observed': [{'id': r['id'], 'sink': r.get('sink_location'), 'model': r.get('sink_model')} for r in candidates]})
    reasons = set()
    for row in matches: reasons.update(row['evidence']['gaps'])
    source_paths = {entry['path'] for entry in case['files']}
    located_gaps = []
    for gap in analysis['gaps']:
        if gap.get('path') not in source_paths: continue
        # 候选要求的使用缺口须对准接收点；纯边界case可保留明确路径的无精确span事实，但不补成完整处理。
        span = gap.get('span')
        if sink is not None and not (span and span.get('path') == sink['path']
                                    and span['start_line'] <= sink['line'] <= span['end_line']): continue
        located_gaps.append(gap)
        reasons.add(gap['reason'])
    for needed in case.get('required_gap_reasons', []):
        add('required_case_gap_' + needed, any(reason_code(r, needed) for r in reasons),
            {'reason': needed, 'actual': sorted(reasons), 'located_gaps': located_gaps})
    if oracle['cross_file'] and case['expected_rules']:
        expected_sink_path = sink['path']
        add('cross_file_source_and_witness', bool(matches) and all(
            r.get('input_location', {}).get('path') in source_paths - {expected_sink_path}
            and any(n.get('summary_refs') for p in r['evidence']['paths'] for n in p)
            for r in matches), [{'id': r['id'], 'input': r.get('input_location')} for r in matches])
    call_ids = {r['id'] for r in analysis['calls']}
    add('no_dangling_gap_call_reference', all(r.get('call_id') is None or r['call_id'] in call_ids for r in analysis['gaps']))
    return checks


def signature(group, case):
    production = ('src/product_console/security/native_adapter.py', 'src/product_console/security/native_container.py',
        'src/product_console/security/native_candidate.py', 'src/product_console/security/native_tool.py',
        'tests/verification/d120/native.py', 'tests/verification/d126/native.py')
    return {'stratum': group['stratum'], 'case_sha256': c.digest(c.encoded(case)),
            'candidate': group['candidate'], 'scope_sha256': c.digest(read(FROZEN)),
            'oracles_sha256': c.digest(read(ORACLES)),
            'validator_sha256': c.digest(c.encoded({p: c.digest(read(ROOT / p)) for p in production}))}


def validate(directory, group, case, install, grading):
    compat_frozen = {'expected_rules': group['cases']}
    with legacy_validation_context(group):
        result, normalized, raw, analysis, observed_abi = _old_validate(directory, case, compat_frozen, install)
    if group['stratum'] == 'strict':
        oracle = next(r for r in grading['strict_cases'] if r['id'] == case['id'])
        require(oracle['case_sha256'] == c.digest(c.encoded(case)), 'CASE_ORACLE_CHANGED')
        result['checks'].extend(grade_strict(case, raw, analysis, oracle))
    result['ok'] = all(r['ok'] for r in result['checks'])
    return result, normalized, raw, analysis, observed_abi


def run_case(directory, group, case, install, composition, rules, grading):
    with legacy_validation_context(group):
        request, _ = _old_prepare(directory, case, {'expected_rules': group['cases']}, install, rules)
    value = {'schema': 'd126-native-case-grade/1', 'identity': signature(group, case), 'ok': False,
             'state': 'not_run', 'source_execution': False, 'model_calls': 0, 'production_admission': False,
             'native_container_dispatched': False}
    try:
        preflight = gate(); put(directory / 'preflight.json', preflight)
        if preflight['state'] != 'ready': value['state'] = preflight['state']
        else:
            with patch.object(native_container, 'DockerCommands', MeteredDocker):
                receipt = native_container.execute(ROOT, directory, composition, request, cancel=threading.Event())
            value['native_container_dispatched'] = bool(receipt.get('container') or receipt.get('container_id'))
            put(directory / 'cleanup.json', {'receipt': receipt, 'old_material_deleted': False})
            if 'WINDOWS_MEMORY_BELOW_4GIB' in str(receipt.get('error')):
                value['state'] = 'blocked_resource'
                raise RuntimeError('WINDOWS_MEMORY_BELOW_4GIB_NO_NATIVE_DISPATCH')
            require(not receipt.get('error') and not receipt.get('stop_reason') and receipt.get('exit_confirmed'), 'NATIVE_EXECUTION_FAILED')
            checked, normalized, raw, analysis, observed_abi = validate(directory, group, case, install, grading)
            for name, obj in (('normalized.json', normalized), ('rule-result.json', raw),
                              ('project-analysis.json', analysis), ('abi.json', observed_abi)): put(directory / name, obj)
            value.update(checked, state='passed' if checked['ok'] else 'failed')
    except Exception as exc:
        put(directory / 'failure.txt', traceback.format_exc().encode('utf8'))
        value.update(state='blocked_resource' if value['state'] == 'blocked_resource' else 'failed', error=type(exc).__name__ + ':' + str(exc),
                     checks=[{'name': 'real_native_execution_and_validation', 'ok': False, 'details': str(exc)}])
    value['artifacts'] = [ref(p) for p in sorted(directory.rglob('*')) if p.is_file() and p.name not in ('grade.json', 'junit.xml')]
    put(directory / 'grade.json', value)
    inherited.junit(directory / 'junit.xml', case['id'], value.get('checks', [
        {'name': 'dispatch', 'ok': False, 'state': value['state']}]))
    return value


def prior(group, case, install, grading):
    wanted = signature(group, case)
    for path in sorted(HOME.glob('run-*/native/*/case-*/grade.json'), reverse=True):
        old = strict_json(read(path, 4 * 1024 * 1024))
        if old.get('identity') != wanted: continue
        if old.get('state') in ('blocked_resource', 'blocked_budget', 'not_run'): continue
        for row in old['artifacts']: verify_ref(row)
        require(resource_state(path.parent) != 'unknown', 'RETAINED_NATIVE_RESOURCE_UNKNOWN')
        if old.get('ok'):
            checked, *_ = validate(path.parent, group, case, install, grading)
            require(checked['ok'], 'RETAINED_GRADE_NOT_VALID')
        return path, old
    return None


def run(output):
    assert_native_resources_released()
    frozen, grading = scope(); rows = []; stop = None
    for group in frozen['groups']:
        install, composition, rules, cases = load_group(group)
        group_dir = output / 'native' / group['stratum']; group_dir.mkdir(parents=True)
        for ordinal, case in enumerate(cases, 1):
            if stop:
                rows.append({'id': case['id'], 'stratum': group['stratum'], 'state': 'not_run', 'reason': stop}); continue
            retained = prior(group, case, install, grading)
            if retained:
                path, old = retained
                rows.append({'id': case['id'], 'stratum': group['stratum'], 'state': old['state'],
                    'grade': ref(path), 'execution': 'revalidated_exact_original_no_dispatch'}); continue
            before = gate()
            if before['state'] != 'ready':
                rows.append({'id': case['id'], 'stratum': group['stratum'], 'state': before['state'], 'gate': before})
                stop = before['state']; continue
            directory = group_dir / ('case-' + str(ordinal).zfill(2) + '-' + case['id'])
            grade = run_case(directory, group, case, install, composition, rules, grading)
            rows.append({'id': case['id'], 'stratum': group['stratum'], 'state': grade['state'],
                         'grade': ref(directory / 'grade.json'),
                         'execution': 'new_real_native_run' if grade['native_container_dispatched'] else 'not_dispatched'})
            print('I3 ' + group['stratum'] + ': ' + case['id'] + ' -> ' + grade['state'], flush=True)
            if grade['state'] in ('blocked_resource', 'blocked_budget'): stop = grade['state']
            if resource_state(directory) == 'unknown': stop = 'resource_responsibility_unknown'
    passed = len(rows) == 38 and all(r['state'] == 'passed' for r in rows)
    value = {'schema': 'd126-layered-native-result/1', 'passed': passed,
        'status': 'passed' if passed else stop or 'failed', 'cases': rows,
        'strata': {key: {'expected': number, 'passed': sum(r['stratum'] == key and r['state'] == 'passed' for r in rows)}
                   for key, number in (('compatibility', 15), ('strict', 23))},
        'Docker_commands': docker_count(), 'source_execution': False, 'model_calls': 0, 'production_admission': False}
    put(output / 'native-result.json', value)
    inherited.junit(output / 'native-junit.xml', 'D126 old15/new23 separate', [
        {'name': r['stratum'] + ':' + r['id'], 'ok': r['state'] == 'passed', 'state': r['state'], 'details': r} for r in rows])
    return value
