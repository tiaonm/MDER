"""新固定源码的薄执行/只读评价入口；无目标启动、模型调用或自动调规则。"""
import argparse
from contextlib import contextmanager
import hashlib
import importlib.util
import json
import msvcrt
from pathlib import Path
import re
import sys
import threading
import time
import traceback
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[3]
for _part in ('', 'src', 'tests', 'tests/verification'):
    sys.path.insert(0, str(ROOT / _part))
import psutil
from product_console.local_projects import ordinary, save_new
from product_console.security.engine_evaluation import validate_dataset_manifest
from verification.d132.scratch import ScratchLease
from verification.d132.acceptance import process_observer

HOME = ROOT / 'runtime/d144'
VERSION, REVISION, PACK = '0.35.0rc4', 'e0015-i3', 'e-development-mechanisms/0.2.3-rc1'
WORKSPACE = '5f32a1881c97b9a2c8bde43261c948ac6419941cceb60df9f9c29a6ebf85dff0'
BUDGET = {'docker_commands_maximum': 80, 'cleanup_reserve': 40, 'wall_seconds_maximum': 3600,
    'host_minimum_bytes': 4294967296, 'C_reserve_bytes': 2147483648,
    'D_reserve_bytes': 2147483648, 'file_deadline_ms': 5000}
FROZEN = {
    'runner': ('tests/verification/d134/runner.py', 'dcfe633e16f5f975d3f822a197d44f3cad60263bb054b51317049730a460fe55'),
    'report': ('tests/verification/d134/report.py', '184f1d612a3c03cc16b756de19d1a81730964e7edaa0ab34cea7cd2e8fcc8e8c')}
METHOD_REF = {'path': 'runtime/d142/primary/candidate-install.json', 'bytes': 975,
    'sha256': '4e5919a4b5655d2bfb021d38f5acbfcaf528199d42151e3fe4ec443a29306174'}


def require(value, code):
    if not value:
        raise ValueError('D144_' + code)


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')


def document(raw):
    def pairs(items):
        value = {}
        for key, item in items:
            require(key not in value, 'DUPLICATE_JSON_KEY')
            value[key] = item
        return value
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=lambda _: require(False, 'NONFINITE_JSON'))


def location(name):
    require(type(name) is str and name and ':' not in name and '\\' not in name
        and not name.startswith('/') and all(p not in ('', '.', '..') for p in name.split('/')), 'PATH')
    path = ordinary(ROOT / name)
    require(path.resolve().is_relative_to(ROOT.resolve()), 'PATH_ESCAPE')
    return path


def sha(path):
    digest = hashlib.sha256()
    with ordinary(Path(path)).open('rb') as stream:
        for raw in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(raw)
    return digest.hexdigest()


def ref(path):
    path = ordinary(Path(path)).resolve()
    require(path.is_relative_to(ROOT.resolve()), 'REFERENCE_ROOT')
    return {'path': path.relative_to(ROOT.resolve()).as_posix(), 'bytes': path.stat().st_size, 'sha256': sha(path)}


def check_ref(value):
    require(type(value) is dict and set(value) == {'path', 'bytes', 'sha256'}
        and type(value['bytes']) is int and value['bytes'] >= 0
        and type(value['sha256']) is str and re.fullmatch('[0-9a-f]{64}', value['sha256']), 'REFERENCE')
    path = location(value['path'])
    require(path.is_file() and path.stat().st_size == value['bytes'] and sha(path) == value['sha256'], 'REFERENCE_CHANGED')
    return path


def read_ref(value, maximum=32 * 1024**2):
    path = check_ref(value)
    require(value['bytes'] <= maximum, 'READ_LIMIT')
    return path.read_bytes()


def put(path, value):
    save_new(ordinary(Path(path)), value if type(value) is bytes else encoded(value))


def references(value):
    if type(value) is dict:
        if set(value) == {'path', 'bytes', 'sha256'}:
            yield value
        else:
            for item in value.values():
                yield from references(item)
    elif type(value) is list:
        for item in value:
            yield from references(item)


def load_frozen(name):
    relative, expected = FROZEN[name]
    path = ROOT / relative; raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == expected, 'FROZEN_' + name.upper() + '_CHANGED')
    spec = importlib.util.spec_from_file_location('_d144_original_' + name, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    module.ROOT = ROOT
    return module


def count():
    # 独立新任务按全部先行意图计量；D142的568仅审计，不归零旧账或借用余量。
    return len({p for p in HOME.rglob('*.intent.json') if p.parent.name == 'management'})


def load_core(*, deadline=None):
    module = load_frozen('runner')
    module.HOME, module.REVISION, module.WORKSPACE = HOME, REVISION, WORKSPACE
    module.BUDGET, module.docker_count = dict(BUDGET), count
    validator, signature, meter = module.validate_scope, module.project_signature, module.Meter

    def validate(value):
        validator(value)
        require(value.get('method_ref') == METHOD_REF, 'METHOD_REFERENCE')
        for project in value['projects']:
            require(project['files'] == sorted(project['files'], key=lambda row: row['path']), 'SOURCE_ORDER')
        return value

    class SharedMeter(meter):
        def __init__(self, value):
            super().__init__(value)
            if deadline is not None:
                self.deadline = min(self.deadline, deadline)

    module.validate_scope, module.Meter = validate, SharedMeter
    module.project_signature = lambda project, scope, install: {
        **signature(project, scope, install), 'd144_coordinator_sha256': sha(Path(__file__)),
        'approved_scope_sha256': hashlib.sha256(encoded(scope)).hexdigest()}
    return module


def verify_binding(expected_sha256):
    require(type(expected_sha256) is str and re.fullmatch('[0-9a-f]{64}', expected_sha256), 'BINDING_SHA')
    path = HOME / 'actual-binding.json'
    require(sha(path) == expected_sha256, 'BINDING_CHANGED')
    value = document(path.read_bytes())
    require(value.get('schema') == 'd144-independent-evaluation-binding/1' and value.get('version') == VERSION
        and value.get('revision') == REVISION and value.get('rule_pack') == PACK, 'BINDING_IDENTITY')
    members = {}
    for row in value['files'] + value['inputs']:
        require(row['path'] not in ('Run-Semantic-Acceptance.cmd', (HOME / 'actual-binding.json').relative_to(ROOT).as_posix()), 'SELF_REFERENCE')
        require(row['path'] not in members or members[row['path']] == row, 'MIXED_IDENTITIES')
        check_ref(row); members[row['path']] = row
    scope_ref = value.get('scope')
    require(type(scope_ref) is dict and scope_ref['path'] == (HOME / 'evaluation-scope.json').relative_to(ROOT).as_posix()
        and members.get(scope_ref['path']) == scope_ref
        and 'tests/verification/d144/runner.py' in members and members.get(METHOD_REF['path']) == METHOD_REF, 'BOUND_AUTHORITY')
    scope = document(read_ref(scope_ref, 2 * 1024**2))
    for item in references(scope):
        require(members.get(item['path']) == item, 'SCOPE_REFERENCE_NOT_BOUND')
    raw = (ROOT / 'Run-Semantic-Acceptance.cmd').read_bytes(); slot = expected_sha256.encode('ascii')
    require(raw.count(slot) == 1 and hashlib.sha256(raw.replace(slot, b'0' * 64)).hexdigest()
        == value.get('launcher_masked_sha256'), 'LAUNCHER_CHANGED')
    return value


def freeze_oracles(scope, module):
    """只读冻结来源与预期；本函数在任何引擎输出/执行之前完成，不生成oracle。"""
    module.validate_scope(scope)
    total = 0
    for project in scope['projects']:
        checked = validate_dataset_manifest(document(read_ref(project['dataset_ref'], 2 * 1024**2)), workspace=WORKSPACE)
        require(checked['manifest']['separation']['used_for_development'] is False, 'SOURCE_ALREADY_DEVELOPMENT')
        inputs = {row['path']: row for row in project['files']}
        for row in checked['manifest']['files']:
            require(row['path'] in inputs and all(row[key] == inputs[row['path']][key]
                for key in ('path', 'bytes', 'sha256', 'language')), 'ORACLE_SOURCE_OUTSIDE_INPUT')
        total += len(checked['manifest']['cases'])
    require(scope.get('expected_case_count') == total, 'CASE_COUNT')


def evaluate(execution, scope, out):
    """两项目都执行后才比对；观察不符只记分，不assert中断后面的项目。"""
    reader = load_frozen('report'); groups = {row['name']: row for row in execution.get('projects', [])}
    counts = {key: 0 for key in ('positive_reported', 'positive_not_reported', 'normal_with_candidate',
        'normal_without_candidate', 'gap_observed', 'gap_not_observed', 'execution_incomplete')}
    projects, all_cases, extras = [], [], []
    for project in scope['projects']:
        actual, report, failure = groups.get(project['name']), None, None
        if actual is not None and actual.get('passed') is True:
            try:
                report = reader.compare_project(Path(actual['directory']), project, scope['workspace'])
            except Exception as error:
                failure = type(error).__name__
        if report is None:
            dataset = validate_dataset_manifest(document(read_ref(project['dataset_ref'])), workspace=WORKSPACE)
            rows = [{'project': project['name'], 'case_id': case['id'], 'expected': case['expected'],
                'observation': 'execution_incomplete', 'observation_matches': None,
                'candidate_observed': None, 'formal_outcome': 'unknown'} for case in dataset['manifest']['cases']]
            counts['execution_incomplete'] += len(rows)
            projects.append({'project': project['name'], 'state': 'execution_incomplete',
                             'error_type': failure, 'cases': rows, 'report_ref': None})
        else:
            path = out / ('reference-' + project['name'] + '.json'); put(path, report)
            rows = []
            for case in report['cases']:
                expected, hit = case['expected'], case['candidate_observed']
                observed = ('positive_reported' if hit else 'positive_not_reported') if expected == 'positive' else (
                    ('normal_with_candidate' if hit else 'normal_without_candidate') if expected == 'normal' else
                    ('gap_observed' if case['gap_observed'] else 'gap_not_observed'))
                match = hit if expected == 'positive' else not hit if expected == 'normal' else case['gap_observed']
                rows.append({'project': project['name'], 'case_id': case['case_id'], 'expected': expected,
                    'observation': observed, 'observation_matches': match,
                    'candidate_observed': hit, 'formal_outcome': case['outcome'], 'evidence': case['evidence']})
                counts[observed] += 1
            extras.extend({'project': project['name'], 'candidate_id': identity, 'state': 'unlabelled_pending_review'}
                          for identity in report['unlabelled_candidate_ids'])
            projects.append({'project': project['name'], 'state': 'reference_readback_completed',
                             'cases': rows, 'report_ref': ref(path)})
        all_cases.extend(rows)
    observed = sum(case['observation_matches'] is not None for case in all_cases)
    matched = sum(case['observation_matches'] is True for case in all_cases)
    return {'schema': 'd144-source-reference-effect/1', 'projects': projects, 'counts': counts,
        'reference_case_count': len(all_cases), 'observed_case_count': observed, 'matched_case_count': matched,
        'observation_match_rate': matched / observed if observed else None,
        'observation_match_rate_notice': '仅对冻结源码预期的观察匹配率，不是漏洞准确率。',
        'observations_all_matched': observed == len(all_cases) and bool(all_cases) and matched == observed,
        'unlabelled_extra_candidates': extras, 'formal_verdict': 'unknown',
        'precision': None, 'recall': None, 'trusted_human_review': False,
        'independent_accuracy_accepted': False, 'production_admission': False}


def released(module):
    """核全部先行意图；孤立管理目录与未知helper不会被空列表自动释放。"""
    known = set()
    for intent in HOME.glob('run-*/projects/*/launch-intent.json'):
        directory = intent.parent
        try:
            request = module.strict_json(module.read(directory / 'request.json'))
            if module.release_proof(directory, request)['released'] is not True:
                return False
            known.update((directory / 'management').glob('*.intent.json'))
        except Exception:
            return False
    for directory in HOME.glob('run-*/health'):
        if list((directory / 'management').glob('*.intent.json')):
            try:
                module.validate_helpers(directory, success_required=False)
            except Exception:
                return False
            known.update((directory / 'management').glob('*.intent.json'))
    return known == {p for p in HOME.rglob('*.intent.json') if p.parent.name == 'management'}


def wall_spent(current):
    total = 0.0
    for path in HOME.glob('run-*/wall-accounting.json'):
        if path.parent == current or not re.fullmatch(r'run-\d{8}-\d{6}-[0-9a-f]{6}', path.parent.name):
            continue
        value = document(path.read_bytes()); seconds = value.get('seconds')
        require(type(seconds) in (int, float) and seconds >= 0, 'WALL_ACCOUNTING')
        total += seconds
    for directory in HOME.glob('run-*'):
        if directory != current and re.fullmatch(r'run-\d{8}-\d{6}-[0-9a-f]{6}', directory.name):
            require((directory / 'wall-accounting.json').is_file(), 'PRIOR_WALL_UNKNOWN')
    return total


def save_evidence(out, lease, result):
    """先落证据再清理；分析效果不匹配不等于证据没保存。"""
    if lease is not None:
        files = [ordinary(path) for path in lease.path.rglob('*') if path.is_file()]
        require(len(files) <= 4096 and sum(path.stat().st_size for path in files) <= 16 * 1024**2, 'SCRATCH_EVIDENCE_LIMIT')
        rows = []
        archive_path = out / 'scratch-diagnostics.zip'
        with zipfile.ZipFile(archive_path, 'x', compression=zipfile.ZIP_DEFLATED) as archive:
            for path in sorted(files):
                raw = path.read_bytes(); name = path.relative_to(lease.path).as_posix()
                archive.writestr(name, raw); rows.append({'path': name, 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()})
        with zipfile.ZipFile(archive_path, 'r') as archive:
            require(archive.namelist() == [row['path'] for row in rows], 'SCRATCH_ARCHIVE_MEMBERS')
            for row in rows:
                raw = archive.read(row['path'])
                require(len(raw) == row['bytes'] and hashlib.sha256(raw).hexdigest() == row['sha256'], 'SCRATCH_ARCHIVE_CHANGED')
        put(out / 'scratch-diagnostic-index.json', {'archive_ref': ref(archive_path), 'files': rows, 'run_id': lease.run_id})
    put(out / 'diagnostic.json', result)
    rows = [ref(path) for path in sorted(HOME.rglob('*')) if path.is_file()
            and path.name not in ('launcher.lock', 'execution.lock', 'evidence-index.json')]
    for row in rows:
        check_ref(row)
    put(out / 'evidence-index.json', {'schema': 'd144-saved-evidence/1', 'files': rows})
    check_ref(ref(out / 'evidence-index.json'))
    return True


@contextmanager
def launcher_lock():
    HOME.mkdir(parents=True, exist_ok=True)
    with (HOME / 'launcher.lock').open('a+b') as stream:
        if not stream.tell():
            stream.write(b'0'); stream.flush()
        stream.seek(0); msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        try:
            yield
        finally:
            stream.seek(0); msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)


def execute(expected_binding_sha256):
    started, lease, module, evidence_saved = time.monotonic(), None, None, False
    out = HOME / ('run-' + time.strftime('%Y%m%d-%H%M%S-') + uuid.uuid4().hex[:6])
    result = {'schema': 'd144-independent-source-evaluation/1', 'version': VERSION, 'revision': REVISION,
        'rule_pack': PACK, 'passed': False, 'primary_passed': False, 'primary_status': 'not_started',
        'D142_Docker_audit_only': 568, 'model_calls': 0, 'target_starts': 0, 'platform_import': False,
        'independent_accuracy_accepted': False, 'production_admission': False}
    code, engine_complete = 1, False
    with launcher_lock():
        out.mkdir(parents=True, exist_ok=False)
        try:
            binding = verify_binding(expected_binding_sha256)
            scope = document(read_ref(binding['scope'], 2 * 1024**2))
            module = load_core()
            freeze_oracles(scope, module)
            done = HOME / 'completed' / (expected_binding_sha256 + '.json')
            if done.exists():
                saved = document(done.read_bytes()); old = document(read_ref(saved['result_ref']))
                require(old['binding_sha256'] == expected_binding_sha256, 'COMPLETED_BINDING')
                # 同身份的完整执行（含效果不符）只返回原结果，不自动重新派发两个项目。
                result.update(primary_status='already_completed', prior_result_ref=saved['result_ref'],
                    primary_passed=old['primary_passed'], execution_ref=old['execution_ref'],
                    effects_ref=old['effects_ref'], newly_executed=0, reused_projects=2)
                code = old['launcher_exit_code']
            else:
                remaining = BUDGET['wall_seconds_maximum'] - wall_spent(out)
                require(remaining > 0, 'WALL_BUDGET_EXHAUSTED')
                module = load_core(deadline=started + remaining)
                require(released(module), 'RETAINED_RESOURCE_RESPONSIBILITY')
                gate = module.gate(scope); put(out / 'resource-preflight.json', gate)
                if gate['state'] != 'ready':
                    result['primary_status'], code = gate['state'], 2
                else:
                    lease = ScratchLease(ROOT, observer=process_observer(time.time(), set(psutil.pids()),
                                         {thread.ident for thread in threading.enumerate()}))
                    result['scratch'] = {'path': str(lease.path), 'run_id': lease.run_id}
                    with lease.environment():
                        execution = module.run(HOME / ('run-native-' + out.name.removeprefix('run-')), scope)
                        put(out / 'execution.json', execution)
                        effects = evaluate(execution, scope, out); put(out / 'effect-comparison.json', effects)
                    engine_complete = execution.get('passed') is True and len(execution.get('projects', [])) == 2
                    result.update(execution_ref=ref(out / 'execution.json'), effects_ref=ref(out / 'effect-comparison.json'),
                        newly_executed=sum(row.get('reused') is not True for row in execution.get('projects', [])),
                        reused_projects=sum(row.get('reused') is True for row in execution.get('projects', [])))
                    result['primary_passed'] = engine_complete and effects['observations_all_matched']
                    result['primary_status'] = ('reference_observations_matched' if result['primary_passed'] else
                        'reference_observation_mismatch' if engine_complete else 'execution_incomplete')
                    code = 0 if result['primary_passed'] else 1
        except BaseException as error:
            result.update(primary_status='failed', error_type=type(error).__name__, error=str(error), traceback=traceback.format_exc())
            code = 1
        finally:
            result['binding_sha256'] = expected_binding_sha256
            result['status'] = result['primary_status']
            try:
                result['resources_released'] = released(module or load_core())
                result['Docker_commands_D144_cumulative'] = count()
            except Exception as error:
                result.update(resources_released=False, resource_error_type=type(error).__name__)
            try:
                evidence_saved = save_evidence(out, lease, result)
            except Exception as error:
                result['evidence_error_type'] = type(error).__name__
            result['evidence_saved'] = evidence_saved
            if lease is not None:
                try:
                    result['scratch_cleanup'] = lease.cleanup(resources_released=result['resources_released'], evidence_saved=evidence_saved)
                except Exception as error:
                    result['scratch_cleanup'] = {'deleted': False, 'error_type': type(error).__name__}
            clean = lease is None or result['scratch_cleanup'].get('deleted') is True
            result['passed'] = result['primary_passed'] and result.get('resources_released') is True and evidence_saved and clean
            if result['primary_passed'] and not result['passed']:
                result['status'], code = 'primary_matched_closure_pending', 3
            result['launcher_exit_code'] = code
            put(out / 'wall-accounting.json', {'schema': 'd144-wall-accounting/1', 'seconds': max(0.0, time.monotonic() - started)})
            put(out / 'result.json', result)
            if engine_complete and evidence_saved:
                marker = HOME / 'completed' / (expected_binding_sha256 + '.json'); marker.parent.mkdir(exist_ok=True)
                put(marker, {'schema': 'd144-completed-execution/1', 'result_ref': ref(out / 'result.json')})
            print(json.dumps({'passed': result['passed'], 'status': result['status'], 'result': str(out / 'result.json')}, ensure_ascii=False), flush=True)
    return code


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('--binding-sha256', required=True)
    parser.add_argument('--agent', action='store_true')
    args = parser.parse_args(argv)
    return execute(args.binding_sha256)


if __name__ == '__main__':
    raise SystemExit(main())
