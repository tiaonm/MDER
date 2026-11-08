"""先定向后一次全组；执行事实、首因、证据保存与清理分别记录。"""
import argparse
from contextlib import contextmanager
import hashlib
import json
import msvcrt
import os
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
from verification.d132.acceptance import process_observer
from verification.d132.scratch import ScratchLease
from verification.d134 import report
from verification.d140.acceptance import model_expectations
from verification.d140.comparison import compare_report_refs
from verification.d141 import runner as r

HOME = r.HOME
MAX_SCRATCH_BYTES = 16 * 1024**2
MAX_SCRATCH_FILES = 4096


def verify_binding(expected_sha256):
    """唯一CMD只有实际binding摘要槽；旧CMD另存原像，不制造自引用摘要。"""
    path = HOME / 'actual-binding.json'
    r.require(type(expected_sha256) is str and r.sha(path) == expected_sha256, 'BINDING_CHANGED')
    value = r.document(path.read_bytes())
    r.require(value.get('schema') == 'd141-targeted-regression-binding/1'
              and value.get('version') == r.VERSION, 'BINDING_IDENTITY')
    identities = {}
    for row in value['files'] + value['inputs']:
        r.require(row['path'] != 'Run-Semantic-Acceptance.cmd', 'LAUNCHER_RAW_SELF_REFERENCE')
        r.require(row['path'] not in identities or identities[row['path']] == row, 'MIXED_BINDING_IDENTITIES')
        identities[row['path']] = row
        r.read_ref(row)
    r.require('runtime/d141/phase-plan.json' in identities, 'PLAN_NOT_BOUND')
    raw = (ROOT / 'Run-Semantic-Acceptance.cmd').read_bytes()
    slot = expected_sha256.encode('ascii')
    r.require(raw.count(slot) == 1 and hashlib.sha256(raw.replace(slot, b'0' * 64)).hexdigest()
              == value['launcher_masked_sha256'], 'LAUNCHER_CHANGED')
    return value


def load_plan():
    return r.validate_plan(r.document((HOME / 'phase-plan.json').read_bytes()))


def resource_gate():
    actual = {'C_free_bytes': psutil.disk_usage(str(ROOT)).free,
              'D_free_bytes': psutil.disk_usage('D:/').free,
              'available_memory_bytes': psutil.virtual_memory().available}
    required = {'C_free_bytes': r.BUDGET['C_reserve_bytes'], 'D_free_bytes': r.BUDGET['D_reserve_bytes'],
                'available_memory_bytes': r.BUDGET['host_minimum_bytes']}
    return {'actual': actual, 'required': required,
            'blockers': [key for key in required if actual[key] < required[key]]}


@contextmanager
def launcher_lock():
    # 锁只保护本轮；不清除原D140的锁、one-shot消费或历史状态。
    path = HOME / 'launcher.lock'
    with path.open('a+b') as stream:
        if not stream.tell():
            stream.write(b'0'); stream.flush()
        stream.seek(0)
        msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        try:
            yield
        finally:
            stream.seek(0); msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)


def phase_state(phase, binding_sha256=None):
    r.require(phase in r.PHASES, 'PHASE')
    base = HOME / 'phase-state'
    if binding_sha256 is not None:
        r.require(type(binding_sha256) is str and re.fullmatch('[0-9a-f]{64}', binding_sha256), 'PHASE_BINDING_SHA')
        base = base / binding_sha256
    return base / phase


def project_expectations(execution, scope, directory, plan, *, reuse=False):
    """只读旧8预期；三处定向只是选择视图，不裁掉项目源码或重写标签。"""
    cases, comparisons = [], []
    baseline = plan.get('baseline_reports')
    r.require(type(baseline) is dict and set(baseline) == {p['name'] for p in scope['projects']}, 'BASELINE_REPORTS')
    for group in execution['projects']:
        project = next(p for p in scope['projects'] if p['name'] == group['name'])
        after = report.compare_project(Path(group['directory']), project, scope['workspace'])
        after.update(data_use='development_regression', independent_accuracy_accepted=False)
        path = directory / ('reference-' + group['name'] + '.json')
        if reuse:
            r.require(path.read_bytes() == r.encoded(after), 'CACHED_REFERENCE_CHANGED')
        else:
            r.put(path, after)
        comparison = compare_report_refs(baseline[group['name']], r.ref(path), read_artifact=r.read_ref)
        target = directory / ('comparison-' + group['name'] + '.json')
        if reuse:
            r.require(target.read_bytes() == r.encoded(comparison), 'CACHED_COMPARISON_CHANGED')
        else:
            r.put(target, comparison)
        comparisons.append(r.ref(target))
        for case in after['cases']:
            r.require(case['expected'] in ('positive', 'normal'), 'ORIGINAL_EXPECTATION_KIND')
            cases.append({'project': group['name'], 'case_id': case['case_id'], 'expected': case['expected'],
                          'candidate_observed': case['candidate_observed'], 'formal_outcome': case['outcome'],
                          'observation_matches': case['candidate_observed'] is (case['expected'] == 'positive')})
    r.require(len(cases) == 8 and len({c['case_id'] for c in cases}) == 8, 'ORIGINAL_EIGHT_REQUIRED')
    return cases, comparisons


def phase_checks(phase, execution, scope, directory, plan, *, reuse=False):
    if phase in ('models', 'targeted-models'):
        checks = model_expectations(execution, scope)
        if phase == 'models':
            r.require(len(checks) == 20, 'ORIGINAL_TWENTY_REQUIRED')
        result = {'passed': True, 'cases': checks,
                  'kind': 'original_models' if phase == 'models' else 'new_engine_models'}
        if phase == 'targeted-models':
            reference = plan.get('model_condition_notes_ref')
            notes = r.document(r.read_ref(reference))
            wanted = {'python-conditional-driver-try-lambda-format', 'python-try-unbound-path'}
            r.require(type(notes) is list and len(notes) == 2
                      and all(type(note) is dict and type(note.get('id')) is str for note in notes)
                      and {note['id'] for note in notes} == wanted, 'MODEL_CONDITION_NOTES')
            conditions = []
            for note in notes:
                required = note.get('required_gaps')
                r.require(note.get('not_a_comparator_change') is True
                          and type(required) is list and bool(required)
                          and all(type(code) is str and bool(code.strip()) for code in required)
                          and len(required) == len(set(required)), 'MODEL_CONDITION_CONTRACT')
                matched = [case for case in checks if case['id'] == note['id']]
                r.require(len(matched) == 1, 'MODEL_CONDITION_CASE_IDENTITY')
                gaps = matched[0].get('source_gaps')
                r.require(type(gaps) is list and all(type(gap) is dict for gap in gaps), 'MODEL_CONDITION_SOURCE_GAPS')
                # 只认该case自己的实际source_gaps；全局缺口、另一例及候选命中不能补条件。
                codes = {gap['reason'].split(';call_not_in_map:', 1)[0] for gap in gaps
                         if type(gap.get('reason')) is str}
                conditions.append({'id': note['id'], 'required_gaps': required,
                                   'observed_required_gaps': [code for code in required if code in codes],
                                   'conditions_met': set(required) <= codes,
                                   'source_gaps': gaps, 'evidence': matched[0].get('evidence', []),
                                   'notes_ref': reference, 'not_a_comparator_change': True})
            condition_record = {'model_condition_notes_ref': reference, 'conditions': conditions}
            condition_path = directory / 'model-condition-observations.json'
            if reuse:
                r.require(condition_path.read_bytes() == r.encoded(condition_record), 'MODEL_CONDITION_RECORD_CHANGED')
            else:
                r.put(condition_path, condition_record)
            # 不符合也先保存逐项条件原件，随后拒绝本阶段，不能只剩一个泛化失败码。
            missing = [row['id'] for row in conditions if not row['conditions_met']]
            r.require(not missing, 'MODEL_REQUIRED_CONDITION_MISSING:' + ','.join(missing))
            result.update(conditions=conditions, model_condition_notes_ref=reference)
        return result
    cases, comparisons = project_expectations(execution, scope, directory, plan, reuse=reuse)
    selected = cases if phase == 'regression' else [c for c in cases if c['case_id'] in r.TARGET_CASE_IDS]
    r.require(len(selected) == (8 if phase == 'regression' else 3), 'SELECTED_CASE_COUNT')
    return {'passed': all(c['observation_matches'] for c in selected), 'cases': cases,
            'selected_case_ids': [c['case_id'] for c in selected],
            'matched': sum(c['observation_matches'] for c in selected), 'comparisons': comparisons,
            'formal_verdict_is_separate': True}


def _strict_prior(module, scope, install):
    rows = [module.prior_project(project, scope, install) for project in scope['projects']]
    r.require(all(row is not None and row.get('passed') is True and row.get('completed') is True
                  and row.get('reused') is True for row in rows), 'EXACT_SUCCESSFUL_PROJECTS_REQUIRED')
    return rows


def phase(phase, plan, binding_sha256, *, deadline):
    """已成功只严格重验；已失败的准确阶段不原样重跑。整组回归只消费一次。"""
    verify_binding(binding_sha256)
    module, scope = r.core(r.scope_path(phase), deadline=deadline)
    module.validate_scope(scope)
    install, _, _, _ = module.checked_method(scope)
    r.require(install['revision'] == r.REVISION and install['rule_pack'] == r.PACK, 'PHASE_METHOD')
    # 精确成功/失败按实际绑定隔离；获准新修订仍共用本轮账，不继承旧失败消费槽。
    state = phase_state(phase, binding_sha256)
    state.mkdir(parents=True, exist_ok=True)
    completed = state / 'completed.json'
    signature = {'binding_sha256': binding_sha256, 'scope': r.ref(r.scope_path(phase)), 'phase': phase}
    if completed.exists():
        saved = r.document(completed.read_bytes())
        r.require(saved.get('schema') == 'd141-completed-phase/1' and saved.get('passed') is True
                  and saved['identity'] == signature, 'COMPLETED_PHASE_IDENTITY')
        original = r.document(r.read_ref(saved['execution_ref']))
        fresh = _strict_prior(module, scope, install)
        r.require({p['task_id'] for p in fresh} == {p['task_id'] for p in original['projects']}, 'COMPLETED_TASK_SET')
        observed = phase_checks(phase, {**original, 'projects': fresh}, scope, state, plan, reuse=True)
        r.require(observed['passed'] is True and r.read_ref(saved['checks_ref']) == r.encoded(observed), 'COMPLETED_CHECKS_CHANGED')
        return {**saved, 'reused': True, 'newly_executed': 0, 'reused_projects': len(fresh)}
    r.require(not (state / 'attempt.json').exists(), 'PHASE_ALREADY_ATTEMPTED_NO_AUTO_RETRY')
    r.require(time.monotonic() < deadline, 'WALL_BUDGET_EXHAUSTED')
    # 整组预期必须先拿到定向阶段同scope的真实成功结果；缺任一项不得派发补跑。
    if phase == 'regression':
        _strict_prior(module, scope, install)
    r.put(state / 'attempt.json', {'schema': 'd141-phase-attempt/1', 'identity': signature,
                                  'automatic_retry': False, 'started_epoch': time.time()})
    native_dir = module.HOME / ('run-native-' + phase + '-' + uuid.uuid4().hex[:16])
    original_prior = module.prior_project
    if phase == 'regression':
        def reuse_required(project, value, install):
            # 两次回读间原件消失也只能拒绝，绝不能降成None后再派同一真实项目。
            row = original_prior(project, value, install)
            r.require(row is not None and row.get('passed') is True and row.get('reused') is True,
                      'REGRESSION_REUSE_REQUIRED')
            return row
        module.prior_project = reuse_required
    try:
        execution = module.run(native_dir, scope)
    finally:
        module.prior_project = original_prior
    r.put(state / 'execution.json', execution)
    r.require(execution.get('resources_released') is True, 'PHASE_RESOURCE_RESPONSIBILITY')
    r.require(execution.get('passed') is True, 'PHASE_EXECUTION_FAILED:' + str(execution.get('status')))
    if phase == 'regression':
        r.require(all(row.get('reused') is True for row in execution['projects']), 'REGRESSION_DISPATCH_FORBIDDEN')
    checks = phase_checks(phase, execution, scope, state, plan)
    r.put(state / 'checks.json', checks)
    r.require(checks['passed'] is True, 'CANDIDATE_EXPECTATIONS_NOT_MET:' + phase)
    r.require(time.monotonic() <= deadline, 'WALL_BUDGET_EXHAUSTED')
    rows = execution['projects']
    result = {'schema': 'd141-completed-phase/1', 'identity': signature, 'passed': True,
              'execution_ref': r.ref(state / 'execution.json'), 'checks_ref': r.ref(state / 'checks.json'),
              'reused': False, 'newly_executed': sum(not row['reused'] for row in rows),
              'reused_projects': sum(row['reused'] for row in rows)}
    r.put(completed, result)
    return result


def execute_mode(mode, plan, binding_sha256, *, deadline, progress=None):
    r.require(mode in ('targeted', 'regression', 'all'), 'MODE')
    results = [] if progress is None else progress
    # regression入口也严格重验已完成定向；不允许用模式绕过先决条件。
    for name in ('targeted-models', 'targeted'):
        if mode == 'regression':
            r.require((phase_state(name, binding_sha256) / 'completed.json').is_file(), 'TARGETED_PREREQUISITE')
        results.append(phase(name, plan, binding_sha256, deadline=deadline))
    if mode != 'targeted':
        for name in ('models', 'regression'):
            results.append(phase(name, plan, binding_sha256, deadline=deadline))
    return results


def wall_spent(current):
    """分模式接续共用10800秒，不因退出Codex或新进程重新获得整份时间预算。"""
    spent = 0.0
    for directory in HOME.glob('run-*'):
        if (directory == current or not directory.is_dir()
                or not re.fullmatch(r'run-\d{8}-\d{6}-[0-9a-f]{6}', directory.name)):
            continue
        path = directory / 'wall-accounting.json'
        r.require(path.is_file(), 'PRIOR_LAUNCH_WALL_UNKNOWN')
        value = r.document(path.read_bytes())
        seconds = value.get('seconds')
        r.require(value.get('schema') == 'd141-wall-accounting/1'
                  and type(seconds) in (int, float) and seconds >= 0, 'WALL_ACCOUNTING')
        spent += seconds
    return spent


def save_diagnostics(out, result, lease):
    """失败也能完整保存证据；限额或落盘不明时保留temp，绝不靠passed推断。"""
    if lease is not None:
        lease.validate(tree=True)
        files = sorted(p for p in lease.path.rglob('*') if p.is_file())
        r.require(len(files) <= MAX_SCRATCH_FILES, 'SCRATCH_DIAGNOSTIC_FILE_LIMIT')
        r.require(sum(p.stat().st_size for p in files) <= MAX_SCRATCH_BYTES, 'SCRATCH_DIAGNOSTIC_BYTE_LIMIT')
        rows = []
        # temp只存在一份失败输出也须先保全；归档在C侧，清理仅处理当前准确lease。
        with zipfile.ZipFile(out / 'scratch-diagnostics.zip', 'x', compression=zipfile.ZIP_DEFLATED) as archive:
            for path in files:
                raw = path.read_bytes()
                r.require(len(raw) == path.stat().st_size and hashlib.sha256(raw).hexdigest() == r.sha(path), 'SCRATCH_CHANGED_DURING_CAPTURE')
                name = path.relative_to(lease.path).as_posix()
                archive.writestr(name, raw)
                rows.append({'path': name, 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()})
        archive_path = out / 'scratch-diagnostics.zip'
        with archive_path.open('r+b') as stream:
            stream.flush(); os.fsync(stream.fileno())
        # 核实际落盘ZIP的成员字节，不拿压缩命令返回或文件存在冒充完整失败原件。
        with zipfile.ZipFile(archive_path, 'r') as archive:
            r.require(archive.namelist() == [row['path'] for row in rows], 'SCRATCH_ARCHIVE_MEMBERS')
            for row in rows:
                body = archive.read(row['path'])
                r.require(len(body) == row['bytes'] and hashlib.sha256(body).hexdigest() == row['sha256'],
                          'SCRATCH_ARCHIVE_BYTES')
        r.put(out / 'scratch-diagnostic-index.json', {'files': rows, 'archive_ref': r.ref(out / 'scratch-diagnostics.zip'),
                                                    'run_id': lease.run_id})
    r.put(out / 'diagnostic.json', result)
    # 包含失败阶段的原stdout/stderr/源码/管理回执；逐字节核索引后才允许cleanup。
    entries = [r.ref(p) for p in sorted(HOME.rglob('*')) if p.is_file()
               and p.name != 'launcher.lock' and p != out / 'evidence-index.json']
    for item in entries:
        r.read_ref(item)
    r.put(out / 'evidence-index.json', {'schema': 'd141-saved-evidence/1', 'files': entries,
                                       'primary_status': result['primary_status']})
    r.read_ref(r.ref(out / 'evidence-index.json'))
    return True


def run(mode, binding_sha256):
    started = time.monotonic()
    out = HOME / ('run-' + time.strftime('%Y%m%d-%H%M%S-') + uuid.uuid4().hex[:6])
    result = {'schema': 'd141-targeted-regression-result/1', 'version': r.VERSION, 'mode': mode,
              'passed': False, 'primary_passed': False, 'primary_status': 'not_started', 'stages': [],
              'target_starts': 0, 'model_calls': 0, 'production_admission': False,
              'independent_accuracy_accepted': False, 'D140_Docker_audit_only_not_reset': 53}
    lease = None
    code = 1
    with launcher_lock():
        # 重复启动未取得锁时不留下半成品run，否则会把下一次墙钟回读误判为未知。
        out.mkdir(parents=True, exist_ok=False)
        try:
            verify_binding(binding_sha256)
            plan = load_plan()
            remaining = r.BUDGET['wall_seconds_maximum'] - wall_spent(out)
            r.require(remaining > 0, 'WALL_BUDGET_EXHAUSTED')
            deadline = started + remaining
            r.require(r.released(), 'RETAINED_RESOURCE_RESPONSIBILITY')
            gate, wait_until = resource_gate(), time.monotonic() + 300
            while gate['blockers'] == ['available_memory_bytes'] and time.monotonic() < wait_until:
                print('Waiting for original 4 GiB. Keep Docker/proxy; close unused Codex normally.', flush=True)
                time.sleep(5); gate = resource_gate()
            r.put(out / 'resource-preflight.json', gate)
            if gate['blockers']:
                result['primary_status'] = 'blocked_resource'
                code = 2
            else:
                lease = ScratchLease(ROOT, observer=process_observer(time.time(), set(psutil.pids()),
                                      {t.ident for t in threading.enumerate()}))
                result['scratch'] = {'run_id': lease.run_id, 'path': str(lease.path)}
                with lease.environment():
                    execute_mode(mode, plan, binding_sha256, deadline=deadline, progress=result['stages'])
                result.update(primary_passed=True, primary_status='targeted_matched' if mode == 'targeted' else 'original_group_matched')
                code = 0
        except BaseException as error:
            result.update(primary_status='failed', error_type=type(error).__name__, error=str(error),
                          traceback=traceback.format_exc())
        finally:
            result['status'] = result['primary_status']
            try:
                result['Docker_commands_D141_cumulative'] = r.count()
            except BaseException as error:
                result['budget_readback_error'] = type(error).__name__ + ':' + str(error)
            try:
                result['resources_released'] = r.released()
            except BaseException as error:
                result['resources_released'] = False
                result['resource_readback_error'] = type(error).__name__ + ':' + str(error)
            try:
                result['evidence_saved'] = save_diagnostics(out, result, lease)
            except BaseException as error:
                result['evidence_saved'] = False
                result['evidence_error'] = type(error).__name__ + ':' + str(error)
            if lease is not None:
                try:
                    result['scratch_cleanup'] = lease.cleanup(resources_released=result['resources_released'],
                                                              evidence_saved=result['evidence_saved'])
                except BaseException as error:
                    result['scratch_cleanup'] = {'deleted': False, 'state': 'cleanup_readback_unknown',
                                                 'error': type(error).__name__ + ':' + str(error)}
            clean = lease is None or result['scratch_cleanup'].get('deleted') is True
            result['passed'] = (result['primary_passed'] and 'budget_readback_error' not in result
                                and result['resources_released']
                                and result['evidence_saved'] and clean)
            if not result['passed'] and result['primary_passed']:
                result['status'] = 'primary_passed_closure_pending'
                code = 3
            result['launcher_exit_code'] = code
            try:
                r.put(out / 'wall-accounting.json', {'schema': 'd141-wall-accounting/1',
                                                    'seconds': max(0, time.monotonic() - started)})
            except BaseException as error:
                result.update(passed=False, wall_accounting_error=type(error).__name__ + ':' + str(error))
                if result['primary_passed']:
                    result['status'] = 'primary_passed_closure_pending'
                    code = 3
                result['launcher_exit_code'] = code
            result_path = out / 'result.json'
            try:
                r.put(result_path, result)
            except BaseException as error:
                # 首因仍保留；正常result写入失败不把诊断文件覆盖成成功。
                result.update(passed=False, launcher_exit_code=3,
                              result_save_error=type(error).__name__ + ':' + str(error))
                code = 3
                result_path = out / 'emergency-result.json'
                r.put(result_path, result)
            print(json.dumps({'passed': result['passed'], 'status': result['status'],
                              'primary_status': result['primary_status'], 'result': str(result_path)}, ensure_ascii=False), flush=True)
    return code


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--mode', choices=('targeted', 'regression', 'all'), default='all')
    parser.add_argument('--binding-sha256', required=True)
    parser.add_argument('--agent', action='store_true')
    args = parser.parse_args()
    return run(args.mode, args.binding_sha256)


if __name__ == '__main__':
    raise SystemExit(main())
