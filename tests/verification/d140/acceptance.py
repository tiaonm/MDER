"""唯一CMD的新回归阶段：正负模型与原源码分层，技术完成不冒充准确率。"""
from pathlib import Path
import json
import msvcrt
import os
import sys
import time
import traceback
import uuid

ROOT = Path(__file__).resolve().parents[3]
for part in ('', 'src', 'tests', 'tests/verification'):
    sys.path.insert(0, str(ROOT / part))
import psutil
from verification.d134.acquire import put, ref
from verification.d134 import report
from verification.d140 import runner
from verification.d140.comparison import compare_report_refs, ORIGINAL_SELECTED_RULES
from verification.d132.scratch import ScratchLease
from verification.d132.acceptance import process_observer
import threading

HOME = ROOT / 'runtime/d140'


def verify_binding():
    binding = json.loads((HOME / 'actual-binding.json').read_bytes())
    if binding.get('version') != runner.VERSION:
        raise ValueError('D140_VERSION')
    for row in binding['files'] + binding['inputs']:
        path = ROOT / row['path']
        if path.stat().st_size != row['bytes'] or runner.sha(path) != row['sha256']:
            raise ValueError('D140_FROZEN_MEMBER_CHANGED:' + row['path'])
    return binding


def resource_gate():
    actual = {'C_free_bytes': psutil.disk_usage(str(ROOT)).free,
              'D_free_bytes': psutil.disk_usage('D:/').free,
              'available_memory_bytes': psutil.virtual_memory().available}
    required = {'C_free_bytes': runner.BUDGET['C_reserve_bytes'],
                'D_free_bytes': runner.BUDGET['D_reserve_bytes'],
                'available_memory_bytes': runner.BUDGET['host_minimum_bytes']}
    return {'actual': actual, 'required': required,
            'blockers': [k for k in required if actual[k] < required[k]]}


def model_expectations(execution, scope):
    """原创模型只验具名工程观察；三种用途分层，partial和无候选都不授予安全结论。"""
    def require(value, code):
        if not value:
            raise ValueError('D140_' + code)

    checked, identities = [], set()
    projects = scope.get('projects')
    require(type(projects) is list and bool(projects)
            and all(type(p) is dict and type(p.get('name')) is str and p['name'].strip() for p in projects)
            and len({p['name'] for p in projects}) == len(projects), 'MODEL_PROJECT_SET')
    groups = execution.get('projects')
    wanted = {p['name'] for p in projects}
    require(type(groups) is list and len(groups) == len(wanted)
            and all(type(g) is dict and type(g.get('name')) is str for g in groups)
            and len({g['name'] for g in groups}) == len(wanted)
            and {g['name'] for g in groups} == wanted, 'MODEL_PROJECT_SET')
    for group in groups:
        project = next(p for p in projects if p['name'] == group['name'])
        source_rows = project.get('files')
        require(type(source_rows) is list and bool(source_rows)
                and all(type(f) is dict and type(f.get('path')) is str and f['path'].strip() for f in source_rows)
                and len({f['path'].casefold() for f in source_rows}) == len(source_rows), 'MODEL_SOURCE_SET')
        sources = {f['path']: f for f in source_rows}
        result_path = Path(group['directory']) / 'normalized.json'
        normalized = json.loads(result_path.read_bytes())
        result_ref = ref(result_path)
        cases = project.get('model_cases')
        require(type(cases) is list and bool(cases), 'EMPTY_MODEL_GROUP')
        observations, coverage = normalized.get('observations'), normalized.get('file_coverage')
        require(type(observations) is list and type(coverage) is list
                and all(type(row) is dict and row.get('path') in sources for row in coverage)
                and len(coverage) == len(sources) and len({row['path'] for row in coverage}) == len(sources),
                'MODEL_COVERAGE_SET')
        require(all(type(o) is dict and type(o.get('id')) is str and bool(o['id'].strip())
                    and o.get('rule_id') in ORIGINAL_SELECTED_RULES
                    and type(o.get('source')) is dict and o['source'].get('path') in sources
                    and type(o.get('start')) is dict and type(o['start'].get('line')) is int and o['start']['line'] > 0
                    for o in observations)
                and len({o['id'] for o in observations}) == len(observations), 'MODEL_CANDIDATE_IDENTITY')
        analysis = normalized.get('project_analysis')
        require(type(analysis) is dict and type(analysis.get('gaps')) is list
                and all(type(gap) is dict for gap in analysis['gaps'])
                and type(normalized.get('gaps')) is list, 'MODEL_GAPS')
        calls = analysis.get('calls')
        require(type(calls) is list and all(type(call) is dict for call in calls), 'MODEL_CALLS')
        for case in project['model_cases']:
            require(type(case) is dict and type(case.get('id')) is str and bool(case['id'].strip())
                    and case['id'] not in identities and type(case.get('candidate_expected')) is bool
                    and case.get('path') in sources, 'MODEL_CASE_IDENTITY')
            require(case.get('rule_id') in ORIGINAL_SELECTED_RULES
                    and type(case.get('mechanism')) is str and bool(case['mechanism'].strip()), 'MODEL_RULE_IDENTITY')
            require(case.get('purpose') in ('positive', 'normal', 'unsupported_guard')
                    and case['candidate_expected'] is (case['purpose'] == 'positive'), 'MODEL_PURPOSE')
            require(type(case.get('start_line')) is int and type(case.get('end_line')) is int
                    and 1 <= case['start_line'] <= case['end_line'], 'MODEL_CASE_RANGE')
            case_files = case.get('case_files')
            require(type(case_files) is list and bool(case_files)
                    and all(type(path) is str for path in case_files)
                    and len(case_files) == len(set(case_files)) and case['path'] in case_files
                    and set(case_files) <= set(sources), 'MODEL_CASE_FILES')
            required, forbidden = case.get('requires_model_target'), case.get('forbidden_model_target')
            require(not (required is not None and forbidden is not None)
                    and all(value is None or (type(value) is str and bool(value.strip()))
                            for value in (required, forbidden)), 'MODEL_TARGET_IDENTITY')
            identities.add(case['id'])
            # rule_id是实际规则身份；mechanism是说明，不能把自然语言机制当作规则名匹配。
            hits = [(i, o) for i, o in enumerate(observations) if o['source']['path'] == case['path']
                    and o['rule_id'] == case['rule_id'] and case['start_line'] <= o['start']['line'] <= case['end_line']]
            if bool(hits) != case['candidate_expected']:
                raise ValueError('D140_MODEL_EXPECTATION:' + case['id'])
            index, covered = next((i, row) for i, row in enumerate(coverage) if row['path'] == case['path'])
            require(covered.get('state') in ('complete', 'partial', 'failed', 'not_run')
                    and type(covered.get('reasons')) is list, 'MODEL_COVERAGE_STATE')
            if covered['state'] in ('failed', 'not_run'):
                raise ValueError('D140_MODEL_NOT_ANALYZED:' + case['id'])
            # 仅在此模型自己的文件集合中核实际API绑定，不能借同语言另一例的绑定凑通过。
            bound = [(i, call) for i, call in enumerate(calls)
                     if call.get('path') in case_files and call.get('resolution') == 'model_bound'
                     and type(call.get('model_id')) is str and bool(call['model_id'].strip())]
            require(required is None or any(call.get('target_api') == required for _, call in bound),
                    'MODEL_REQUIRED_TARGET_MISSING')
            require(forbidden is None or not any(call.get('target_api') == forbidden for _, call in bound),
                    'MODEL_FORBIDDEN_TARGET_BOUND')
            related = []
            for gap_index, gap in enumerate(analysis['gaps']):
                if gap.get('path') != case['path']:
                    continue
                span = gap.get('span')
                if span is not None:
                    # guard的未知可在同文件上游形成，不新增“必须与sink同一行”的判据。
                    if (type(span) is not dict or span.get('path') != case['path']
                            or span.get('file_sha256') != sources[case['path']].get('sha256')
                            or type(span.get('start_line')) is not int or type(span.get('end_line')) is not int
                            or not 1 <= span['start_line'] <= span['end_line']):
                        continue
                related.append((gap_index, gap))
            require(case['purpose'] != 'unsupported_guard' or bool(related), 'MODEL_UNSUPPORTED_GAP_MISSING')
            pointers = ['/file_coverage/' + str(index), '/gaps', '/project_analysis/gaps']
            pointers += ['/observations/' + str(i) for i, _ in hits]
            pointers += ['/project_analysis/gaps/' + str(i) for i, _ in related]
            relevant_calls = [(i, call) for i, call in bound
                              if (required is not None and call.get('target_api') == required)
                              or (forbidden is not None and call.get('target_api') == forbidden)]
            if required is not None or forbidden is not None:
                # 禁止目标未出现是对完整调用列表的有界观察，不用空命中列表自行证明。
                pointers.append('/project_analysis/calls')
            pointers += ['/project_analysis/calls/' + str(i) for i, _ in relevant_calls]
            checked.append({'id': case['id'], 'purpose': case['purpose'], 'rule_id': case['rule_id'],
                            'mechanism': case['mechanism'], 'path': case['path'],
                            'case_files': case_files,
                            'start_line': case['start_line'], 'end_line': case['end_line'],
                            'candidate_observed': bool(hits), 'candidate_ids': [o['id'] for _, o in hits],
                            'coverage_state': covered['state'], 'coverage_reasons': covered['reasons'],
                            'source_gaps': [gap for _, gap in related], 'global_gaps': normalized['gaps'],
                            'global_project_gaps': [gap for gap in analysis['gaps'] if gap.get('path') is None],
                            'requires_model_target': required, 'forbidden_model_target': forbidden,
                            'model_binding_observations': [call for _, call in relevant_calls],
                            'evidence': [{**result_ref, 'pointer': pointer} for pointer in pointers],
                            'formal_outcome': 'unknown', 'security_confirmation': False,
                            'independent_accuracy_accepted': False})
    require(type(scope.get('expected_case_count')) is int and scope['expected_case_count'] > 0
            and len(checked) == scope['expected_case_count'], 'MODEL_CASE_COUNT')
    return checked


def main():
    out = HOME / ('run-' + time.strftime('%Y%m%d-%H%M%S-') + uuid.uuid4().hex[:6])
    out.mkdir(parents=True, exist_ok=False)
    result = {'schema': 'd140-pipeline-regression/1', 'version': runner.VERSION,
              'passed': False, 'status': 'not_started', 'stages': [], 'target_starts': 0,
              'model_calls': 0, 'production_admission': False, 'independent_accuracy_accepted': False}
    lock = lease = None
    code, evidence_saved, released = 1, False, True
    try:
        lock = (HOME / 'launcher.lock').open('a+b')
        if not lock.tell(): lock.write(b'0'); lock.flush()
        lock.seek(0); msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        verify_binding()
        if not runner.released():
            raise ValueError('D140_RETAINED_RESOURCE_RESPONSIBILITY')
        gate, deadline = resource_gate(), time.monotonic() + 300
        while gate['blockers'] == ['available_memory_bytes'] and time.monotonic() < deadline:
            print('Available %.2f GiB; waiting for original 4GiB. Keep Docker/proxy; exit unused Codex normally.' %
                  (gate['actual']['available_memory_bytes'] / 2**30), flush=True)
            time.sleep(5); gate = resource_gate()
        put(out / 'resource-preflight.json', gate)
        if gate['blockers']:
            result['status'] = 'blocked_resource'; code = 2
        else:
            lease = ScratchLease(ROOT, observer=process_observer(time.time(), set(psutil.pids()),
                                  {t.ident for t in threading.enumerate()}))
            result['scratch'] = {'run_id': lease.run_id, 'path': str(lease.path)}
            phase_deadline = time.monotonic() + runner.BUDGET['wall_seconds_maximum']
            with lease.environment():
                for phase, scope_path in (('models', HOME / 'models/evaluation-scope.json'),
                                          ('regression', HOME / 'evaluation-scope.json')):
                    module, scope = runner.core(scope_path, deadline=phase_deadline)
                    native_dir = module.HOME / ('run-native-' + phase + '-' + out.name.removeprefix('run-'))
                    execution = module.run(native_dir, scope)
                    released = released and execution['resources_released']
                    put(out / (phase + '-execution.json'), execution)
                    result['stages'].append({'phase': phase, 'execution_ref': ref(out / (phase + '-execution.json'))})
                    if not execution['passed']:
                        result['status'] = execution['status']; code = 2 if result['status'].startswith('blocked') else 1
                        break
                    if phase == 'models':
                        checks = model_expectations(execution, scope)
                        put(out / 'model-expectations.json', checks)
                    else:
                        comparisons, expectations = [], []
                        before = json.loads((ROOT / 'runtime/d134/run-20261107-002654-8c9663/result.json').read_bytes())
                        for row in execution['projects']:
                            project = next(p for p in scope['projects'] if p['name'] == row['name'])
                            after = report.compare_project(Path(row['directory']), project, scope['workspace'])
                            after.update(data_use='development_regression', independent_accuracy_accepted=False)
                            target = out / ('reference-' + row['name'] + '.json'); put(target, after)
                            old_ref = next(p['report'] for p in before['projects'] if p['name'] == row['name'])
                            comparison = compare_report_refs(old_ref, ref(target), read_artifact=lambda r: (ROOT / r['path']).read_bytes())
                            put(out / ('comparison-' + row['name'] + '.json'), comparison)
                            comparisons.append(ref(out / ('comparison-' + row['name'] + '.json')))
                            for case in after['cases']:
                                if case['expected'] not in ('positive', 'normal'):
                                    raise ValueError('D140_ORIGINAL_EXPECTATION_KIND')
                                expectations.append({'project': row['name'], 'case_id': case['case_id'],
                                    'expected': case['expected'], 'candidate_observed': case['candidate_observed'],
                                    'formal_outcome': case['outcome'],
                                    'observation_matches': case['candidate_observed'] is (case['expected'] == 'positive')})
                        result['comparisons'] = comparisons
                        put(out / 'original-expectation-observations.json', expectations)
                        matched = len(expectations) == 8 and all(row['observation_matches'] for row in expectations)
                        result.update(passed=matched,
                            status='candidate_expectations_matched_formal_verdict_separate' if matched
                                   else 'regression_candidate_expectations_not_met',
                            candidate_observation_matches=sum(row['observation_matches'] for row in expectations),
                            original_reference_units=len(expectations))
                        code = 0 if matched else 1
    except BaseException as error:
        result.update(status='failed', error_type=type(error).__name__, error=str(error), traceback=traceback.format_exc())
        code = 1
    finally:
        try:
            result['Docker_commands_D140_cumulative'] = runner.count()
        except BaseException as error:
            result.update(passed=False, status='budget_readback_unknown',
                          budget_readback_error=type(error).__name__ + ':' + str(error))
            if code == 0: code = 3
        result['D134_prior_Docker_audit_only_not_reset'] = 20
        try:
            put(out / 'execution.json', result); evidence_saved = True
            # 运行返回/抛错都要重新核全部意图和helper，不能沿用入口默认True。
            try:
                released = runner.released()
            except BaseException as error:
                released = False
                result.update(passed=False, status='resource_readback_unknown',
                              resource_readback_error=type(error).__name__ + ':' + str(error))
                if code == 0: code = 3
            result['resources_released'] = released
            if lease is not None:
                try:
                    clean = lease.cleanup(resources_released=released, evidence_saved=evidence_saved and result['passed'])
                except BaseException as error:
                    clean = {'deleted': False, 'state': 'cleanup_readback_unknown',
                             'error': type(error).__name__ + ':' + str(error)}
                result['scratch_cleanup'] = clean
                if not clean['deleted']:
                    result.update(passed=False, status='scratch_retained_pending_cleanup')
                    if code == 0: code = 3
            result['launcher_exit_code'] = code
            put(out / 'result.json', result)
            print(json.dumps({'status': result['status'], 'passed': result['passed'],
                              'result': str(out / 'result.json')}, ensure_ascii=False), flush=True)
        finally:
            if lock is not None:
                try: lock.seek(0); msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError: pass
                lock.close()
    return code


if __name__ == '__main__':
    raise SystemExit(main())
