"""Complete this exact group outside Codex; no setup/build/global process changes."""
from pathlib import Path
from types import MappingProxyType
import argparse
import json
import os
import sys
import time
import traceback

if __package__ in (None, ''):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.e2b_native_v4 import driver as d
from tools.e2b_native_v4.common import ROOT, HOME, read, write, ref, verify, hashfile, require, utc, verify_methods
from verification.e2b_acceptance_v2.policy import Ledger, Denied
from verification.e2b_acceptance_v2.resources import WindowsJob
from verification.e2b_acceptance_v2.receipts import RunContext
from tools.d90_standalone_v2.runner import Session as KnownObserver
from tools.d90_standalone_v2 import policy as observer_policy

OUT = HOME / 'independent-02'
RUN = HOME / 'R2-02'


class Observer:
    # Reuse only these already checked read-only host observations. Never use
    # D100 bootstrap, its Session constructor, D90 dispatcher or consumed output.
    row = KnownObserver.row
    codex_processes = KnownObserver.codex_processes
    docker_snapshot = KnownObserver.docker_snapshot
    utc = staticmethod(utc)

    def __init__(self):
        sys.path.insert(0, str(ROOT / 'env/d2/Lib/site-packages'))
        import psutil
        require(psutil.__version__ == '5.9.8', 'Exact existing observer required')
        self.psutil, self.p = psutil, observer_policy
        self.plan = read(ROOT / '规划/冻结计划/D100_standalone_launch_plan_v2.json')


def phase_ledger():
    class PhaseLedger(Ledger):
        def __init__(self):
            super().__init__(RUN, {'docker': 100}, wall_seconds=1200)
            self.task = d.global_ledger()

        def reserve(self, key, kind, argv, *, cleanup=False):
            require(self.counts.get(kind, 0) < 100, 'R2 exact100 Docker cap')
            self.task.reserve('r2-02-' + key, kind, argv, cleanup=cleanup)
            return super().reserve(key, kind, argv, cleanup=cleanup)
    return PhaseLedger()


def body(expected):
    require(expected and hashfile(HOME / 'finish-binding-v2.json') == expected, 'Exact current continuation binding required')
    for item in read(HOME / 'finish-binding-v2.json')['files']:
        verify(ROOT, item)
    require((OUT / 'dispatch.json').is_file() and (OUT / 'memory-before-R2.json').is_file(),
            'Independent host gate was not completed')
    p = d.prepared()
    require(read(HOME / 'environment.json')['status'] == 'passed', 'Actual environment prerequisite')
    require(not RUN.exists(), 'Existing R2-02 must not be overwritten')
    RUN.mkdir()
    d.memory_gate(RUN / 'outer-memory.json')
    cases = d.issue_case_materials(RUN, p)
    budget = read(ROOT / '规划/冻结计划/D73_E2B_acceptance_budget_v1.json')['R2']
    spec = {'native': {'owner': 'e2b-d103-r2-02', 'image': p['image']}, 'cases': cases,
            'case_inventory_ref': ref(ROOT / 'verification/e2b_acceptance_v2/case_inventory.json')}
    ctx = RunContext(ROOT, RUN, 'R2', MappingProxyType(spec), MappingProxyType(budget))
    write(RUN / 'issued-plan.json', {'schema': 'd103-independent-exact-R2/1', 'scope': p['scope'],
          'previous_unlaunched_resource_failure': ref(HOME / 'R2-01/outer-memory.json'),
          'actual_environment': ref(HOME / 'environment.json'), 'cases': cases,
          'fixed_budget': ref(ROOT / '规划/冻结计划/D73_E2B_acceptance_budget_v1.json'),
          'readonly_source_overlay': p['source_manifest'], 'no_auto_retry': True})
    ledger = phase_ledger()
    session = d.VerifiedSession(RUN, {'docker_executable': str(d.DOCKER), 'owner': 'e2b-d103-r2-02',
                                    'image': p['image']}, ledger, write)
    d.original._NATIVE_CONTEXT, d.original._NATIVE_SESSION = ctx, session
    rows, empty = [], False
    result = {'phase': 'R2', 'status': 'failed', 'rows': rows}
    try:
        session.preflight()
        inv = read(ROOT / 'verification/e2b_acceptance_v2/case_inventory.json')
        for item in budget['functional_batches']:
            name = item['id']
            inputs = RUN / 'approved' / name
            observed = session.run_case(name, inputs, hashfile(inputs / 'bootstrap.json'), seconds=item['seconds'])
            collected = RUN / 'native' / name / 'collected'
            grade = read(collected / 'suite-result.json') if (collected / 'suite-result.json').is_file() else None
            ok = bool(observed['status'] == 'observed' and observed.get('exit_code') == 0
                      and grade and grade['status'] == 'passed')
            row = {'id': name, 'passed': ok, 'observation': observed, 'suite': grade}
            rows.append(row)
            if not ok:
                raise Denied('Actual functional group failed: ' + name)
            key = {'R2-P': 'R2_P', 'R2-O': 'R2_O', 'R2-E': 'R2_E'}[name]
            methods = read(collected / 'method-results.json')
            verify_methods(methods, inv[key])
            row['method_counts'] = {'planned': len(inv[key]), 'started': methods['started'], 'passed': methods['passed']}
        output = RUN / 'native-methods'
        output.mkdir()
        ok = d.original.named_methods(inv['R2_M'], output)
        rows.append({'id': 'R2-M', 'passed': ok})
        if ok:
            verify_methods(read(output / 'method-results.json'), inv['R2_M'])
    except BaseException:
        result['original_error'] = traceback.format_exc()
        write(RUN / 'failure-original.json', {'traceback': result['original_error']})
    finally:
        try:
            empty = session.final_scope()
        except BaseException:
            result['cleanup_error'] = traceback.format_exc()
        result.update(status='passed' if len(rows) == 4 and all(x['passed'] for x in rows) and empty else 'failed',
                      rows=rows, owned_scope_empty=empty, Docker_calls=ledger.counts.get('docker', 0),
                      native12_complete=bool(len(rows) >= 3 and rows[2]['passed']),
                      lifecycle8_complete=bool(len(rows) == 4 and rows[3]['passed']),
                      no_auto_retry=True, ended_utc=utc())
        write(RUN / 'result.json', result)
    return 0 if result['status'] == 'passed' else 1


def run(expected, host=False):
    if OUT.exists():
        summary = OUT / 'SUMMARY.txt'
        print(summary.read_text('utf8') if summary.is_file() else 'This one-shot already exists. Read it; do not rerun.')
        return 4
    binding_path = HOME / 'finish-binding-v2.json'
    require(hashfile(binding_path) == expected, 'Continuation binding changed')
    for item in read(binding_path)['files']:
        verify(ROOT, item)
    d.prepared()
    real = (Path(os.environ.get('USERPROFILE', '')) / 'AppData/Local').resolve()
    require(Path(os.environ.get('LOCALAPPDATA', '')).resolve() == real,
            'Run from your ordinary Explorer session, not a redirected host')
    OUT.mkdir()
    result = {'status': 'blocked', 'native_dispatched': False, 'cleanup_unknown': False,
              'host_mode': 'current_host' if host else 'outside_Codex'}
    try:
        observer = Observer()
        before = observer.docker_snapshot()
        before['Codex_seen_before_prompt'] = bool(observer.codex_processes())
        write(OUT / 'Docker-before.json', before)
        observations = []
        if not host:
            print('请保持这个窗口和Docker/代理运行，正常退出全部Codex。不会替你关闭任何程序。', flush=True)
            end, quiet = time.monotonic() + 600, 0
            while time.monotonic() < end:
                processes = observer.codex_processes()
                observations.append({'utc': utc(), 'remaining': [{'pid': p['pid'], 'role': p['role']} for p in processes]})
                quiet = quiet + 1 if not processes else 0
                if quiet >= 2:
                    break
                time.sleep(2)
            write(OUT / 'Codex-exit.json', observations)
            require(quiet >= 2, 'No completed Codex exit observed before10min limit')
        else:
            write(OUT / 'current-Codex-retained.json', {'count': len(observer.codex_processes()),
                  'no_exit_observation_claimed': True, 'no_processes_closed': True})
        after = observer.docker_snapshot()
        write(OUT / 'Docker-after.json', after)
        if host:
            observer_policy.docker_baseline_gate(before)
            observer_policy.docker_baseline_gate(after)
            require(observer_policy._identity(before['main']) == observer_policy._identity(after['main'])
                    and {observer_policy._identity(x) for x in before['backends']}
                    == {observer_policy._identity(x) for x in after['backends']},
                    'Original Docker identity changed during host preflight')
        else:
            observer_policy.docker_survival_gate(before, after)
        d.memory_gate(OUT / 'memory-before-R2.json')
        require(not RUN.exists(), 'R2-02 exists; never replay a partially finished task')
        argv = [str(ROOT / 'env/d2/Scripts/python.exe'), '-I', '-S', '-B', '-X', 'utf8',
                str(Path(__file__).resolve()), '--body', '--binding', expected]
        if host:
            argv.append('--host')
        write(OUT / 'dispatch.json', {'utc': utc(), 'argv': argv, 'binding_sha256': expected})
        result['native_dispatched'] = True
        receipt = WindowsJob(HOME, write).execute('independent-R2-supervisor', argv, timeout=1215,
                                                memory=None, active=None, native_total=None)
        write(OUT / 'outer-exit.json', receipt)
        native = read(RUN / 'result.json') if (RUN / 'result.json').is_file() else None
        require(native is not None, 'Native closeout missing; exact resource responsibility retained')
        passed = (receipt['exit_code'] == 0 and receipt['root_exited'] and receipt['tree_empty']
                  and receipt['handles_closed'] and receipt['stop_reason'] is None and native['status'] == 'passed')
        result.update(status='passed' if passed else 'failed', native_result_ref=ref(RUN / 'result.json'),
                      cleanup_unknown=not native['owned_scope_empty'],
                      Docker_task_total=d.global_ledger().counts.get('docker', 0), builds=0,
                      native12_complete=native['native12_complete'], lifecycle8_complete=native['lifecycle8_complete'])
    except BaseException:
        result['original_error'] = traceback.format_exc()
        if result['native_dispatched'] and 'native_result_ref' not in result:
            result.update(status='failed', cleanup_unknown=True)
    result['ended_utc'] = utc()
    write(OUT / 'result.json', result)
    summary = ('D103这组验收结果：' + result['status'] + '\n'
               + '原生12完成：' + str(result.get('native12_complete', False)) + '\n'
               + '生命周期8完成：' + str(result.get('lifecycle8_complete', False)) + '\n'
               + '资源责任未知：' + str(result['cleanup_unknown']) + '\n'
               + '结果：' + str(OUT / 'result.json') + '\n'
               + '现在重开Codex，说“读取D103验收结果”。不要再次双击。\n')
    with (OUT / 'SUMMARY.txt').open('x', encoding='utf8') as stream:
        stream.write(summary)
    write(OUT / 'FINISHED.json', {'status': result['status'], 'cleanup_unknown': result['cleanup_unknown']})
    print(summary, flush=True)
    return 0 if result['status'] == 'passed' else 1


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--binding')
    parser.add_argument('--body', action='store_true')
    parser.add_argument('--inspect-only', action='store_true')
    parser.add_argument('--host', action='store_true')
    args = parser.parse_args()
    if args.host:
        OUT = HOME / 'host-continuation-02'
    if args.inspect_only:
        observer = Observer()
        print(json.dumps({'read_only': True, 'Docker': observer.docker_snapshot(),
                          'Codex_count': len(observer.codex_processes()),
                          'memory': d.windows_host_resources(HOME)}, ensure_ascii=False))
        raise SystemExit(0)
    if args.body:
        sys.exit(body(args.binding))
    if not args.binding:
        raise SystemExit('Exact continuation binding required; no default execution')
    sys.exit(run(args.binding, args.host))
