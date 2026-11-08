"""Complete this exact group outside Codex; no setup/build/global process changes."""
from pathlib import Path
from types import MappingProxyType
import argparse
import hashlib
import json
import os
import re
import sys
import time
import traceback

if __package__ in (None, ''):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))


def checked_runtime_reference(base, entry):
    """Verify bytes before importing an explicitly selected implementation."""
    if type(entry) is not dict or set(entry) != {'path', 'bytes', 'sha256'}:
        raise ValueError('Closed runtime file reference required')
    base = Path(base).resolve()
    path = (base / entry['path']).resolve()
    if not path.is_relative_to(base) or type(entry['bytes']) is not int or entry['bytes'] < 0:
        raise ValueError('Runtime reference outside approved root')
    if path.stat().st_size != entry['bytes']:
        raise ValueError('Runtime reference length changed')
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(131072), b''): h.update(block)
    if h.hexdigest() != entry['sha256']:
        raise ValueError('Runtime reference bytes changed')
    return path


def select_verified_runtime():
    """Host receipts must use the same pinned source view as Linux workers."""
    root = Path(__file__).resolve().parents[2]
    stage = root / 'runtime/d107/completion-repair-20261103-v1'
    if '--binding' not in sys.argv or '--binding-file' not in sys.argv:
        raise ValueError('Exact binding and file required before selected-runtime imports')
    expected = sys.argv[sys.argv.index('--binding') + 1]
    path = (root / sys.argv[sys.argv.index('--binding-file') + 1]).resolve()
    if path.parent != stage.resolve() or path.suffix != '.json':
        raise ValueError('Unapproved runtime binding path')
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError('Runtime binding identity differs')
    binding = json.loads(raw)
    for entry in binding['files']:
        checked_runtime_reference(root, entry)
    projection_path = checked_runtime_reference(root, binding['source_projection'])
    projection = json.loads(projection_path.read_bytes())
    manifest = checked_runtime_reference(root, projection['source_manifest'])
    project = manifest.parent.resolve()
    if project != (stage / 'context/project').resolve():
        raise ValueError('Implementation projection escaped current stage')
    if json.loads(manifest.read_bytes())['members'] != projection['members']:
        raise ValueError('Implementation member lists disagree')
    for entry in projection['members']:
        checked_runtime_reference(project, entry)
    # Pin M's controller package at the workspace; select only the approved
    # verification/protocol/engine view through normal package resolution.
    import tools.e2b_native_v4
    import tools.e2b_completion_v1
    sys.path.insert(0, str(project))


if __name__ == '__main__':
    select_verified_runtime()

from tools.e2b_native_v4 import driver as d
from tools.e2b_completion_v1 import integration as repair
from tools.e2b_native_v4.common import ROOT, read, write, ref, verify, hashfile, require, utc, verify_methods
from verification.e2b_acceptance_v2.policy import Ledger, Denied
from verification.e2b_acceptance_v2.resources import WindowsJob
from verification.e2b_acceptance_v2.receipts import RunContext
from verification.e2b_acceptance_v2 import receipts as receipt_implementation
from tools.d90_standalone_v2.runner import Session as KnownObserver
from tools.d90_standalone_v2 import policy as observer_policy

VERSION = 'semantic-launcher/0.4.1-rc1'
HOME = repair.HOME
BINDING = HOME / 'binding.json'
OUT = HOME / 'independent-01'
RUN = HOME / 'R2-01'
SUPERVISOR_KEY = 'R2-supervisor'
BODY_STARTED = None


def stage_path(value, kind):
    require(type(value) is str, 'Exact stage-relative path required')
    path = (ROOT / value).resolve()
    pattern = r'R2-[0-9]{2}' if kind == 'native' else r'(?:independent|host-continuation)-[0-9]{2}'
    require(path.parent == HOME.resolve() and re.fullmatch(pattern, path.name), 'Stage path escaped current task')
    return path


def configure(expected, binding_file, host):
    global BINDING, OUT, RUN
    if binding_file:
        candidate = (ROOT / binding_file).resolve()
        require(candidate.parent == HOME.resolve() and candidate.name.startswith('binding')
                and candidate.suffix == '.json', 'Exact local binding required')
        BINDING = candidate
    require(hashfile(BINDING) == expected, 'Continuation binding changed')
    value = read(BINDING)
    require(value['schema'] == 'semantic-completion-combined-binding/1', 'Unexpected integration binding schema')
    OUT = stage_path(value['host_output' if host else 'output'], 'outer')
    RUN = stage_path(value['native_output'], 'native')


def supervisor_log(output):
    """A supervisor belongs to this attempt, never the shared D103 directory."""
    return Path(output) / 'processes' / SUPERVISOR_KEY


def closed_preflight(value, receipt, abi):
    """Only classify a resource refusal; never promote it to a passing run."""
    try:
        return (value['status'] == 'blocked' and value['native_subject_started'] is False
                and value['owned_scope_empty'] is True and receipt['exit_code'] == 1
                and receipt['root_exited'] is True and receipt['tree_empty'] is True
                and receipt['handles_closed'] is True and receipt['stop_reason'] is None
                and abi['status'] == 'passed' and abi['removed_and_absent'] is True
                and abi['cleanup_unknown'] is False)
    except (KeyError, TypeError):
        return False


def dispatch_state(output, native_run):
    """A dispatch request is not proof that Windows created a child process."""
    log = supervisor_log(output)
    receipt_path = log / 'receipt.json'
    if receipt_path.is_file():
        try:
            receipt = read(receipt_path)
            pid = receipt['pid']
            require(pid is None or (type(pid) is int and pid > 0), 'Invalid supervisor PID')
            if pid is None:
                require(not Path(native_run).exists(), 'Native output contradicts missing PID')
                return {'native_dispatched': False, 'cleanup_unknown': False,
                        'dispatch_state': 'not_created'}
            return {'native_dispatched': True, 'cleanup_unknown': True,
                    'dispatch_state': 'created', 'supervisor_pid': pid}
        except (ValueError, KeyError, TypeError, OSError):
            return {'native_dispatched': None, 'cleanup_unknown': True,
                    'dispatch_state': 'unconfirmed'}
    if Path(native_run).exists() or (log / 'launch.json').exists():
        # A missing final receipt after a launch claim must retain responsibility.
        return {'native_dispatched': None, 'cleanup_unknown': True,
                'dispatch_state': 'unconfirmed'}
    # WindowsJob writes launch.json before CreateProcessW; a directory alone is
    # not evidence of a child, and a request marker never changes that fact.
    return {'native_dispatched': False, 'cleanup_unknown': False,
            'dispatch_state': 'not_created'}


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
            if BODY_STARTED is not None:
                self.started = BODY_STARTED
            self.task = repair.budget()

        def reserve(self, key, kind, argv, *, cleanup=False):
            require(self.counts.get(kind, 0) < 100, 'R2 exact100 Docker cap')
            self.task.reserve(RUN.name.lower() + '-' + key, kind, argv, cleanup=cleanup)
            return super().reserve(key, kind, argv, cleanup=cleanup)
    return PhaseLedger()


def body(expected):
    global BODY_STARTED
    BODY_STARTED = time.monotonic()
    require(expected and hashfile(BINDING) == expected, 'Exact current continuation binding required')
    for item in read(BINDING)['files']:
        verify(ROOT, item)
    require((OUT / 'dispatch.json').is_file() and (OUT / 'memory-before-R2.json').is_file(),
            'Independent host gate was not completed')
    p = repair.prepared()
    abi_run = HOME / 'verify-abi-02'
    if not abi_run.exists():
        require(repair.native('verify-abi') == 0, 'Repaired source ABI verification failed')
    abi = read(abi_run / 'result.json')
    require(abi['status'] == 'passed' and abi['removed_and_absent'] and not abi['cleanup_unknown'],
            'Actual repaired source/ABI prerequisite')
    abi_path = verify(ROOT, abi['actual_ABI'])
    require(read(abi_path)['source_manifest_sha256'] == p['source_manifest']['sha256'],
            'Actual ABI is not bound to this exact source set')
    require(not RUN.exists(), 'Existing native run must not be overwritten')
    try:
        from types import SimpleNamespace
        queue_budget = SimpleNamespace(started=BODY_STARTED, wall=1200, clock=time.monotonic)
        repair.wait_host_ready(OUT / 'readiness-before-native-run.json', queue_budget)
        d.memory_gate(OUT / 'memory-before-native-run.json')
    except (ValueError, RuntimeError):
        write(OUT / 'preflight-closeout.json', {'status': 'blocked',
              'original_error': traceback.format_exc(), 'native_subject_started': False,
              'owned_scope_empty': True, 'ABI_closeout_ref': ref(abi_run / 'result.json')})
        return 1
    RUN.mkdir()
    cases = repair.issue_cases(RUN, p)
    budget = read(ROOT / '规划/冻结计划/D73_E2B_acceptance_budget_v1.json')['R2']
    owner = 'e2b-d107-' + RUN.name.lower()
    spec = {'native': {'owner': owner, 'image': p['image']}, 'cases': cases,
            'case_inventory_ref': ref(ROOT / 'verification/e2b_acceptance_v2/case_inventory.json')}
    ctx = RunContext(ROOT, RUN, 'R2', MappingProxyType(spec), MappingProxyType(budget))
    write(RUN / 'issued-plan.json', {'schema': 'd103-independent-exact-R2/1', 'scope': p['scope'],
          'previous_native_failure': read(HOME / 'scope.json')['previous_failure'],
          'actual_environment': abi['actual_ABI'], 'cases': cases,
          'fixed_budget': ref(ROOT / '规划/冻结计划/D73_E2B_acceptance_budget_v1.json'),
          'readonly_source_overlay': p['source_manifest'], 'no_auto_retry': True})
    ledger = phase_ledger()
    session = repair.PatchedSession(RUN, {'docker_executable': str(d.DOCKER), 'owner': owner,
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
    if RUN.exists():
        print('已有本轮原生目录，未重新派发或覆盖。请读取：' + str(RUN / 'result.json'))
        return 4
    try:
        OUT.mkdir()
    except FileExistsError:
        print('This attempt was already claimed. Read its result; no second dispatch.')
        return 4
    result = {'status': 'blocked', 'native_dispatched': False, 'cleanup_unknown': False,
              'dispatch_state': 'not_requested', 'version': VERSION,
              'host_mode': 'current_host' if host else 'outside_Codex'}
    try:
        require(hashfile(BINDING) == expected, 'Continuation binding changed')
        for item in read(BINDING)['files']:
            verify(ROOT, item)
        repair.prepared()
        real = (Path(os.environ.get('USERPROFILE', '')) / 'AppData/Local').resolve()
        require(Path(os.environ.get('LOCALAPPDATA', '')).resolve() == real,
                'Run from your ordinary Explorer session, not a redirected host')
        require(not RUN.exists(), 'Native attempt already exists; never replay')
        require(not supervisor_log(OUT).exists(), 'This attempt supervisor log already exists')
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
        from types import SimpleNamespace
        dispatch_queue = SimpleNamespace(started=time.monotonic(), wall=120, clock=time.monotonic)
        repair.wait_host_ready(OUT / 'readiness-before-dispatch.json', dispatch_queue)
        d.memory_gate(OUT / 'memory-before-R2.json')
        require(not RUN.exists(), 'Native attempt already exists; never replay')
        require(not supervisor_log(OUT).exists(), 'This attempt supervisor log already exists')
        argv = [str(ROOT / 'env/d2/Scripts/python.exe'), '-I', '-S', '-B', '-X', 'utf8',
                str(Path(__file__).resolve()), '--body', '--binding', expected,
                '--binding-file', BINDING.relative_to(ROOT).as_posix()]
        if host:
            argv.append('--host')
        write(OUT / 'dispatch.json', {'utc': utc(), 'argv': argv, 'binding_sha256': expected,
                                     'state': 'requested_not_confirmed'})
        result['dispatch_state'] = 'requested'
        receipt = WindowsJob(OUT, write).execute(SUPERVISOR_KEY, argv, timeout=1215,
                                                memory=None, active=None, native_total=None)
        write(OUT / 'outer-exit.json', receipt)
        result.update(dispatch_state(OUT, RUN))
        require(result['native_dispatched'] is True, 'Supervisor process was not created')
        native = read(RUN / 'result.json') if (RUN / 'result.json').is_file() else None
        preflight = read(OUT / 'preflight-closeout.json') if (OUT / 'preflight-closeout.json').is_file() else None
        if native is None and preflight is not None:
            proof = read(verify(ROOT, preflight['ABI_closeout_ref']))
            require(closed_preflight(preflight, receipt, proof), 'Preflight or ABI resource responsibility open')
            result.update(status='blocked', native_subject_started=False, cleanup_unknown=False,
                          preflight_closeout_ref=ref(OUT / 'preflight-closeout.json'))
        else:
            require(native is not None, 'Native closeout missing; exact resource responsibility retained')
            passed = (receipt['exit_code'] == 0 and receipt['root_exited'] and receipt['tree_empty']
                      and receipt['handles_closed'] and receipt['stop_reason'] is None and native['status'] == 'passed')
            result.update(status='passed' if passed else 'failed', native_result_ref=ref(RUN / 'result.json'),
                          cleanup_unknown=not native['owned_scope_empty'], native_subject_started=True,
                          Docker_task_total=repair.budget().counts.get('docker', 0), builds=0,
                          native12_complete=native['native12_complete'], lifecycle8_complete=native['lifecycle8_complete'])
    except BaseException:
        result['original_error'] = traceback.format_exc()
        if result['dispatch_state'] != 'not_requested':
            result.update(dispatch_state(OUT, RUN))
            result['status'] = 'failed'
    result['ended_utc'] = utc()
    write(OUT / 'result.json', result)
    summary = ('语义修订复验结果：' + result['status'] + '\n'
               + '验收子进程实际派发：' + str(result['native_dispatched']) + '\n'
               + '原生12完成：' + str(result.get('native12_complete', False)) + '\n'
               + '生命周期8完成：' + str(result.get('lifecycle8_complete', False)) + '\n'
               + '资源责任未知：' + str(result['cleanup_unknown']) + '\n'
               + '结果：' + str(OUT / 'result.json') + '\n'
               + '现在重开Codex，说“读取修复版验收结果”。不要再次双击。\n')
    with (OUT / 'SUMMARY.txt').open('x', encoding='utf8') as stream:
        stream.write(summary)
    write(OUT / 'FINISHED.json', {'status': result['status'], 'cleanup_unknown': result['cleanup_unknown']})
    print(summary, flush=True)
    return 0 if result['status'] == 'passed' else 1


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--binding')
    parser.add_argument('--binding-file')
    parser.add_argument('--body', action='store_true')
    parser.add_argument('--inspect-only', action='store_true')
    parser.add_argument('--host', action='store_true')
    args = parser.parse_args()
    if args.inspect_only:
        observer = Observer()
        print(json.dumps({'read_only': True, 'Docker': observer.docker_snapshot(),
                          'Codex_count': len(observer.codex_processes()),
                          'host_receipt_implementation_root': str(Path(receipt_implementation.__file__).resolve().parents[2]),
                          'memory': d.windows_host_resources(HOME)}, ensure_ascii=False))
        raise SystemExit(0)
    if not args.binding:
        raise SystemExit('Exact continuation binding required; no default execution')
    configure(args.binding, args.binding_file, args.host)
    if args.body:
        sys.exit(body(args.binding))
    sys.exit(run(args.binding, args.host))
