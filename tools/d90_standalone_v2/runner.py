"""Independent D100 v2 foreground console. No execution on import; --run is explicit.

No app killer, installer, scheduler, model client, global config edit or new rule.
Only the already frozen v18 collector owns Docker operations and cleanup.
"""
from pathlib import Path
from datetime import datetime, timezone
import argparse
import ctypes
import hashlib
import importlib.util
import json
import os
import signal
import subprocess
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parents[2]
CORE = ROOT / '规划/冻结计划/D100_standalone_launcher_core_v2.json'
PLAN = ROOT / '规划/冻结计划/D100_standalone_launch_plan_v2.json'


def bootstrap(expected):
    """Check small bootstrap bytes before importing a new local policy module."""
    if len(expected) != 64 or any(c not in '0123456789abcdef' for c in expected):
        raise ValueError('An exact external core SHA256 is required.')
    raw = CORE.read_bytes()
    if len(raw) > 1048576 or hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError('Launcher core binding changed; no dispatch.')
    core = json.loads(raw)
    rows = core['files'] + core['inputs']
    policy_row = next(r for r in core['files'] if r['path'] == 'tools/d90_standalone_v2/policy.py')
    policy_path = ROOT / policy_row['path']
    if hashlib.sha256(policy_path.read_bytes()).hexdigest() != policy_row['sha256']:
        raise ValueError('Launcher policy bytes changed; no import.')
    spec = importlib.util.spec_from_file_location('d100_launcher_policy', policy_path)
    p = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(p)
    p.verify_refs(ROOT, rows)
    allowed = {
        r'D:\Docker\Desktop\resources\bin\docker.exe'.casefold(),
        r'D:\Docker\Desktop\Docker Desktop.exe'.casefold(),
        r'D:\Docker\Desktop\resources\com.docker.backend.exe'.casefold(),
    }
    p.require(type(core['external_inputs']) is list
              and {str(Path(r['path'])).casefold() for r in core['external_inputs']} == allowed
              and len(core['external_inputs']) == 3, 'wrong installed external program set')
    for row in core['external_inputs']:
        path = Path(row['path'])
        p.require(path.stat().st_size == row['bytes'] and p.sha_file(path) == row['sha256'],
                  'existing installed Docker program identity changed')
    plan = p.read_json(PLAN)
    p.require(Path(plan['root']).resolve() == ROOT == Path.cwd().resolve(), 'wrong actual project root')
    p.require(core['schema'] == 'd100-standalone-launcher-core/2' and core['version'] == p.VERSION,
              'wrong launcher core version')
    p.require(plan['author_sha256'] == p.AUTHOR_SHA and plan['prior_D90_Docker'] == 16
              and plan['prior_D90_builds'] == 0 and plan['D90_Docker_cap'] == 90 and plan['D90_build_cap'] == 2,
              'wrong D90 baseline or budget')
    p.require(tuple(plan['phases']) == p.PHASES and plan['phase_Docker_caps'] == p.CAPS,
              'phase order or caps changed')
    p.require(plan['minimum_windows_RAM_bytes'] == p.MIN_RAM and plan['method_limit_ms'] == 5000,
              'original resource/timing threshold changed')
    p.require(tuple(sys.version_info[:3]) == (3, 12, 3) and os.name == 'nt'
              and Path(sys.executable).resolve() == ROOT / 'env/d2/Scripts/python.exe', 'wrong host Python')
    ledger = p.read_json(ROOT / plan['latest_budget'])
    p.require(ledger['new_D90_Docker_used'] == p.PRIOR_CALLS
              and ledger['new_cumulative_Docker'] == p.PRIOR_CUMULATIVE_CALLS
              and ledger['D90_builds_used'] == 0 and ledger['D90_Docker_cap'] == 90
              and ledger['D90_build_cap'] == 2, 'latest real budget differs')
    previous = p.read_json(ROOT / plan['previous_outer_result'])
    p.require(previous['status'] == 'blocked' and previous['phases'] == []
              and previous['execution_or_cleanup_unknown'] is False,
              'prior run has execution or unresolved ownership; cannot reuse unstarted native IDs')
    for name in plan['retired_launch_paths']:
        p.require(not p.owned(ROOT, name).exists(), 'Obsolete daily launcher still present: ' + name)
    p.require(plan['maximum_builds_in_this_one_shot'] == 1
              and plan['required_live_Docker_Explorer_parent'] is True
              and plan['maximum_Docker_calls_this_chain'] == p.MAX_CHAIN_CALLS,
              'launch/lifecycle scope changed')
    receipt_path = p.owned(ROOT, plan['launcher_engineering_receipt'])
    p.require(receipt_path.is_file(),
              '新版启动器52项工程验收尚未执行；本次未派发，先由M完成具名工程验收。')
    receipt = p.read_json(receipt_path)
    inventory = p.read_json(ROOT / plan['launcher_engineering_inventory'])
    p.require(receipt['schema'] == 'd100-launcher-engineering-result/1'
              and receipt['core_ref'] == p.ref(ROOT, CORE)
              and receipt['status'] == 'passed' and receipt['tests_run'] == 52
              and receipt['method_ids'] == inventory['method_ids']
              and receipt['skips'] == 0 and receipt['expected_failures'] == 0
              and receipt['unexpected_successes'] == 0 and receipt['native_process_attempts'] == 0,
              'Launcher engineering evidence is missing, partial, failed, or for different bytes')
    p.verify_refs(ROOT, receipt['source_refs'])
    p.verify_refs(ROOT, receipt['evidence_refs'])
    expected_sources = {
        'tools/d90_standalone_v2/policy.py', 'tools/d90_standalone_v2/runner.py',
        'verification/d90_standalone_v2/test_policy.py', 'verification/d90_standalone_v2/check_once.py',
    }
    p.require({r['path'] for r in receipt['source_refs']} == expected_sources,
              'Wrong launcher engineering source set')
    return p, plan, core


class Session:
    def __init__(self, policy, plan):
        self.p, self.plan = policy, plan
        self.out = policy.owned(ROOT, plan['output'])
        self.out.mkdir(parents=True, exist_ok=False)
        self.stop_after_phase = False
        self.phases = []
        self.observations = {}
        self.calls, self.builds = 0, 0
        self.charge_is_upper_bound = False
        self.unsettled_phases = set()
        self.active = None
        self.materialized_sha = None
        self.status, self.detail = 'stopped', 'No native phase dispatched.'
        self.psutil = None
        self.C = self.R = None
        self.Docker_before_exit = None
        self.save('started.once.json', {'utc': self.utc(), 'version': policy.VERSION,
                  'user_launch_required': True, 'automatic_retries': 0, 'PID': os.getpid()})

    @staticmethod
    def utc():
        return datetime.now(timezone.utc).isoformat()

    def save(self, name, value, raw=False):
        path = self.p.owned(self.out, name)
        path.parent.mkdir(parents=True, exist_ok=True)
        data = value if raw else (json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + '\n').encode('utf-8')
        with path.open('xb') as f:
            f.write(data); f.flush(); os.fsync(f.fileno())
        return self.p.ref(ROOT, path)

    def say(self, text, **facts):
        print(text, flush=True)
        with (self.out / 'events.jsonl').open('a', encoding='utf-8', newline='\n') as f:
            f.write(json.dumps({'utc': self.utc(), 'message': text, **facts}, ensure_ascii=False) + '\n')
            f.flush(); os.fsync(f.fileno())

    def handle_interrupt(self, *_):
        self.stop_after_phase = True

    def load_host_observer(self):
        # Existing exact psutil package bytes are part of the frozen core inputs.
        sys.path.insert(0, str(ROOT / 'env/d2/Lib/site-packages'))
        import psutil
        self.p.require(psutil.__version__ == '5.9.8', 'existing process observer version changed')
        self.psutil = psutil

    def row(self, process, details=True):
        r = {'pid': process.pid, 'name': None, 'exe': None, 'create_time': None, 'scripts': []}
        for key in ('name', 'exe', 'create_time'):
            try:
                r[key] = getattr(process, key)()
            except (self.psutil.AccessDenied, self.psutil.NoSuchProcess):
                pass
        if details and (r['name'] or '').lower() == 'node.exe':
            try:
                args = process.cmdline()
                cwd = Path(process.cwd())
                for arg in args[1:]:
                    if arg.lower().endswith(('.js', '.mjs', '.cjs')) and '\n' not in arg and len(arg) <= 2048:
                        # Resolve relative plugin launch paths; never save arbitrary CLI/env values.
                        if arg.startswith('file:///'):
                            arg = arg[8:]
                        path = Path(arg)
                        r['scripts'].append(str((cwd / path).resolve() if not path.is_absolute() else path.resolve()))
            except (self.psutil.AccessDenied, self.psutil.NoSuchProcess, OSError):
                r['details_unavailable'] = True
        return r

    def codex_processes(self):
        result = []
        names = {'chatgpt.exe', 'codex.exe', 'node.exe', 'node_repl.exe', 'codex-code-mode-host.exe',
                 'codex-computer-use.exe', 'codex-computer-use-swift.exe'}
        for process in self.psutil.process_iter(['name'], ad_value=None):
            if (process.info['name'] or '').lower() not in names:
                continue
            r = self.row(process)
            role = self.p.codex_role(r)
            if role:
                result.append({**r, 'role': role})
        return result

    def user_environment(self):
        actual = Path(os.environ.get('LOCALAPPDATA', '')).resolve()
        expected = (Path(os.environ.get('USERPROFILE', '')) / 'AppData/Local').resolve()
        self.p.require(str(actual).casefold() == str(expected).casefold()
                       and '/packages/sandbox.' not in str(actual).replace('\\', '/').lower(),
                       'Real interactive user environment required; do not redirect LOCALAPPDATA.')
        # Only this launcher and its children see the existing exact CLI PATH prefix.
        os.environ['PATH'] = str(Path(self.plan['Docker_executable']).parent) + os.pathsep + os.environ.get('PATH', '')
        os.environ['PYTHONDONTWRITEBYTECODE'] = '1'


    def docker_snapshot(self):
        main_path = Path(self.plan['Docker_installation']) / 'Docker Desktop.exe'
        backend_path = Path(self.plan['Docker_installation']) / 'resources/com.docker.backend.exe'
        mains, backends, unavailable = [], [], []
        for process in self.psutil.process_iter(['name'], ad_value=None):
            name = (process.info['name'] or '').lower()
            if name not in ('docker desktop.exe', 'com.docker.backend.exe'):
                continue
            row = self.row(process, details=False)
            if not row['exe']:
                unavailable.append({'pid': row['pid'], 'name': row['name']})
                continue
            canonical = Path(row['exe']).resolve(strict=True)
            row['canonical_exe'] = str(canonical)
            try:
                row['ppid'] = process.ppid()
            except (self.psutil.NoSuchProcess, self.psutil.AccessDenied):
                row['ppid'] = None
            if canonical == main_path:
                mains.append(row)
            elif canonical == backend_path:
                backends.append(row)
        self.p.require(len(mains) == 1, 'No unique exact live Docker main; start Docker independently before this launcher')
        selected = self.psutil.Process(mains[0]['pid'])
        parents = selected.parents()
        self.p.require(bool(parents), 'Docker parent could not be observed')
        ancestry = [self.row(p, details=False) for p in parents]
        for row in ancestry:
            row['canonical_exe'] = str(Path(row['exe']).resolve(strict=True)) if row['exe'] else None
        snapshot = {'utc': self.utc(), 'main': mains[0], 'parent': ancestry[0], 'ancestors': ancestry,
                    'backends': backends, 'unavailable_same_name_not_selected': unavailable,
                    'Linux_pipe_present': 'dockerDesktopLinuxEngine' in os.listdir(chr(92) * 2 + '.' + chr(92) + 'pipe' + chr(92))}
        self.p.docker_baseline_gate(snapshot)
        return snapshot

    def bind_Docker_before_exit(self):
        snapshot = self.docker_snapshot()
        snapshot['Codex_seen_before_prompt'] = bool(self.codex_processes())
        self.save('Docker-before-Codex-exit.json', snapshot)
        self.p.require(snapshot['Codex_seen_before_prompt'],
                       'Keep Codex open until this launcher prompts you to exit; exit-survival observation is required')
        self.Docker_before_exit = snapshot

    def verify_Docker_survival(self, name):
        after = self.docker_snapshot()
        self.save(name, after)
        self.p.docker_survival_gate(self.Docker_before_exit, after)
        return after

    def wait_for_codex_exit(self):
        ancestors = [self.row(p) for p in self.psutil.Process().parents()]
        self.save('launch-ancestry.json', ancestors)
        self.p.independent_ancestors(ancestors)
        self.say('请保持此验收窗口打开，完全退出Codex。最多等待10分钟；不会替你结束任何程序。')
        self.say('Docker、WSL和代理保持运行；结束前请勿重开Codex。Ctrl+C只停止后续阶段。')
        started, quiet, last_log = time.monotonic(), 0, -10.0
        samples = []
        while True:
            current = self.codex_processes()
            now = time.monotonic()
            samples.append({'utc': self.utc(), 'elapsed_ms': int((now - started) * 1000),
                            'remaining': [{'pid': r['pid'], 'name': r['name'], 'role': r['role']} for r in current]})
            quiet = quiet + 1 if not current else 0
            if quiet >= 2:
                self.save('Codex-exit-observations.json', samples)
                self.verify_Docker_survival('Docker-after-Codex-exit.json')
                self.save('Docker-Codex-exit-survival.json', {
                    'utc': self.utc(), 'accepted': True,
                    'same_original_PID_creation_and_executable': True,
                    'no_Docker_or_WSL_start_restart_or_configuration_change': True})
                self.say('已观察到Codex退出，原Docker主进程及后端仍存活。')
                return
            if self.stop_after_phase or (self.out / 'STOP_AFTER_PHASE').exists():
                self.save('Codex-exit-observations.json', samples)
                raise self.p.Stop('Operator stopped before dispatch.')
            if now - started >= self.plan['wait_for_Codex_exit_seconds']:
                self.save('Codex-exit-observations.json', samples)
                raise self.p.Stop('Codex/tool processes still present after wait window; none forcibly stopped.')
            if now - started - last_log >= 10:
                self.say('等待Codex退出，当前仍有%d个界面/工具进程。' % len(current))
                last_log = now - started
            time.sleep(2)

    def dispatch_gate(self, phase):
        self.p.require(not self.stop_after_phase and not (self.out / 'STOP_AFTER_PHASE').exists(),
                       'Operator requested no further phases.')
        current = self.codex_processes()
        self.p.require(not current, 'Codex was reopened; no new phase dispatched.')
        available = self.psutil.virtual_memory().available
        row = {'utc': self.utc(), 'phase': phase, 'available_RAM_bytes': available,
               'minimum_RAM_bytes': self.p.MIN_RAM, 'available_RAM_GiB': available / 1073741824,
               'Codex_processes': current}
        self.save('gates/' + phase + '.json', row)
        self.p.memory_gate(available)
        self.verify_Docker_survival('gates/' + phase + '-Docker.json')
        self.p.require('dockerDesktopLinuxEngine' in os.listdir('\\\\.\\pipe\\'),
                       'Existing Docker Linux engine pipe absent; launcher will not start/restart it.')
        self.p.require(self.calls + self.p.CAPS[phase] <= self.p.MAX_CHAIN_CALLS, 'insufficient remaining D90 Docker reserve')
        self.p.require(phase != 'Materialize' or self.builds == 0, 'no automatic second build')
        self.say('内存门通过：%.2fGiB；准备%s。' % (available / 1073741824, phase))

    def load_frozen_verifiers(self):
        sys.path.insert(0, str(ROOT))
        from verification.e1_acceptance_v18 import collect_once as C, receipts as R
        self.C, self.R = C, R
        author, plan, inventory, profile = R.load_inputs(ROOT, self.p.AUTHOR_SHA)
        self.p.require(profile['host']['minimum_windows_available_ram'] == self.p.MIN_RAM
                       and profile['limits']['method_seconds'] == 5
                       and {k: profile['phase_limits'][k]['docker_calls'] for k in self.p.PHASES} == self.p.CAPS,
                       'frozen profile threshold/caps changed')
        self.inventory, self.profile = inventory, profile

    def native_location(self, phase):
        return ROOT / 'runtime/e1_acceptance_v18' / self.p.RUN_IDS[phase]

    def untouched_run_paths(self):
        names = [str(self.native_location(p)) for p in self.p.PHASES]
        names.append(str(ROOT / 'runtime/d90/i19-concentrated-20261102-v1/d90-materialize-v18-01-outer'))
        for path in names:
            self.p.require(not Path(path).exists(), 'Original/new Run already exists. Never replace or replay: ' + path)
        self.p.require(not (ROOT / self.plan['future_native_approval']).exists(), 'native approval path already exists')

    def argv(self, phase):
        if phase == 'Materialize':
            saved = self.p.read_json(ROOT / self.plan['saved_materialize_plan'])
            return saved['argv']
        approval = ROOT / self.plan['future_native_approval']
        args = [str(ROOT / 'env/d2/Scripts/python.exe'), '-I', '-S', '-B', '-X', 'utf8',
                str(ROOT / 'verification/e1_acceptance_v18/collect_once.py'), '--host-phase', phase,
                '--root', str(ROOT), '--run-id', self.p.RUN_IDS[phase], '--author-sha', self.p.AUTHOR_SHA,
                '--plan', str(ROOT / '规划/冻结计划/D59_E1_environment_acceptance_plan_v1.json'),
                '--approval-file', str(approval), '--approval-sha', self.p.sha_file(approval),
                '--materialized-binding', str(self.native_location('Materialize') / 'materialized-binding.json')]
        if phase == 'Engine80':
            args.extend(['--public-receipt', str(self.native_location('Public100') / 'closeout.json')])
        return args

    def account(self, phase, close):
        folder = self.native_location(phase)
        commands = [self.p.read_json(p) for p in sorted((folder / 'commands').glob('*.process.json'))]
        calls, builds = 0, 0
        for command in commands:
            op = self.C.A.command_operation(command['argv'], self.profile['docker_selection'])
            if op is not None:
                calls += 1
                builds += int(op[:2] == ['buildx', 'build'])
        maximum = self.p.CAPS[phase]
        frame_valid = (type(close) is dict and close.get('schema') == 'e1-engineering-closeout/1'
                       and close.get('phase') == phase and close.get('run_id') == self.p.RUN_IDS[phase]
                       and close.get('author_sha256') == self.p.AUTHOR_SHA)
        known = close.get('docker_calls_attempted') if type(close) is dict else None
        exact = frame_valid and type(known) is int and calls <= known <= maximum
        if exact:
            charged = known
        else:
            charged = maximum
            self.charge_is_upper_bound = True
        if not exact and phase == 'Materialize':
            builds = 1
            self.charge_is_upper_bound = True
        self.p.require(builds <= (1 if phase == 'Materialize' else 0), 'unexpected build beyond phase scope')
        # A phase's full frozen cap was reserved before spawning. Only evidence
        # can reduce that conservative charge; parsing failure leaves it reserved.
        self.calls += charged - maximum
        self.builds += builds - int(phase == 'Materialize')
        if exact:
            self.unsettled_phases.discard(phase)
        self.charge_is_upper_bound = bool(self.unsettled_phases)
        self.p.budget(self.calls, self.builds)
        return {'recorded_Docker_commands': calls, 'closeout_reported_calls': known,
                'charged_calls': charged, 'builds_observed_or_reserved_if_unknown': builds,
                'charge_is_conservative_upper_bound': self.charge_is_upper_bound}

    def run_phase(self, phase):
        self.dispatch_gate(phase)
        folder = self.out / phase
        folder.mkdir(exist_ok=False)
        argv = self.argv(phase)
        self.save(phase + '/dispatch.json', {'utc': self.utc(), 'argv': argv,
                  'reserved_Docker_cap': self.p.CAPS[phase], 'no_auto_retry': True})
        started = time.monotonic()
        row = {'phase': phase, 'argv': argv, 'exit_seen': False, 'exit_code': None, 'accepted': False,
               'cleanup_state': 'not_observed', 'started_utc': self.utc()}
        self.phases.append(row)
        close = None
        timed_out = False
        self.calls += self.p.CAPS[phase]
        self.builds += int(phase == 'Materialize')
        self.unsettled_phases.add(phase)
        self.charge_is_upper_bound = True
        self.save(phase + '/budget-reservation.json',
                  {**self.p.budget(self.calls, self.builds), 'phase': phase, 'reservation_not_actual_spend': True})
        with (folder / 'stdout.bin').open('xb') as so, (folder / 'stderr.bin').open('xb') as se:
            try:
                child = subprocess.Popen(argv, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=so, stderr=se,
                                         creationflags=subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW)
            except OSError:
                # Popen did not create a child; this phase could not spend Docker/build budget.
                self.calls -= self.p.CAPS[phase]
                self.builds -= int(phase == 'Materialize')
                self.unsettled_phases.discard(phase)
                self.charge_is_upper_bound = bool(self.unsettled_phases)
                row['cleanup_state'] = 'child_not_created'
                raise
            self.active = child
            row['pid'] = child.pid
            try:
                creation = self.psutil.Process(child.pid).create_time()
            except (self.psutil.NoSuchProcess, self.psutil.AccessDenied):
                creation = None  # Never kill by this PID; actual Popen wait/returncode is authoritative.
            self.save(phase + '/original-process-identity.json',
                      {'pid': child.pid, 'create_time': creation, 'argv': argv})
            deadline = started + self.plan['outer_timeout_seconds'][phase]
            while child.poll() is None and time.monotonic() < deadline:
                if self.stop_after_phase or (self.out / 'STOP_AFTER_PHASE').exists():
                    self.stop_after_phase = True
                time.sleep(0.25)
            if child.poll() is None:
                timed_out = True
                row['failure'] = 'Outer observation timeout; original native observer not killed; resource state unknown.'
                row['cleanup_state'] = 'unknown'
            else:
                row.update(exit_seen=True, exit_code=child.returncode)
                self.active = None
        row['elapsed_ms'] = int((time.monotonic() - started) * 1000)
        row['ended_utc'] = self.utc()
        if not timed_out:
            row['stdout_ref'] = self.p.ref(ROOT, folder / 'stdout.bin')
            row['stderr_ref'] = self.p.ref(ROOT, folder / 'stderr.bin')
            cp = self.native_location(phase) / 'closeout.json'
            if cp.is_file():
                try:
                    close = self.p.read_json(cp)
                except BaseException:
                    row['cleanup_state'] = 'unknown'
                    self.save(phase + '/outer-process.json', row)
                    raise
                row['native_closeout_ref'] = self.p.ref(ROOT, cp)
                if type(close) is not dict:
                    row['cleanup_state'] = 'unknown'
                    self.save(phase + '/outer-process.json', row)
                    raise self.p.Stop('Native closeout must be an object.')
                row['cleanup_state'] = 'unknown' if close.get('execution_or_cleanup_unknown') is not False else 'closed_observed'
            else:
                row['cleanup_state'] = 'unknown'
        if close is not None:
            try:
                self.p.verify_refs(self.native_location(phase), close['files'])
            except BaseException:
                row['cleanup_state'] = 'unknown'
                self.save(phase + '/outer-process.json', row)
                raise
        row['budget_observation'] = self.account(phase, close)
        self.save(phase + '/outer-process.json', row)
        self.p.require(not timed_out, row.get('failure'))
        self.p.require(close is not None, 'Native closeout missing; no further phase.')
        self.p.phase_gate(close, phase, row['exit_code'], self.materialized_sha)
        self.verify_phase_artifacts(phase, close)
        row['accepted'] = True
        self.save(phase + '/accepted.json', {'utc': self.utc(), 'native_closeout_ref': row['native_closeout_ref'],
                  'whole_phase_accepted': True, 'original_method_limit_ms': 5000})
        self.say(phase + '通过；原件已保存。')

    def verify_phase_artifacts(self, phase, close):
        root = self.native_location(phase)
        if phase == 'Materialize':
            path = root / 'materialized-binding.json'
            self.materialized_sha = self.p.sha_file(path)
            binding = self.p.read_json(path)
            self.p.require(binding['author_sha256'] == self.p.AUTHOR_SHA and binding['d59_sha256'] == self.p.D59_SHA,
                           'wrong materialized source')
            self.p.require(close['result']['materialized_binding']['sha256'] == self.materialized_sha,
                           'actual materialized bytes not closed out')
            self.p.require(binding['preflight']['info']['ID'] == self.plan['expected_engine_ID'], 'different Docker engine')
            self.p.verify_refs(root, binding['files'])
            harness = self.p.read_json(root / binding['harness8']['observations']['path'])
            self.p.methods_gate(self.R.suite_ids(self.inventory, 'harness8'), harness['methods'], 8)
            abi = self.C.verify_saved_run(root, 'abi', self.p.RUN_IDS[phase], [], binding['image_id'],
                                          self.profile['docker_selection'], binding['worker_identity'])
            self.p.require(abi['abi']['accepted'] is True, 'ABI not accepted')
            # This is a machine binding of the prior explicit D90 authority, not an invented approval.
            original = self.p.read_json(ROOT / self.plan['original_D90_approval'])
            value = {**original, 'phases': ['Public100', 'Engine80'],
                     'run_ids': {k: self.p.RUN_IDS[k] for k in ('Public100', 'Engine80')},
                     'materialized_binding_sha256': self.materialized_sha}
            permission = self.p.owned(ROOT, self.plan['future_native_approval'])
            with permission.open('x', encoding='utf-8', newline='\n') as f:
                json.dump(value, f, ensure_ascii=False, sort_keys=True, indent=2); f.write('\n')
                f.flush(); os.fsync(f.fileno())
            self.save('actual-materialized-binding.json', {'actual_ref': self.p.ref(ROOT, path),
                      'new_native_approval_ref': self.p.ref(ROOT, permission),
                      'source_D90_approval_ref': self.p.ref(ROOT, ROOT / self.plan['original_D90_approval']),
                      'D100_user_launch_scope_ref': self.p.ref(ROOT, PLAN)})
        else:
            suite = 'public100' if phase == 'Public100' else 'engine80'
            binding = self.p.read_json(self.native_location('Materialize') / 'materialized-binding.json')
            observed = self.C.verify_saved_run(root, suite, self.p.RUN_IDS[phase], self.R.suite_ids(self.inventory, suite),
                                              binding['image_id'], self.profile['docker_selection'], binding['worker_identity'])
            self.p.methods_gate(self.R.suite_ids(self.inventory, suite), observed['methods'], 100 if suite == 'public100' else 80)
            self.observations[suite] = {**observed, 'whole_suite_accepted': True,
                'source_refs': [self.p.ref(ROOT, root / (suite + '-observations.json')),
                                self.p.ref(ROOT, root / (suite + '-process.json'))]}

    def retain_partial_observations(self):
        if not self.R:
            return
        for phase, suite in (('Public100', 'public100'), ('Engine80', 'engine80')):
            if suite in self.observations:
                continue
            if self.active is not None and any(r.get('phase') == phase and not r.get('exit_seen') for r in self.phases):
                continue  # Active streams are not immutable historical evidence.
            folder = self.native_location(phase)
            process_path = folder / (suite + '-process.json')
            if not process_path.is_file():
                continue
            try:
                process = self.p.read_json(process_path)
                saved = process['attach_process']['stdout_ref']
                self.p.verify_refs(folder, [saved])
                ledger = self.R.EventLedger(self.p.RUN_IDS[phase], suite, self.R.suite_ids(self.inventory, suite))
                error = None
                with (folder / saved['path']).open('rb') as stream:
                    for line in stream:
                        try:
                            ledger.feed(line, now=0)
                        except BaseException as exc:
                            error = str(exc)
                            break
                rows = list(ledger.rows)
                if ledger.active:
                    rows.append({'id': ledger.active['id'], 'status': 'incomplete_or_rejected',
                                 'reason': error or 'method not closed in retained stream'})
                self.observations[suite] = {'methods': rows, 'whole_suite_accepted': False,
                    'reason': 'failed_phase_partial_original_stream_not_full_acceptance',
                    'stream_replay_error': error, 'source_refs': [self.p.ref(ROOT, process_path), saved]}
            except BaseException as exc:
                self.save('partial-' + suite + '-unavailable.json', {'reason': str(exc), 'no_grade_inferred': True})

    def finish(self):
        self.retain_partial_observations()
        inventory = self.p.read_json(ROOT / self.plan['original_inventory'])
        old = self.p.read_json(ROOT / self.plan['old_comparison'])
        self.save('unit-comparison.json', self.p.make_comparison(inventory, old, self.observations))
        budget = {**self.p.budget(self.calls, self.builds),
                  'charges_are_conservative_upper_bounds_if_observation_missing': self.charge_is_upper_bound,
                  'reserved_maximum_current_chain': 48, 'extra_build_not_automatically_used': True}
        self.save('budget-final.json', budget)
        cleanup_unknown = self.active is not None or any(r.get('cleanup_state') == 'unknown' for r in self.phases)
        if cleanup_unknown:
            self.status = 'execution_or_cleanup_unknown'
        value = {'schema': 'd100-independent-execution-result/2', 'version': self.p.VERSION,
                 'ended_utc': self.utc(), 'status': self.status, 'detail': self.detail, 'phases': self.phases,
                 'execution_or_cleanup_unknown': cleanup_unknown, 'budget': budget,
                 'all_original100_80_accepted': self.status == 'passed', 'actual_materialized_SHA256': self.materialized_sha,
                 'no_old_result_inheritance': True, 'no_auto_retry_or_budget_extension': True,
                 'no_app_kills_restarts_global_settings_changes_or_model_calls': True}
        self.save('result.json', value)
        text = ('D90独立验收结果：' + self.status + '\n' + self.detail + '\n'
                + '原100/80全部接纳：' + str(value['all_original100_80_accepted']) + '\n'
                + '资源状态未知：' + str(cleanup_unknown) + '\n'
                + 'D90 Docker：%d/90；构建：%d/2\n' % (budget['D90_Docker_used'], budget['D90_builds_used'])
                + '结果：' + str(self.out / 'result.json') + '\n'
                + '逐单元新旧对比：' + str(self.out / 'unit-comparison.json') + '\n'
                + '请重开Codex，把本目录交给M读取；不要再次双击重跑。\n')
        self.save('SUMMARY.txt', text.encode('utf-8'), raw=True)
        self.say(text)
        self.save('FINISHED.json', {'status': self.status, 'safe_to_reopen_Codex_as_finished': not cleanup_unknown,
                  'if_unknown_reopen_only_for_recovery_not_to_assume_tests_finished': cleanup_unknown})
        if cleanup_unknown:
            return 3
        return 0 if self.status == 'passed' else 2

    def run(self):
        try:
            self.user_environment()
            self.load_host_observer()
            signal.signal(signal.SIGINT, self.handle_interrupt)
            if hasattr(signal, 'SIGBREAK'):
                signal.signal(signal.SIGBREAK, self.handle_interrupt)
            self.untouched_run_paths()
            self.bind_Docker_before_exit()
            self.wait_for_codex_exit()
            self.load_frozen_verifiers()
            for phase in self.p.PHASES:
                self.run_phase(phase)
            self.status, self.detail = 'passed', '当前rc10/v18构建、ABI、原100/80及原资源退出/移除原件均接纳；旧结果保留。'
        except BaseException as exc:
            self.status = 'failed' if self.phases else 'blocked'
            self.detail = type(exc).__name__ + ': ' + str(exc)
            self.save('failure-original.txt', traceback.format_exc().encode('utf-8'), raw=True)
            self.say('停止推进：' + self.detail)
        return self.finish()



def print_existing_output(policy, plan):
    output = policy.owned(ROOT, plan['output'])
    if not output.exists():
        return False
    print('本次启动器已有记录，不会覆盖或重新派发：' + str(output), flush=True)
    summary = output / 'SUMMARY.txt'
    if summary.is_file() and summary.stat().st_size <= 65536:
        print(summary.read_text(encoding='utf-8', errors='replace'), flush=True)
    else:
        print('尚无完整SUMMARY；可能仍运行或曾中断。重开Codex核查，不要删除目录。', flush=True)
    return True

def main():
    parser = argparse.ArgumentParser(description='One-shot independent D90 chain; no default dispatch.')
    parser.add_argument('--binding-sha', required=True)
    parser.add_argument('--run', action='store_true', required=True)
    args = parser.parse_args()
    policy, plan, _ = bootstrap(args.binding_sha)
    if print_existing_output(policy, plan):
        return 2
    try:
        return Session(policy, plan).run()
    except FileExistsError:
        print('另一个启动器已占用本次目录；未覆盖、未自动换编号或重试。', flush=True)
        print_existing_output(policy, plan)
        return 2


if __name__ == '__main__':
    try:
        sys.exit(main())
    except BaseException as error:
        if isinstance(error, SystemExit):
            raise
        print('启动器未派发或无法收尾：' + str(error), file=sys.stderr, flush=True)
        traceback.print_exc(file=sys.stderr)
        sys.exit(1)
