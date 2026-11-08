"""Bounded SD12/reforder integration; not a second user launcher."""
from pathlib import Path
from datetime import datetime, timezone
import argparse
import json
import sys
import time
import traceback

if __package__ in (None, ''):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.e2b_native_v4.common import ROOT, HOME as OLD, read, write, ref, verify, hashfile, require, utc
from tools.e2b_native_v4 import driver as original
from tools.e2b_native_v4.repair_session import CheckedSession
from tools.e2b_native_v4.materials import make_case
from verification.e2b_acceptance_v2.policy import DockerPolicy
from verification.e2b_acceptance_v2.policy import Ledger
from verification.e2b_acceptance_v2.resources import WindowsJob

HOME = ROOT / 'runtime/d107/completion-repair-20261103-v1'
PROJECT = HOME / 'context/project'
IMAGE = 'sha256:33ea05663a0b1918b4dbcd22bb62c353217928a5a8e8535f9bc6b72189926c30'


def frozen_inputs():
    p = read(OLD / 'prepared.json')
    for row in p['protected_inputs'] + p['tool_sources']:
        verify(ROOT, row)
    for row in p['image_members']:
        verify(OLD / 'context/project', row)
    for key in ('scope', 'source_manifest', 'prior_materialized', 'prior_native', 'old_R1'):
        verify(ROOT, p[key])
    require(hashfile(original.DOCKER) == p['Docker_executable']['sha256'], 'Exact Docker executable changed')
    return p


def budget():
    scope = read(HOME / 'scope.json')
    elapsed = (datetime.now(timezone.utc) - datetime.fromisoformat(scope['created_utc'])).total_seconds()
    require(elapsed < scope['minutes_max'] * 60, 'Corrective task deadline reached')
    return Ledger(HOME, {'docker': scope['Docker_max']}, wall_seconds=scope['minutes_max'] * 60)


def memory(path):
    return original.memory_gate(path)


def wait_host_ready(path, ledger, case_seconds=0, *, observe=None, sleep=None, save=None):
    """Queue before a subject, keeping the original phase/physical-resource caps."""
    observe = observe or original.windows_host_resources
    sleep, save = sleep or time.sleep, save or write
    rows = []
    deadline = ledger.started + ledger.wall - max(15, case_seconds)
    ready = False
    try:
        while ledger.clock() < deadline:
            value = observe(HOME)
            rows.append({'elapsed': ledger.clock() - ledger.started, **value})
            if value['windows_available_bytes'] >= 4294967296 and value['volume_free_bytes'] >= 4294967296:
                ready = True
                return
            sleep(min(2, max(0, deadline - ledger.clock())))
        raise RuntimeError('Original resource gate unavailable within remaining phase budget; no subject started')
    finally:
        save(path, {'samples': rows, 'ready': ready, 'started_subject': False,
                    'original_4GiB_unchanged': True, 'wait_counts_in_original_phase': True})


def prepared():
    """Validate the new integration without resuming an older execution grant."""
    p = frozen_inputs()
    budget()
    projection = read(HOME / 'projection-r2.json')
    verify(ROOT, projection['replacement']['author'])
    verify(ROOT, projection['base_projection'])
    verify(ROOT, projection['base_manifest'])
    verify(ROOT, projection['E_release'])
    for replacement in projection['additional_replacements']:
        verify(ROOT, replacement['previous'])
        verify(ROOT, replacement['author'])
    for member in projection['new_author_members']:
        verify(ROOT, member)
    verify(ROOT, projection['source_manifest'])
    for row in projection['members']:
        verify(PROJECT, row)
    engineering = read(HOME / 'engineering-03/method-results.json')
    require(engineering['planned'] == engineering['started'] == engineering['passed'] == 32
            and all(row['status'] == 'passed' for row in engineering['methods']),
            'Completion32 engineering prerequisite missing')
    return {**p, 'scope': ref(HOME / 'scope.json'),
            'source_manifest': projection['source_manifest'], 'image_members': projection['members']}


def issue_cases(run, p):
    inv = read(ROOT / 'verification/e2b_acceptance_v2/case_inventory.json')
    cases = {}
    for name, key in [('R2-P', 'R2_P'), ('R2-O', 'R2_O'), ('R2-E', 'R2_E')]:
        directory = run / 'approved' / name
        directory.mkdir(parents=True, exist_ok=False)
        bootstrap = {'schema': 'e2b.suite-bootstrap/1', 'case': name, 'method_ids': inv[key]}
        if name == 'R2-P': bootstrap['probe_scripts'] = inv['R2_P_probe_scripts']
        if name == 'R2-E':
            bootstrap['probe_specs'] = [read(ROOT / ('runtime/d75/R1-01/probe-' + str(i) + '.json')) for i in range(2)]
        write(directory / 'bootstrap.json', bootstrap)
        cases[name] = {'bootstrap': ref(directory / 'bootstrap.json')}
    source_set = (PROJECT / 'd103-source-set.json').read_bytes()
    wheels = sorted((original.PRIOR / 'wheels').glob('*.whl'))
    require(len(wheels) == 2, 'Only original exact native wheels')
    for item in read(ROOT / 'verification/e2b_acceptance_v2/fixtures/supervision_cases.json')['scenarios']:
        directory = run / 'approved' / item['id']
        make_case(directory, item['id'], item['fault'], source_set, wheels, read(HOME / 'scope.json'))
        cases[item['id']] = {'bootstrap': ref(directory / 'bootstrap.json')}
        # The return value contains file references, not the temporary protocol
        # graphs built by make_case. Collect only this process's unreachable data.
        import gc
        gc.collect()
    return cases


class RepairOverlayPolicy(DockerPolicy):
    def create(self, case, *, image, inputs, output, bootstrap_sha):
        args = list(super().create(case, image=image, inputs=inputs, output=output, bootstrap_sha=bootstrap_sha))
        index = args.index(image)
        return tuple(args[:index] + ['--mount', 'type=bind,source=' + str(PROJECT)
                     + ',target=/opt/project,readonly', '--entrypoint', 'python', image,
                     '-I', '-S', '-B', '-X', 'utf8', '/opt/project/verification/e2b_acceptance_v2/run_once.py']
                     + args[index + 1:])


class PatchedSession(CheckedSession):
    def __init__(self, run, spec, ledger, save):
        super().__init__(run, spec, ledger, save)
        self.policy = RepairOverlayPolicy(spec['docker_executable'], spec['owner'])

    def preflight(self):
        wait_host_ready(self.run / 'readiness-before-preflight.json', self.ledger)
        return super().preflight()

    def run_case(self, case, inputs, bootstrap_sha, *, seconds, cancel_bytes=None, fault=None):
        self.policy.container(case)
        wait_host_ready(self.run / ('readiness-before-' + case + '.json'), self.ledger, seconds)
        return super().run_case(case, inputs, bootstrap_sha, seconds=seconds,
                                cancel_bytes=cancel_bytes, fault=fault)


def call(ledger, run, key, args, seconds=20):
    argv = [str(original.DOCKER), '--context', 'desktop-linux', *map(str, args)]
    ledger.reserve(run.name + '-' + key, 'docker', argv, cleanup=key.startswith('cleanup') or key in ('remove', 'absent', 'scope'))
    receipt = WindowsJob(run, write).execute(key, argv, timeout=seconds,
                                          memory=None, active=None, native_total=None)
    require(receipt['root_exited'] and receipt['tree_empty'] and receipt['handles_closed']
            and receipt['stop_reason'] is None, 'Docker transport not settled: ' + key)
    log = run / 'processes' / key
    return receipt, (log / 'stdout.bin').read_bytes(), (log / 'stderr.bin').read_bytes()


def owned(value, cid, owner):
    require(value['Id'] == cid and value['Config']['Labels'].get('e2b.owner') == owner,
            'Original diagnostic container identity differs')
    return value


def native(mode):
    require(mode == 'verify-abi', 'Only the current combined-source ABI is approved here')
    frozen_inputs()
    run = HOME / (mode + '-02')
    run.mkdir(exist_ok=False)
    try:
        memory(run / 'host-memory.json')
        ledger = budget()
    except BaseException:
        write(run / 'result.json', {'status': 'blocked', 'native_dispatched': False,
              'cleanup_unknown': False, 'original_error': traceback.format_exc(), 'ended_utc': utc()})
        return 1
    owner = 'e2b-d107-completion-' + mode + '-02'
    project = OLD / 'context/project' if mode == 'diagnose-old' else PROJECT
    output = run / 'output'; output.mkdir()
    inputs = HOME / 'worker'; inputs.mkdir(exist_ok=True)
    require((inputs / 'worker.py').is_file(), 'Authored diagnostic worker missing')
    cid, removed = None, False
    result = {'mode': mode, 'status': 'failed', 'old_result_mutated': False}
    try:
        args = ['create', '--pull', 'never', '--name', owner, '--label', 'e2b.owner=' + owner,
                '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
                '--user', '10001:10001', '--memory', '1073741824', '--memory-swap', '1073741824',
                '--cpus', '2', '--pids-limit', '64', '--tmpfs', '/scratch:rw,noexec,nosuid,size=134217728,uid=10001,gid=10001',
                '--mount', 'type=bind,source=' + str(project) + ',target=/opt/project,readonly',
                '--mount', 'type=bind,source=' + str(inputs) + ',target=/approved,readonly',
                '--mount', 'type=bind,source=' + str(output) + ',target=/evidence',
                '--entrypoint', 'python', IMAGE, '-I', '-S', '-B', '-X', 'utf8', '/approved/worker.py', mode]
        receipt, stdout, _ = call(ledger, run, 'create', args)
        require(receipt['exit_code'] == 0, 'Container create failed')
        cid = stdout.decode('ascii').strip()
        require(len(cid) == 64 and all(c in '0123456789abcdef' for c in cid), 'Exact CID required')
        result['container_id'] = cid
        receipt, stdout, _ = call(ledger, run, 'inspect-created', ['container', 'inspect', cid])
        require(receipt['exit_code'] == 0, 'Created container inspection failed')
        owned(json.loads(stdout)[0], cid, owner)
        receipt, _, _ = call(ledger, run, 'start', ['start', cid])
        require(receipt['exit_code'] == 0, 'Container start failed')
        deadline = time.monotonic() + 10
        while not (output / 'kernel.json').is_file() and time.monotonic() < deadline:
            time.sleep(.02)
        kernel = read(output / 'kernel.json')
        require(kernel['linux_available_bytes'] >= 2147483648 and kernel['memory.max'] == '1073741824'
                and kernel['pids.max'] == '64' and kernel['cpu.max'].split() == ['200000', '100000'],
                'Original physical Linux/cgroup gate failed')
        write(run / 'kernel-observation.json', kernel)
        (output / 'release.signal').write_bytes(b'one-authorized-diagnostic\n')
        receipt, stdout, _ = call(ledger, run, 'wait', ['wait', cid], 245 if mode == 'regress-patch' else 60)
        require(receipt['exit_code'] == 0, 'Container wait did not settle')
        code = int(stdout)
        receipt, stdout, _ = call(ledger, run, 'inspect-exit', ['container', 'inspect', cid])
        require(receipt['exit_code'] == 0, 'Container exit inspection failed')
        state = owned(json.loads(stdout)[0], cid, owner)['State']
        require(not state['Running'] and state['Pid'] == 0 and state['ExitCode'] == code, 'Original exit unknown')
        result.update(exit_code=code, state=state)
        if mode == 'diagnose-old':
            result['diagnostic_reproduced'] = code == 139 and not state['OOMKilled']
            result['status'] = 'reproduced' if result['diagnostic_reproduced'] else 'not_reproduced'
        elif mode == 'regress-patch':
            inv = read(ROOT / 'verification/e2b_acceptance_v2/case_inventory.json')['R2_O']
            methods = read(output / 'method-results.json')
            require(code == 0 and methods['planned'] == methods['started'] == methods['passed'] == 36
                    and [r['id'] for r in methods['methods']] == inv
                    and all(r['status'] == 'passed' for r in methods['methods']), 'Original36 regression failed')
            result.update(status='passed', methods=ref(output / 'method-results.json'))
        else:
            abi = read(output / 'abi.json')
            projection = read(HOME / 'projection-r2.json')
            checks = read(output / 'reference-order/method-results.json')
            require(code == 0 and abi['status'] == 'passed'
                    and abi['image_sources'] == projection['members']
                    and abi['source_manifest_sha256'] == projection['source_manifest']['sha256']
                    and checks['planned'] == checks['started'] == checks['passed'] == 7
                    and all(row['status'] == 'passed' for row in checks['methods']),
                    'Actual repaired source/ABI identity mismatch')
            extra = read(output / 'completion/method-results.json')
            require(extra['planned'] == extra['started'] == extra['passed'] == 8
                    and all(row['status'] == 'passed' for row in extra['methods']), 'New native completion positives/negatives failed')
            result['completion_checks'] = ref(output / 'completion/method-results.json')
            result.update(status='passed', actual_ABI=ref(output / 'abi.json'),
                          reference_order_checks=ref(output / 'reference-order/method-results.json'))
    except BaseException:
        result['original_error'] = traceback.format_exc()
    finally:
        if cid:
            try:
                receipt, stdout, _ = call(ledger, run, 'cleanup-owner', ['container', 'inspect', cid])
                require(receipt['exit_code'] == 0, 'Cleanup ownership unavailable')
                state = owned(json.loads(stdout)[0], cid, owner)['State']
                if state['Running']:
                    receipt, _, _ = call(ledger, run, 'cleanup-kill', ['kill', cid])
                    require(receipt['exit_code'] == 0, 'Exact owned kill failed')
                    receipt, stdout, _ = call(ledger, run, 'cleanup-exit', ['container', 'inspect', cid])
                    state = owned(json.loads(stdout)[0], cid, owner)['State']
                require(not state['Running'] and state['Pid'] == 0, 'Original worker still running')
                receipt, _, _ = call(ledger, run, 'remove', ['rm', cid])
                require(receipt['exit_code'] == 0, 'Original CID removal failed')
                receipt, stdout, stderr = call(ledger, run, 'absent', ['container', 'inspect', cid])
                removed = receipt['exit_code'] == 1 and json.loads(stdout) == [] and cid.encode('ascii') in stderr and b'No such container' in stderr
                require(removed, 'Original CID absence not verified')
                receipt, stdout, _ = call(ledger, run, 'scope', ['ps', '--all', '--filter', 'label=e2b.owner=' + owner, '--format', '{{json .}}'])
                require(receipt['exit_code'] == 0 and not stdout.strip(), 'Owned scope not empty')
            except BaseException:
                result['cleanup_error'] = traceback.format_exc()
        result.update(removed_and_absent=removed, cleanup_unknown=bool(cid and not removed), ended_utc=utc(),
                      Docker_task_total=ledger.counts.get('docker', 0))
        write(run / 'result.json', result)
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result['status'] in ('reproduced', 'passed') and not result['cleanup_unknown'] else 1


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--mode', choices=('verify-abi',), required=True)
    sys.exit(native(parser.parse_args().mode))
