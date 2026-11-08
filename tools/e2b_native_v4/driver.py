"""Explicit D103 execution using the accepted image and an exact readonly overlay."""
from pathlib import Path
import argparse
from dataclasses import replace
from datetime import datetime, timezone
import json
import os
import shutil
import sys
import time
import traceback
from types import MappingProxyType

if __package__ in (None, ''):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.e2b_native_v4.common import (
    ROOT, HOME, PRIOR, DOCKER, PRIOR_ENGINE, MATERIAL_SHA, VERSION, WINDOWS_RAM,
    require, ref, verify, read, write, raw, hashfile, utc, verify_methods,
    verify_prerequisites, verify_surviving_inputs)
from verification.e2b_acceptance_v2.policy import Ledger, DockerPolicy, Denied
from verification.e2b_acceptance_v2.resources import WindowsJob, DockerSession, windows_host_resources
from verification.e2b_acceptance_v2.receipts import RunContext
from verification.e2b_acceptance_v2 import run_once as original

PREPARED = HOME / 'prepared.json'


def memory_gate(destination):
    value = windows_host_resources(HOME)
    write(destination, value)
    require(value['windows_available_bytes'] >= WINDOWS_RAM
            and value['volume_free_bytes'] >= WINDOWS_RAM, 'Original host memory/disk gate not met')
    return value


def prepare():
    require(not PREPARED.exists(), 'Preparation already frozen; read it, do not repeat')
    HOME.mkdir(parents=True, exist_ok=True)
    binding, previous = verify_prerequisites()
    old_plan = read(ROOT / 'runtime/d75/R1-01/plan.json')
    protected = {x['path']: x for x in old_plan['inputs']}
    for x in previous['members']:
        protected[x['path']] = x
    for entry in protected.values():
        verify(ROOT, entry)
    project = HOME / 'context/project'
    project.mkdir(parents=True, exist_ok=False)
    mapped = []
    # Start with the exact original100/80-accepted E1/runtime sources, not the
    # older root implementation. Never overwrite these with a D75-era copy.
    for entry in binding['files']:
        if entry['path'].startswith('context/project/'):
            source = verify(PRIOR, entry)
            relative = entry['path'][len('context/project/'):]
            target = project / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
            mapped.append({'image_path': relative, 'source': ref(source)})
    inventory = read(ROOT / 'verification/e2b_acceptance_v2/case_inventory.json')
    candidates = set(inventory['required_code_paths']) | set(protected)
    for prefix in ['security_engine/semantics', 'engine_protocol/semantic', 'engine_protocol/semantic_revision1',
                   'verification/semantic_protocol_v1', 'verification/semantic_revision1',
                   'verification/e2b_acceptance_v2', 'tools/e2b_native_v4']:
        for path in (ROOT / prefix).rglob('*'):
            if path.is_file() and '__pycache__' not in path.parts and path.suffix != '.pyc':
                candidates.add(path.relative_to(ROOT).as_posix())
    for path in (ROOT / 'verification/security_engine_v2').rglob('*'):
        if path.is_file() and '__pycache__' not in path.parts and path.suffix != '.pyc':
            candidates.add(path.relative_to(ROOT).as_posix())
    for relative in sorted(candidates):
        if relative.startswith(('runtime/', 'env/', '规划/')):
            continue
        source, target = ROOT / relative, project / relative
        if not source.is_file() or target.exists():
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        mapped.append({'image_path': relative, 'source': ref(source)})
    members = [ref(path, project) for path in sorted(project.rglob('*')) if path.is_file()]
    require(set(inventory['required_code_paths']).issubset({x['path'] for x in members}),
            'Semantic implementation source closure incomplete')
    manifest = {'schema': 'e2b.implementation-source-set/1', 'composition': 'E2B-D75/1',
                'base_materialized_sha256': MATERIAL_SHA, 'M_adapter': VERSION,
                'members': members, 'overlay_is_readonly': True}
    (project / 'd103-source-set.json').write_bytes(raw(manifest))
    scope = {'schema': 'd103-current-engineering-scope/1', 'created_utc': utc(),
             'user_request_text': '那就按照你这个下一步来',
             'user_followup': '一次补齐必要适配，连续完成这组验收，交出通过或失败的实际结果，然后回到安全分析能力开发。',
             'version': VERSION, 'Docker_max': 240, 'builds_max': 2, 'repair_batches_per_group_max': 3,
             'minutes_max': 60, 'models': 0, 'network': 0, 'production': False,
             'cumulative_accounting_deviation': 'Explicit current engineering only; D73 caps unchanged',
             'same_image_readonly_overlay': True, 'old_sources_or_results_mutable': False}
    write(HOME / 'scope.json', scope)
    tool_sources = [ref(p) for p in sorted((ROOT / 'tools/e2b_native_v4').glob('*.py'))]
    tool_sources.append(ref(ROOT / 'verification/test_d103_native_adapter_v2.py'))
    value = {'schema': 'd103-native-preparation/1', 'version': VERSION, 'created_utc': utc(),
             'image': binding['image_id'], 'source_manifest': ref(project / 'd103-source-set.json'),
             'protected_inputs': list(protected.values()), 'tool_sources': tool_sources,
             'image_members': members, 'source_projection': mapped,
             'prior_materialized': ref(PRIOR / 'materialized-binding.json'),
             'prior_native': ref(ROOT / 'runtime/d100/standalone-run-01/result.json'),
             'old_R1': ref(ROOT / 'runtime/d75/R1-01/result.json'),
             'Docker_executable': {'path': str(DOCKER), 'bytes': DOCKER.stat().st_size, 'sha256': hashfile(DOCKER)},
             'scope': ref(HOME / 'scope.json'), 'new_builds': 0,
             'overlay_note': 'Same accepted immutable runtime image; all /opt/project bytes explicitly remounted read-only and checked before subjects.'}
    write(PREPARED, value)
    print(json.dumps({'prepared': True, 'image': value['image'], 'image_files': len(members),
                      'new_builds': 0, 'Docker_calls': 0}, ensure_ascii=False))


def prepared():
    value = read(PREPARED)
    verify_surviving_inputs(value)
    verify(ROOT, value['scope'])
    verify(ROOT, value['source_manifest'])
    require((datetime.now(timezone.utc) - datetime.fromisoformat(read(HOME / 'scope.json')['created_utc'].replace('Z', '+00:00'))).total_seconds() <= 3600,
            'Current task60min limit reached; no automatic extension')
    verify(ROOT, value['prior_materialized'])
    verify(ROOT, value['prior_native'])
    verify(ROOT, value['old_R1'])
    require(hashfile(DOCKER) == value['Docker_executable']['sha256'], 'Docker executable changed')
    return value


def global_ledger():
    return Ledger(HOME, {'docker': 240}, wall_seconds=3600)


def command(ledger, key, args, *, timeout=20, expected=0, cleanup=False):
    argv = [str(DOCKER), '--context', 'desktop-linux', *map(str, args)]
    ledger.reserve(key, 'docker', argv, cleanup=cleanup)
    receipt = WindowsJob(HOME, write).execute(key, argv, timeout=timeout,
                                            memory=None, active=None, native_total=None)
    write(HOME / ('command-' + key + '.json'), receipt)
    require(receipt['root_exited'] and receipt['tree_empty'] and receipt['handles_closed']
            and receipt['stop_reason'] is None and receipt['exit_code'] == expected,
            'Original Docker command did not settle: ' + key)
    return (HOME / 'processes' / key / 'stdout.bin').read_bytes()


def environment():
    p = prepared()
    require(not (HOME / 'environment.json').exists(), 'Environment already attempted; do not replay')
    write(HOME / 'environment-started.json', {'utc': utc()})
    memory_gate(HOME / 'environment-memory.json')
    ledger = global_ledger()
    info = json.loads(command(ledger, 'env-info', ['info', '--format', '{{json .}}']))
    require(info['ID'] == PRIOR_ENGINE and info['OSType'] == 'linux', 'Original local engine differs')
    inspection = json.loads(command(ledger, 'env-image', ['image', 'inspect', p['image']]))[0]
    require(inspection['Id'] == p['image'] and inspection['Os'] == 'linux'
            and inspection['Architecture'] == 'amd64', 'Same accepted image not present')
    project = HOME / 'context/project'
    name = 'd103-abi-01'
    cid, removed = None, False
    value = {'schema': 'd103-materialized-environment/1', 'status': 'failed',
             'image': p['image'], 'new_builds': 0, 'readonly_overlay': p['source_manifest']}
    try:
        args = ['create', '--pull', 'never', '--name', name, '--label', 'e2b.owner=' + name,
                '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
                '--user', '10001:10001', '--memory', '1073741824', '--memory-swap', '1073741824',
                '--cpus', '2', '--pids-limit', '64', '--mount',
                'type=bind,source=' + str(project) + ',target=/opt/project,readonly',
                '--entrypoint', 'python', p['image'], '-I', '-S', '-B', '-X', 'utf8',
                '/opt/project/tools/e2b_native_v4/bootstrap_abi.py', '--manifest-sha', p['source_manifest']['sha256']]
        cid = command(ledger, 'abi-create', args).decode('ascii').strip()
        require(len(cid) == 64 and all(c in '0123456789abcdef' for c in cid), 'ABI CID')
        value['cid'] = cid
        abi = json.loads(command(ledger, 'abi-start', ['start', '--attach', cid], timeout=30))
        state = json.loads(command(ledger, 'abi-exit', ['inspect', cid]))[0]
        require(state['Id'] == cid and state['Config']['Labels'].get('e2b.owner') == name
                and state['State']['Running'] is False and state['State']['Pid'] == 0
                and state['State']['ExitCode'] == 0 and state['State']['OOMKilled'] is False,
                'Original ABI container exit not verified')
        require(abi['status'] == 'passed' and abi['image_sources'] == p['image_members'],
                'Actual readonly source closure does not match approved source bytes')
        command(ledger, 'abi-remove', ['rm', cid], cleanup=True)
        removed = True
        absent = json.loads(command(ledger, 'abi-absent', ['inspect', cid], expected=1, cleanup=True))
        require(absent == [], 'ABI original CID still present')
        value.update(status='passed', ABI=abi, original_exit=state['State'], removed=True,
                     original_CID_absent=True, source_projection_verified=True,
                     prior_original100_80_ref=p['prior_native'], accepted_base_sources_same_bytes=True)
    except BaseException:
        value['original_error'] = traceback.format_exc()
        if cid and not removed:
            try:
                actual = json.loads(command(ledger, 'abi-cleanup-inspect', ['inspect', cid], cleanup=True))[0]
                require(actual['Id'] == cid and actual['Config']['Labels'].get('e2b.owner') == name,
                        'ABI cleanup owner differs')
                if actual['State']['Running']:
                    command(ledger, 'abi-cleanup-kill', ['kill', cid], cleanup=True)
                command(ledger, 'abi-cleanup-remove', ['rm', cid], cleanup=True)
                removed = True
            except BaseException:
                value['cleanup_error'] = traceback.format_exc()
        value['removed'] = removed
    value['Docker_calls_total'] = ledger.counts.get('docker', 0)
    write(HOME / 'environment.json', value)
    require(value['status'] == 'passed', 'Actual environment failed; original retained')
    print(json.dumps({'environment': 'passed', 'same_image': p['image'], 'builds': 0,
                      'Docker_calls': value['Docker_calls_total']}, ensure_ascii=False))


class OverlayPolicy(DockerPolicy):
    def create(self, case, *, image, inputs, output, bootstrap_sha):
        args = list(super().create(case, image=image, inputs=inputs, output=output, bootstrap_sha=bootstrap_sha))
        index = args.index(image)
        return tuple(args[:index] + ['--mount', 'type=bind,source=' + str(HOME / 'context/project')
                      + ',target=/opt/project,readonly', '--entrypoint', 'python', image,
                      '-I', '-S', '-B', '-X', 'utf8', '/opt/project/verification/e2b_acceptance_v2/run_once.py']
                     + args[index + 1:])


class CoupledLedger(Ledger):
    def __init__(self, run):
        super().__init__(run, {'docker': 100}, wall_seconds=1200)
        self.global_budget = global_ledger()

    def reserve(self, key, kind, argv, *, cleanup=False):
        require(self.counts.get(kind, 0) < 100, 'Original R2 Docker100 cap')
        self.global_budget.reserve('r2-01-' + key, kind, argv, cleanup=cleanup)
        return super().reserve(key, kind, argv, cleanup=cleanup)


class VerifiedSession(DockerSession):
    def __init__(self, run, spec, ledger, save):
        super().__init__(run, spec, ledger, save)
        self.policy = OverlayPolicy(spec['docker_executable'], spec['owner'])

    def run_case(self, case, inputs, bootstrap_sha, *, seconds, cancel_bytes=None, fault=None):
        memory_gate(self.run / ('memory-before-' + case + '.json'))
        result = super().run_case(case, inputs, bootstrap_sha, seconds=seconds,
                                  cancel_bytes=cancel_bytes, fault=fault)
        if result['removed']:
            cid = result['container_id']
            argv = list(self.policy.prefix) + ['inspect', cid]
            self.ledger.reserve(case + '-absent', 'docker', argv, cleanup=True)
            receipt = self.transport.execute(case + '-absent', argv, timeout=5,
                                            memory=None, active=None, native_total=None)
            stdout = (self.run / 'processes' / (case + '-absent') / 'stdout.bin').read_bytes()
            stderr = (self.run / 'processes' / (case + '-absent') / 'stderr.bin').read_bytes()
            ok = (receipt['exit_code'] == 1 and receipt['root_exited'] and receipt['tree_empty']
                  and receipt['handles_closed'] and receipt['stop_reason'] is None
                  and json.loads(stdout) == [] and cid.encode('ascii') in stderr
                  and b'No such container' in stderr)
            result['original_CID_absent'] = ok
            if not ok:
                result.update(status='failed', cleanup_unknown=True)
            write(self.run / 'native' / case / 'absence-receipt.json', receipt)
        write(self.run / 'native' / case / 'observation-verified.json', result)
        return result


def issue_case_materials(run, p):
    from tools.e2b_native_v4.materials import make_case
    inv = read(ROOT / 'verification/e2b_acceptance_v2/case_inventory.json')
    cases = {}
    for name, key in [('R2-P', 'R2_P'), ('R2-O', 'R2_O'), ('R2-E', 'R2_E')]:
        directory = run / 'approved' / name
        directory.mkdir(parents=True, exist_ok=False)
        bootstrap = {'schema': 'e2b.suite-bootstrap/1', 'case': name, 'method_ids': inv[key]}
        if name == 'R2-P':
            bootstrap['probe_scripts'] = inv['R2_P_probe_scripts']
        if name == 'R2-E':
            bootstrap['probe_specs'] = [read(ROOT / ('runtime/d75/R1-01/probe-' + str(i) + '.json')) for i in range(2)]
        write(directory / 'bootstrap.json', bootstrap)
        cases[name] = {'bootstrap': ref(directory / 'bootstrap.json')}
    source_set = (HOME / 'context/project/d103-source-set.json').read_bytes()
    wheels = sorted((PRIOR / 'wheels').glob('*.whl'))
    require(len(wheels) == 2, 'Two exact existing wheels required')
    scenarios = read(ROOT / 'verification/e2b_acceptance_v2/fixtures/supervision_cases.json')
    for item in scenarios['scenarios']:
        directory = run / 'approved' / item['id']
        make_case(directory, item['id'], item['fault'], source_set, wheels, read(HOME / 'scope.json'))
        cases[item['id']] = {'bootstrap': ref(directory / 'bootstrap.json')}
    return cases


def child_r2():
    p = prepared()
    env = read(HOME / 'environment.json')
    require(env['status'] == 'passed' and env['image'] == p['image'], 'Current accepted environment missing')
    run = HOME / 'R2-01'
    require(not (run / 'started.json').exists(), 'R2 already attempted; never replay')
    write(run / 'started.json', {'utc': utc(), 'version': VERSION})
    budget = read(ROOT / '规划/冻结计划/D73_E2B_acceptance_budget_v1.json')['R2']
    cases = issue_case_materials(run, p)
    spec = {'native': {'owner': 'e2b-d103-r2-01', 'image': p['image']}, 'cases': cases,
            'case_inventory_ref': ref(ROOT / 'verification/e2b_acceptance_v2/case_inventory.json')}
    ctx = RunContext(ROOT, run, 'R2', MappingProxyType(spec), MappingProxyType(budget))
    write(run / 'issued-plan.json', {'schema': 'd103-exact-R2-dispatch/1', 'scope': p['scope'],
        'actual_environment': ref(HOME / 'environment.json'), 'source_overlay': p['source_manifest'],
        'cases': cases, 'functional_batches': budget['functional_batches'],
        'old_R1_ref': p['old_R1'], 'old_original100_80': p['prior_native'], 'no_model_or_production': True})
    ledger = CoupledLedger(run)
    session = VerifiedSession(run, {'docker_executable': str(DOCKER), 'owner': 'e2b-d103-r2-01',
                                   'image': p['image']}, ledger, write)
    original._NATIVE_CONTEXT, original._NATIVE_SESSION = ctx, session
    rows, empty = [], False
    result = {'status': 'failed', 'phase': 'R2', 'version': VERSION, 'rows': rows}
    try:
        session.preflight()
        inv = read(ROOT / 'verification/e2b_acceptance_v2/case_inventory.json')
        for item in budget['functional_batches']:
            name = item['id']
            inputs = run / 'approved' / name
            ob = session.run_case(name, inputs, hashfile(inputs / 'bootstrap.json'), seconds=item['seconds'])
            collected = run / 'native' / name / 'collected'
            grade = read(collected / 'suite-result.json') if (collected / 'suite-result.json').exists() else None
            passing = ob['status'] == 'observed' and ob.get('exit_code') == 0 and grade and grade['status'] == 'passed'
            row = {'id': name, 'passed': bool(passing), 'observation': ob, 'suite': grade}
            rows.append(row)
            if passing:
                names = inv[{'R2-P': 'R2_P', 'R2-O': 'R2_O', 'R2-E': 'R2_E'}[name]]
                methods = read(collected / 'method-results.json')
                verify_methods(methods, names)
                row['actual_methods'] = {'count': len(names), 'passed': methods['passed']}
            if not passing:
                raise Denied('Functional group did not pass: ' + name)
        output = run / 'native-methods'
        output.mkdir(exist_ok=False)
        ok = original.named_methods(inv['R2_M'], output)
        rows.append({'id': 'R2-M', 'passed': ok})
        if ok:
            verify_methods(read(output / 'method-results.json'), inv['R2_M'])
    except BaseException:
        result['original_error'] = traceback.format_exc()
        write(run / 'failure-original.json', {'traceback': result['original_error']})
    finally:
        try:
            empty = session.final_scope()
        except BaseException:
            result['cleanup_error'] = traceback.format_exc()
        result.update(status='passed' if len(rows) == 4 and all(x['passed'] for x in rows) and empty else 'failed',
                      rows=rows, owned_scope_empty=empty, Docker_calls=ledger.counts.get('docker', 0),
                      no_auto_retry=True, ended_utc=utc())
        write(run / 'result.json', result)
    return 0 if result['status'] == 'passed' else 1


def execute_r2():
    prepared()
    require(read(HOME / 'engineering/result.json')['status'] == 'passed', 'Adapter engineering not passed')
    require(read(HOME / 'environment.json')['status'] == 'passed', 'Environment not accepted')
    run = HOME / 'R2-01'
    require(not run.exists(), 'Existing R2 output must be read, not replayed')
    run.mkdir(exist_ok=False)
    memory_gate(run / 'outer-memory.json')
    command_line = [str(ROOT / 'env/d2/Scripts/python.exe'), '-I', '-S', '-B', '-X', 'utf8',
                    str(Path(__file__).resolve()), '--r2-child']
    receipt = WindowsJob(HOME, write).execute('R2-supervisor', command_line, timeout=1215,
                                            memory=None, active=None, native_total=None)
    write(run / 'outer-exit.json', receipt)
    result = read(run / 'result.json') if (run / 'result.json').exists() else {'status': 'failed', 'cleanup_unknown': True}
    require(receipt['exit_code'] == 0 and receipt['root_exited'] and receipt['tree_empty']
            and receipt['handles_closed'] and receipt['stop_reason'] is None and result['status'] == 'passed',
            'Actual R2 did not pass; preserved result/exit originals')
    print(json.dumps({'R2': 'passed', 'groups': [x['id'] for x in result['rows']],
                      'Docker_calls': result['Docker_calls'], 'owned_scope_empty': result['owned_scope_empty']}))


def engineering(child=False):
    output = HOME / 'engineering'
    if child:
        import verification.test_d103_native_adapter_v2 as module
        import unittest
        names = ['verification.test_d103_native_adapter_v2.AdapterTests.' + name
                 for name in unittest.defaultTestLoader.getTestCaseNames(module.AdapterTests)]
        ok = original.named_methods(names, output)
        write(output / 'result.json', {'status': 'passed' if ok else 'failed', 'methods': len(names),
                                      'Docker_calls': 0, 'models': 0})
        return 0 if ok else 1
    require(not output.exists(), 'Engineering already attempted')
    output.mkdir(parents=True, exist_ok=False)
    argv = [str(ROOT / 'env/d2/Scripts/python.exe'), '-I', '-S', '-B', '-X', 'utf8',
            str(Path(__file__).resolve()), '--engineering-child']
    receipt = WindowsJob(HOME, write).execute('adapter-engineering', argv, timeout=120,
                                            memory=536870912, active=4, native_total=12)
    write(output / 'outer-exit.json', receipt)
    require(receipt['exit_code'] == 0 and receipt['tree_empty'] and receipt['handles_closed']
            and receipt['stop_reason'] is None, 'Adapter engineering failed; do not retry identical input')
    print(json.dumps(read(output / 'result.json')))


def main():
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    for name in ('prepare', 'engineering', 'engineering-child', 'environment', 'run', 'r2-child'):
        group.add_argument('--' + name, action='store_true')
    args = parser.parse_args()
    if args.prepare:
        return prepare()
    if args.engineering_child:
        return engineering(True)
    if args.engineering:
        return engineering()
    if args.environment:
        return environment()
    if args.r2_child:
        return child_r2()
    return execute_r2()


if __name__ == '__main__':
    try:
        sys.exit(main() or 0)
    except BaseException as error:
        if isinstance(error, SystemExit):
            raise
        traceback.print_exc()
        sys.exit(1)
