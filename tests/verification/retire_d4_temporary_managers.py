"""One approved RC3 temporary management pair, exact SIGTERM-only retirement.

Default is inert. No database/API access, project execution, general role
selection, repeated signal, forced remove or volume deletion is available.
The old RC2 normal services and their unresolved responsibility are untouched.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import sys
import time
from uuid import uuid4

from prepare_d4_profile import checked_root
from setup_d4_linux import (Operator, absent_owned_inspect, atomic_archive_noreplace,
                           process_identity, require_stopped, save, validate_service_identity)
from retire_d4_approved_supervisor import service_cgroup, group_events


ROOT = Path('/srv/quality-platform-d4-6a76cca0b89a')
START_DIR = 'operator-events/20261022T191216Z-recovery-2d6a69d9'
START_SHA = 'e0f96b99e647f520ae47ab7bbe62555172fd8423442568f07af2f08b8ff8e511'
APPROVAL_SHA = '4890690cac0c0af72908a81a8a71a80a1bc9c4492217077a3f70373f346bfe94'
CASE_SHA = '7046a76c2eb16f958ae6f64b434c31009005c9694f52adf04967744329032e77'
FAILURE_SHA = '806a99e98ce4026a814c45715f8fc337fba62e7eee5cf26e86ef4dbf620b6352'
RUN_ID = '031c6914-9cf8-48ed-8b1b-de1d427d4156'
OPERATION_ID = '0108da8f-7908-45fb-b21a-4b1845ab1124'
MANAGER_IDS = {
    'recovery-control': ('4c489d66fe876f562e1c378f702f6efc5bef964759d9a14a285575c1a9125e07', 183997, 1383010),
    'recovery-supervisor': ('c8cc75c664217bce44994f56daec0d577c3eb2888d2e357f356b2f1da4957747', 183907, 1382974),
}
ORDER = ('recovery-control', 'recovery-supervisor')


def require(value, message):
    if not value:
        raise ValueError(message)


def utcnow():
    return datetime.now(timezone.utc).isoformat()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False)


def ordinary(path, *, directory=False, limit=2 * 1024 * 1024):
    path = Path(path)
    require(path.is_absolute() and path.is_relative_to(ROOT) and '..' not in path.parts,
            'only an exact owned child is allowed')
    for component in (*reversed(path.parents), path):
        require(not component.is_symlink(), 'input/output paths cannot traverse symlinks')
    info = path.stat()
    require(path.is_dir() if directory else path.is_file() and info.st_nlink == 1 and info.st_size <= limit,
            'bounded ordinary input required')
    return path


def raw(path, expected=None):
    value = ordinary(path).read_bytes()
    require(expected is None or sha(value) == expected, 'protected input bytes changed')
    return value


def decode(value):
    def pairs(items):
        result = {}
        for key, val in items:
            require(key not in result, 'duplicate JSON key')
            result[key] = val
        return result
    return json.loads(value, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError('nonfinite JSON')))


def fixed_start(value):
    require(type(value) is dict and value.get('schema') == 'd4-recovery-stack-start/v1'
            and value.get('case_sha256') == CASE_SHA and value.get('run_resolution_performed') is False
            and value.get('original_services_touched') is False, 'exact original management registration required')
    services = value.get('services')
    require(type(services) is list and len(services) == 2
            and {x.get('role') for x in services} == set(ORDER), 'exact original two-manager set required')
    result = {}
    for row in services:
        role = row['role']; identifier, pid, starttime = MANAGER_IDS[role]
        handle, proc = row.get('handle'), row.get('process')
        require(type(handle) is dict and handle.get('id') == identifier and handle.get('role') == role
                and type(proc) is dict and type(proc.get('pid')) is int and proc['pid'] == pid
                and type(proc.get('starttime')) is int and proc['starttime'] == starttime,
                'registered full container and original PID/starttime differ')
        result[role] = row
    return result


def static_spec(value):
    """Mount order is immaterial; every full item and duplicate is retained."""
    require(type(value.get('Mounts')) is list, 'actual complete Mounts required')
    return {key: value[key] for key in ('Id', 'Created', 'Image', 'Name', 'Path', 'Args', 'Config', 'HostConfig')} | {
        'Mounts': sorted(value['Mounts'], key=canonical)}


def original_inspect(root, row):
    """Select a captured daemon inspect from this one pinned start directory."""
    directory = ordinary(root / START_DIR, directory=True)
    candidates = []
    for path in sorted(directory.glob('*.json')):
        if not re.fullmatch(r'[0-9]{3}\.json', path.name):
            continue
        metadata = decode(raw(path)); argv = metadata.get('argv')
        expected = ['/usr/bin/docker', '--host', 'unix:///var/run/docker.sock', 'inspect', row['handle']['id']]
        if argv != expected or metadata.get('exit_code') != 0:
            continue
        stdout = path.with_suffix('.stdout'); records = decode(raw(stdout))
        if type(records) is not list or len(records) != 1 or type(records[0]) is not dict:
            continue
        value = validate_service_identity(row['handle'], records[0], expected_role=row['role'])
        state = value.get('State', {})
        if state.get('Running') is True and state.get('Pid') == row['process']['pid']:
            candidates.append((value, path, stdout))
    require(bool(candidates), 'original running inspect is missing from the registered start batch')
    selected, metadata, stdout = candidates[-1]
    for value, _, _ in candidates:
        require(static_spec(value) == static_spec(selected)
                and value['State'].get('StartedAt') == selected['State'].get('StartedAt'),
                'original registered service definitions conflict')
    return selected, {'metadata_path': str(metadata), 'metadata_sha256': sha(raw(metadata)),
                      'stdout_path': str(stdout), 'stdout_sha256': sha(raw(stdout))}


def validate_manager(row, original, current, *, live):
    validate_service_identity(row['handle'], current, expected_role=row['role'])
    require(static_spec(original) == static_spec(current), 'manager full original definition changed')
    require(current.get('RestartCount') == 0 and type(current.get('RestartCount')) is int,
            'manager restart history differs')
    state = current.get('State', {})
    require(state.get('StartedAt') == original['State'].get('StartedAt')
            and state.get('Paused') is False and state.get('Restarting') is False
            and state.get('Dead') is False, 'manager original execution identity differs')
    if live:
        require(state.get('Running') is True and type(state.get('Pid')) is int
                and state['Pid'] == row['process']['pid'], 'exact registered manager is not live')
    return current


def inactive(current, original):
    return current is None or current.get('starttime') != original['starttime'] or current.get('state') in {'Z', 'X'}


def cgroup_observation(group):
    try:
        events = group_events((group / 'cgroup.events').read_text())
        procs = (group / 'cgroup.procs').read_text().split()
        active = []
        for item in procs:
            require(item.isdecimal(), 'invalid captured cgroup PID')
            current = process_identity(int(item))
            if current is not None and current['state'] not in {'Z', 'X'}:
                active.append(current)
        return events['populated'] == 0 and not active, {
            'exists': True, 'events': events, 'procs': procs, 'active_processes': active}
    except FileNotFoundError:
        require(not group.exists(), 'captured cgroup exists but a required state file is unreadable')
        return True, {'exists': False}


class TemporaryRetirement(Operator):
    def __init__(self, args):
        require(sys.platform == 'linux' and sys.version_info[:2] == (3, 12), 'native prepared Linux Python 3.12 required')
        self.root = checked_root(args.root); self.args = args
        require(self.root == ROOT, 'only this fixed task root is allowed')
        self.profile = ROOT / 'management-recovery/rc3-v1'
        self.services = fixed_start(decode(raw(ROOT / START_DIR / 'management-start-result.json', START_SHA)))
        approval = decode(raw(ROOT / 'approvals/mount-order-unissued-v1/confirmation.json', APPROVAL_SHA))
        require(approval.get('schema') == 'd4-created-never-started-user-approval/v1'
                and approval.get('run_id') == RUN_ID and approval.get('operation_id') == OPERATION_ID,
                'this exact user-approved narrow supplement is required')
        proposal = ROOT / 'approvals/mount-order-unissued-v1/approved-proposal.original.md'
        require(sha(raw(proposal)) == approval['proposal_original_sha256'], 'approved proposal original changed')
        case_path = self.profile / 'case.json'; self.case = decode(raw(case_path, CASE_SHA))
        self.proof = self.profile / 'supervisor-proof' / OPERATION_ID
        raw(self.proof / 'proof-envelope.json', FAILURE_SHA)
        from verify_d4_unissued_management_attempt import verify_attempt
        verification = verify_attempt(case_path, self.proof, self.profile / 'control-proof' / OPERATION_ID / 'request.json',
            ROOT / 'control-secrets/rc2/receipt-public.pem', ROOT / 'releases/platform-0.4.0rc3',
            ROOT / 'baselines/platform-0.4.0rc3.json')
        require(verification['verified'] is True and verification['remove_dispatch_proved_absent'] is True,
                'the exact signed eight-file pre-dispatch failure must be verified')
        self.verification = verification
        from quality_platform.d4_recovery_proof import rebuild_binding, verify_created
        from quality_platform.release import verify_release
        require(verify_release(ROOT / 'releases/platform-0.4.0rc2', ROOT / 'baselines/platform-0.4.0rc2.json') == {
            'baseline_sha256': 'e176b88268b6e1c62b1abb2c85d74c6b5409735fd89d3a646c4dc019b32b77de',
            'platform_files_checked': 42}, 'the complete original RC2 archive changed')
        self.rebuild, self.verify_created = rebuild_binding, verify_created
        self.manifest = decode(raw(self.proof / 'manifest.json'))
        self.journal = decode(raw(self.proof / 'journal.json'))
        self.originals = {role: original_inspect(ROOT, self.services[role]) for role in ORDER}
        # A prior partial retirement is never automatically repeated.
        self.batch_gate = ROOT / 'service-handles/rc3-temporary-managers.retiring.json'
        require(not self.batch_gate.exists() and not self.batch_gate.is_symlink(), 'prior retirement marker retains responsibility')
        for role in ORDER:
            path = ordinary(self.handle_path(role))
            require(decode(raw(path)) == self.services[role]['handle'], 'registered active handle changed')
            require(not self.retirement_path(role).exists() and not self.retirement_path(role).is_symlink(),
                    'prior role retirement marker retains responsibility')
        self.events = ROOT / 'operator-events' / (datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-rc3-manager-retirement-') + uuid4().hex[:8])
        ordinary(self.events.parent, directory=True)
        self.events.mkdir(mode=0o700, exist_ok=False)
        config = self.events / 'docker-config'; config.mkdir(mode=0o700)
        self.env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': str(config), 'LANG': 'C.UTF-8',
                    'DOCKER_HOST': 'unix:///var/run/docker.sock', 'DOCKER_CONFIG': str(config)}
        self.sequence = 0

    def docker(self, arguments, timeout=10, *, allowed_failure=False):
        return super().docker(arguments, timeout=min(timeout, 10), allowed_failure=allowed_failure)

    def target_still_unstarted(self):
        target = self.case['container']
        first = self.inspect(target['container_id'], timeout=10)
        second = self.inspect(target['name'], timeout=10)
        image = self.image(target['image_id'])
        binding = self.rebuild(self.case, self.manifest, self.journal, first)
        self.verify_created(self.case, binding, image, first)
        self.verify_created(self.case, binding, image, second)
        # Preserve every field; only the known top-level Mounts order is ignored.
        a, b = dict(first), dict(second)
        a['Mounts'] = sorted(a['Mounts'], key=canonical); b['Mounts'] = sorted(b['Mounts'], key=canonical)
        require(a == b, 'original target ID/name changed during live preflight')
        return {'at': utcnow(), 'container': target, 'full_spec_verified': True,
                'never_started': True, 'docker_mutation': False}

    def capture(self, role):
        row = self.services[role]; original, source = self.originals[role]
        first = validate_manager(row, original, self.inspect(row['handle']['id'], timeout=10), live=True)
        second = validate_manager(row, original, self.inspect(row['handle']['name'], timeout=10), live=True)
        require(static_spec(first) == static_spec(second) and first['State'] == second['State'], 'manager ID/name identity conflict')
        proc = process_identity(row['process']['pid'])
        require(proc is not None and proc['starttime'] == row['process']['starttime'] and proc['state'] not in {'Z', 'X'},
                'original registered process no longer active')
        raw_group = Path('/proc', str(proc['pid']), 'cgroup').read_text()
        relative = service_cgroup(raw_group, row['handle']['id'])
        group = Path('/sys/fs/cgroup').joinpath(*PurePosixPath(relative).parts[1:])
        ended, group_fact = cgroup_observation(group)
        require(not ended and group_fact.get('events', {}).get('populated') == 1, 'original host cgroup activity is unknown')
        record = {'at': utcnow(), 'handle': row['handle'], 'inspect': first, 'registered_process': row['process'],
                  'current_process': proc, 'cgroup': relative, 'cgroup_raw': raw_group,
                  'cgroup_fact': group_fact, 'original_inspect_source': source}
        return record, group

    def stop_one(self, role, before, group):
        row = self.services[role]; handle = row['handle']; original = self.originals[role][0]
        path = self.handle_path(role); handle_bytes = raw(path)
        require(decode(handle_bytes) == handle, 'original manager handle changed')
        live, same_group = self.capture(role)
        require(live['cgroup'] == before['cgroup'] and same_group == group, 'original manager cgroup changed')
        save(self.events / (role + '-live-target-pre-signal.json'), self.target_still_unstarted())
        pending = self.retirement_path(role)
        save(pending, {'role': role, 'handle': handle, 'events': str(self.events), 'state': 'approved_sigterm_only_in_progress',
                       'original_handle_sha256': sha(handle_bytes), 'approval_sha256': APPROVAL_SHA})
        save(self.events / (role + '-sigterm-dispatch.json'), {'at': utcnow(), 'handle': handle,
            'original_process': row['process'], 'cgroup': before['cgroup'],
            'argv': ['/usr/bin/docker', '--host', 'unix:///var/run/docker.sock', 'kill', '--signal', 'SIGTERM', handle['id']],
            'timeout_to_sigkill': False})
        attempts = []
        try:
            end = time.monotonic() + 15
            answer = self.docker(['kill', '--signal', 'SIGTERM', handle['id']], timeout=10)
            require(answer.stdout.decode('utf-8', errors='strict').strip() == handle['id'], 'SIGTERM ACK differs; no repeated signal')
            while True:
                value = validate_manager(row, original, self.inspect(handle['id'], timeout=min(2, max(.1, end - time.monotonic()))), live=False)
                proc = process_identity(row['process']['pid']); ended, fact = cgroup_observation(group)
                state = value['State']
                stopped = state.get('Running') is False and type(state.get('Pid')) is int and state['Pid'] == 0 and state.get('Status') == 'exited'
                confirmed = stopped and inactive(proc, row['process']) and ended
                attempts.append({'at': utcnow(), 'resource': role, 'action': 'Observe exact manager after SIGTERM',
                                 'state': state, 'original_process_now': proc, 'cgroup': fact, 'confirmed': confirmed})
                if confirmed or time.monotonic() >= end:
                    break
                time.sleep(.1)
            save(self.events / (role + '-stop-observations.json'), {'attempts': attempts, 'confirmed': confirmed, 'sigkill_sent': False})
            require(confirmed, 'bounded SIGTERM-only exit unconfirmed; retain handle/markers without force fallback')
            require_stopped(value)
            by_name = validate_manager(row, original, self.inspect(handle['name'], timeout=10), live=False)
            require_stopped(by_name)
            require(raw(path) == handle_bytes, 'original handle changed before remove')
            save(self.events / (role + '-remove-dispatch.json'), {'at': utcnow(), 'handle': handle,
                 'argv': ['/usr/bin/docker', '--host', 'unix:///var/run/docker.sock', 'rm', handle['id']],
                 'force': False, 'volumes_removed': False, 'original_pid_and_cgroup_ended': True})
            result = self.docker(['rm', handle['id']], timeout=10)
            require(result.stdout.decode('utf-8', errors='strict').strip() == handle['id'], 'nonforced remove ACK differs')
            for identifier in (handle['id'], handle['name']):
                absent_owned_inspect(self.docker(['inspect', identifier], allowed_failure=True, timeout=10), identifier)
            save(self.events / (role + '-remove-confirmed.json'), {'handle': handle, 'confirmed': True, 'force': False, 'volumes_removed': False})
            require(raw(path) == handle_bytes, 'original handle changed before atomic archive')
            atomic_archive_noreplace(path, self.events / (role + '-retired-handle.json'))
            save(self.events / (role + '-retired.json'), {'handle': handle, 'original_handle_sha256': sha(handle_bytes),
                 'cleanup': {'attempts': attempts, 'confirmed': True}, 'handle_archived': True,
                 'signal': 'SIGTERM', 'force': False, 'volumes_removed': False})
            atomic_archive_noreplace(pending, self.events / (role + '-retirement-marker.json'), durable=False)
        except Exception as error:
            save(self.events / (role + '-unconfirmed.json'), {'error_type': type(error).__name__,
                 'cleanup': {'attempts': attempts, 'confirmed': False}, 'no_signal_retry': True,
                 'no_force_fallback': True, 'original_rc2_responsibility_changed': False})
            raise

    def run(self):
        captures = {role: self.capture(role) for role in ORDER}
        target = self.target_still_unstarted()
        save(self.events / 'preflight.json', {'approval_sha256': APPROVAL_SHA, 'start_registration_sha256': START_SHA,
             'prior_failure': self.verification, 'live_original_target': target,
             'managers': {role: item[0] for role, item in captures.items()}, 'database_calls': 0,
             'normal_rc2_services_touched': False})
        save(self.batch_gate, {'schema': 'd4-rc3-temporary-manager-retirement/v1', 'events': str(self.events),
             'approval_sha256': APPROVAL_SHA, 'start_registration_sha256': START_SHA,
             'services': {role: self.services[role]['handle'] for role in ORDER}})
        for role in ORDER:
            self.stop_one(role, *captures[role])
        save(self.events / 'result.json', {'schema': 'd4-rc3-temporary-manager-retirement-result/v1',
             'retired': list(ORDER), 'cleanup_confirmed': True, 'sigkill_sent': False, 'force': False,
             'volumes_removed': False, 'database_calls': 0, 'normal_rc2_services_touched': False,
             'original_run_resolution_performed': False, 'prior_failure_preserved': True})
        atomic_archive_noreplace(self.batch_gate, self.events / 'completed-batch-marker.json', durable=False)
        print(json.dumps({'retired': list(ORDER), 'events': str(self.events), 'cleanup_confirmed': True}))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--execute', action='store_true')
    args = parser.parse_args(argv)
    if not args.execute:
        print(json.dumps({'prepared_only': True, 'task_reads': 0, 'task_writes': 0,
              'database_calls': 0, 'network_requests': 0, 'docker_calls': 0,
              'scope': 'Only the two registered RC3 temporary managers; exact SIGTERM-only after signed no-remove proof.'}))
        return 0
    TemporaryRetirement(args).run()
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception as error:
        print(json.dumps({'retired': False, 'error_type': type(error).__name__,
              'responsibility_retained': True, 'no_repeat_or_force_fallback': True}), file=sys.stderr)
        raise SystemExit(1) from None
