"""The approved named PID1 management-service SIGINT followup.

Without --execute this performs no task I/O. Execute is disabled until the
actual user-confirmation SHA is bound. No arbitrary container/role/PID input,
TERM replay, SIGKILL, force remove, database mutation or project retry exists.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys
import time
from uuid import uuid4

from prepare_d4_profile import checked_root
from setup_d4_linux import (absent_owned_inspect, atomic_archive_noreplace,
                           process_identity, require_stopped, save)
from retire_d4_approved_supervisor import authoritative_report
from d4_management_quiescence import ManagementQuiescence
import retire_d4_temporary_managers as previous


ROOT = previous.ROOT
APPROVAL_SHA = '6dc22db81651f6843073eba35b1ce03c3ae7cba200d2f75278113f05e1961386'
RC4_SHA = '9bd30e2f7e981ae06c33d2b789362f221705212b99743dfce9f07a5e42b6c390'
FAILURE_EVENTS = 'operator-events/20261023T024539Z-rc3-manager-retirement-a1466a6f'
GLOBAL_MARKER = 'service-handles/rc3-temporary-managers.retiring.json'
ROLE_MARKER = 'service-handles/recovery-control.retiring.json'
OLD_INPUTS = {
    FAILURE_EVENTS + '/preflight.json': '064102b6a04706468dbc9851c202c6dfa9154ddc0f9351a5f724bd0489a114fb',
    FAILURE_EVENTS + '/recovery-control-sigterm-dispatch.json': '4520fbb79b5c9a39ef8c28895937ad1afeb1fb4560d53559c25b3afa9d62a5f7',
    FAILURE_EVENTS + '/recovery-control-stop-observations.json': '589f1b0fa56acdf6dc67d217375226d4c9cda1d7eca06e9e74f31aade586abfe',
    FAILURE_EVENTS + '/recovery-control-unconfirmed.json': 'ef3052c5cf794d64d357944049609d8be89f067e3b7311cad1b74e3bd7e39ed9',
    FAILURE_EVENTS + '/recovery-control-live-target-pre-signal.json': 'e13557fabafc5d7405e154c184c42d0d3c40688e4cf3fea7f1e736eb4af5ae1c',
    GLOBAL_MARKER: 'e8e4ebf66a8f50edfe306a6413822268a87980ea58345113891ed6d063c9d3c9',
    ROLE_MARKER: '53dc55b4e0275525013507cf3d69e4334c2bbc42e6dd70ac3008143caf3ad032',
    'service-handles/recovery-control.json': '6b38bcca0ae2b7301ad4f5d64dc182d330b6cd654b6926fd820b3b20be96ec9c',
    'service-handles/recovery-supervisor.json': '07a5edc0cf3b60cc5b9acc7e0c1022fb5d9b199e6b39ade3433fde8fbed40710',
    FAILURE_EVENTS + '/013.json': '634116711472efebe952b732692a904d8b63ee9e441ce9ed8477c4aecde3c4fc',
    FAILURE_EVENTS + '/013.stdout': 'ba7e9db5e1449cf577727e019b9c2f6be153525121df5d032f4ce692314e7af4',
    FAILURE_EVENTS + '/013.stderr': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    'operator-jobs/recovery-rc4-retire-rc3-20261023T024538Z-5203820f/result.json': '13d6ac78c706d3485b4a8c6e92a065a5d6d886547a2862b83aa2456d9d3d4f8d',
}
HEX = re.compile(r'[0-9a-f]{64}\Z')
require, raw, decode, sha = previous.require, previous.raw, previous.decode, previous.sha


def approved_before_io():
    require(type(APPROVAL_SHA) is str and HEX.fullmatch(APPROVAL_SHA),
            'candidate has no locked user approval; execute is disabled')


def confirmation():
    folder = ROOT / 'approvals/temporary-pid1-sigint-v1'
    approval = decode(raw(folder / 'confirmation.json', APPROVAL_SHA))
    require(approval.get('schema') == 'd4-created-never-started-user-approval/v1'
            and approval.get('run_id') == previous.RUN_ID and approval.get('operation_id') == previous.OPERATION_ID,
            'only this original Run/operation and named SIGINT supplement are allowed')
    require(sha(raw(folder / 'approved-proposal.original.md')) == approval.get('proposal_original_sha256'),
            'approved SIGINT proposal bytes changed')
    return approval


def signal_status(text, pid):
    require(type(pid) is int and pid > 1, 'one registered host PID is required')
    fields = {}
    names = {'NSpid', 'SigBlk', 'SigIgn', 'SigCgt', 'SigPnd', 'ShdPnd'}
    for line in text.splitlines():
        if ':' not in line:
            continue
        key, value = line.split(':', 1)
        if key in names:
            require(key not in fields, 'duplicate main-thread signal field')
            fields[key] = value.strip()
    require(set(fields) == names, 'complete main-thread signal status required')
    namespace = fields['NSpid'].split()
    require(len(namespace) >= 2 and all(value.isdecimal() for value in namespace)
            and int(namespace[0]) == pid and namespace[-1] == '1', 'only the registered private namespace PID1 is allowed')
    for key in names - {'NSpid'}:
        require(bool(re.fullmatch(r'[0-9a-fA-F]{16}', fields[key])), 'invalid main-thread signal mask')
    bit = 1 << (2 - 1)
    require(int(fields['SigCgt'], 16) & bit and not any(int(fields[key], 16) & bit for key in ('SigBlk', 'SigIgn', 'SigPnd', 'ShdPnd')),
            'SIGINT must be caught, unblocked, unignored, and not already pending')
    return fields


def main_signal(row):
    pid = row['process']['pid']
    before = process_identity(pid)
    require(before is not None and before['starttime'] == row['process']['starttime'] and before['state'] not in {'Z', 'X'},
            'registered manager process changed before signal inspection')
    with Path('/proc', str(pid), 'task', str(pid), 'status').open('r', encoding='ascii') as stream:
        text = stream.read(32769)
    require(len(text) <= 32768, 'main-thread status exceeds bound')
    fields = signal_status(text, pid)
    after = process_identity(pid)
    require(after is not None and after['starttime'] == before['starttime'] and after['state'] not in {'Z', 'X'},
            'registered manager process changed during signal inspection')
    return {'original_process': row['process'], 'current_process': after, 'main_thread_status': fields}


def listener_rows(text, port):
    """Inspect only this fixed port; emit no unrelated host endpoints."""
    rows = text.splitlines()
    require(bool(rows) and 'local_address' in rows[0], 'actual host TCP listener table required')
    result = []
    for row in rows[1:]:
        cells = row.split()
        require(len(cells) >= 4 and ':' in cells[1], 'malformed host TCP row')
        address, number = cells[1].split(':')
        require(bool(re.fullmatch(r'(?:[0-9A-Fa-f]{8}|[0-9A-Fa-f]{32})', address))
                and bool(re.fullmatch(r'[0-9A-Fa-f]{4}', number)), 'malformed TCP endpoint')
        if int(number, 16) == port and cells[3] == '0A':
            result.append({'local_address': address, 'port': port, 'state': 'LISTEN'})
    return result


def listener_fact(port):
    require(type(port) is int and port in {18555, 18556}, 'only the two protected loopback service ports are inspected')
    matching = []
    for name in ('tcp', 'tcp6'):
        # The trusted runner has the host PID view for the original PID/cgroup
        # proof. Read that host init's network table even if the runner itself
        # has a private network namespace; no setns/ptrace capability is used.
        with Path('/proc/1/net', name).open('r', encoding='ascii') as stream:
            text = stream.read(2 * 1024 * 1024 + 1)
        require(len(text) <= 2 * 1024 * 1024, 'host TCP listener table exceeds bound')
        matching.extend({'table': name, **row} for row in listener_rows(text, port))
    # A foreign/new listener on the same port is conservatively unresolved.
    return {'host': '127.0.0.1', 'port': port, 'matching_listeners': matching, 'listener_absent': not matching}


def old_failure(root):
    originals = {name: raw(root / name, digest) for name, digest in OLD_INPUTS.items()}
    events = root / FAILURE_EVENTS
    dispatch = decode(originals[FAILURE_EVENTS + '/recovery-control-sigterm-dispatch.json'])
    require(dispatch.get('argv') == ['/usr/bin/docker', '--host', 'unix:///var/run/docker.sock', 'kill', '--signal', 'SIGTERM', previous.MANAGER_IDS['recovery-control'][0]]
            and dispatch.get('timeout_to_sigkill') is False, 'only the one recorded previous TERM is allowed')
    observed = decode(originals[FAILURE_EVENTS + '/recovery-control-stop-observations.json'])
    attempts = observed.get('attempts')
    require(observed.get('confirmed') is False and observed.get('sigkill_sent') is False
            and type(attempts) is list and len(attempts) == 120, 'the exact unresolved TERM observation is required')
    for item in attempts:
        require(item['confirmed'] is False and item['state']['Running'] is True and item['state']['Pid'] == 183997
                and item['original_process_now']['starttime'] == 1383010 and item['original_process_now']['state'] not in {'Z', 'X'}
                and item['cgroup']['events']['populated'] == 1, 'previous TERM facts differ')
    for name in ('recovery-control-remove-dispatch.json', 'recovery-control-remove-confirmed.json',
                 'recovery-supervisor-sigterm-dispatch.json', 'recovery-supervisor-remove-dispatch.json'):
        path = events / name
        require(not path.exists() and not path.is_symlink(), 'prior signal/removal dispatch beyond this single failed TERM is forbidden')
    supervisor_pending = root / 'service-handles/recovery-supervisor.retiring.json'
    require(not supervisor_pending.exists() and not supervisor_pending.is_symlink(), 'unexpected previous Supervisor retirement marker')
    return {'original_files': [{'path': str(root / name), 'sha256': digest, 'size_bytes': len(originals[name])} for name, digest in OLD_INPUTS.items()],
            'failed_signal': 'SIGTERM', 'observations': 120, 'cleanup_confirmed': False,
            'no_remove_dispatch': True, 'no_supervisor_signal_dispatch': True}


def recorded_inspect(directory, row):
    """Same immutable start-log semantics as the old helper, for the RC4 pair."""
    previous.ordinary(directory, directory=True)
    candidates = []
    for path in sorted(directory.glob('*.json')):
        if not re.fullmatch(r'[0-9]{3}\.json', path.name):
            continue
        metadata = decode(raw(path))
        if metadata.get('argv') != ['/usr/bin/docker', '--host', 'unix:///var/run/docker.sock', 'inspect', row['handle']['id']] or metadata.get('exit_code') != 0:
            continue
        records = decode(raw(path.with_suffix('.stdout')))
        require(type(records) is list and len(records) == 1 and type(records[0]) is dict, 'bounded original single inspect required')
        value = records[0]
        previous.validate_service_identity(row['handle'], value, expected_role=row['role'])
        if value['State'].get('Running') is True and value['State'].get('Pid') == row['process']['pid']:
            candidates.append((value, path))
    require(bool(candidates), 'original running RC4 Supervisor inspect is missing')
    selected, path = candidates[-1]
    require(all(previous.static_spec(value) == previous.static_spec(selected)
                and value['State']['StartedAt'] == selected['State']['StartedAt'] for value, _ in candidates),
            'RC4 start records conflict')
    return selected, {'metadata_path': str(path), 'metadata_sha256': sha(raw(path)),
                      'stdout_path': str(path.with_suffix('.stdout')), 'stdout_sha256': sha(raw(path.with_suffix('.stdout')))}


class Followup(previous.TemporaryRetirement):
    def __init__(self, args):
        approved_before_io()
        require(sys.platform == 'linux' and sys.version_info[:2] == (3, 12), 'native prepared Linux Python 3.12 required')
        self.root, self.args = checked_root(args.root), args
        require(self.root == ROOT, 'only this fixed task root is allowed')
        confirmation()
        self.phase = args.phase
        self.profile = ROOT / ('management-recovery/rc3-v1' if self.phase == 'old-managers' else 'management-recovery/rc4-v1')
        if self.phase == 'old-managers':
            self.prepare_old()
        else:
            self.prepare_rc4()
        self.followup_gate = ROOT / 'service-handles' / ('sigint-' + self.phase + '.retiring.json')
        require(not self.followup_gate.exists() and not self.followup_gate.is_symlink(), 'existing followup marker prohibits signal repetition')
        for role in self.order:
            require(decode(raw(self.handle_path(role))) == self.services[role]['handle'], 'active exact service handle differs')
            own_marker = self.int_marker(role)
            require(not own_marker.exists() and not own_marker.is_symlink(), 'existing SIGINT intent prohibits repetition')
        self.events = ROOT / 'operator-events' / (datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-sigint-followup-') + uuid4().hex[:8])
        previous.ordinary(self.events.parent, directory=True)
        self.events.mkdir(mode=0o700, exist_ok=False)
        config = self.events / 'docker-config'; config.mkdir(mode=0o700)
        self.env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': str(config), 'LANG': 'C.UTF-8',
                    'DOCKER_HOST': 'unix:///var/run/docker.sock', 'DOCKER_CONFIG': str(config)}
        self.sequence = 0
        self.report = None
        if self.phase == 'rc4-supervisor':
            self.report = authoritative_report(self)
        self.quiescence = ManagementQuiescence(ROOT, self.phase, self.events)

    def prepare_old(self):
        self.failure = old_failure(ROOT)
        self.services = previous.fixed_start(decode(raw(ROOT / previous.START_DIR / 'management-start-result.json', previous.START_SHA)))
        self.order = previous.ORDER
        case_path = self.profile / 'case.json'; self.case = decode(raw(case_path, previous.CASE_SHA))
        proof = self.profile / 'supervisor-proof' / previous.OPERATION_ID
        raw(proof / 'proof-envelope.json', previous.FAILURE_SHA)
        from verify_d4_unissued_management_attempt import verify_attempt
        self.prior_proof = verify_attempt(case_path, proof, self.profile / 'control-proof' / previous.OPERATION_ID / 'request.json',
            ROOT / 'control-secrets/rc2/receipt-public.pem', ROOT / 'releases/platform-0.4.0rc3', ROOT / 'baselines/platform-0.4.0rc3.json')
        from quality_platform.d4_recovery_proof import rebuild_binding, verify_created
        from quality_platform.release import verify_release
        require(verify_release(ROOT / 'releases/platform-0.4.0rc2', ROOT / 'baselines/platform-0.4.0rc2.json') == {
            'baseline_sha256': 'e176b88268b6e1c62b1abb2c85d74c6b5409735fd89d3a646c4dc019b32b77de', 'platform_files_checked': 42},
            'original complete RC2 release changed')
        self.rebuild, self.verify_created = rebuild_binding, verify_created
        self.manifest, self.journal = decode(raw(proof / 'manifest.json')), decode(raw(proof / 'journal.json'))
        self.originals = {role: previous.original_inspect(ROOT, self.services[role]) for role in self.order}

    def prepare_rc4(self):
        require(self.args.rc4_start_result is not None, 'the actual RC4 pair startup registration must be supplied')
        path = previous.ordinary(self.args.rc4_start_result)
        require(path.name == 'management-start-result.json' and path.parent.parent == ROOT / 'operator-events'
                and bool(re.fullmatch(r'[0-9]{8}T[0-9]{6}Z-recovery-rc4-[0-9a-f]{8}', path.parent.name)),
                'only an original fixed-profile management-start batch is allowed')
        profile = decode(raw(self.profile / 'control-settings.json'))
        prepared = decode(raw(self.profile / 'preparation-manifest.json'))
        require(profile['platform_root'] == str(ROOT / 'releases/platform-0.4.0rc4')
                and profile['baseline_path'] == str(ROOT / 'baselines/platform-0.4.0rc4.json')
                and prepared['case_sha256'] == profile['case_sha256']
                and prepared['files'][str(self.profile / 'control-settings.json')] == sha(raw(self.profile / 'control-settings.json')),
                'actual protected RC4 preparation changed')
        value = decode(raw(path)); services = value.get('services')
        require(value.get('schema') == 'd4-recovery-stack-start/v1' and value.get('revision') == 'rc4-v1'
                and value.get('case_sha256') == profile['case_sha256'] and value.get('rc3_services_touched') is False
                and value.get('run_resolution_performed') is False and value.get('original_services_touched') is False
                and type(services) is list and len(services) == 2
                and {item.get('role') for item in services} == {'recovery-rc4-control', 'recovery-rc4-supervisor'},
                'only the registered unique RC4 management pair is allowed')
        row = next(item for item in services if item['role'] == 'recovery-rc4-supervisor')
        require(row.get('settings') == str(self.profile / 'supervisor-settings.json') and row.get('port') == 18556
                and row['handle'].get('image') == 'sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea'
                and type(row['process'].get('pid')) is int and row['process']['pid'] > 1
                and type(row['process'].get('starttime')) is int and row['process']['starttime'] > 0,
                'RC4 Supervisor original identity differs')
        self.services, self.order = {row['role']: row}, (row['role'],)
        self.originals = {row['role']: recorded_inspect(path.parent, row)}
        self.failure = {'rc4_start_result': str(path), 'rc4_start_sha256': sha(raw(path)),
                        'management_baseline_sha256': RC4_SHA}
        self.case = decode(raw(profile['case_path'], profile['case_sha256']))
        require(self.case['bindings']['run_id'] == previous.RUN_ID and self.case['bindings']['operation_id'] == previous.OPERATION_ID,
                'RC4 Supervisor cannot be used for another original operation')

    def int_marker(self, role):
        return ROOT / 'service-handles' / (role + '.sigint-followup.retiring.json')

    def pre_signal_subject(self):
        if self.phase == 'old-managers':
            for reference in (ROLE_MARKER, GLOBAL_MARKER,
                              FAILURE_EVENTS + '/recovery-control-sigterm-dispatch.json',
                              FAILURE_EVENTS + '/recovery-control-stop-observations.json'):
                raw(ROOT / reference, OLD_INPUTS[reference])
            return self.target_still_unstarted()
        self.report = authoritative_report(self)
        return {'resolution_digest': self.report['resolution_digest'], 'cleanup_confirmed': True,
                'responsibility_retained': False, 'source': 'live mTLS authoritative committed management report'}

    def stop_int(self, role, before, group):
        row = self.services[role]; handle = row['handle']; original = self.originals[role][0]
        path = self.handle_path(role); handle_bytes = raw(path)
        require(decode(handle_bytes) == handle, 'active original handle changed')
        latest, latest_group = self.capture(role)
        require(latest_group == group and latest['cgroup'] == before['cgroup'], 'original captured cgroup changed')
        signal = main_signal(row)
        require(len(latest['cgroup_fact']['active_processes']) == 1
                and latest['cgroup_fact']['active_processes'][0]['pid'] == row['process']['pid'],
                'PID1 has an active child process; no SIGINT dispatch')
        subject = self.pre_signal_subject()
        self.quiescence.observe('before-' + role, self.quiescence_baseline)
        signal = main_signal(row)
        listener_before = listener_fact(row['port'])
        marker = self.int_marker(role)
        save(marker, {'phase': self.phase, 'handle': handle, 'events': str(self.events), 'signal': 'SIGINT',
                      'approval_sha256': APPROVAL_SHA, 'original_handle_sha256': sha(handle_bytes)})
        save(self.events / (role + '-sigint-dispatch.json'), {'at': previous.utcnow(), 'handle': handle,
            'original_process': row['process'], 'cgroup': before['cgroup'], 'main_thread_signals': signal,
            'subject_preflight': subject, 'listener_preflight': listener_before,
            'argv': ['/usr/bin/docker', '--host', 'unix:///var/run/docker.sock', 'kill', '--signal', 'SIGINT', handle['id']],
            'timeout_to_sigkill': False, 'term_repeated': False,
            'graceful_application_exit_proven': False})
        attempts = []
        try:
            end = time.monotonic() + 15
            answer = self.docker(['kill', '--signal', 'SIGINT', handle['id']], timeout=10)
            require(answer.stdout.decode('utf-8', errors='strict').strip() == handle['id'], 'SIGINT ACK differs; no repetition')
            while True:
                remaining = end - time.monotonic()
                require(remaining > 0, 'SIGINT observation exceeded the total 15 second window')
                value = previous.validate_manager(row, original, self.inspect(handle['id'], timeout=min(2, remaining)), live=False)
                proc = process_identity(row['process']['pid']); ended, cgroup = previous.cgroup_observation(group)
                listener = listener_fact(row['port'])
                state = value['State']
                stopped = state.get('Running') is False and type(state.get('Pid')) is int and state['Pid'] == 0 and state.get('Status') == 'exited'
                confirmed = stopped and previous.inactive(proc, row['process']) and ended and listener['listener_absent']
                attempts.append({'at': previous.utcnow(), 'resource': role, 'action': 'Observe exact PID1 after single SIGINT',
                    'state': state, 'original_process_now': proc, 'cgroup': cgroup, 'listener': listener, 'confirmed': confirmed})
                if confirmed or time.monotonic() >= end:
                    break
                time.sleep(.1)
            save(self.events / (role + '-sigint-observations.json'), {'attempts': attempts,
                 'physical_stop_confirmed': confirmed, 'cleanup_confirmed': False,
                 'signal': 'SIGINT', 'sigkill_sent_by_operator': False, 'term_repeated': False,
                 'graceful_application_exit_proven': False})
            require(confirmed, 'actual PID/cgroup/listener stop is unconfirmed; preserve intent without fallback')
            self.quiescence.observe('post-' + role, self.quiescence_baseline)
            require_stopped(value)
            by_name = previous.validate_manager(row, original, self.inspect(handle['name'], timeout=10), live=False)
            require_stopped(by_name)
            require(listener_fact(row['port'])['listener_absent'], 'protected port was rebound before removal')
            require(raw(path) == handle_bytes, 'original handle changed before nonforced removal')
            save(self.events / (role + '-remove-dispatch.json'), {'at': previous.utcnow(), 'handle': handle,
                 'argv': ['/usr/bin/docker', '--host', 'unix:///var/run/docker.sock', 'rm', handle['id']],
                 'force': False, 'volumes_removed': False, 'original_pid_cgroup_and_listener_ended': True})
            removed = self.docker(['rm', handle['id']], timeout=10)
            require(removed.stdout.decode('utf-8', errors='strict').strip() == handle['id'], 'nonforced remove ACK differs')
            for identifier in (handle['id'], handle['name']):
                absent_owned_inspect(self.docker(['inspect', identifier], timeout=10, allowed_failure=True), identifier)
            save(self.events / (role + '-remove-confirmed.json'), {'handle': handle, 'confirmed': True, 'force': False, 'volumes_removed': False})
            require(raw(path) == handle_bytes, 'handle changed before atomic no-replace archive')
            atomic_archive_noreplace(path, self.events / (role + '-retired-handle.json'))
            save(self.events / (role + '-completed.json'), {'handle': handle, 'original_handle_sha256': sha(handle_bytes),
                 'cleanup': {'attempts': attempts, 'confirmed': True}, 'signal': 'SIGINT', 'term_repeated': False,
                 'sigkill_sent_by_operator': False, 'force': False, 'volumes_removed': False,
                 'database_and_partial_write_postcheck_passed': True, 'graceful_application_exit_proven': False})
            atomic_archive_noreplace(marker, self.events / (role + '-sigint-marker.json'), durable=False)
        except Exception as error:
            save(self.events / (role + '-sigint-unconfirmed.json'), {'error_type': type(error).__name__,
                 'cleanup': {'attempts': attempts, 'confirmed': False}, 'no_signal_repeat': True,
                 'no_force_fallback': True, 'original_rc2_responsibility_changed': False})
            raise

    def run(self):
        captures = {role: self.capture(role) for role in self.order}
        signals = {role: main_signal(self.services[role]) for role in self.order}
        listeners = {role: listener_fact(self.services[role]['port']) for role in self.order}
        subject = self.pre_signal_subject()
        self.quiescence_baseline = self.quiescence.observe('preflight')
        save(self.events / 'preflight.json', {'phase': self.phase, 'approval_sha256': APPROVAL_SHA,
             'prior_facts': self.failure, 'managers': {role: value[0] for role, value in captures.items()},
             'main_thread_signals': signals, 'listener_readability_preflight': listeners,
             'subject': subject, 'old_markers_changed': False,
             'database_and_partial_write_preflight_passed': True, 'graceful_application_exit_proven': False})
        save(self.followup_gate, {'schema': 'd4-temporary-manager-sigint-followup/v1', 'phase': self.phase,
             'events': str(self.events), 'approval_sha256': APPROVAL_SHA,
             'services': {role: self.services[role]['handle'] for role in self.order}})
        for role in self.order:
            self.stop_int(role, *captures[role])
        archived = []
        if self.phase == 'old-managers':
            # Both handles were physically retired before either old marker is moved.
            for reference in (ROLE_MARKER, GLOBAL_MARKER):
                source = ROOT / reference; raw(source, OLD_INPUTS[reference])
                destination = self.events / ('original-sigterm-' + source.name)
                atomic_archive_noreplace(source, destination)
                archived.append({'original_path': str(source), 'archive_path': str(destination), 'sha256': OLD_INPUTS[reference]})
        save(self.events / 'result.json', {'schema': 'd4-temporary-manager-sigint-followup-result/v1',
             'phase': self.phase, 'retired': list(self.order), 'cleanup_confirmed': True, 'signal': 'SIGINT',
             'term_repeated': False, 'sigkill_sent_by_operator': False, 'force': False, 'volumes_removed': False,
             'old_failure_preserved': True, 'old_markers_archived_only_after_all_resources_retired': archived,
             'normal_rc2_services_touched': False, 'original_run_resolution_performed': False,
             'database_and_partial_write_pre_and_postchecks_passed': True, 'graceful_application_exit_proven': False})
        atomic_archive_noreplace(self.followup_gate, self.events / 'completed-followup-marker.json', durable=False)
        print(json.dumps({'phase': self.phase, 'retired': list(self.order), 'cleanup_confirmed': True, 'events': str(self.events)}))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--phase', choices=('old-managers', 'rc4-supervisor'), default='old-managers')
    parser.add_argument('--rc4-start-result', type=Path)
    parser.add_argument('--management-profile', default=str(ROOT / 'management-recovery/rc4-v1/control-settings.json'))
    parser.add_argument('--management-client-settings', default=str(ROOT / 'management-recovery/rc4-v1/operator-client.json'))
    parser.add_argument('--execute', action='store_true')
    args = parser.parse_args(argv)
    if not args.execute:
        print(json.dumps({'prepared_only': True, 'phase': args.phase, 'task_reads': 0, 'task_writes': 0,
              'signals_sent': 0, 'docker_calls': 0, 'database_mutations': 0, 'approval_bound': APPROVAL_SHA is not None}))
        return 0
    approved_before_io()
    Followup(args).run()
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception as error:
        print(json.dumps({'retired': False, 'error_type': type(error).__name__, 'responsibility_retained': True,
              'no_repeat_or_force_fallback': True}), file=sys.stderr)
        raise SystemExit(1) from None
