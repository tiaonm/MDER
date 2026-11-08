"""One unissued RC4 Supervisor SIGINT continuation; default zero task I/O.

The fixed v4 failure and original batch intent remain immutable. Each report
is queried live into a new directory. Only the registered original Supervisor
may receive its single approved INT; host-native archival follows real cleanup.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path, PurePosixPath
import re
import sys
import time
from uuid import uuid4
from types import SimpleNamespace

import followup_d4_temporary_sigint as prior
from setup_d4_linux import absent_owned_inspect, process_identity, require_stopped, save

ROOT = prior.ROOT
UNISSUED_MANIFEST_SHA = 'a2c549a3c05d62b9d5875bce34981ac088b8e08eb3afa44278f8e29cba4b44a8'
UNISSUED_MANIFEST = ROOT / 'operator/sigint-archive-v5/unissued-v4-inputs.json'
UNISSUED_EVENTS = ROOT / 'operator-events/20261023T045337Z-sigint-archive-bb2852f7'
UNISSUED_JOB = ROOT / 'operator-jobs/sigint-archive-v4-20261023T045337Z-e4642385'
UNISSUED_MARKER = ROOT / 'service-handles/sigint-archive-rc4-supervisor.retiring.json'
UNISSUED_MARKER_SHA = '3efede30cc1d823a6b1d97e2bfcea9559fc9decd67d42ab11aabed502d4f439f'
FIXED_RC4 = ('c9cbda39834935aada314ba44da695ab15a13eadde1c2229579001f903620fe3', 283606, 2021104)
FIXED_START = ROOT / 'operator-events/20261023T044706Z-recovery-rc4-51999610/management-start-result.json'
OLD_EVENTS = 'operator-events/20261023T042905Z-sigint-followup-9d73d375'
PARTIAL = {
    OLD_EVENTS + '/preflight.json': '8bc9a42c8b866829e3ac6f6034f368974731a631f568cfcacf26cd39c0858080',
    OLD_EVENTS + '/quiescence-preflight.json': '5e9599517fd5b36cc5dcb3dc454387e3eaa0ee19334d20a91cb57123aeac6e7b',
    OLD_EVENTS + '/quiescence-before-recovery-control.json': '92264765d724bd861060637b378a21fc0f4c51afcf90ba1fec6a3c05593af916',
    OLD_EVENTS + '/quiescence-post-recovery-control.json': '45b2252b6aa65b5d693c2c68afa342425864be15839e08403bae983f44f8f729',
    OLD_EVENTS + '/recovery-control-sigint-dispatch.json': '5be9aef00d4f05ab5d2455057ef6bc038b531af377fab23a93247515ee6193ec',
    OLD_EVENTS + '/recovery-control-sigint-observations.json': 'bdc354118c0b43e4552e7de8091b26b8b95a97672c2f081fe96bfec7a784d9b9',
    OLD_EVENTS + '/recovery-control-remove-dispatch.json': '2f958e965e5676690f2978fc001ee47429c26e7eef258f59de9c8af3d50733de',
    OLD_EVENTS + '/recovery-control-remove-confirmed.json': '03c593a93b9d12be4c938a36c998b0a3e28a79283e67c8e2d1e659b4c76d44ec',
    OLD_EVENTS + '/recovery-control-sigint-unconfirmed.json': '7d0cb5eed07115672c84a99008b9fde23249c0b1a07875fbdb62ca570751a609',
    'service-handles/sigint-old-managers.retiring.json': '3f4f10bff043cdfa976ba90fc704ab4bd2ffebb3d1007ef698a604ff1d6adc20',
    'service-handles/recovery-control.sigint-followup.retiring.json': 'dbcc37f2defcde4f366d74d3cfb8bb9029481f0742eab8ac636244dcb65b58ff',
    'operator-jobs/sigint-followup-v3-old-managers-20261023T042904Z-be6dd851/result.json': '1b70755b2fcabaf003ed3d61f1e5d96ec5187b00bdd7d4e6a3bb3d00a5c9aad6',
}
require, raw, decode, sha = prior.require, prior.raw, prior.decode, prior.sha


def job_binding(job, nonce):
    require(type(nonce) is str and re.fullmatch(r'[0-9a-f]{32}', nonce), 'exact operator nonce required')
    path = Path(job)
    require(path.parent == ROOT / 'operator-jobs' and re.fullmatch(r'sigint-archive-v5-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}', path.name),
            'only this fixed continuation operator job is allowed')
    return str(path)


def partial_failure():
    documents = {name: decode(raw(ROOT / name, digest)) for name, digest in PARTIAL.items()}
    dispatch = documents[OLD_EVENTS + '/recovery-control-sigint-dispatch.json']
    cid = prior.previous.MANAGER_IDS['recovery-control'][0]
    require(dispatch['argv'] == ['/usr/bin/docker', '--host', 'unix:///var/run/docker.sock', 'kill', '--signal', 'SIGINT', cid]
            and dispatch['term_repeated'] is False and dispatch['timeout_to_sigkill'] is False, 'exact previous single SIGINT required')
    observations = documents[OLD_EVENTS + '/recovery-control-sigint-observations.json']
    last = observations['attempts'][-1]
    require(observations['physical_stop_confirmed'] is True and observations['sigkill_sent_by_operator'] is False
            and last['confirmed'] is True and last['state']['Running'] is False and last['state']['Pid'] == 0
            and last['original_process_now'] is None and last['cgroup']['exists'] is False
            and last['listener']['listener_absent'] is True, 'previous physical Control stop must be retained')
    removed = documents[OLD_EVENTS + '/recovery-control-remove-confirmed.json']
    require(removed['confirmed'] is True and removed['force'] is False and removed['volumes_removed'] is False
            and removed['handle']['id'] == cid, 'previous exact nonforced removal is required')
    facts = documents[OLD_EVENTS + '/quiescence-preflight.json']['facts']
    for name in ('quiescence-preflight.json', 'quiescence-before-recovery-control.json', 'quiescence-post-recovery-control.json'):
        item = documents[OLD_EVENTS + '/' + name]
        require(item['passed'] is True and item['facts'] == facts, 'previous database/filesystem postcheck differs')
    for name in ('recovery-control-completed.json', 'recovery-supervisor-sigint-dispatch.json', 'recovery-supervisor-remove-dispatch.json'):
        path = ROOT / OLD_EVENTS / name
        require(not path.exists() and not path.is_symlink(), 'unexpected partial continuation stage')
    return documents, facts


def tool_map():
    paths = [ROOT / 'operator/sigint-followup-v3' / name for name in ('followup_d4_temporary_sigint.py', 'd4_management_quiescence.py')]
    paths += [ROOT / 'operator/sigint-archive-v5' / name for name in ('continue_d4_sigint_archive_v5.py', 'finalize_d4_sigint_archive_v5.py')]
    return {str(path): sha(raw(path)) for path in paths}


class Continuation(prior.Followup):
    def __init__(self, args):
        prior.approved_before_io()
        require(sys.platform == 'linux' and sys.version_info[:2] == (3, 12), 'prepared Linux Python 3.12 required')
        require(args.root == ROOT, 'fixed task root required')
        self.root, self.args, self.phase = ROOT, args, args.phase
        require(self.phase == 'rc4-supervisor', 'v5 is only this unissued RC4 Supervisor continuation')
        require(type(UNISSUED_MANIFEST_SHA) is str and prior.HEX.fullmatch(UNISSUED_MANIFEST_SHA), 'original unissued inventory is not locked; execute disabled')
        self.operator_job = job_binding(args.operator_job, args.operator_nonce)
        prior.confirmation()
        self.profile = ROOT / ('management-recovery/rc3-v1' if self.phase == 'old-managers' else 'management-recovery/rc4-v1')
        if self.phase == 'old-managers':
            self.prepare_old()
            self.partial, self.old_facts = partial_failure()
            self.signal_order = ('recovery-supervisor',)
        else:
            self.prepare_rc4()
            self.partial, self.old_facts = {}, None
            self.signal_order = self.order
        self.batch_marker = ROOT / 'service-handles' / ('sigint-archive-v5-' + self.phase + '.retiring.json')
        require(not self.batch_marker.exists() and not self.batch_marker.is_symlink(), 'continuation intent already exists; finalize original plan only')
        for role in self.order:
            require(decode(raw(self.handle_path(role))) == self.services[role]['handle'], 'original exact active handle changed')
        for role in self.signal_order:
            require(not self.int_marker(role).exists() and not self.int_marker(role).is_symlink(), 'prior SIGINT intent forbids repeat')
        if self.phase == 'rc4-supervisor':
            marker = ROOT / 'service-handles/sigint-rc4-supervisor.retiring.json'
            require(not marker.exists() and not marker.is_symlink(), 'previous RC4 SIGINT intent forbids repeat')
        self.events = ROOT / 'operator-events' / (datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-sigint-archive-') + uuid4().hex[:8])
        prior.previous.ordinary(self.events.parent, directory=True)
        self.events.mkdir(mode=0o700, exist_ok=False)
        config = self.events / 'docker-config'; config.mkdir(mode=0o700)
        self.env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': str(config), 'LANG': 'C.UTF-8',
                    'DOCKER_HOST': 'unix:///var/run/docker.sock', 'DOCKER_CONFIG': str(config)}
        self.sequence, self.report = 0, None
        self.quiescence = prior.ManagementQuiescence(ROOT, self.phase, self.events)
        self.subjects, self.references = [], []
        self.report_sequence = 0
        self.verify_unissued()

    def verify_unissued(self):
        inventory = decode(raw(UNISSUED_MANIFEST, UNISSUED_MANIFEST_SHA))
        require(inventory.get('schema') == 'd4-exact-public-original-acquisition/v1' and type(inventory.get('files')) is list,
                'fixed acquired unissued inventory required')
        rows = inventory['files']; require(1 <= len(rows) <= 40, 'bounded original inventory required')
        allowed_event = {'%03d%s' % (number, suffix) for number in range(1, 5) for suffix in ('.json', '.stdout', '.stderr')}
        allowed_event |= {'authoritative-committed-management-report.json', 'retirement-input-bindings.json',
                          'preflight.json', 'quiescence-preflight.json', 'continuation-unconfirmed.json'}
        allowed_job = {'handle.json', 'original-process.json', 'plan.json', 'result.json',
                       'runtime/stdout', 'runtime/stderr', 'runtime/worker-result.json'}
        expected = {str(UNISSUED_EVENTS / name) for name in allowed_event}
        expected |= {str(UNISSUED_JOB / name) for name in allowed_job} | {str(UNISSUED_MARKER), str(FIXED_START)}
        require({str(ROOT / row.get('path', '')) for row in rows} == expected and len(rows) == len(expected), 'exact original unissued file set required')
        originals = {}
        for row in rows:
            require(set(row) == {'path', 'size_bytes', 'sha256', 'local_path'} and type(row['sha256']) is str and prior.HEX.fullmatch(row['sha256']), 'exact original file reference required')
            value = raw(ROOT / row['path'], row['sha256'])
            require(len(value) == row['size_bytes'], 'original input size changed')
            originals[str(ROOT / row['path'])] = value
        actual_event = {str(path) for path in UNISSUED_EVENTS.rglob('*') if path.is_file()}
        require(actual_event == {str(UNISSUED_EVENTS / name) for name in allowed_event}, 'new dispatch or unexpected prior event file prohibits continuation')
        raw(UNISSUED_MARKER, UNISSUED_MARKER_SHA)
        row = self.services['recovery-rc4-supervisor']; cid, pid, start = FIXED_RC4
        require(self.args.rc4_start_result == FIXED_START, 'the same actual original start registration is required')
        require(row['handle']['id'] == cid and row['process']['pid'] == pid and row['process']['starttime'] == start,
                'only the original actual RC4 Supervisor is allowed')
        marker = decode(originals[str(UNISSUED_MARKER)])
        require(marker.get('schema') == 'd4-sigint-fixed-archive-intent/v1' and marker.get('events') == UNISSUED_EVENTS.as_posix()
                and marker.get('phase') == self.phase and marker.get('operator_job') == UNISSUED_JOB.as_posix()
                and marker.get('approval_sha256') == prior.APPROVAL_SHA, 'prior intent identity changed')
        old_plan = decode(originals[str(UNISSUED_JOB / 'plan.json')])
        require(old_plan['phase'] == self.phase and old_plan['nonce'] == marker['operator_nonce'], 'old job nonce changed')
        command = old_plan['command']
        require((ROOT / 'operator/sigint-archive-v4/continue_d4_sigint_archive.py').as_posix() in command
                and command[command.index('--operator-job') + 1] == UNISSUED_JOB.as_posix()
                and command[command.index('--operator-nonce') + 1] == marker['operator_nonce'], 'original job command changed')
        failed = decode(originals[str(UNISSUED_EVENTS / 'continuation-unconfirmed.json')])
        require(failed.get('error_type') == 'FileExistsError' and failed.get('role') is None and failed.get('attempts') == []
                and failed.get('no_signal_or_remove_repeat') is True and failed.get('responsibility_retained') is True,
                'only the original failure before signal intent is allowed')
        for number in range(1, 5):
            metadata = decode(originals[str(UNISSUED_EVENTS / ('%03d.json' % number))])
            require(metadata['exit_code'] == 0 and metadata['argv'] in [
                ['/usr/bin/docker', '--host', 'unix:///var/run/docker.sock', 'inspect', row['handle']['id']],
                ['/usr/bin/docker', '--host', 'unix:///var/run/docker.sock', 'inspect', row['handle']['name']]],
                'prior event contains a mutation or unrelated inspection')
            inspected = decode(originals[str(UNISSUED_EVENTS / ('%03d.stdout' % number))])
            require(type(inspected) is list and len(inspected) == 1, 'prior exact single inspect required')
            prior.previous.validate_manager(row, self.originals[row['role']][0], inspected[0], live=True)
        result = decode(originals[str(UNISSUED_JOB / 'result.json')])
        worker = decode(originals[str(UNISSUED_JOB / 'runtime/worker-result.json')])
        require(result['successful'] is False and result['worker']['exit_code'] == 1 and worker['exit_code'] == 1
                and result['cleanup']['confirmed'] is True, 'old failed producer must be physically retired')
        old_handle = decode(originals[str(UNISSUED_JOB / 'handle.json')])
        old_process = decode(originals[str(UNISSUED_JOB / 'original-process.json')])
        require(old_handle['name'] == 'd4-' + UNISSUED_JOB.name and old_handle['image'] == 'sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea', 'prior operator identity changed')
        for identifier in (old_handle['id'], old_handle['name']):
            absent_owned_inspect(self.docker(['inspect', identifier], timeout=10, allowed_failure=True), identifier)
        require(prior.previous.inactive(process_identity(old_process['pid']), old_process), 'prior operator process still active')
        old_quiescence = decode(originals[str(UNISSUED_EVENTS / 'quiescence-preflight.json')])
        require(old_quiescence.get('passed') is True and old_quiescence['phase'] == self.phase, 'original DB/filesystem gate missing')
        self.old_facts = old_quiescence['facts']
        self.record('undispatched-v4-verification.json', {'schema': 'd4-sigint-unissued-v4-proof/v1',
            'inventory_path': str(UNISSUED_MANIFEST), 'inventory_sha256': UNISSUED_MANIFEST_SHA,
            'original_marker_sha256': UNISSUED_MARKER_SHA, 'handle': row['handle'], 'original_process': row['process'],
            'old_operator_id_and_name_absent': True, 'old_operator_process_ended': True,
            'prior_signal_intent_absent': True, 'prior_signal_dispatch_absent': True, 'prior_remove_dispatch_absent': True,
            'old_marker_preserved': True, 'original_failure_preserved': True})

    def pre_signal_subject(self):
        # Each call performs a new live mTLS report. Exclusive subdirectories
        # avoid overwriting the helper's two fixed original output filenames.
        self.report_sequence += 1
        directory = self.events / ('management-report-%04d' % self.report_sequence)
        directory.mkdir(mode=0o700, exist_ok=False)
        self.report = prior.authoritative_report(SimpleNamespace(root=self.root, args=self.args, events=directory))
        for name in ('authoritative-committed-management-report.json', 'retirement-input-bindings.json'):
            path = directory / name
            self.references.append({'path': str(path), 'sha256': sha(raw(path))})
        return {'resolution_digest': self.report['resolution_digest'], 'cleanup_confirmed': True,
                'responsibility_retained': False, 'source': 'new live mTLS authoritative report',
                'report_sequence': self.report_sequence, 'report_directory': str(directory)}

    def record(self, name, value):
        path = self.events / name; save(path, value)
        ref = {'path': str(path), 'sha256': sha(raw(path))}; self.references.append(ref)
        return ref

    def absent_physical(self, role, group):
        row = self.services[role]
        for identifier in (row['handle']['id'], row['handle']['name']):
            absent_owned_inspect(self.docker(['inspect', identifier], timeout=10, allowed_failure=True), identifier)
        proc = process_identity(row['process']['pid'])
        ended, cgroup = prior.previous.cgroup_observation(group)
        listener = prior.listener_fact(row['port'])
        require(prior.previous.inactive(proc, row['process']) and ended and listener['listener_absent'], 'original PID/cgroup/listener not confirmed absent')
        proof = self.record(role + '-physical-absence.json', {'handle': row['handle'], 'original_process': row['process'],
            'original_process_now': proc, 'cgroup_path': str(group), 'cgroup': cgroup, 'listener': listener,
            'id_absent': True, 'name_absent': True, 'confirmed': True, 'at': prior.previous.utcnow(),
            'repeated_signal': False, 'graceful_application_exit_proven': False})
        self.subjects.append({'role': role, 'handle': row['handle'], 'original_process': row['process'],
            'cgroup': str(group), 'port': row['port'], 'physical_proof': proof})

    def stop_remaining(self, role, before, group):
        row = self.services[role]; handle = row['handle']; original = self.originals[role][0]
        handle_bytes = raw(self.handle_path(role))
        latest, latest_group = self.capture(role)
        require(group == latest_group and before['cgroup'] == latest['cgroup'], 'registered cgroup changed')
        require(len(latest['cgroup_fact']['active_processes']) == 1
                and latest['cgroup_fact']['active_processes'][0]['pid'] == row['process']['pid'], 'active child forbids SIGINT')
        subject = self.pre_signal_subject()
        self.quiescence.observe('before-' + role, self.quiescence_baseline)
        signals = prior.main_signal(row); listener = prior.listener_fact(row['port'])
        save(self.int_marker(role), {'phase': self.phase, 'handle': handle, 'events': str(self.events), 'signal': 'SIGINT',
            'approval_sha256': prior.APPROVAL_SHA, 'original_handle_sha256': sha(handle_bytes)})
        self.record(role + '-sigint-dispatch.json', {'at': prior.previous.utcnow(), 'handle': handle,
            'original_process': row['process'], 'cgroup': before['cgroup'], 'main_thread_signals': signals,
            'subject_preflight': subject, 'listener_preflight': listener,
            'argv': ['/usr/bin/docker', '--host', 'unix:///var/run/docker.sock', 'kill', '--signal', 'SIGINT', handle['id']],
            'timeout_to_sigkill': False, 'term_repeated': False, 'graceful_application_exit_proven': False})
        end, attempts = time.monotonic() + 15, []
        self.pending_role, self.pending_attempts = role, attempts
        answer = self.docker(['kill', '--signal', 'SIGINT', handle['id']], timeout=10)
        require(answer.stdout.decode('utf-8').strip() == handle['id'], 'signal ACK differs; never repeat')
        while True:
            left = end - time.monotonic(); require(left > 0, 'single SIGINT 15 second observation expired')
            value = prior.previous.validate_manager(row, original, self.inspect(handle['id'], timeout=min(2, left)), live=False)
            proc = process_identity(row['process']['pid']); ended, fact = prior.previous.cgroup_observation(group)
            listener = prior.listener_fact(row['port']); state = value['State']
            confirmed = state.get('Running') is False and type(state.get('Pid')) is int and state['Pid'] == 0 \
                and state.get('Status') == 'exited' and prior.previous.inactive(proc, row['process']) and ended and listener['listener_absent']
            attempts.append({'at': prior.previous.utcnow(), 'state': state, 'original_process_now': proc,
                             'cgroup': fact, 'listener': listener, 'confirmed': confirmed})
            if confirmed: break
            time.sleep(.1)
        self.record(role + '-sigint-observations.json', {'attempts': attempts, 'physical_stop_confirmed': True,
            'file_archive_pending': True, 'cleanup_confirmed': False, 'signal': 'SIGINT', 'term_repeated': False,
            'sigkill_sent_by_operator': False, 'graceful_application_exit_proven': False})
        self.quiescence.observe('post-' + role, self.quiescence_baseline)
        require_stopped(value)
        require_stopped(prior.previous.validate_manager(row, original, self.inspect(handle['name'], timeout=10), live=False))
        require(prior.listener_fact(row['port'])['listener_absent'] and raw(self.handle_path(role)) == handle_bytes, 'identity/listener changed before removal')
        self.record(role + '-remove-dispatch.json', {'handle': handle, 'argv': ['/usr/bin/docker', '--host', 'unix:///var/run/docker.sock', 'rm', handle['id']], 'force': False, 'volumes_removed': False})
        removed = self.docker(['rm', handle['id']], timeout=10)
        require(removed.stdout.decode('utf-8').strip() == handle['id'], 'remove ACK differs; preserve responsibility')
        self.absent_physical(role, group)

    def plan_moves(self):
        moves = []
        def add(kind, source, name, role=None):
            moves.append({'kind': kind, 'role': role, 'source': str(source), 'destination': str(self.events / name), 'sha256': sha(raw(source))})
        for role in self.order:
            add('handle', self.handle_path(role), role + '-retired-handle.json', role)
            add('int-marker', self.int_marker(role), role + '-sigint-marker.json', role)
        if self.phase == 'old-managers':
            for relative in (prior.ROLE_MARKER, prior.GLOBAL_MARKER):
                raw(ROOT / relative, prior.OLD_INPUTS[relative])
                add('deferred', ROOT / relative, 'original-sigterm-' + Path(relative).name)
            add('deferred', ROOT / 'service-handles/sigint-old-managers.retiring.json', 'original-sigint-followup-marker.json')
        add('deferred', UNISSUED_MARKER, 'original-unissued-v4-marker.json')
        add('deferred', self.batch_marker, 'completed-continuation-marker.json')
        return moves

    def run(self):
        if self.phase == 'old-managers':
            dispatch = self.partial[OLD_EVENTS + '/recovery-control-sigint-dispatch.json']
            self.absent_physical('recovery-control', Path('/sys/fs/cgroup') / PurePosixPath(dispatch['cgroup']).relative_to('/'))
        captures = {role: self.capture(role) for role in self.signal_order}
        signals = {role: prior.main_signal(self.services[role]) for role in self.signal_order}
        listeners = {role: prior.listener_fact(self.services[role]['port']) for role in self.signal_order}
        subject = self.pre_signal_subject()
        self.quiescence_baseline = self.quiescence.observe('preflight', self.old_facts)
        self.record('preflight.json', {'phase': self.phase, 'subject': subject, 'captures': {k:v[0] for k,v in captures.items()},
            'signals': signals, 'listener_readability': listeners, 'previous_control_signal_and_remove_repeated': False,
            'approval_sha256': prior.APPROVAL_SHA, 'operator_job': self.operator_job, 'operator_nonce': self.args.operator_nonce})
        save(self.batch_marker, {'schema': 'd4-sigint-fixed-archive-intent/v1', 'events': str(self.events),
            'phase': self.phase, 'operator_job': self.operator_job, 'operator_nonce': self.args.operator_nonce,
            'approval_sha256': prior.APPROVAL_SHA})
        for role in self.signal_order:
            self.stop_remaining(role, *captures[role])
        final_facts = self.quiescence.observe('archive-ready', self.quiescence_baseline)
        qpath = self.events / 'quiescence-archive-ready.json'
        references = self.references + [{'path': str(ROOT / name), 'sha256': digest} for name,digest in PARTIAL.items()] if self.phase == 'old-managers' else self.references
        references += [{'path': str(path), 'sha256': sha(raw(path))} for path in sorted(self.events.glob('quiescence-*.json'))]
        if self.phase == 'rc4-supervisor':
            references.append({'path': str(self.args.rc4_start_result), 'sha256': sha(raw(self.args.rc4_start_result))})
        value = {'schema': 'd4-sigint-fixed-archive-plan/v1', 'phase': self.phase, 'root': str(ROOT),
            'operator_job': self.operator_job, 'operator_nonce': self.args.operator_nonce, 'approval_sha256': prior.APPROVAL_SHA,
            'run_id': prior.previous.RUN_ID, 'operation_id': prior.previous.OPERATION_ID,
            'created_at': prior.previous.utcnow(), 'subjects': self.subjects, 'moves': self.plan_moves(),
            'references': references, 'tool_sha256': tool_map(),
            'quiescence': {'path': str(qpath), 'sha256': sha(raw(qpath)), 'facts_sha256': sha(prior.previous.canonical(final_facts).encode())}}
        path = self.events / 'archive-plan.json'; save(path, value)
        print(json.dumps({'archive_plan': str(path), 'archive_plan_sha256': sha(raw(path))}))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--phase', choices=('rc4-supervisor',), default='rc4-supervisor')
    parser.add_argument('--operator-job', type=Path); parser.add_argument('--operator-nonce')
    parser.add_argument('--rc4-start-result', type=Path)
    parser.add_argument('--management-profile', default=str(ROOT / 'management-recovery/rc4-v1/control-settings.json'))
    parser.add_argument('--management-client-settings', default=str(ROOT / 'management-recovery/rc4-v1/operator-client.json'))
    parser.add_argument('--execute', action='store_true')
    args = parser.parse_args(argv)
    if not args.execute:
        print(json.dumps({'prepared_only': True, 'task_reads': 0, 'task_writes': 0, 'signals_sent': 0})); return 0
    operation = Continuation(args)
    try:
        operation.run()
    except Exception as error:
        operation.record('continuation-unconfirmed.json', {'error_type': type(error).__name__,
            'role': getattr(operation, 'pending_role', None), 'attempts': getattr(operation, 'pending_attempts', []),
            'responsibility_retained': True, 'no_signal_or_remove_repeat': True, 'host_archive_pending': True})
        raise
    return 0


if __name__ == '__main__':
    try: raise SystemExit(main())
    except Exception as error:
        print(json.dumps({'error_type': type(error).__name__, 'responsibility_retained': True,
                          'repeat_signal_or_remove': False, 'host_archive_pending': True}), file=sys.stderr)
        raise SystemExit(1) from None
