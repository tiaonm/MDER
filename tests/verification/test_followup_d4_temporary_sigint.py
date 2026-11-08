# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""In-memory/local-file doubles; never signal an OS process or call Docker."""
from copy import deepcopy
import contextlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import followup_d4_temporary_sigint as m
import test_retire_d4_temporary_managers as old_tests


def status(pid=183997, **changes):
    values = {'NSpid': str(pid) + '\t1', 'SigBlk': '0000000000000000',
              'SigIgn': '0000000001001000', 'SigCgt': '0000000100000002',
              'SigPnd': '0000000000000000', 'ShdPnd': '0000000000000000'}
    values.update(changes)
    return '\n'.join(key + ':\t' + value for key, value in values.items()) + '\n'


class FollowupTests(unittest.TestCase):
    def test_both_default_phases_do_no_task_io(self):
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('read')), \
             patch.object(Path, 'mkdir', side_effect=AssertionError('write')), \
             patch.object(m.Followup, 'docker', side_effect=AssertionError('docker')), \
             contextlib.redirect_stdout(io.StringIO()):
            for phase in ('old-managers', 'rc4-supervisor'):
                self.assertEqual(m.main(['--phase', phase]), 0)

    def test_candidate_execute_is_disabled_before_any_task_read_write_or_signal(self):
        with patch.object(m, 'APPROVAL_SHA', None), \
             patch.object(Path, 'read_bytes', side_effect=AssertionError('read')), \
             patch.object(Path, 'mkdir', side_effect=AssertionError('write')), \
             patch.object(m.Followup, 'docker', side_effect=AssertionError('docker')):
            for phase in ('old-managers', 'rc4-supervisor'):
                with self.subTest(phase=phase), self.assertRaises(ValueError):
                    m.main(['--phase', phase, '--execute'])

    def test_sigint_must_be_caught_unblocked_unignored_and_not_pending(self):
        self.assertEqual(m.signal_status(status(), 183997)['NSpid'], '183997\t1')
        for key, value in [('SigCgt', '0000000100000000'), ('SigBlk', '0000000000000002'),
                           ('SigIgn', '0000000001001002'), ('SigPnd', '0000000000000002'),
                           ('ShdPnd', '0000000000000002')]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                m.signal_status(status(**{key: value}), 183997)

    def test_host_pid_original_rc2_supervisor_is_outside_pid1_exception(self):
        with self.assertRaises(ValueError): m.signal_status(status(pid=132343, NSpid='132343'), 132343)
        with self.assertRaises(ValueError): m.signal_status(status(NSpid='183997\t2'), 183997)
        with self.assertRaises(ValueError): m.signal_status(status(NSpid='999999\t1'), 183997)

    def test_duplicate_or_missing_main_thread_signal_fields_are_rejected(self):
        with self.assertRaises(ValueError): m.signal_status(status() + 'SigBlk: 0000000000000000\n', 183997)
        with self.assertRaises(ValueError): m.signal_status(status().replace('SigBlk:', 'Other:'), 183997)

    def test_listener_parser_checks_fixed_port_and_does_not_publish_other_endpoints(self):
        table = ('  sl  local_address rem_address   st tx_queue rx_queue\n'
                 '   0: 0100007F:487C 00000000:0000 0A 0:0 0:0\n'
                 '   1: 0100007F:487B 00000000:0000 01 0:0 0:0\n'
                 '   2: 00000000:487B 00000000:0000 0A 0:0 0:0\n')
        self.assertEqual(m.listener_rows(table, 18555), [{'local_address': '00000000', 'port': 18555, 'state': 'LISTEN'}])
        self.assertEqual(m.listener_rows(table, 18556), [{'local_address': '0100007F', 'port': 18556, 'state': 'LISTEN'}])
        with self.assertRaises(ValueError): m.listener_rows('not an actual proc table', 18555)

    def test_listener_tables_use_host_init_view_not_runner_private_network(self):
        header = '  sl  local_address rem_address   st tx_queue rx_queue\n'
        with patch.object(Path, 'open', autospec=True, side_effect=[io.StringIO(header), io.StringIO(header)]) as opened:
            fact = m.listener_fact(18555)
        self.assertTrue(fact['listener_absent'])
        self.assertEqual([call.args[0] for call in opened.call_args_list], [Path('/proc/1/net/tcp'), Path('/proc/1/net/tcp6')])

    def copy_old_failure(self, root):
        acquisition = Path(__file__).resolve().parents[2] / 'runtime/d4/management-failures/rc3-sigterm-20261023T025226Z-a9a708ea'
        rows = json.loads((acquisition / 'acquisition.json').read_bytes())['files']
        for item in rows:
            relative = Path(item['guest_path']).relative_to(m.ROOT)
            destination = root / relative; destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes((acquisition / item['path']).read_bytes())
        return acquisition

    def test_all_thirteen_original_sigterm_and_marker_byte_digests_are_required(self):
        with TemporaryDirectory() as temp:
            root = Path(temp); self.copy_old_failure(root)
            with patch.object(m.previous, 'ROOT', root):
                checked = m.old_failure(root)
                self.assertEqual(len(checked['original_files']), 13)
                self.assertEqual(checked['observations'], 120)
                self.assertFalse(checked['cleanup_confirmed'])
                path = root / m.GLOBAL_MARKER; path.write_bytes(path.read_bytes() + b' ')
                with self.assertRaises(ValueError): m.old_failure(root)

    def test_prior_remove_or_second_service_signal_dispatch_blocks_followup(self):
        for name in ('recovery-control-remove-dispatch.json', 'recovery-supervisor-sigterm-dispatch.json'):
            with self.subTest(name=name), TemporaryDirectory() as temp:
                root = Path(temp); self.copy_old_failure(root)
                (root / m.FAILURE_EVENTS / name).write_text('{}')
                with patch.object(m.previous, 'ROOT', root), self.assertRaises(ValueError): m.old_failure(root)

    def fake(self, root, *, exit_observed=True, signal_ack=True):
        old = old_tests.PureRetirementTests().make_fake(root, exit_observed=exit_observed, signal_ack=signal_ack)
        original, row, before, group, path = old
        fake = object.__new__(m.Followup); fake.__dict__.update(original.__dict__)
        fake.phase = 'old-managers'
        fake.quiescence = SimpleNamespace(observe=lambda *_args: {})
        fake.quiescence_baseline = {}
        fake.capture = lambda role: (before | {'cgroup_fact': {'active_processes': [row['process']]}}, group)
        fake.pre_signal_subject = lambda: {'live_unstarted_verified': True}
        return fake, row, before, group, path

    def test_sigint_single_dispatch_then_real_stop_listener_absent_and_exact_nonforce_rm(self):
        with TemporaryDirectory() as temp:
            root = Path(temp); fake, row, before, group, path = self.fake(root)
            archives = []
            def archive(source, destination, *, durable=True):
                archives.append((source, destination, durable))
                with destination.open('xb') as stream: stream.write(source.read_bytes())
                source.unlink()
            with patch.object(m, 'ROOT', root), patch.object(m.previous, 'ROOT', root), \
                 patch.object(m, 'main_signal', return_value={'main_thread_status': {'SigBlk': '0'}}), \
                 patch.object(m, 'process_identity', return_value=None), \
                 patch.object(m.previous, 'cgroup_observation', return_value=(True, {'exists': False})), \
                 patch.object(m, 'listener_fact', return_value={'listener_absent': True}), \
                 patch.object(m, 'atomic_archive_noreplace', side_effect=archive):
                fake.stop_int(row['role'], before, group)
            self.assertEqual(fake.calls, [['kill', '--signal', 'SIGINT', row['handle']['id']], ['rm', row['handle']['id']],
                                         ['inspect', row['handle']['id']], ['inspect', row['handle']['name']]])
            self.assertFalse(path.exists())
            self.assertTrue(archives[0][2])
            self.assertTrue((fake.events / (row['role'] + '-completed.json')).is_file())

    def test_live_listener_or_active_cgroup_never_allows_remove(self):
        for cgroup_ended, listener_absent in ((False, True), (True, False)):
            with self.subTest(cgroup_ended=cgroup_ended, listener_absent=listener_absent), TemporaryDirectory() as temp:
                root = Path(temp); fake, row, before, group, path = self.fake(root)
                with patch.object(m, 'ROOT', root), patch.object(m.previous, 'ROOT', root), \
                     patch.object(m, 'main_signal', return_value={}), patch.object(m, 'process_identity', return_value=None), \
                     patch.object(m.previous, 'cgroup_observation', return_value=(cgroup_ended, {})), \
                     patch.object(m, 'listener_fact', return_value={'listener_absent': listener_absent}), \
                     patch.object(m.time, 'monotonic', side_effect=[0, 1, 16]), self.assertRaises(ValueError):
                    fake.stop_int(row['role'], before, group)
                self.assertEqual(fake.calls, [['kill', '--signal', 'SIGINT', row['handle']['id']]])
                self.assertTrue(path.is_file())
                self.assertTrue((root / 'service-handles' / (row['role'] + '.sigint-followup.retiring.json')).is_file())

    def test_int_ack_unknown_never_repeats_or_removes_and_preserves_intent(self):
        with TemporaryDirectory() as temp:
            root = Path(temp); fake, row, before, group, path = self.fake(root, signal_ack=False)
            with patch.object(m, 'ROOT', root), patch.object(m.previous, 'ROOT', root), \
                 patch.object(m, 'main_signal', return_value={}), patch.object(m, 'listener_fact', return_value={}), self.assertRaises(ValueError):
                fake.stop_int(row['role'], before, group)
            self.assertEqual(len(fake.calls), 1)
            self.assertEqual(fake.calls[0][2], 'SIGINT')
            self.assertTrue((root / 'service-handles' / (row['role'] + '.sigint-followup.retiring.json')).is_file())
            self.assertTrue(path.is_file())

    def test_existing_new_intent_prevents_any_new_signal(self):
        with TemporaryDirectory() as temp:
            root = Path(temp); fake, row, before, group, path = self.fake(root)
            with patch.object(m, 'ROOT', root), patch.object(m.previous, 'ROOT', root):
                fake.int_marker(row['role']).write_text('{}')
                with patch.object(m, 'main_signal', return_value={}), patch.object(m, 'listener_fact', return_value={}), self.assertRaises(FileExistsError):
                    fake.stop_int(row['role'], before, group)
            self.assertEqual(fake.calls, [])

    def test_pending_old_markers_survive_if_second_manager_is_unconfirmed(self):
        with TemporaryDirectory() as temp:
            root = Path(temp); (root / 'service-handles').mkdir(); events = root / 'events'; events.mkdir()
            fake = object.__new__(m.Followup); fake.root = root; fake.events = events
            fake.phase = 'old-managers'; fake.failure = {}; fake.order = m.previous.ORDER
            fake.quiescence = SimpleNamespace(observe=lambda *_args: {})
            fake.services = {role: old_tests.row(role) for role in fake.order}
            fake.capture = lambda role: ({}, root / 'group')
            fake.pre_signal_subject = lambda: {}
            fake.followup_gate = root / 'service-handles/new-global-marker.json'
            for reference in (m.GLOBAL_MARKER, m.ROLE_MARKER): (root / reference).write_bytes(b'old-original')
            seen = []
            def stop(role, *_args):
                seen.append(role)
                if role == fake.order[1]: raise ValueError('unconfirmed second manager')
            fake.stop_int = stop
            with patch.object(m, 'ROOT', root), patch.object(m, 'main_signal', return_value={}), \
                 patch.object(m, 'listener_fact', return_value={}), self.assertRaises(ValueError): fake.run()
            self.assertEqual(seen, list(fake.order))
            for reference in (m.GLOBAL_MARKER, m.ROLE_MARKER): self.assertEqual((root / reference).read_bytes(), b'old-original')
            self.assertTrue(fake.followup_gate.is_file())


if __name__ == '__main__':
    unittest.main()
