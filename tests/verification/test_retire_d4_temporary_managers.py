"""Pure local doubles only: no daemon, OS process signalling or database."""
from copy import deepcopy
import io
import json
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import retire_d4_temporary_managers as m


def row(role='recovery-control'):
    identifier, pid, start = m.MANAGER_IDS[role]
    return {'role': role, 'port': 18555 if role.endswith('control') else 18556,
            'settings': str(m.ROOT / 'management-recovery/rc3-v1' / ('control-settings.json' if role.endswith('control') else 'supervisor-settings.json')),
            'handle': {'id': identifier, 'created': '2026-10-22T19:12:17.283226247Z',
                'name': 'quality-d4-6a76cca0b89a-' + role, 'role': role,
                'image': 'sha256:' + 'a' * 64},
            'process': {'pid': pid, 'starttime': start, 'state': 'R'}}


def inspect_row(r):
    h = r['handle']
    return {'Id': h['id'], 'Created': h['created'], 'Image': h['image'], 'Name': '/' + h['name'],
            'Path': '/usr/local/bin/python3.12', 'Args': ['-B', '-m', 'quality_platform.d4_recovery_control'],
            'Config': {'Cmd': ['-B', '-m', 'quality_platform.d4_recovery_control'],
                       'Labels': {'quality-platform.d4.session': '6a76cca0b89a', 'quality-platform.d4.service': r['role']}},
            'HostConfig': {'ReadonlyRootfs': True, 'Privileged': False},
            'Mounts': [{'Source': '/one', 'Destination': '/one', 'RW': False, 'Propagation': 'rprivate'},
                       {'Source': '/two', 'Destination': '/two', 'RW': True, 'Propagation': 'rprivate'}],
            'State': {'Running': True, 'Pid': r['process']['pid'], 'Status': 'running', 'Paused': False,
                      'Restarting': False, 'Dead': False, 'StartedAt': '2026-10-22T19:12:17.4Z'}, 'RestartCount': 0}


class PureRetirementTests(unittest.TestCase):
    def test_default_does_no_task_io_or_docker(self):
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('read')), \
             patch.object(Path, 'mkdir', side_effect=AssertionError('write')), \
             patch.object(m.Operator, 'docker', side_effect=AssertionError('docker')), \
             patch('sys.stdout', new_callable=io.StringIO) as out:
            self.assertEqual(m.main([]), 0)
            self.assertEqual(json.loads(out.getvalue())['task_reads'], 0)

    def test_fixed_two_roles_reject_other_or_replaced_container_or_process(self):
        original = {'schema': 'd4-recovery-stack-start/v1', 'case_sha256': m.CASE_SHA,
                    'run_resolution_performed': False, 'original_services_touched': False,
                    'services': [row('recovery-control'), row('recovery-supervisor')]}
        self.assertEqual(set(m.fixed_start(original)), set(m.ORDER))
        for path, value in [('id', 'b'*64), ('pid', 123), ('starttime', 123)]:
            changed = deepcopy(original)
            if path == 'id': changed['services'][0]['handle'][path] = value
            else: changed['services'][0]['process'][path] = value
            with self.subTest(path=path), self.assertRaises(ValueError): m.fixed_start(changed)
        changed = deepcopy(original); changed['services'][0]['role'] = 'control'
        with self.assertRaises(ValueError): m.fixed_start(changed)

    def test_mount_permutation_only_retains_complete_items_and_duplicates(self):
        r = row(); a = inspect_row(r); b = deepcopy(a); b['Mounts'].reverse()
        self.assertEqual(m.static_spec(a), m.static_spec(b))
        for field, value in [('Source', '/other'), ('Destination', '/other'), ('RW', True), ('Propagation', 'rshared')]:
            b = deepcopy(a); b['Mounts'][0][field] = value
            with self.subTest(field=field): self.assertNotEqual(m.static_spec(a), m.static_spec(b))
        b = deepcopy(a); b['Mounts'].append(deepcopy(b['Mounts'][0]))
        self.assertNotEqual(m.static_spec(a), m.static_spec(b))

    def test_manager_definition_cmd_labels_host_and_creation_cannot_change(self):
        r = row(); original = inspect_row(r)
        self.assertIs(m.validate_manager(r, original, original, live=True), original)
        variants = []
        changed = deepcopy(original); changed['Config']['Cmd'] = ['other']; variants.append(changed)
        changed = deepcopy(original); changed['Config']['Labels']['quality-platform.d4.service'] = 'control'; variants.append(changed)
        changed = deepcopy(original); changed['HostConfig']['Privileged'] = True; variants.append(changed)
        changed = deepcopy(original); changed['Created'] = '2026-10-23T00:00:00Z'; variants.append(changed)
        changed = deepcopy(original); changed['RestartCount'] = 1; variants.append(changed)
        changed = deepcopy(original); changed['State']['StartedAt'] = '2026-10-23T00:00:00Z'; variants.append(changed)
        for value in variants:
            with self.subTest(value=value), self.assertRaises((ValueError, RuntimeError)):
                m.validate_manager(r, original, value, live=True)

    def test_gone_reused_zombie_are_inactive_but_same_live_process_is_not(self):
        original = row()['process']
        self.assertTrue(m.inactive(None, original))
        self.assertTrue(m.inactive(original | {'starttime': original['starttime'] + 1}, original))
        self.assertTrue(m.inactive(original | {'state': 'Z'}, original))
        self.assertFalse(m.inactive(original, original))

    def test_missing_one_cgroup_file_does_not_prove_group_ended(self):
        with TemporaryDirectory() as temp:
            group = Path(temp)
            (group / 'cgroup.events').write_text('populated 0\nfrozen 0\n')
            with self.assertRaises(ValueError): m.cgroup_observation(group)
            missing = group / 'already-gone'
            self.assertEqual(m.cgroup_observation(missing), (True, {'exists': False}))

    def test_populated_descendants_forbid_stop_even_when_no_direct_procs(self):
        with TemporaryDirectory() as temp:
            group = Path(temp)
            (group / 'cgroup.events').write_text('populated 1\nfrozen 0\n')
            (group / 'cgroup.procs').write_text('')
            ended, _ = m.cgroup_observation(group)
            self.assertFalse(ended)

    def make_fake(self, root, *, exit_observed=True, signal_ack=True):
        r = row(); original = inspect_row(r)
        fake = object.__new__(m.TemporaryRetirement)
        fake.root = root; fake.events = root / 'events'; fake.events.mkdir()
        (root / 'service-handles').mkdir()
        fake.services = {r['role']: r}; fake.originals = {r['role']: (original, {})}
        fake.calls = []; fake.stopped = False
        handle_path = fake.handle_path(r['role']); handle_path.write_text(json.dumps(r['handle']))
        group = root / 'captured-cgroup'
        before = {'cgroup': '/docker/' + r['handle']['id']}
        fake.capture = lambda role: (before, group)
        fake.target_still_unstarted = lambda: {'full_spec_verified': True, 'never_started': True}
        def inspect(identifier, timeout=10):
            value = deepcopy(original)
            if fake.stopped and exit_observed:
                value['State'].update(Running=False, Pid=0, Status='exited')
            return value
        fake.inspect = inspect
        def docker(args, timeout=20, allowed_failure=False):
            fake.calls.append(args)
            if args[0] == 'kill':
                fake.stopped = True
                return CompletedProcess(args, 0, (r['handle']['id'] if signal_ack else 'wrong').encode() + b'\n', b'')
            if args[0] == 'rm':
                return CompletedProcess(args, 0, r['handle']['id'].encode() + b'\n', b'')
            if args[0] == 'inspect':
                return CompletedProcess(args, 1, b'[]\n', ('Error: No such object: ' + args[1]).encode())
            raise AssertionError(args)
        fake.docker = docker
        return fake, r, before, group, handle_path

    def test_exact_sigterm_then_verified_stop_nonforce_remove_and_atomic_archive_request(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            fake, r, before, group, path = self.make_fake(root)
            archives = []
            def archive(source, destination, *, durable=True):
                # The shared renameat2 helper has separate native tests. This
                # local double checks exact source/destination and no overwrite.
                archives.append((source, destination, durable))
                with destination.open('xb') as stream: stream.write(source.read_bytes())
                source.unlink()
            with patch.object(m, 'ROOT', root), patch.object(m, 'process_identity', return_value=None), \
                 patch.object(m, 'atomic_archive_noreplace', side_effect=archive), \
                 patch.object(m, 'cgroup_observation', return_value=(True, {'exists': False})):
                fake.stop_one(r['role'], before, group)
            self.assertEqual(fake.calls, [['kill', '--signal', 'SIGTERM', r['handle']['id']], ['rm', r['handle']['id']],
                ['inspect', r['handle']['id']], ['inspect', r['handle']['name']]])
            self.assertFalse(path.exists())
            self.assertTrue((fake.events / (r['role'] + '-retired-handle.json')).is_file())
            self.assertEqual(archives[0], (path, fake.events / (r['role'] + '-retired-handle.json'), True))

    def test_sigterm_timeout_retains_handle_and_marker_and_never_removes(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            fake, r, before, group, path = self.make_fake(root, exit_observed=False)
            with patch.object(m, 'ROOT', root), patch.object(m, 'process_identity', return_value=r['process']), \
                 patch.object(m, 'cgroup_observation', return_value=(False, {'exists': True})), \
                 patch.object(m.time, 'monotonic', side_effect=[0, 16, 17]), self.assertRaises(ValueError):
                fake.stop_one(r['role'], before, group)
            self.assertEqual(fake.calls, [['kill', '--signal', 'SIGTERM', r['handle']['id']]])
            self.assertTrue(path.is_file()); self.assertTrue(fake.retirement_path(r['role']).is_file())

    def test_uncertain_signal_ack_is_not_repeated_or_followed_by_remove(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            fake, r, before, group, path = self.make_fake(root, signal_ack=False)
            with patch.object(m, 'ROOT', root), self.assertRaises(ValueError): fake.stop_one(r['role'], before, group)
            self.assertEqual(len(fake.calls), 1)
            self.assertTrue(path.is_file()); self.assertTrue(fake.retirement_path(r['role']).is_file())

    def test_existing_retirement_marker_blocks_signal_repetition(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            fake, r, before, group, path = self.make_fake(root)
            fake.retirement_path(r['role']).write_text('{}')
            with patch.object(m, 'ROOT', root), self.assertRaises(FileExistsError): fake.stop_one(r['role'], before, group)
            self.assertEqual(fake.calls, [])
            self.assertTrue(path.is_file())


if __name__ == '__main__':
    unittest.main()
