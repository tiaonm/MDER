"""Pre-native M bookkeeping; no native jobs, Docker calls or target programs."""
from copy import deepcopy
import ast
import inspect
import unittest
import tempfile
from pathlib import Path
from hashlib import sha256
from tools.e2b_native_v4 import finish_once_v3 as launcher


class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.value = {'status': 'blocked', 'native_subject_started': False, 'owned_scope_empty': True}
        self.receipt = {'exit_code': 1, 'root_exited': True, 'tree_empty': True,
                        'handles_closed': True, 'stop_reason': None}
        self.abi = {'status': 'passed', 'removed_and_absent': True, 'cleanup_unknown': False}

    def test_01_closed_resource_refusal_is_recognized_without_promoting_pass(self):
        self.assertTrue(launcher.closed_preflight(self.value, self.receipt, self.abi))
        self.assertEqual(self.value['status'], 'blocked')

    def test_02_started_native_subject_is_not_a_preflight_refusal(self):
        self.value['native_subject_started'] = True
        self.assertFalse(launcher.closed_preflight(self.value, self.receipt, self.abi))

    def test_03_open_or_unconfirmed_ABI_resources_are_not_cleared(self):
        for key, val in [('removed_and_absent', False), ('cleanup_unknown', True), ('status', 'failed')]:
            abi = {**self.abi, key: val}
            self.assertFalse(launcher.closed_preflight(self.value, self.receipt, abi))

    def test_04_incomplete_or_stopped_supervisor_is_not_cleared(self):
        for key, val in [('root_exited', False), ('tree_empty', False), ('handles_closed', False),
                         ('stop_reason', 'deadline'), ('exit_code', 0)]:
            receipt = {**self.receipt, key: val}
            self.assertFalse(launcher.closed_preflight(self.value, receipt, self.abi))

    def test_05_missing_or_wrong_typed_status_is_not_proof(self):
        self.assertFalse(launcher.closed_preflight({}, self.receipt, self.abi))
        for key, val in [('native_subject_started', 0), ('owned_scope_empty', 1)]:
            value = {**self.value, key: val}
            self.assertFalse(launcher.closed_preflight(value, self.receipt, self.abi))

    def test_06_memory_gate_precedes_native_run_directory_creation(self):
        tree = ast.parse(inspect.getsource(launcher.body))
        gates = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Attribute) and n.func.attr == 'memory_gate']
        mkdir = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Attribute) and n.func.attr == 'mkdir'
                 and isinstance(n.func.value, ast.Name) and n.func.value.id == 'RUN']
        self.assertEqual(len(gates), 1)
        self.assertEqual(len(mkdir), 1)
        self.assertLess(gates[0], mkdir[0])

    def test_07_stage_paths_are_fixed_to_current_task_and_kind(self):
        native = launcher.HOME / 'R2-03'
        relative = native.relative_to(launcher.ROOT).as_posix()
        self.assertEqual(launcher.stage_path(relative, 'native'), native.resolve())
        with self.assertRaises(ValueError): launcher.stage_path(relative, 'outer')
        with self.assertRaises(ValueError): launcher.stage_path('../outside/R2-03', 'native')
        with self.assertRaises(ValueError): launcher.stage_path(123, 'native')

    def test_08_child_receives_the_exact_bound_metadata_file(self):
        source = inspect.getsource(launcher.run)
        self.assertIn("'--binding-file', BINDING.relative_to(ROOT).as_posix()", source)

    def test_09_resource_queue_does_not_admit_low_memory(self):
        from types import SimpleNamespace
        from tools.e2b_native_v4 import sd12_repair as repair
        now = [0.0]; records = []
        samples = iter([{'windows_available_bytes': 4294967295, 'volume_free_bytes': 4294967296},
                        {'windows_available_bytes': 4294967296, 'volume_free_bytes': 4294967296}])
        ledger = SimpleNamespace(started=0.0, wall=1200, clock=lambda: now[0])
        repair.wait_host_ready('unit-only', ledger, observe=lambda _: next(samples),
                               sleep=lambda seconds: now.__setitem__(0, now[0] + seconds),
                               save=lambda path, value: records.append(value))
        self.assertEqual(now[0], 2)
        self.assertTrue(records[0]['ready'])
        self.assertFalse(records[0]['started_subject'])
        self.assertEqual(len(records[0]['samples']), 2)

    def test_10_resource_queue_cannot_reset_or_extend_phase_deadline(self):
        from types import SimpleNamespace
        from tools.e2b_native_v4 import sd12_repair as repair
        now = [0.0]; records = []
        ledger = SimpleNamespace(started=0.0, wall=16, clock=lambda: now[0])
        with self.assertRaisesRegex(RuntimeError, 'remaining phase budget'):
            repair.wait_host_ready('unit-only', ledger,
                observe=lambda _: {'windows_available_bytes': 1, 'volume_free_bytes': 4294967296},
                sleep=lambda seconds: now.__setitem__(0, now[0] + seconds),
                save=lambda path, value: records.append(value))
        self.assertEqual(now[0], 1)
        self.assertFalse(records[0]['ready'])

    def test_11_runtime_bytes_are_checked_before_selection(self):
        temp = launcher.HOME / 'M-engineering-temp'; temp.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=temp) as directory:
            base = Path(directory); path = base / 'source.bin'; path.write_bytes(b'first')
            row = {'path': 'source.bin', 'bytes': 5, 'sha256': sha256(b'first').hexdigest()}
            self.assertEqual(launcher.checked_runtime_reference(base, row), path.resolve())
            path.write_bytes(b'other')
            with self.assertRaises(ValueError): launcher.checked_runtime_reference(base, row)

    def test_12_runtime_reference_cannot_escape_or_add_fields(self):
        with self.assertRaises(ValueError):
            launcher.checked_runtime_reference(launcher.HOME, {'path': '../outside.py', 'bytes': 0, 'sha256': '0' * 64})
        with self.assertRaises(ValueError):
            launcher.checked_runtime_reference(launcher.HOME, {'path': 'x', 'bytes': 0, 'sha256': '0' * 64, 'allow': True})
