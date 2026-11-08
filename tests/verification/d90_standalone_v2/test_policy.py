# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D100 v2 launcher-only cases. Temporary files and fakes; never run a native phase."""
from pathlib import Path
from types import SimpleNamespace
import importlib.util
import json
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


P = load('d100_policy_cases', ROOT / 'tools/d90_standalone_v2/policy.py')
H = load('d100_host_cases', ROOT / 'tools/d90_standalone_v2/runner.py')


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=ROOT / 'runtime/d100/engineering-temp')
        self.addCleanup(self.clean)
        self.root = Path(self.tmp.name)

    def clean(self):
        allowed = (ROOT / 'runtime/d100/engineering-temp').resolve()
        if not Path(self.tmp.name).resolve().is_relative_to(allowed):
            raise AssertionError('refuse cleanup outside exact engineering temp root')
        self.tmp.cleanup()

    def file(self, raw=b'abc', name='x.json'):
        p = self.root / name; p.write_bytes(raw); return p

    def close(self, phase='Public100'):
        return {'schema': 'e1-engineering-closeout/1', 'phase': phase, 'run_id': P.RUN_IDS[phase],
                'author_sha256': P.AUTHOR_SHA, 'accepted': True, 'execution_or_cleanup_unknown': False,
                'no_automatic_retry': True, 'only_current_owned_resources': True,
                'materialized_binding_sha256': 'a' * 64, 'docker_calls_attempted': 9}

    def test_p01_ram_exact_gate(self):
        P.memory_gate(4294967296)

    def test_p02_ram_one_byte_short(self):
        with self.assertRaises(P.Stop): P.memory_gate(4294967295)

    def test_p03_ram_bool_not_number(self):
        with self.assertRaises(P.Stop): P.memory_gate(True)

    def test_p04_paths_normal(self):
        self.assertEqual(P.owned(self.root, 'a/b'), self.root / 'a/b')

    def test_p05_path_escape_rejected(self):
        with self.assertRaises(P.Stop): P.owned(self.root, '../x')

    def test_p06_absolute_path_rejected(self):
        with self.assertRaises(P.Stop): P.owned(self.root, '/x')

    def test_p07_drive_path_rejected(self):
        with self.assertRaises(P.Stop): P.owned(self.root, 'C:/x')

    def test_p08_backslash_rejected(self):
        with self.assertRaises(P.Stop): P.owned(self.root, 'a\\x')

    def test_p09_empty_component_rejected(self):
        with self.assertRaises(P.Stop): P.owned(self.root, 'a//b')

    def test_p10_json_duplicate_key(self):
        with self.assertRaises(P.Stop): P.read_json(self.file(b'{"x":1,"x":2}'))

    def test_p11_json_nonfinite_literal(self):
        with self.assertRaises(P.Stop): P.read_json(self.file(b'{"x":NaN}'))

    def test_p12_json_nonfinite_exponent(self):
        with self.assertRaises(P.Stop): P.read_json(self.file(b'{"x":1e999}'))

    def test_p13_json_bytes_bound(self):
        with self.assertRaises(P.Stop): P.read_json(self.file(b'{}'), maximum=1)

    def test_p14_refs_real_bytes(self):
        f = self.file(); P.verify_refs(self.root, [P.ref(self.root, f)])

    def test_p15_refs_changed_bytes(self):
        f = self.file(); r = P.ref(self.root, f); f.write_bytes(b'xyz')
        with self.assertRaises(P.Stop): P.verify_refs(self.root, [r])

    def test_p16_refs_duplicate_member(self):
        f = self.file(); r = P.ref(self.root, f)
        with self.assertRaises(P.Stop): P.verify_refs(self.root, [r, r])

    def test_p17_refs_bool_bytes_rejected(self):
        r = P.ref(self.root, self.file()); r['bytes'] = True
        with self.assertRaises(P.Stop): P.verify_refs(self.root, [r])

    def test_p18_method_exact_5000(self):
        P.methods_gate(['m'], [{'id': 'm', 'status': 'passed', 'elapsed_ms': 5000}], 1)

    def test_p19_method_late_success_rejected(self):
        with self.assertRaises(P.Stop): P.methods_gate(['m'], [{'id': 'm', 'status': 'passed', 'elapsed_ms': 5001}], 1)

    def test_p20_method_reorder_rejected(self):
        rows = [{'id': n, 'status': 'passed', 'elapsed_ms': 1} for n in ('b', 'a')]
        with self.assertRaises(P.Stop): P.methods_gate(['a', 'b'], rows, 2)

    def test_p21_method_bool_elapsed_rejected(self):
        with self.assertRaises(P.Stop): P.methods_gate(['m'], [{'id': 'm', 'status': 'passed', 'elapsed_ms': True}], 1)

    def test_p22_phase_normal(self):
        self.assertEqual(P.phase_gate(self.close(), 'Public100', 0, 'a' * 64), 9)

    def test_p23_phase_unknown_rejected(self):
        c = self.close(); c['execution_or_cleanup_unknown'] = True
        with self.assertRaises(P.Stop): P.phase_gate(c, 'Public100', 0, 'a' * 64)

    def test_p24_phase_nonzero_rejected(self):
        with self.assertRaises(P.Stop): P.phase_gate(self.close(), 'Public100', 1, 'a' * 64)

    def test_p25_phase_old_author_rejected(self):
        c = self.close(); c['author_sha256'] = 'b' * 64
        with self.assertRaises(P.Stop): P.phase_gate(c, 'Public100', 0, 'a' * 64)

    def test_p26_phase_wrong_materialization_rejected(self):
        with self.assertRaises(P.Stop): P.phase_gate(self.close(), 'Public100', 0, 'b' * 64)

    def test_p27_phase_overspent_rejected(self):
        c = self.close(); c['docker_calls_attempted'] = 13
        with self.assertRaises(P.Stop): P.phase_gate(c, 'Public100', 0, 'a' * 64)

    def test_p28_independent_explorer_allowed(self):
        P.independent_ancestors([{'name': 'explorer.exe', 'exe': 'C:/Windows/explorer.exe'}])

    def test_p29_codex_ancestor_blocked(self):
        with self.assertRaises(P.Stop): P.independent_ancestors([{'name': 'codex.exe', 'exe': 'C:/OpenAI/Codex/codex.exe'}])

    def test_p30_same_cwd_not_codex(self):
        self.assertIsNone(P.codex_role({'name': 'node.exe', 'exe': 'C:/Program Files/nodejs/node.exe',
                                      'cwd': str(ROOT), 'scripts': ['C:/another/frontend/vite.js']}))

    def test_p31_system_sandbox_service_not_waited_or_killed(self):
        self.assertIsNone(P.codex_role({'name': 'codex-windows-sandbox-service.exe'}))

    def test_p32_original_budget_offset(self):
        r = P.budget(48, 1)
        self.assertEqual((r['D90_Docker_used'], r['cumulative_Docker'], r['D90_builds_used']), (64, 562, 1))


class HostBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=ROOT / 'runtime/d100/engineering-temp')
        self.addCleanup(self.clean)
        self.root = Path(self.tmp.name)
        self.patch_root = patch.object(H, 'ROOT', self.root)
        self.patch_root.start(); self.addCleanup(self.patch_root.stop)
        self.s = H.Session(P, {'output': 'out'})

    def clean(self):
        allowed = (ROOT / 'runtime/d100/engineering-temp').resolve()
        if not Path(self.tmp.name).resolve().is_relative_to(allowed):
            raise AssertionError('refuse cleanup outside exact engineering temp root')
        self.tmp.cleanup()

    def test_h01_below_memory_never_probes_pipe_or_dispatches(self):
        self.s.codex_processes = lambda: []
        self.s.psutil = SimpleNamespace(virtual_memory=lambda: SimpleNamespace(available=P.MIN_RAM - 1))
        with patch.object(H.os, 'listdir', side_effect=AssertionError('must not probe engine')):
            with self.assertRaises(P.Stop): self.s.dispatch_gate('Materialize')

    def test_h02_reopened_codex_blocks_before_memory(self):
        self.s.codex_processes = lambda: [{'pid': 1, 'name': 'codex.exe'}]
        self.s.psutil = None
        with self.assertRaises(P.Stop): self.s.dispatch_gate('Public100')

    def test_h03_unknown_charge_keeps_full_reservation(self):
        self.s.calls, self.s.builds = 24, 1
        self.s.unsettled_phases.add('Materialize')
        self.s.account('Materialize', None)
        self.assertEqual((self.s.calls, self.s.builds), (24, 1))
        self.assertTrue(self.s.charge_is_upper_bound)

    def test_h04_invalid_closeout_cannot_release_build_reserve(self):
        self.s.calls, self.s.builds = 24, 1
        self.s.unsettled_phases.add('Materialize')
        self.s.account('Materialize', {'docker_calls_attempted': 0})
        self.assertEqual((self.s.calls, self.s.builds), (24, 1))

    def test_h05_actual_zero_calls_release_reservation(self):
        self.s.calls, self.s.builds = 24, 1
        self.s.unsettled_phases.add('Materialize')
        c = {'schema': 'e1-engineering-closeout/1', 'phase': 'Materialize',
             'run_id': P.RUN_IDS['Materialize'], 'author_sha256': P.AUTHOR_SHA, 'docker_calls_attempted': 0}
        self.s.account('Materialize', c)
        self.assertEqual((self.s.calls, self.s.builds), (0, 0))
        self.assertFalse(self.s.charge_is_upper_bound)

    def test_h06_duplicate_launcher_output_rejected(self):
        with self.assertRaises(FileExistsError): H.Session(P, {'output': 'out'})

    def test_h07_interrupt_does_not_kill_any_child(self):
        class Child:
            def kill(self): raise AssertionError('no kill')
            def terminate(self): raise AssertionError('no terminate')
        self.s.active = Child()
        self.s.handle_interrupt()
        self.assertTrue(self.s.stop_after_phase)

    def test_h08_old_grade_never_fills_current_not_run(self):
        inventory = {s: {'methods': [{'method_id': s + '.m'}]} for s in ('public100', 'engine80')}
        old = {s: [{'method_id': s + '.m', 'old': {'status': 'passed'}}] for s in inventory}
        r = P.make_comparison(inventory, old, {})
        self.assertTrue(all(r[s][0]['D90_rc10']['status'] == 'not_run' for s in inventory))




class LifecycleAndReuseTests(unittest.TestCase):
    def snap(self):
        parent = {'pid': 10, 'name': 'explorer.exe', 'exe': 'C:/Windows/explorer.exe',
                  'canonical_exe': 'C:/Windows/explorer.exe', 'create_time': 1.0}
        main = {'pid': 20, 'ppid': 10, 'name': 'Docker Desktop.exe', 'exe': 'D:/Docker/Desktop/Docker Desktop.exe',
                'canonical_exe': 'D:/Docker/Desktop/Docker Desktop.exe', 'create_time': 2.0}
        backend = {'pid': 30, 'ppid': 20, 'name': 'com.docker.backend.exe', 'create_time': 3.0,
                   'canonical_exe': 'D:/Docker/Desktop/resources/com.docker.backend.exe'}
        return {'main': main, 'parent': parent, 'ancestors': [parent], 'backends': [backend],
                'Codex_seen_before_prompt': True}

    def test_v01_budget_starts_at_latest16(self):
        self.assertEqual(P.budget(0, 0)['D90_Docker_used'], 16)

    def test_v02_full_chain_does_not_reset_budget(self):
        self.assertEqual(P.budget(48, 1)['cumulative_Docker'], 562)

    def test_v03_chain_above_frozen48_rejected(self):
        with self.assertRaises(P.Stop): P.budget(49, 1)

    def test_v04_live_Explorer_baseline(self):
        self.assertTrue(P.docker_baseline_gate(self.snap()))

    def test_v05_Codex_owned_main_rejected(self):
        s = self.snap(); s['parent']['canonical_exe'] = 'C:/OpenAI/Codex/codex.exe'
        with self.assertRaises(P.Stop): P.docker_baseline_gate(s)

    def test_v06_same_PID_reuse_rejected(self):
        a, b = self.snap(), self.snap(); b['main']['create_time'] += 1
        with self.assertRaises(P.Stop): P.docker_survival_gate(a, b)

    def test_v07_backend_replacement_rejected(self):
        a, b = self.snap(), self.snap(); b['backends'][0]['pid'] += 1
        with self.assertRaises(P.Stop): P.docker_survival_gate(a, b)

    def test_v08_no_exit_transition_not_grade(self):
        a = self.snap(); a['Codex_seen_before_prompt'] = False
        with self.assertRaises(P.Stop): P.docker_survival_gate(a, self.snap())

    def test_v09_originals_survive_accepted(self):
        self.assertTrue(P.docker_survival_gate(self.snap(), self.snap()))

    def test_v10_no_backend_not_ready(self):
        s = self.snap(); s['backends'] = []
        with self.assertRaises(P.Stop): P.docker_baseline_gate(s)
        s = self.snap(); s['backends'][0]['ppid'] = s['backends'][0]['pid']
        with self.assertRaises(P.Stop): P.docker_baseline_gate(s)

    def test_v11_wrong_backend_location_rejected(self):
        s = self.snap(); s['backends'][0]['canonical_exe'] = 'C:/Other/backend.exe'
        with self.assertRaises(P.Stop): P.docker_baseline_gate(s)

    def test_v12_existing_output_only_reads_never_dispatches(self):
        with tempfile.TemporaryDirectory(dir=ROOT/'runtime/d100/engineering-temp') as name:
            root = Path(name); (root/'out').mkdir(); original = b'previous immutable record'
            (root/'out'/'SUMMARY.txt').write_bytes(original)
            with patch.object(H, 'ROOT', root), patch.object(H.subprocess, 'Popen', side_effect=AssertionError('no native')):
                self.assertTrue(H.print_existing_output(P, {'output': 'out'}))
            self.assertEqual((root/'out'/'SUMMARY.txt').read_bytes(), original)


if __name__ == '__main__':
    unittest.main()
