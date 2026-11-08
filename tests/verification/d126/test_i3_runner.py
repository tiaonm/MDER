"""运行器工程负例：手工观察仅校验判据，不冒充原生输出或真实项目效果。"""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import unittest
import uuid
from product_console.security import contracts as c
from verification.d126 import native as n


class Runner(unittest.TestCase):
    def setUp(self):
        self.case = {'id': 'engineering', 'expected_rules': ['native.path'], 'files': [{'path': 'use.py'}],
                     'required_gap_reasons': ['file_path_containment_not_proven']}
        self.oracle = {'sink': {'path': 'use.py', 'line': 3, 'model_target': 'builtin.open'}, 'cross_file': False}
        self.candidate = {'id': 'candidate.engineering', 'sink_model': {'target': 'builtin.open'},
            'sink_location': {'path': 'use.py', 'start': {'line': 3}},
            'input_location': {'path': 'use.py', 'start': {'line': 1}},
            'evidence': {'gaps': ['file_path_containment_not_proven'], 'paths': [[]]}}
        self.analysis = {'calls': [{'id': 'call.one'}], 'gaps': []}

    def grade(self): return n.grade_strict(self.case, {'observations': [self.candidate]}, self.analysis, self.oracle)
    def check(self, name): return next(row for row in self.grade() if row['name'] == name)['ok']

    def test_precise_sink_model_and_gap_pass(self):
        self.assertTrue(all(r['ok'] for r in self.grade()))

    def test_wrong_line_cannot_use_same_model(self):
        self.candidate['sink_location']['start']['line'] = 2
        self.assertFalse(self.check('frozen_actual_sink_and_model'))

    def test_wrong_file_cannot_use_same_line(self):
        self.candidate['sink_location']['path'] = 'other.py'
        self.assertFalse(self.check('frozen_actual_sink_and_model'))

    def test_wrong_sink_model_rejected(self):
        self.candidate['sink_model']['target'] = 'builtin.print'
        self.assertFalse(self.check('frozen_actual_sink_and_model'))

    def test_summary_call_requires_actual_sink_witness(self):
        self.candidate['sink_location'] = {'path': 'caller.py', 'start': {'line': 9}}
        self.candidate['evidence']['paths'] = [[{'operation': 'rule_sink', 'location': {'path': 'use.py', 'start': {'line': 3}}}]]
        self.assertTrue(self.check('frozen_actual_sink_and_model'))

    def test_generic_witness_step_cannot_replace_sink(self):
        self.candidate['sink_location'] = {'path': 'caller.py', 'start': {'line': 9}}
        self.candidate['evidence']['paths'] = [[{'operation': 'call', 'location': {'path': 'use.py', 'start': {'line': 3}}}]]
        self.assertFalse(self.check('frozen_actual_sink_and_model'))

    def test_gap_in_unrelated_file_rejected(self):
        self.candidate['evidence']['gaps'] = []
        self.analysis['gaps'] = [{'path': 'other.py', 'reason': 'file_path_containment_not_proven', 'span': None}]
        self.assertFalse(self.check('required_case_gap_file_path_containment_not_proven'))

    def test_gap_in_same_file_wrong_line_rejected(self):
        self.candidate['evidence']['gaps'] = []
        self.analysis['gaps'] = [{'path': 'use.py', 'reason': 'file_path_containment_not_proven',
                                  'span': {'path': 'use.py', 'start_line': 1, 'end_line': 1}}]
        self.assertFalse(self.check('required_case_gap_file_path_containment_not_proven'))

    def test_exact_usage_gap_accepted(self):
        self.candidate['evidence']['gaps'] = []
        self.analysis['gaps'] = [{'path': 'use.py', 'reason': 'file_path_containment_not_proven',
                                  'span': {'path': 'use.py', 'start_line': 3, 'end_line': 3}}]
        self.assertTrue(self.check('required_case_gap_file_path_containment_not_proven'))

    def test_unlocated_file_partial_not_candidate_gap_proof(self):
        self.candidate['evidence']['gaps'] = []
        self.analysis['gaps'] = [{'path': 'use.py', 'reason': 'file_path_containment_not_proven', 'span': None}]
        self.assertFalse(self.check('required_case_gap_file_path_containment_not_proven'))

    def test_no_dangling_call_reference(self):
        self.analysis['gaps'] = [{'path': 'use.py', 'span': None, 'reason': 'unknown', 'call_id': 'missing'}]
        self.assertFalse(self.check('no_dangling_gap_call_reference'))

    def test_localized_reason_preserves_exact_machine_code(self):
        self.assertTrue(n.reason_code('绑定不唯一：framework_parameter_identity_unproven',
                                      'framework_parameter_identity_unproven'))

    def test_similar_reason_substring_not_equivalent(self):
        self.assertFalse(n.reason_code('not_file_path_containment_not_proven_yet',
                                       'file_path_containment_not_proven'))

    def test_cross_file_requires_source_and_summary(self):
        self.case['files'].append({'path': 'caller.py'}); self.oracle['cross_file'] = True
        self.candidate['input_location']['path'] = 'caller.py'
        self.candidate['evidence']['paths'] = [[{'summary_refs': ['summary.original']}]]
        self.assertTrue(self.check('cross_file_source_and_witness'))

    def test_cross_file_without_summary_rejected(self):
        self.case['files'].append({'path': 'caller.py'}); self.oracle['cross_file'] = True
        self.candidate['input_location']['path'] = 'caller.py'
        self.assertFalse(self.check('cross_file_source_and_witness'))

    def test_4gib_gate_does_not_round_up(self):
        with patch.object(n.psutil, 'virtual_memory', return_value=SimpleNamespace(available=4294967295)), \
             patch.object(n.shutil, 'disk_usage', return_value=SimpleNamespace(free=3 * 1024**3)), \
             patch.object(n, 'docker_count', return_value=0):
            self.assertEqual(n.gate()['state'], 'blocked_resource')

    def test_exact_4gib_passes_resource_not_effect(self):
        with patch.object(n.psutil, 'virtual_memory', return_value=SimpleNamespace(available=4294967296)), \
             patch.object(n.shutil, 'disk_usage', return_value=SimpleNamespace(free=2147483648)), \
             patch.object(n, 'docker_count', return_value=0):
            self.assertEqual(n.gate()['state'], 'ready')

    def test_disk_reserve_cannot_be_rounded_up(self):
        with patch.object(n.psutil, 'virtual_memory', return_value=SimpleNamespace(available=5 * 1024**3)), \
             patch.object(n.shutil, 'disk_usage', return_value=SimpleNamespace(free=2147483647)), \
             patch.object(n, 'docker_count', return_value=0):
            self.assertEqual(n.gate()['state'], 'blocked_resource')

    def test_real_abi_identity_requires_exact_schema(self):
        root = n.HOME / 'engineering-inputs' / uuid.uuid4().hex; root.mkdir(parents=True)
        value = {'schema': 'security-native-i3-abi/1', 'python': [3, 12, 16], 'platform': 'linux',
            'tree_sitter': '0.25.2', 'javascript_grammar': '0.25.0', 'grammar_abi': 15,
            'binding_min_abi': 13, 'binding_max_abi': 15, 'composition_sha256': 'a' * 64,
            'status': 'passed', 'machine': 'x86_64'}
        path = root / 'stderr-engineering.txt'
        path.write_bytes(b'NATIVE_I3_ABI ' + c.encoded(value) + b'\n')
        self.assertEqual(n.abi(path, 'a' * 64, strict=True), value)
        with self.assertRaises(ValueError): n.abi(path, 'b' * 64, strict=True)
        with self.assertRaises(ValueError): n.abi(path, 'a' * 64, strict=False)


if __name__ == '__main__': unittest.main()
