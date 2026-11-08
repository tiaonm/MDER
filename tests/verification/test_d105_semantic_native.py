"""Bounded native-call adapter checks; no parser loads or target executions."""
from types import SimpleNamespace
from pathlib import Path
import tempfile
import unittest

from security_engine.semantics.limits import Budget, Bounds, BudgetStop
from security_engine.semantics.lowering.javascript_native_v1 import parse_native_with_slices


class Clock:
    def __init__(self): self.now = 0.0
    def __call__(self): return self.now


class Parser:
    def __init__(self, clock, steps):
        self.clock, self.steps, self.calls = clock, list(steps), []
        self.timeout_micros = None

    def parse(self, read, **kwargs):
        if kwargs != {'encoding': 'utf8'} or not callable(read):
            raise AssertionError('Unexpected native callback or byte-input fallback')
        self.calls.append(kwargs)
        duration, value = self.steps.pop(0)
        self.clock.now += duration
        if isinstance(value, BaseException): raise value
        if callable(value): return value()
        return value


class NativeSlicesTests(unittest.TestCase):
    def make(self, steps, **bounds):
        clock = Clock()
        budget = Budget(Bounds(**bounds), clock=clock)
        budget.file_started = 0.0
        return clock, budget, Parser(clock, steps)

    def test_01_normal_tree_without_progress_callback(self):
        token = object(); _, b, p = self.make([(.001, token)])
        self.assertIs(parse_native_with_slices(p, lambda *_: b'', b, []), token)
        self.assertEqual(p.timeout_micros, 25000)
        self.assertEqual(len(p.calls), 1)

    def test_02_timeout_resumes_same_parser(self):
        token = object(); _, b, p = self.make([(.025, ValueError('Parsing failed')), (.025, token)])
        self.assertIs(parse_native_with_slices(p, lambda *_: b'', b, []), token)
        self.assertEqual(len(p.calls), 2)
        self.assertEqual(b.file_started, 0.0)

    def test_03_early_parsing_error_not_hidden(self):
        _, b, p = self.make([(.001, ValueError('Parsing failed'))])
        with self.assertRaises(ValueError): parse_native_with_slices(p, lambda *_: b'', b, [])
        self.assertEqual(len(p.calls), 1)

    def test_04_unrelated_value_error_not_hidden(self):
        _, b, p = self.make([(.025, ValueError('wrong input'))])
        with self.assertRaisesRegex(ValueError, 'wrong input'):
            parse_native_with_slices(p, lambda *_: b'', b, [])

    def test_05_cancel_before_call_is_preserved(self):
        _, b, p = self.make([]); b.cancelled = lambda: True
        with self.assertRaises(BudgetStop) as got: parse_native_with_slices(p, lambda *_: b'', b, [])
        self.assertEqual(got.exception.reason, 'cancelled')
        self.assertEqual(p.calls, [])

    def test_06_read_callback_stop_is_preserved(self):
        stopped = []; error = BudgetStop('cancelled')
        def finish(): stopped.append(error); return object()
        _, b, p = self.make([(.001, finish)])
        with self.assertRaises(BudgetStop) as got: parse_native_with_slices(p, lambda *_: b'', b, stopped)
        self.assertIs(got.exception, error)

    def test_07_original_five_second_file_deadline(self):
        clock, b, p = self.make([]); clock.now = 5.001
        with self.assertRaises(BudgetStop) as got: parse_native_with_slices(p, lambda *_: b'', b, [])
        self.assertEqual(got.exception.reason, 'parse_lower_deadline')
        self.assertEqual(p.calls, [])

    def test_08_late_tree_is_not_success(self):
        _, b, p = self.make([(5.001, object())])
        with self.assertRaises(BudgetStop) as got: parse_native_with_slices(p, lambda *_: b'', b, [])
        self.assertEqual(got.exception.reason, 'parse_lower_deadline')

    def test_09_native_none_is_returned_for_original_failed_handling(self):
        _, b, p = self.make([(.001, None)])
        self.assertIsNone(parse_native_with_slices(p, lambda *_: b'', b, []))

    def test_10_bounded_slice_exhaustion(self):
        _, b, p = self.make([(.02001, ValueError('Parsing failed'))] * 202)
        with self.assertRaises(BudgetStop) as got: parse_native_with_slices(p, lambda *_: b'', b, [])
        self.assertEqual(got.exception.reason, 'parse_lower_deadline')
        self.assertEqual(len(p.calls), 202)

    def test_11_smaller_caller_bound_not_raised(self):
        _, b, p = self.make([(.0001, object())], file_ms=1)
        parse_native_with_slices(p, lambda *_: b'', b, [])
        self.assertEqual(p.timeout_micros, 1000)

    def test_12_job_deadline_not_reset(self):
        clock, b, p = self.make([], wall_ms=1); clock.now = .002
        with self.assertRaises(BudgetStop) as got: parse_native_with_slices(p, lambda *_: b'', b, [])
        self.assertEqual(got.exception.reason, 'job_deadline')


class RepairProfileTests(unittest.TestCase):
    def test_13_policy_mounts_exact_readonly_repair_not_old_source(self):
        from tools.e2b_native_v4 import sd12_repair as repair
        from tools.e2b_native_v4.driver import DOCKER
        p = repair.RepairOverlayPolicy(str(DOCKER), 'e2b-d105-engineering')
        args = p.create('R2-O', image=repair.IMAGE, inputs=repair.HOME, output=repair.HOME,
                        bootstrap_sha='0' * 64)
        self.assertIn('type=bind,source=' + str(repair.PROJECT) + ',target=/opt/project,readonly', args)
        for flag, value in [('--network', 'none'), ('--memory', '1073741824'),
                            ('--cpus', '2'), ('--pids-limit', '64')]:
            self.assertEqual(args[args.index(flag) + 1], value)
        self.assertIn('--read-only', args)

    def test_14_issued_source_identity_is_actual_repaired_manifest(self):
        from tools.e2b_native_v4 import sd12_repair as repair
        temp = repair.HOME / 'engineering-temp'; temp.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=temp) as directory:
            run = Path(directory)
            cases = repair.issue_cases(run, repair.prepared())
            self.assertEqual(len(cases), 11)
            expected = (repair.PROJECT / 'd103-source-set.json').read_bytes()
            old = (repair.OLD / 'context/project/d103-source-set.json').read_bytes()
            self.assertNotEqual(expected, old)
            for name in ('BM009', 'BM010', 'BM011', 'BM012', 'BM013', 'BM014', 'BM015', 'BM016'):
                self.assertEqual((run / 'approved' / name / 'content-implementation-source-set.bin').read_bytes(), expected)
