"""D129薄wrapper的纯mock工程例；真实控制器执行出口始终由替身封住。"""
from copy import deepcopy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests', 'tests/verification'): sys.path.insert(0, str(ROOT / part))
from verification.d129 import acceptance as w


class AcceptanceWrapper(unittest.TestCase):
    def setUp(self):
        self.previous = w.previous; self.native = self.previous.native; self.platform = self.previous.platform
        self.original_native_limits = self.native.LIMITS; self.original_platform_limits = self.platform.LIMITS
        self.native_limits_bytes = deepcopy(self.original_native_limits)
        self.platform_limits_bytes = deepcopy(self.original_platform_limits)
        self.scope = {'budget': {**self.native.LIMITS, 'docker_commands_maximum': 1600},
            'groups': [{'stratum': 'strict', 'candidate': {'revision': 'e0012-i3'}}]}
        self.validator = patch.object(w, 'validate_revision_scope', return_value=self.scope)
        self.count = patch.object(self.native, 'docker_count', return_value=1068)
        self.validator_mock = self.validator.start(); self.count_mock = self.count.start()
        self.addCleanup(self.validator.stop); self.addCleanup(self.count.stop)

    def assert_original_limits(self):
        self.assertIs(self.native.LIMITS, self.original_native_limits)
        self.assertIs(self.platform.LIMITS, self.original_platform_limits)
        self.assertEqual(self.native.LIMITS, self.native_limits_bytes)
        self.assertEqual(self.platform.LIMITS, self.platform_limits_bytes)

    def test_paths_are_actual_D129_approved_projections(self):
        self.assertEqual(w.SCOPE, ROOT / 'runtime/d129/approved-scope.json')
        self.assertEqual(w.ORACLES, ROOT / 'runtime/d129/approved-oracles.json')
        self.assertEqual(w.BINDING, ROOT / 'runtime/d129/actual-binding.json')
        self.assertIs(w.checked_scope(), self.scope)
        self.validator_mock.assert_called_once_with(w.SCOPE, w.ORACLES)

    def test_consumed_1068_is_allowed_without_reset(self):
        self.assertIs(w.checked_scope(), self.scope); self.count_mock.assert_called_once_with()

    def test_larger_consumed_count_stays_actual_not_reset(self):
        self.count_mock.return_value = 1430
        self.assertIs(w.checked_scope(), self.scope)
        self.assertEqual(self.native.docker_count(), 1430)

    def test_history_below_1068_rejected_before_controller(self):
        for count in (0, 1067, -1):
            self.count_mock.return_value = count
            with patch.object(self.previous, 'main') as run:
                with self.assertRaisesRegex(ValueError, 'HISTORY_BELOW'): w.main()
                run.assert_not_called()
        self.assert_original_limits()

    def test_noninteger_consumed_count_rejected(self):
        for count in (True, 1068.0, '1068', None):
            self.count_mock.return_value = count
            with self.assertRaises(ValueError): w.checked_scope()

    def test_invalid_approval_or_scope_not_sent_to_controller(self):
        self.validator_mock.side_effect = ValueError('approval original changed')
        with patch.object(self.previous, 'main') as run:
            with self.assertRaises(ValueError): w.main()
            run.assert_not_called()
        self.count_mock.assert_not_called(); self.assert_original_limits()

    def test_original_D127_main_reaches_only_mock_controller_with_exact_globals(self):
        old_validate = self.previous.validate_unchanged_expectations
        old_home = self.native.HOME; old_deadline = self.native.MeteredDocker.deadline
        observed = []
        def controller():
            observed.append(True)
            self.assertEqual(self.previous.controller.BINDING, w.BINDING)
            self.assertEqual(self.native.FROZEN, w.SCOPE); self.assertEqual(self.native.ORACLES, w.ORACLES)
            self.assertEqual(self.platform.SCOPE_PATH, w.SCOPE); self.assertEqual(self.platform.ORACLES_PATH, w.ORACLES)
            self.assertEqual(self.platform.REVISION, 'e0012-i3')
            self.assertEqual(self.native.LIMITS, self.scope['budget']); self.assertEqual(self.platform.LIMITS, self.scope['budget'])
            self.assertIsNot(self.native.LIMITS, self.original_native_limits)
            self.assertIsNot(self.platform.LIMITS, self.original_platform_limits)
            self.assertIsNot(self.native.LIMITS, self.scope['budget'])
            self.assertIs(self.native.HOME, old_home); self.assertEqual(self.native.MeteredDocker.deadline, old_deadline)
            self.assertEqual(self.native.LIMITS['file_deadline_ms'], 5000)
            self.assertEqual(self.native.LIMITS['host_minimum_bytes'], 4294967296)
            self.assertEqual(self.native.LIMITS['cleanup_reserve'], 40)
            return 17
        with patch.object(self.previous.controller, 'check_binding') as binding, \
             patch.object(self.previous.controller, 'main', side_effect=controller):
            self.assertEqual(w.main(), 17); binding.assert_called_once_with()
        self.assertEqual(observed, [True]); self.assertIs(self.previous.validate_unchanged_expectations, old_validate)
        self.assert_original_limits()
        self.assertEqual(self.validator_mock.call_args_list[0].args, (w.SCOPE, w.ORACLES))
        self.assertEqual(self.validator_mock.call_args_list[1].args, (w.SCOPE, w.ORACLES))

    def test_globals_restore_when_mock_controller_fails(self):
        old = {name: getattr(self.previous, name) for name in ('SCOPE', 'ORACLES', 'BINDING', 'validate_unchanged_expectations')}
        old_native = {name: getattr(self.native, name) for name in ('FROZEN', 'ORACLES', 'signature', 'grade_strict')}
        old_platform = {name: getattr(self.platform, name) for name in ('SCOPE_PATH', 'ORACLES_PATH', 'REVISION')}
        old_junit = self.native.inherited.junit; old_controller_binding = self.previous.controller.BINDING
        with patch.object(self.previous.controller, 'check_binding'), \
             patch.object(self.previous.controller, 'main', side_effect=RuntimeError('mock execution failure')):
            with self.assertRaises(RuntimeError): w.main()
        for name, value in old.items(): self.assertIs(getattr(self.previous, name), value)
        for name, value in old_native.items(): self.assertIs(getattr(self.native, name), value)
        for name, value in old_platform.items(): self.assertIs(getattr(self.platform, name), value)
        self.assertIs(self.native.inherited.junit, old_junit)
        self.assertIs(self.previous.controller.BINDING, old_controller_binding)
        self.assert_original_limits()

    def test_binding_failure_does_not_call_controller_and_restores_limits(self):
        with patch.object(self.previous.controller, 'check_binding', side_effect=ValueError('binding changed')), \
             patch.object(self.previous.controller, 'main') as run:
            with self.assertRaises(ValueError): w.main()
            run.assert_not_called()
        self.assert_original_limits()

    def test_budgets_are_copies_not_mutations_of_original_objects(self):
        def inspect():
            self.native.LIMITS['cleanup_reserve'] = 99
            self.assertEqual(self.scope['budget']['cleanup_reserve'], 40)
            self.assertEqual(self.platform.LIMITS['cleanup_reserve'], 40)
            self.assertEqual(self.original_native_limits['cleanup_reserve'], 40)
            return 0
        with patch.object(self.previous, 'main', side_effect=inspect): self.assertEqual(w.main(), 0)
        self.assert_original_limits()


if __name__ == '__main__': unittest.main(verbosity=2)
