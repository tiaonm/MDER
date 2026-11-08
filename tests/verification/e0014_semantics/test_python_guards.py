"""唯一赋值也可能永不到达；已知false/终止/失去控制边界不能复活API或lambda。"""
from dataclasses import replace
import unittest

from verification.security_engine_v2.e0007.support import Unit
from .test_python_relations import choices, lambda_assignment, link


class PythonReachabilityGuardTests(unittest.TestCase):
    def wrapped(self, kind):
        unit = Unit('unreachable_wrapper.py')
        target = lambda_assignment(unit)
        assignment = unit.body.pop()
        if kind == 'false':
            unit.body.append(unit.stmt('if', (unit.x('literal', atom=('bool', False)),), body=(assignment,)))
            fn_id = unit.module
        elif kind == 'loop':
            unit.body.append(unit.stmt('while', (unit.name('dynamic_test'),), body=(assignment,)))
            fn_id = unit.module
        else:
            owner = unit.define('factory', (), (unit.stmt('return', (unit.literal('done'),)), assignment))
            unit.functions[0] = replace(target, parent=owner.id)
            fn_id = owner.id
        bound, _ = link(unit)
        fn = bound.functions[fn_id]
        return bound, bound.local_functions(unit.name('preserve'), fn)

    def test_literal_false_assignment_cannot_resurrect_captured_lambda(self):
        _, targets = self.wrapped('false')
        self.assertEqual(targets, ())

    def test_return_before_assignment_cannot_resurrect_local_lambda(self):
        _, targets = self.wrapped('returned')
        self.assertEqual(targets, ())

    def test_loop_assigned_lambda_is_not_a_closed_unique_initialization(self):
        _, targets = self.wrapped('loop')
        self.assertEqual(targets, ())

    def test_all_known_false_driver_imports_have_no_successful_defined_path(self):
        unit = Unit('unreachable_drivers.py')
        choices(unit)
        unit.body[:] = [replace(statement, expressions=(unit.x('literal', atom=('bool', False)),))
                        for statement in unit.body]
        bound, _ = link(unit)
        self.assertIsNone(bound.qualify(unit.name('storage'), bound.functions[unit.module]))

    def test_single_known_false_driver_import_does_not_bypass_condition_guard(self):
        unit = Unit('unreachable_driver.py')
        unit.import_('storage', 'sqlite3', namespace=True)
        assignment = unit.body.pop()
        unit.body.append(unit.stmt('if', (unit.x('literal', atom=('bool', False)),), body=(assignment,)))
        bound, _ = link(unit)
        self.assertIsNone(bound.qualify(unit.name('storage'), bound.functions[unit.module]))
