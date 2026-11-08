"""读取点实例族的原创控制流反例；仅约束具体 callee，不宣称全项目可达性。"""
from types import SimpleNamespace
import unittest

from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.bindings import ModelBindings
from security_engine.semantics.ir import Program
from security_engine.semantics.limits import Budget
from verification.e0016_semantics.test_python_dispatch import xml_config
from verification.e0017_python_flow.test_real_shapes import ComplexOriginalFixture


HEADER = '''class FirstPanel:
    def get_content(current):
        return "First printed summary"
class SecondPanel:
    def get_content(current):
        return "Second printed summary"
class ReviewRouter:
    def preview(current, choice, second_choice):
'''
BRANCH = '''        if choice:
            panel = FirstPanel()
        else:
            panel = SecondPanel()
'''
READ = '        return panel.get_content()\n'


def control_shape(mode='normal'):
    prefix, middle, suffix = BRANCH, '', READ
    if mode == 'try_body_return':
        middle = '        try:\n            return "Already rendered"\n        finally:\n            pass\n'
    elif mode == 'finally_return':
        middle = '        try:\n            note = "Prepared"\n        finally:\n            return "Already rendered"\n'
    elif mode == 'try_handler_return':
        middle = ('        try:\n            note = "Prepared"\n'
                  '        except LookupError:\n            return "Already rendered"\n')
    elif mode == 'single_unassigned_branch':
        prefix = '        if choice:\n            panel = FirstPanel()\n'
    elif mode == 'two_definitions_with_unassigned_branch':
        prefix = ('        if choice:\n            panel = FirstPanel()\n'
                  '        if second_choice:\n            panel = SecondPanel()\n')
    elif mode == 'loop_write':
        middle = '        for entry in ["printed"]:\n            panel = FirstPanel()\n'
    elif mode == 'single_loop_write':
        prefix = '        for entry in ["printed"]:\n            panel = FirstPanel()\n'
    elif mode == 'read_inside_try':
        suffix = '        try:\n            return panel.get_content()\n        finally:\n            pass\n'
    elif mode == 'normal':
        pass
    else:
        raise ValueError('unregistered_instance_control_mode')
    fixture = ComplexOriginalFixture('author/instance_controls.py', HEADER + prefix + middle + suffix)
    unit, facts = fixture.build()
    bound = ModelBindings(Program((unit.finish(),)), catalogue(), Budget(), {unit.path: facts},
                          auxiliary_configs=(xml_config(('FirstPanel', 'SecondPanel')),))
    fn = bound.functions[fixture.methods[('ReviewRouter', 'preview')]]
    call = next(value for statement in bound.statements(fn.body)
                for value in bound.python_http._expressions(statement)
                if value.kind == 'call' and value.args[0].kind == 'field'
                and value.args[0].name == 'get_content')
    return SimpleNamespace(bound=bound, fixture=fixture, fn=fn, call=call)


class InstanceReadingControlTests(unittest.TestCase):
    def assert_unknown_specific_callee(self, mode):
        shape = control_shape(mode)
        self.assertFalse(shape.bound.local_functions(shape.call.args[0], shape.fn))
        self.assertIsNone(shape.bound.python_http.role(shape.call.args[0].args[0], shape.fn))
        self.assertNotIn(shape.call.id, shape.bound.calls)

    def test_normal_two_branch_read_retains_both_possible_callees(self):
        shape = control_shape()
        self.assertEqual(set(shape.bound.local_functions(shape.call.args[0], shape.fn)),
                         {shape.fixture.methods[(name, 'get_content')]
                          for name in ('FirstPanel', 'SecondPanel')})

    def test_try_body_return_does_not_revive_identity_after_try(self):
        self.assert_unknown_specific_callee('try_body_return')

    def test_finally_return_does_not_revive_identity_after_finally(self):
        self.assert_unknown_specific_callee('finally_return')

    def test_handler_exit_is_kept_unknown_without_exception_cfg_proof(self):
        self.assert_unknown_specific_callee('try_handler_return')

    def test_single_if_assignment_without_else_does_not_assume_initialization(self):
        self.assert_unknown_specific_callee('single_unassigned_branch')

    def test_two_optional_definitions_still_leave_unassigned_path_unknown(self):
        self.assert_unknown_specific_callee('two_definitions_with_unassigned_branch')

    def test_loop_write_does_not_reuse_preloop_branch_family(self):
        self.assert_unknown_specific_callee('loop_write')

    def test_single_loop_initializer_does_not_prove_loop_executed(self):
        self.assert_unknown_specific_callee('single_loop_write')

    def test_read_inside_try_body_retains_family_before_later_finally(self):
        shape = control_shape('read_inside_try')
        self.assertEqual(set(shape.bound.local_functions(shape.call.args[0], shape.fn)),
                         {shape.fixture.methods[(name, 'get_content')]
                          for name in ('FirstPanel', 'SecondPanel')})


if __name__ == '__main__':
    unittest.main()
