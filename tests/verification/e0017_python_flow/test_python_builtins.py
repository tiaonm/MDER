"""内建 getattr 的原创直接 IR 正常门与保守边界；不运行目标/源码/原生。"""
from dataclasses import replace
import unittest

from security_engine.rules.python_builtins import evaluate_getattr
from security_engine.semantics.bindings import Resolver
from security_engine.semantics.domain import HeapObject, State, Value
from security_engine.semantics.limits import Budget
from security_engine.semantics.models import Registry
from security_engine.semantics.transfer import Evaluator
from verification.security_engine_v2.e0007.support import Unit, program


def fixture(*, shadow=False, receiver_bound=True, selector='mode', default=True, hook=False):
    unit = Unit('author_getattr_guards.py')
    arguments = [unit.name('envelope'), unit.literal(selector) if selector is not None else unit.name('selector')]
    if default:
        arguments.append(unit.literal('preview'))
    expression = unit.call(unit.name('getattr'), *arguments)
    params = ('envelope', 'getattr') if shadow else ('envelope',)
    if selector is None:
        params += ('selector',)
    fn = unit.define('review', params, (unit.stmt('return', (expression,)),))
    budget, evidence = Budget(), {}
    resolver = Resolver(program(unit), budget)
    state = State(True)
    if receiver_bound:
        value = Value(points=frozenset(('actual-instance',)), types=frozenset(('object',)))
        state = state.put(resolver.cell(fn.id, 'envelope'), value)
        state = state.object('actual-instance', HeapObject(
            fields=(('mode', Value.literal('str', 'existing')),
                    ('__getattribute__', Value.unknown('original_hook'))) if hook else
                   (('mode', Value.literal('str', 'existing')),), plain=True))
    if selector is None:
        state = state.put(resolver.cell(fn.id, 'selector'), Value(types=frozenset(('str',))))
    if shadow:
        state = state.put(resolver.cell(fn.id, 'getattr'), Value.unknown('user_callable'))
    unexpected_calls = []
    def no_target_execution(request):
        unexpected_calls.append(request)
        raise AssertionError('getattr 受限核不得调用目标或宿主函数')
    evaluator = Evaluator(fn, resolver, Registry(()), budget, state, fn.id, (), no_target_execution, evidence)
    return unit, fn, expression, evaluator, evidence, unexpected_calls


class RestrictedGetattrTests(unittest.TestCase):
    def test_arguments_are_evaluated_once_in_source_order_before_attribute_lookup(self):
        _unit, _fn, expression, evaluator, _evidence, _calls = fixture()
        evaluated, original = [], evaluator.eval
        def observed(argument, depth=0):
            evaluated.append(argument.id)
            return original(argument, depth)
        evaluator.eval = observed
        evaluate_getattr(evaluator, expression)
        self.assertEqual(evaluated, [argument.id for argument in expression.args[1:]])

    def test_three_argument_prelude_retains_normal_and_unknown_attribute_branch(self):
        _unit, _fn, expression, evaluator, _evidence, calls = fixture()
        value = evaluate_getattr(evaluator, expression)
        self.assertIsNotNone(value)
        self.assertTrue(evaluator.normal)
        self.assertTrue(evaluator.exceptional.reachable)
        self.assertIn('python_getattr_attribute_protocol_unknown', value.unknowns)
        self.assertIn('python_getattr_default_branch_possible', value.unknowns)
        self.assertIsNone(value.constants)
        self.assertFalse(value.guarantees)
        self.assertEqual(calls, [])

    def test_existing_field_is_not_replaced_with_default_or_claimed_pure(self):
        _unit, _fn, expression, evaluator, _evidence, _calls = fixture()
        value = evaluate_getattr(evaluator, expression)
        self.assertIn('*', value.sources)
        self.assertIsNone(value.constants)
        self.assertNotEqual(value, Value.literal('str', 'preview'))
        self.assertTrue(evaluator.exceptional.reachable)

    def test_two_argument_form_does_not_invent_default(self):
        _unit, _fn, expression, evaluator, _evidence, _calls = fixture(default=False)
        value = evaluate_getattr(evaluator, expression)
        self.assertTrue(evaluator.normal)
        self.assertNotIn('python_getattr_default_branch_possible', value.unknowns)
        self.assertIsNone(value.constants)

    def test_local_parameter_shadow_is_left_to_original_evaluator(self):
        _unit, _fn, expression, evaluator, evidence, _calls = fixture(shadow=True)
        self.assertIsNone(evaluate_getattr(evaluator, expression))
        self.assertEqual(evidence, {})

    def test_explicit_external_store_binding_is_not_overwritten_by_spelling(self):
        _unit, _fn, expression, evaluator, evidence, _calls = fixture()
        evaluator.state = evaluator.state.put('external#getattr', Value.unknown('provided_binding'))
        self.assertIsNone(evaluate_getattr(evaluator, expression))
        self.assertEqual(evidence, {})

    def test_keyword_or_expansion_or_wrong_count_is_not_given_restricted_identity(self):
        for shape in ('keyword', 'expansion', 'count'):
            with self.subTest(shape=shape):
                _unit, _fn, expression, evaluator, evidence, _calls = fixture()
                if shape == 'count':
                    expression = replace(expression, args=expression.args[:2], labels=('',))
                else:
                    expression = replace(expression, labels=('', '', 'default' if shape == 'keyword' else '*'))
                self.assertIsNone(evaluate_getattr(evaluator, expression))
                self.assertEqual(evidence, {})

    def test_existing_abrupt_completion_is_never_revived(self):
        _unit, _fn, expression, evaluator, evidence, _calls = fixture()
        evaluator.normal = False
        self.assertIsNone(evaluate_getattr(evaluator, expression))
        self.assertFalse(evaluator.normal)
        self.assertEqual(evidence, {})

    def test_unbound_receiver_stops_before_selector_default_and_lookup(self):
        _unit, _fn, expression, evaluator, evidence, calls = fixture(receiver_bound=False)
        value = evaluate_getattr(evaluator, expression)
        self.assertFalse(evaluator.normal)
        self.assertIn('python_getattr_arguments_raised', value.unknowns)
        self.assertFalse(any(step.operation == 'literal' for step in evidence.values()))
        self.assertEqual(calls, [])

    def test_dynamic_selector_keeps_unknown_and_possible_hook_exception(self):
        _unit, _fn, expression, evaluator, _evidence, calls = fixture(selector=None)
        value = evaluate_getattr(evaluator, expression)
        self.assertTrue(evaluator.normal)
        self.assertIn('python_getattr_selector_unknown', value.unknowns)
        self.assertTrue(evaluator.exceptional.reachable)
        self.assertEqual(calls, [])

    def test_descriptor_hook_is_never_executed_or_treated_as_plain_attribute(self):
        _unit, _fn, expression, evaluator, _evidence, calls = fixture(hook=True)
        value = evaluate_getattr(evaluator, expression)
        self.assertTrue(value.unknowns)
        self.assertIsNone(value.constants)
        self.assertFalse(value.guarantees)
        self.assertEqual(calls, [])

    def test_receiver_or_selector_label_does_not_manufacture_named_field_source(self):
        _unit, fn, expression, evaluator, _evidence, _calls = fixture()
        cell = evaluator.resolver.cell(fn.id, 'envelope')
        old = evaluator.state.get(cell)
        evaluator.state = evaluator.state.put(cell, replace(old, sources=frozenset(('source:receiver',))))
        value = evaluate_getattr(evaluator, expression)
        self.assertEqual(value.sources, frozenset(('*',)))

    def test_actual_default_source_is_only_possible_branch_with_unknown_attribute(self):
        unit, fn, expression, evaluator, evidence, _calls = fixture()
        default = unit.name('fallback')
        expression = replace(expression, args=(*expression.args[:3], default))
        # 显式外部输入值由测试传入；helper 不自行登记、猜测或新增来源 token。
        evaluator.state = evaluator.state.put('external#fallback',
            Value(sources=frozenset(('source:provided-default',)), types=frozenset(('str',))))
        value = evaluate_getattr(evaluator, expression)
        self.assertEqual(value.sources, frozenset(('*', 'source:provided-default')))
        self.assertIsNone(value.constants)
        self.assertTrue(any('source:provided-default' in step.sources for step in evidence.values()))


if __name__ == '__main__':
    unittest.main()
