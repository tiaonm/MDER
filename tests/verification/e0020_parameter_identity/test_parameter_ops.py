"""参数只读协议/纯比较的原创手工IR；不执行项目、lower或原生。"""
import unittest

from security_engine.rules.parameter_ops import evaluate_parameter_ops, VIEW_TYPES
from security_engine.semantics.domain import Atom, Value
from verification.e0019_parameter_carrier.test_parameter_values import (
    ParameterEvaluator, fixture as parent_fixture, access, effect, TOKEN)


class OpsEvaluator(ParameterEvaluator):
    def eval(self, expression, depth=0):
        result = evaluate_parameter_ops(self, expression, depth)
        return super().eval(expression, depth) if result is None else result


def fixture():
    unit, fn, carrier, old, evidence, calls = parent_fixture()
    evaluator = OpsEvaluator(fn, old.resolver, old.registry, old.budget, old.state,
                             old.scope, old.context, old.invoke, evidence)
    return unit, fn, carrier, evaluator, evidence, calls


def comparison(unit, op, *arguments):
    labels = (op,) if type(op) is str else tuple(op)
    return unit.x('rule_python_compare', *arguments, labels=labels)


def saved(unit, evaluator, name, value):
    evaluator.state = evaluator.state.put('external#' + name, value)
    return unit.name(name)


def clean_map(evaluator, value):
    return all(not dict(evaluator.state.heap)[address].escaped for address in value.points)


class ParameterOperationAuthorChecks(unittest.TestCase):
    def test_intact_map_membership_is_unknown_bool_not_effect_or_request_data(self):
        unit, _fn, carrier, evaluator, _evidence, _calls = fixture()
        mapping = evaluator.eval(carrier)
        receiver = saved(unit, evaluator, 'query_map', mapping)
        result = evaluator.eval(unit.x('rule_parameter_contains', unit.literal('entry'), receiver, labels=('In',)))
        self.assertEqual(result.types, frozenset(('bool',)))
        self.assertIsNone(result.constants)
        self.assertFalse(result.sources)
        self.assertTrue(clean_map(evaluator, mapping))
        self.assertFalse(evaluator.exceptional.reachable)

    def test_nonstring_builtin_map_key_is_absent_and_notin_true(self):
        unit, _fn, carrier, evaluator, _evidence, _calls = fixture()
        result = evaluator.eval(unit.x('rule_parameter_contains', unit.x('literal', atom=('int', 3)), carrier,
                                       labels=('NotIn',)))
        self.assertEqual(result.constants, frozenset((Atom('bool', True),)))
        self.assertFalse(evaluator.exceptional.reachable)

    def test_forged_or_escaped_map_membership_preserves_unknown_effect(self):
        unit, _fn, carrier, evaluator, _evidence, _calls = fixture()
        mapping = evaluator.eval(carrier)
        evaluator.unknown_effect('author_external_mutation', (mapping,))
        receiver = saved(unit, evaluator, 'query_map', mapping)
        result = evaluator.eval(unit.x('rule_parameter_contains', unit.literal('entry'), receiver, labels=('In',)))
        self.assertTrue(result.unknowns)
        self.assertTrue(evaluator.exceptional.reachable)
        self.assertFalse(clean_map(evaluator, mapping))

    def test_exact_keys_view_and_builtin_string_set_equality_do_not_havoc(self):
        unit, _fn, carrier, evaluator, _evidence, _calls = fixture()
        mapping = evaluator.eval(carrier)
        receiver = saved(unit, evaluator, 'query_map', mapping)
        keys = unit.x('rule_parameter_keys', receiver)
        names = unit.x('set', unit.literal('title'), unit.literal('edition'))
        result = evaluator.eval(comparison(unit, 'Eq', keys, names))
        self.assertEqual(result.types, frozenset(('bool',)))
        self.assertIsNone(result.constants)
        self.assertFalse(result.sources)
        self.assertTrue(clean_map(evaluator, mapping))
        self.assertFalse(evaluator.exceptional.reachable)

    def test_unknown_call_on_keys_view_revokes_backing_map_and_later_get(self):
        unit, _fn, carrier, evaluator, _evidence, _calls = fixture()
        mapping = evaluator.eval(carrier)
        receiver = saved(unit, evaluator, 'query_map', mapping)
        keys = evaluator.eval(unit.x('rule_parameter_keys', receiver))
        self.assertEqual(keys.types, VIEW_TYPES)
        self.assertTrue(mapping.points <= keys.points)
        evaluator.unknown_effect('author_opaque_keys_consumer', (keys,))
        self.assertFalse(clean_map(evaluator, mapping))
        result = evaluator.eval(access(unit, receiver, indices=(0,)))
        self.assertTrue(result.unknowns)
        self.assertTrue(result.points)
        self.assertNotIn(TOKEN, result.sources)

    def test_keys_on_unknown_receiver_does_not_mint_a_view(self):
        unit, _fn, _carrier, evaluator, _evidence, _calls = fixture()
        unknown = saved(unit, evaluator, 'ordinary', Value.unknown('author_unproved_dict'))
        result = evaluator.eval(unit.x('rule_parameter_keys', unknown))
        self.assertNotEqual(result.types, VIEW_TYPES)
        self.assertTrue(result.unknowns)
        self.assertFalse(any(address.startswith('parameter_keys.') for address, _ in evaluator.state.heap))

    def test_custom_or_unknown_set_element_keeps_operator_effect(self):
        unit, _fn, carrier, evaluator, _evidence, _calls = fixture()
        mapping = evaluator.eval(carrier)
        receiver = saved(unit, evaluator, 'query_map', mapping)
        unknown = saved(unit, evaluator, 'custom_key', Value.unknown('author_custom_hash'))
        result = evaluator.eval(comparison(unit, 'Eq', unit.x('rule_parameter_keys', receiver), unit.x('set', unknown)))
        self.assertTrue(result.unknowns)
        self.assertFalse(clean_map(evaluator, mapping))

    def test_known_primitive_comparison_clears_control_taint_without_heap_havoc(self):
        unit, _fn, carrier, evaluator, _evidence, _calls = fixture()
        mapping = evaluator.eval(carrier)
        request_text = saved(unit, evaluator, 'title', Value(sources=frozenset(('source:author-title',)),
                                                            types=frozenset(('str',))))
        result = evaluator.eval(comparison(unit, 'Eq', request_text, unit.literal('Printed')))
        self.assertEqual(result.types, frozenset(('bool',)))
        self.assertFalse(result.sources)
        self.assertTrue(clean_map(evaluator, mapping))

    def test_builtin_numeric_order_constants_have_precise_bool_result(self):
        unit, _fn, _carrier, evaluator, _evidence, _calls = fixture()
        result = evaluator.eval(comparison(unit, 'Lt', unit.x('literal', atom=('int', 2)),
                                          unit.x('literal', atom=('float', 4.5))))
        self.assertEqual(result.constants, frozenset((Atom('bool', True),)))
        self.assertFalse(evaluator.exceptional.reachable)

    def test_unsupported_custom_comparison_retains_old_operator_unknown_and_havoc(self):
        unit, _fn, carrier, evaluator, _evidence, _calls = fixture()
        mapping = evaluator.eval(carrier)
        custom = saved(unit, evaluator, 'custom', Value.unknown('author_custom_comparison'))
        result = evaluator.eval(comparison(unit, 'Lt', custom, unit.x('literal', atom=('int', 3))))
        self.assertTrue(result.unknowns)
        self.assertFalse(clean_map(evaluator, mapping))

    def test_identity_of_unknown_object_is_pure_but_not_guessed(self):
        unit, _fn, carrier, evaluator, _evidence, _calls = fixture()
        mapping = evaluator.eval(carrier)
        custom = saved(unit, evaluator, 'custom', Value.unknown('author_unknown_identity'))
        result = evaluator.eval(comparison(unit, 'Is', custom, unit.x('literal', atom=('null', None))))
        self.assertEqual(result.types, frozenset(('bool',)))
        self.assertIsNone(result.constants)
        self.assertFalse(result.sources)
        self.assertTrue(clean_map(evaluator, mapping))

    def test_known_false_chain_skips_later_side_effecting_operand(self):
        unit, _fn, _carrier, evaluator, _evidence, calls = fixture()
        result = evaluator.eval(comparison(unit, ('Lt', 'Lt'), unit.x('literal', atom=('int', 5)),
                                          unit.x('literal', atom=('int', 3)), effect(unit, 'not-run')))
        self.assertEqual(result.constants, frozenset((Atom('bool', False),)))
        self.assertEqual(calls, [])

    def test_true_chain_evaluates_each_ordered_operand_once(self):
        unit, _fn, _carrier, evaluator, _evidence, calls = fixture()
        first, middle, last = (effect(unit, label) for label in ('left', 'middle', 'right'))
        result = evaluator.eval(comparison(unit, ('Eq', 'Eq'), first, middle, last))
        self.assertEqual(calls, [first.id, middle.id, last.id])
        self.assertEqual(result.constants, frozenset((Atom('bool', True),)))

    def test_unknown_chain_short_circuit_survives_only_as_false_when_tail_is_certain_error(self):
        unit, _fn, _carrier, evaluator, _evidence, _calls = fixture()
        left = saved(unit, evaluator, 'title', Value(types=frozenset(('str',))))
        result = evaluator.eval(comparison(unit, ('Eq', 'Eq'), left, unit.literal('Printed'), unit.name('missing_tail')))
        self.assertTrue(evaluator.normal)
        self.assertTrue(evaluator.exceptional.reachable)
        self.assertEqual(result.constants, frozenset((Atom('bool', False),)))

    def test_certain_first_operand_error_never_evaluates_later_operand(self):
        unit, _fn, _carrier, evaluator, _evidence, calls = fixture()
        evaluator.eval(comparison(unit, 'Eq', unit.name('missing_first'), effect(unit, 'not-run')))
        self.assertFalse(evaluator.normal)
        self.assertEqual(calls, [])

    def test_incompatible_builtin_order_is_certain_typeerror_not_unknown_user_effect(self):
        unit, _fn, carrier, evaluator, _evidence, _calls = fixture()
        mapping = evaluator.eval(carrier)
        evaluator.eval(comparison(unit, 'Lt', unit.literal('Printed'), unit.x('literal', atom=('int', 3))))
        self.assertFalse(evaluator.normal)
        self.assertTrue(evaluator.exceptional.reachable)
        self.assertTrue(clean_map(evaluator, mapping))

    def test_unsupported_prefix_chain_keeps_custom_truth_and_does_not_fabricate_exact_false(self):
        unit, _fn, carrier, evaluator, _evidence, _calls = fixture()
        mapping = evaluator.eval(carrier)
        custom = saved(unit, evaluator, 'custom', Value.unknown('author_custom_comparison'))
        result = evaluator.eval(comparison(unit, ('Lt', 'Lt'), custom,
                                          unit.x('literal', atom=('int', 3)), unit.x('literal', atom=('int', 2))))
        self.assertTrue(evaluator.normal)
        self.assertTrue(result.points)
        self.assertTrue(result.unknowns)
        self.assertNotEqual(result.constants, frozenset((Atom('bool', False),)))
        self.assertIn('truthiness_effect_unknown', evaluator.state.unknowns)
        self.assertFalse(clean_map(evaluator, mapping))

    def test_mixed_builtin_types_keep_normal_and_exceptional_ordering_branches(self):
        unit, _fn, carrier, evaluator, _evidence, _calls = fixture()
        mapping = evaluator.eval(carrier)
        mixed = saved(unit, evaluator, 'mixed', Value(constants=frozenset((Atom('int', 1), Atom('str', 'Printed'))),
                                                    types=frozenset(('int', 'str'))))
        result = evaluator.eval(comparison(unit, 'Lt', mixed, unit.x('literal', atom=('int', 3))))
        self.assertTrue(evaluator.normal)
        self.assertTrue(evaluator.exceptional.reachable)
        self.assertEqual(result.constants, frozenset((Atom('bool', True),)))
        self.assertTrue(clean_map(evaluator, mapping))


if __name__ == '__main__':
    unittest.main()
