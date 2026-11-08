"""原创普通字段计划/纯IR值检查；不lower、导入项目或执行SQL/HTTP/目标。"""
from dataclasses import replace
from types import SimpleNamespace
import unittest

from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.python_slots import SlotBindings
from security_engine.rules.slot_values import evaluate_slot
from security_engine.semantics.bindings import Resolver
from security_engine.semantics.domain import HeapObject, State, Value
from security_engine.semantics.ir import Program, stable_id
from security_engine.semantics.limits import Budget
from security_engine.semantics.models import Registry
from security_engine.semantics.transfer import Evaluator
from verification.e0017_python_flow.test_real_shapes import ComplexOriginalFixture
from verification.e0019_parameter_carrier.test_parameter_bindings import parameter_shape, DISPATCH
from verification.security_engine_v2.e0007.support import Unit, program


ORDINARY = '''class PrintedBase:
    label = "Printed note"
class PrintedPanel(PrintedBase):
    def __init__(current):
        current.edition = 7
    def read(current):
        return current.label
'''
SERVER = '''class CatalogueServer(HTTPServer):
    def __init__(current, address, handler):
        super().__init__(address, handler)
        current.storage = sqlite3.connect(":memory:")
'''


def plain(text=ORDINARY, *, field='label'):
    text = text.replace('return current.label', 'return current.' + field)
    fixture = ComplexOriginalFixture('author/printed_slots.py', text)
    unit, facts = fixture.build()
    p, cat, budget = Program((unit.finish(),)), catalogue(), Budget()
    bound = ModelBindings(p, cat, budget, {unit.path: facts})
    fn = bound.functions[fixture.methods[('PrintedPanel', 'read')]]
    expression = next(statement.expressions[0] for statement in fn.body if statement.kind == 'return')
    return SimpleNamespace(bindings=bound, function=fn, expression=expression)


def http_field(field='server.storage'):
    driver = 'import sqlite3\n' + DISPATCH.read_text(encoding='utf-8')
    driver = driver.replace('class PreviewHandler', SERVER + 'class PreviewHandler')
    driver = driver.replace('server = HTTPServer(', 'server = CatalogueServer(')
    return parameter_shape('envelope.' + field, dispatcher=driver)


class SlotEvaluator(Evaluator):
    def eval(self, expression, depth=0):
        result = evaluate_slot(self, expression, depth)
        return super().eval(expression, depth) if result is None else result


def value_fixture():
    unit = Unit('author_plain_slot_values.py')
    fn = unit.define('read', ('current',), ())
    budget, evidence = Budget(), {}
    resolver = Resolver(program(unit), budget)
    state = State(True).put(resolver.cell(fn.id, 'current'), Value.parameter('param:author-current'))
    evaluator = SlotEvaluator(fn, resolver, Registry(()), budget, state, fn.id, (), None, evidence)
    return unit, fn, evaluator, evidence


def slot(unit, *, mode='object', role='sqlite3.connection', field='storage', receiver=None, literals=()):
    cid = 'author.CatalogueServer'
    authority = stable_id('python_slot_authority', mode, role, field, cid)
    return unit.x('rule_plain_slot', receiver or unit.name('current'), *literals,
                  labels=('slot-v1', mode, role, authority, field, 'python.instance.' + cid, cid))


class PlainSlotBindingChecks(unittest.TestCase):
    def test_http_server_and_unique_init_database_slots_are_proved_without_source_minting(self):
        shape = http_field()
        helper = SlotBindings(shape.bindings)
        server = helper.plan(shape.original.args[0], shape.leaf)
        database = helper.plan(shape.original, shape.leaf)
        self.assertIsNotNone(server)
        self.assertIsNotNone(database)
        self.assertEqual(database.labels[1:3], ('object', 'sqlite3.connection'))
        self.assertEqual(server.arguments, (shape.original.args[0].args[0],))
        self.assertEqual(database.arguments, (shape.original.args[0],))
        self.assertEqual(database.kind, 'rule_plain_slot')
        self.assertFalse(database.name)
        self.assertIsNone(database.atom)
        self.assertFalse(shape.bindings.sources)

    def test_parameter_field_is_only_anonymous_storage_guard_not_a_source_or_carrier(self):
        shape = http_field('params')
        plan = SlotBindings(shape.bindings).plan(shape.original, shape.leaf)
        self.assertIsNotNone(plan)
        self.assertEqual(plan.labels[1:3], ('object', 'python.http_parameter_storage'))
        self.assertFalse(plan.name)
        self.assertFalse(shape.bindings.sources)

    def test_plain_inherited_literal_and_single_init_literal_retain_exact_definition(self):
        for field, expected in (('label', ('str', 'Printed note')), ('edition', ('int', 7))):
            with self.subTest(field=field):
                data = plain(field=field)
                plan = SlotBindings(data.bindings).plan(data.expression, data.function)
                self.assertIsNotNone(plan)
                self.assertEqual(plan.labels[1:3], ('literal', 'scalar'))
                self.assertEqual(tuple(value.atom for value in plan.arguments[1:]), (expected,))

    def test_missing_field_descriptor_hook_unknown_base_and_prior_write_are_not_plain_slots(self):
        cases = (ORDINARY.replace('return current.label', 'return current.missing'),
            ORDINARY.replace('    label = "Printed note"', '    @property\n    def label(current):\n        return "Printed note"'),
            ORDINARY.replace('class PrintedBase:', 'class PrintedBase(UnknownBase):'),
            ORDINARY.replace('class PrintedBase:', 'class PrintedBase:\n    def __getattr__(current, name):\n        return "Printed note"'),
            ORDINARY.replace('        return current.label', '        current.label = "New edition"\n        return current.label'))
        for text in cases:
            with self.subTest(text=text):
                data = plain(text)
                self.assertIsNone(SlotBindings(data.bindings).plan(data.expression, data.function))

    def test_dynamic_nonliteral_init_or_multiple_field_writes_do_not_become_static_values(self):
        for initializer in ('current.edition = selected',
                            'current.edition = 7\n        current.edition = 8'):
            data = plain(ORDINARY.replace('current.edition = 7', initializer), field='edition')
            self.assertIsNone(SlotBindings(data.bindings).plan(data.expression, data.function))

    def test_subscript_on_plain_class_without_getitem_is_not_an_attribute_plan(self):
        data = plain(ORDINARY.replace('return current.label', 'return current["label"]'))
        helper = SlotBindings(data.bindings)
        self.assertEqual((data.expression.name, len(data.expression.args)), ('', 2))
        self.assertIsNone(helper.plan(data.expression, data.function))
        self.assertIsNone(helper.create_plan(data.expression, data.function, mode='scalar', role='str'))
        ordinary_dot = plain()
        self.assertIsNotNone(SlotBindings(ordinary_dot.bindings).plan(ordinary_dot.expression, ordinary_dot.function))

    def test_custom_getitem_is_not_bypassed_by_the_dot_slot_protocol(self):
        text = ORDINARY.replace('    def read(current):',
            '    def __getitem__(current, key):\n        return "Item protocol"\n    def read(current):')
        indexed = plain(text.replace('return current.label', 'return current["label"]'))
        helper = SlotBindings(indexed.bindings)
        self.assertIsNone(helper.plan(indexed.expression, indexed.function))
        self.assertIsNone(helper.create_plan(indexed.expression, indexed.function, mode='scalar', role='str'))
        dot = plain(text)
        self.assertIsNotNone(SlotBindings(dot.bindings).plan(dot.expression, dot.function))

    def test_external_exact_scalar_plan_still_checks_plain_receiver_and_builtin_type(self):
        data = plain(field='mode')
        helper = SlotBindings(data.bindings)
        self.assertIsNone(helper.plan(data.expression, data.function))
        plan = helper.create_plan(data.expression, data.function, mode='scalar', role='int')
        self.assertIsNotNone(plan)
        self.assertEqual(plan.labels[1:3], ('scalar', 'int'))
        self.assertIsNone(helper.create_plan(data.expression, data.function, mode='scalar', role='arbitrary.code'))
        self.assertIsNone(helper.create_plan(data.expression, data.function, mode='scalar', role='int', atom=('int', 3)))
        self.assertIsNotNone(helper.create_plan(data.expression, data.function,
                                               mode='object', role='http.cookies.SimpleCookie'))
        self.assertIsNone(helper.create_plan(data.expression, data.function,
                                            mode='object', role='arbitrary.Object'))


class PlainSlotValueChecks(unittest.TestCase):
    def test_open_entry_normal_database_slot_is_typed_and_anonymous(self):
        unit, _fn, evaluator, evidence = value_fixture()
        result = evaluator.eval(slot(unit))
        self.assertEqual(result.types, frozenset(('object', 'sqlite3.connection')))
        self.assertTrue(result.points)
        self.assertFalse(result.sources)
        self.assertTrue(evaluator.normal)
        self.assertTrue(evaluator.exceptional.reachable)
        self.assertFalse(any(step.operation == 'rule_source' for step in evidence.values()))

    def test_finite_class_literal_values_join_without_conversion_or_new_source(self):
        unit, _fn, evaluator, _evidence = value_fixture()
        result = evaluator.eval(slot(unit, mode='literal', role='scalar',
                                     literals=(unit.literal('Printed'), unit.literal('Edition'))))
        self.assertEqual(result.types, frozenset(('str',)))
        self.assertEqual({atom.value for atom in result.constants}, {'Printed', 'Edition'})
        self.assertFalse(result.sources)
        self.assertFalse(result.points)

    def test_scalar_external_fact_is_not_a_constant_or_named_source(self):
        unit, _fn, evaluator, _evidence = value_fixture()
        result = evaluator.eval(slot(unit, mode='scalar', role='int', field='mode'))
        self.assertEqual(result.types, frozenset(('int',)))
        self.assertIsNone(result.constants)
        self.assertFalse(result.points)
        self.assertFalse(result.sources)

    def test_scalar_receiver_and_explicit_other_object_type_are_not_cast_to_expected_class(self):
        for value in (Value.literal('str', 'Printed'), Value(types=frozenset(('object', 'python.instance.Other')))):
            unit, fn, evaluator, _evidence = value_fixture()
            evaluator.state = evaluator.state.put(evaluator.resolver.cell(fn.id, 'current'), value)
            result = evaluator.eval(slot(unit))
            self.assertTrue(result.unknowns)
            self.assertIn('*', result.points)
            self.assertNotEqual(result.types, frozenset(('object', 'sqlite3.connection')))

    def test_joined_matching_and_unproved_runtime_classes_cannot_narrow_to_the_slot_class(self):
        unit, fn, evaluator, _evidence = value_fixture()
        joined = frozenset(('object', 'python.instance.author.CatalogueServer', 'python.instance.Other'))
        evaluator.state = evaluator.state.put(evaluator.resolver.cell(fn.id, 'current'), Value(types=joined))
        result = evaluator.eval(slot(unit))
        self.assertTrue(result.unknowns)
        self.assertIn('*', result.points)
        self.assertTrue(joined <= result.types)
        self.assertNotIn('sqlite3.connection', result.types)
        self.assertFalse(any(address.startswith('plain_slot_object.') for address, _obj in evaluator.state.heap))

    def test_true_prior_unknown_before_any_slot_allocation_cannot_mint_clean_authority(self):
        unit, _fn, evaluator, _evidence = value_fixture()
        evaluator.unknown_effect('unknown_callee')
        result = evaluator.eval(slot(unit))
        self.assertTrue(result.unknowns)
        self.assertIn('*', result.points)
        self.assertFalse(any(address.startswith('plain_slot_object.') for address, _obj in evaluator.state.heap))

    def test_escaped_result_remains_unknown_across_different_read_expression(self):
        unit, _fn, evaluator, _evidence = value_fixture()
        first = evaluator.eval(slot(unit))
        evaluator.unknown_effect('unknown_callee', (first,))
        result = evaluator.eval(slot(unit))
        self.assertIn('*', result.points)
        self.assertTrue(result.unknowns)
        self.assertTrue(all(dict(evaluator.state.heap)[address].escaped for address in first.points))

    def test_actual_runtime_field_overrides_declared_scalar_type_without_conversion(self):
        unit, fn, evaluator, _evidence = value_fixture()
        evaluator.state = evaluator.state.object('author-live-object',
            HeapObject(fields=(('mode', Value.literal('str', 'Actual text')),), plain=True))
        evaluator.state = evaluator.state.put(evaluator.resolver.cell(fn.id, 'current'),
            Value(points=frozenset(('author-live-object',)), types=frozenset(('object', 'python.instance.author.CatalogueServer'))))
        result = evaluator.eval(slot(unit, mode='scalar', role='int', field='mode'))
        self.assertEqual(result, Value.literal('str', 'Actual text'))

    def test_unbound_receiver_cannot_revive_normal_or_allocate_slot(self):
        unit, fn, evaluator, evidence = value_fixture()
        evaluator.state = evaluator.state.put(evaluator.resolver.cell(fn.id, 'current'), Value.missing('unbound'))
        evaluator.eval(slot(unit))
        self.assertFalse(evaluator.normal)
        self.assertFalse(evaluator.state.heap)
        self.assertFalse(any(step.operation == 'rule_source' for step in evidence.values()))

    def test_existing_escaped_receiver_is_not_ignored_even_without_state_reason(self):
        unit, fn, evaluator, _evidence = value_fixture()
        evaluator.state = evaluator.state.object('author-escaped', HeapObject(escaped=True, plain=True))
        evaluator.state = evaluator.state.put(evaluator.resolver.cell(fn.id, 'current'),
            Value(points=frozenset(('author-escaped',)), types=frozenset(('object',))))
        result = evaluator.eval(slot(unit))
        self.assertTrue(result.unknowns)
        self.assertIn('*', result.points)


if __name__ == '__main__':
    unittest.main()
