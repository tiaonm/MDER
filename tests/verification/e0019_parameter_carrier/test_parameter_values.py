"""参数carrier/get/索引的原创直接IR检查；不运行源码、解析器或目标函数。"""
from dataclasses import replace
import unittest

from security_engine.rules.parameter_values import MAP_TYPES, evaluate_parameter
from security_engine.semantics.bindings import Resolver
from security_engine.semantics.calls import CallOutcome
from security_engine.semantics.domain import Atom, HeapObject, State, Value
from security_engine.semantics.ir import stable_id
from security_engine.semantics.limits import Budget
from security_engine.semantics.models import Registry
from security_engine.semantics.transfer import Evaluator
from verification.security_engine_v2.e0007.support import Unit, program


TOKEN = 'source:author-parameter-content'
DEFAULT = 'source:author-explicit-default'
AUTHORITY = stable_id('http_parse_qs_authority', 'entries', 'author.NoteRequest')


class ParameterEvaluator(Evaluator):
    def eval(self, expression, depth=0):
        value = evaluate_parameter(self, expression, depth)
        return super().eval(expression, depth) if value is None else value


def fixture(path='author_parameter_values.py', function_name='review'):
    unit = Unit(path)
    guard = unit.name('guard')
    container = unit.x('rule_parameter_container', guard, labels=('parse_qs', AUTHORITY))
    declaration = unit.stmt('assign', (container,), (unit.name('saved'),))
    fn = unit.define(function_name, ('guard', 'cookie'), (declaration,))
    budget, evidence, calls = Budget(), {}, []
    resolver = Resolver(program(unit), budget)
    state = State(True).put(resolver.cell(fn.id, 'guard'), Value(types=frozenset(('object',))))
    state = state.put(resolver.cell(fn.id, 'cookie'), Value(points=frozenset(('*',)), types=frozenset(('object',))))
    def invoke(request):
        calls.append(request.site)
        result = Value.literal('str', '/') if 'default' in request.site else Value.literal('int', 0)
        return CallOutcome(result, request.state.put('external#author_effect', Value.literal('int', len(calls))))
    evaluator = ParameterEvaluator(fn, resolver, Registry(()), budget, state, fn.id, (), invoke, evidence)
    return unit, fn, container, evaluator, evidence, calls


def index(unit, value):
    kind = 'bool' if type(value) is bool else 'int' if type(value) is int else 'str'
    return unit.x('literal', atom=(kind, value))


def access(unit, receiver, *, mode='get', key=None, default=None, present=False, indices=()):
    args = [receiver, key if key is not None else unit.literal('entry')]
    if present:
        args.append(default)
    args.extend(index(unit, value) if type(value) in (int, bool, str) else value for value in indices)
    return unit.x('rule_parameter_access', *args, name=TOKEN,
        labels=(mode, 'default_present' if present else 'default_absent', *('index' for _ in indices)))


def effect(unit, name):
    call = unit.call(unit.x('function', name='author-no-host-execution'))
    return replace(call, id='author-effect-' + name)


class ParameterValueAuthorChecks(unittest.TestCase):
    def test_container_has_no_named_source_and_cannot_be_cast_from_arbitrary_label(self):
        unit, _fn, container, evaluator, evidence, _calls = fixture()
        value = evaluator.eval(container)
        self.assertEqual(value.types, MAP_TYPES)
        self.assertFalse(value.sources)
        self.assertTrue(value.points)
        self.assertFalse(any(step.operation == 'rule_source' for step in evidence.values()))
        self.assertIsNone(evaluate_parameter(evaluator, unit.literal('ordinary data')))

    def test_get_without_default_retains_list_or_none_not_scalar_string(self):
        unit, _fn, container, evaluator, _evidence, _calls = fixture()
        value = evaluator.eval(access(unit, container))
        self.assertEqual(value.types, frozenset(('array', 'null')))
        self.assertTrue(value.points)
        self.assertIn(TOKEN, value.sources)
        self.assertTrue(evaluator.normal)

    def test_string_default_and_present_list_index_zero_are_separate_normal_branches(self):
        unit, _fn, container, evaluator, _evidence, _calls = fixture()
        value = evaluator.eval(access(unit, container, present=True, default=unit.literal('/'), indices=(0,)))
        self.assertEqual(value.types, frozenset(('str',)))
        self.assertFalse(value.points)
        self.assertIn(TOKEN, value.sources)
        self.assertTrue(evaluator.normal)
        self.assertFalse(evaluator.exceptional.reachable)

    def test_literal_list_default_is_read_as_a_list_not_flattened_to_its_repr(self):
        unit, _fn, container, evaluator, _evidence, _calls = fixture()
        default = unit.x('array', unit.literal('catalogue.txt'))
        value = evaluator.eval(access(unit, container, present=True, default=default, indices=(0,)))
        self.assertEqual(value.types, frozenset(('str',)))
        self.assertIn(TOKEN, value.sources)
        self.assertTrue(evaluator.normal)
        self.assertFalse(evaluator.exceptional.reachable)

    def test_missing_none_index_has_typeerror_but_present_list_normal_path_survives(self):
        unit, _fn, container, evaluator, _evidence, _calls = fixture()
        value = evaluator.eval(access(unit, container, indices=(0,)))
        self.assertEqual(value.types, frozenset(('str',)))
        self.assertIn(TOKEN, value.sources)
        self.assertTrue(evaluator.normal)
        self.assertTrue(evaluator.exceptional.reachable)

    def test_direct_item_preserves_missing_key_exception_and_original_token(self):
        unit, _fn, container, evaluator, evidence, _calls = fixture()
        expression = access(unit, container, mode='item', indices=(0,))
        value = evaluator.eval(expression)
        self.assertTrue(evaluator.normal)
        self.assertTrue(evaluator.exceptional.reachable)
        self.assertIn(TOKEN, value.sources)
        roots = [step for step in evidence.values() if step.operation == 'rule_source' and TOKEN in step.sources]
        self.assertEqual(len(roots), 1)
        self.assertEqual(roots[0].origin, expression.origin)
        self.assertNotEqual(roots[0].id, stable_id('proof', evaluator.fn.id, evaluator.context, expression.id))

    def test_default_and_each_index_expression_run_once_in_actual_source_order(self):
        unit, _fn, container, evaluator, _evidence, calls = fixture()
        default, first, second = effect(unit, 'default'), effect(unit, 'first-index'), effect(unit, 'second-index')
        evaluator.eval(access(unit, container, present=True, default=default, indices=(first, second)))
        self.assertEqual(calls, [default.id, first.id, second.id])

    def test_known_absent_item_key_stops_before_later_index_expression(self):
        unit, _fn, container, evaluator, evidence, calls = fixture()
        later = effect(unit, 'not-executed-index')
        evaluator.eval(access(unit, container, mode='item', key=index(unit, 8), indices=(later,)))
        self.assertFalse(evaluator.normal)
        self.assertTrue(evaluator.exceptional.reachable)
        self.assertEqual(calls, [])
        self.assertFalse(any(step.operation == 'rule_source' and TOKEN in step.sources for step in evidence.values()))

    def test_noninteger_index_is_certain_error_and_does_not_run_following_index(self):
        unit, _fn, container, evaluator, evidence, calls = fixture()
        later = effect(unit, 'not-executed-index')
        evaluator.eval(access(unit, container, indices=('not-an-index', later)))
        self.assertFalse(evaluator.normal)
        self.assertEqual(calls, [])
        self.assertFalse(any(step.operation == 'rule_source' and TOKEN in step.sources for step in evidence.values()))

    def test_mixed_integer_and_string_index_keeps_normal_source_and_possible_typeerror(self):
        unit, _fn, container, evaluator, _evidence, _calls = fixture()
        evaluator.state = evaluator.state.put('external#mixed_index', Value(
            constants=frozenset((Atom('int', 0), Atom('str', 'not-an-index'))),
            types=frozenset(('int', 'str'))))
        result = evaluator.eval(access(unit, container, indices=(unit.name('mixed_index'),)))
        self.assertTrue(evaluator.normal)
        self.assertTrue(evaluator.exceptional.reachable)
        self.assertIn(TOKEN, result.sources)
        self.assertEqual(result.types, frozenset(('str',)))

    def test_all_invalid_finite_index_choices_are_certain_and_skip_later_index(self):
        unit, _fn, container, evaluator, evidence, calls = fixture()
        evaluator.state = evaluator.state.put('external#invalid_indices', Value(
            constants=frozenset((Atom('str', 'not-an-index'), Atom('null', None))),
            types=frozenset(('str', 'null'))))
        later = effect(unit, 'not-executed-after-invalid-set')
        evaluator.eval(access(unit, container, indices=(unit.name('invalid_indices'), later)))
        self.assertFalse(evaluator.normal)
        self.assertTrue(evaluator.exceptional.reachable)
        self.assertEqual(calls, [])
        self.assertFalse(any(step.operation == 'rule_source' and TOKEN in step.sources for step in evidence.values()))

    def test_repeated_index_reads_string_characters_and_keeps_possible_empty_string_error(self):
        unit, _fn, container, evaluator, _evidence, _calls = fixture()
        value = evaluator.eval(access(unit, container, present=True,
                                      default=unit.x('array', unit.literal('a')), indices=(0, 0)))
        self.assertTrue(evaluator.normal)
        self.assertTrue(evaluator.exceptional.reachable)
        self.assertEqual(value.types, frozenset(('str',)))
        self.assertIn(TOKEN, value.sources)

    def test_default_list_oob_cannot_kill_possible_longer_present_parameter_list(self):
        unit, _fn, container, evaluator, _evidence, _calls = fixture()
        value = evaluator.eval(access(unit, container, present=True,
                                      default=unit.x('array', unit.literal('a')), indices=(2,)))
        self.assertTrue(evaluator.normal)
        self.assertTrue(evaluator.exceptional.reachable)
        self.assertIn(TOKEN, value.sources)

    def test_known_missing_key_default_list_oob_is_certain_without_parameter_source(self):
        unit, _fn, container, evaluator, evidence, _calls = fixture()
        evaluator.eval(access(unit, container, key=index(unit, 4), present=True,
                              default=unit.x('array', unit.literal('a')), indices=(2,)))
        self.assertFalse(evaluator.normal)
        self.assertFalse(any(step.operation == 'rule_source' and TOKEN in step.sources for step in evidence.values()))

    def test_default_source_is_not_relabelled_as_the_parameter_source_proof(self):
        unit, _fn, container, evaluator, evidence, _calls = fixture()
        evaluator.state = evaluator.state.put('external#provided_default',
            Value(sources=frozenset((DEFAULT,)), types=frozenset(('str',))))
        default_name = unit.name('provided_default')
        expression = access(unit, container, present=True, default=unit.x('array', default_name), indices=(0,))
        result = evaluator.eval(expression)
        self.assertEqual(result.sources, frozenset((TOKEN, DEFAULT)))
        parameter_roots = [step for step in evidence.values() if step.operation == 'rule_source' and TOKEN in step.sources]
        self.assertEqual(len(parameter_roots), 1)
        self.assertNotIn(DEFAULT, parameter_roots[0].sources)
        final = evidence[stable_id('proof', evaluator.fn.id, evaluator.context, expression.id)]
        self.assertIn(stable_id('proof', evaluator.fn.id, evaluator.context, default_name.id), final.parents)

    def test_normal_dictionary_and_headers_do_not_obtain_parameter_authority_from_a_source_label(self):
        for mode in ('dictionary', 'headers'):
            with self.subTest(mode=mode):
                unit, _fn, container, evaluator, evidence, _calls = fixture()
                receiver = (unit.obj(entry=unit.literal('ordinary')) if mode == 'dictionary' else
                            replace(container, labels=('headers',)))
                value = evaluator.eval(access(unit, receiver, indices=(0,)))
                self.assertNotIn(TOKEN, value.sources)
                self.assertFalse(any(step.operation == 'rule_source' and TOKEN in step.sources for step in evidence.values()))
                self.assertTrue(value.unknowns)
                self.assertTrue(value.points)

    def test_actual_alias_cookie_property_prelude_exposes_escaped_carrier_gap_without_resetting_it(self):
        unit, fn, container, evaluator, evidence, _calls = fixture()
        carrier = evaluator.eval(container)
        saved_cell = evaluator.resolver.cell(fn.id, 'saved', for_write=True)
        evaluator.state = evaluator.state.put(saved_cell, carrier)
        # 原创良性同形：先保存参数对象，再读取未知cookie属性。未知属性可能有副作用，
        # 这里故意保留未闭合缺口，不为目标效果清escape或重放原field initializer。
        evaluator.eval(unit.member(unit.name('cookie'), 'edition'))
        self.assertTrue(all(dict(evaluator.state.heap)[address].escaped for address in carrier.points))
        value = evaluator.eval(access(unit, unit.name('saved'), indices=(0,)))
        self.assertTrue(evaluator.normal)
        self.assertTrue(value.unknowns)
        self.assertTrue(value.points)
        self.assertNotIn(TOKEN, value.sources)
        self.assertNotEqual(value.types, frozenset(('str',)))
        self.assertFalse(any(step.operation == 'rule_source' and TOKEN in step.sources for step in evidence.values()))
        self.assertTrue(all(dict(evaluator.state.heap)[address].escaped for address in carrier.points))

    def test_different_read_expression_with_same_authority_cannot_wash_earlier_escape(self):
        unit, fn, container, evaluator, _evidence, _calls = fixture()
        first = evaluator.eval(container)
        evaluator.eval(unit.member(unit.name('cookie'), 'edition'))
        reread = unit.x('rule_parameter_container', unit.name('guard'), labels=('parse_qs', AUTHORITY))
        self.assertNotEqual(reread.id, container.id)
        second = evaluator.eval(reread)
        self.assertEqual(second.points, first.points)
        self.assertTrue(all(dict(evaluator.state.heap)[address].escaped for address in second.points))
        evaluator.state = evaluator.state.put(evaluator.resolver.cell(fn.id, 'saved', for_write=True), second)
        result = evaluator.eval(access(unit, unit.name('saved'), indices=(0,)))
        self.assertNotIn(TOKEN, result.sources)
        self.assertTrue(result.unknowns)
        self.assertTrue(result.points)

    def test_inherited_escaped_authority_remains_escaped_across_function_and_context(self):
        unit, _fn, container, evaluator, _evidence, _calls = fixture()
        first = evaluator.eval(container)
        evaluator.eval(unit.member(unit.name('cookie'), 'edition'))
        _other, _fn, reread, second, _proofs, _effects = fixture(
            'author_forwarded_parameter_values.py', 'forwarded_review')
        self.assertNotEqual(second.fn.id, evaluator.fn.id)
        second.context = ('another-call-context',)
        second.state = replace(second.state, heap=evaluator.state.heap)
        # 使用另一个函数/上下文的读取节点而不改变已证authority；guard仍只读其显式形参。
        result = second.eval(reread)
        self.assertEqual(result.points, first.points)
        self.assertTrue(all(dict(second.state.heap)[address].escaped for address in result.points))

    def test_unbound_default_stops_before_lookup_or_parameter_source(self):
        unit, _fn, container, evaluator, evidence, _calls = fixture()
        evaluator.eval(access(unit, container, present=True, default=unit.name('missing_default'), indices=(0,)))
        self.assertFalse(evaluator.normal)
        self.assertFalse(any(step.operation == 'rule_source' and TOKEN in step.sources for step in evidence.values()))

    def test_unknown_index_keeps_unknown_points_and_does_not_coerce_to_scalar_string(self):
        unit, _fn, container, evaluator, _evidence, _calls = fixture()
        evaluator.state = evaluator.state.put('external#unknown_index', Value.unknown('author_index_unknown'))
        value = evaluator.eval(access(unit, container, indices=(unit.name('unknown_index'),)))
        self.assertTrue(evaluator.normal)
        self.assertTrue(value.points)
        self.assertTrue(value.unknowns)
        self.assertNotEqual(value.types, frozenset(('str',)))

    def test_prior_definite_abrupt_completion_does_not_allocate_or_create_source(self):
        unit, _fn, container, evaluator, evidence, _calls = fixture()
        evaluator.normal = False
        expression = access(unit, container, indices=(0,))
        self.assertIsNone(evaluate_parameter(evaluator, expression))
        self.assertFalse(evaluator.state.heap)
        self.assertFalse(evidence)


if __name__ == '__main__':
    unittest.main()
