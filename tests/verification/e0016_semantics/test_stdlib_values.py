"""来源may标签与未知值分列、受限标准库实际模型效果；不执行目标或外部服务。"""
from dataclasses import replace
import unittest

from security_engine.development.catalogue_i3 import catalogue, documents, VERSION
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.engine import RuleEngine
from security_engine.semantics.calls import CallRequest
from security_engine.semantics.domain import Value, State, HeapObject, cap_union, source_union
from security_engine.semantics.ir import SourcePermit
from security_engine.semantics.limits import Bounds, Budget
from security_engine.semantics.bindings import Resolver
from security_engine.semantics.models import Registry
from security_engine.semantics.transfer import Evaluator
from verification.security_engine_v2.e0007.support import Unit, program


def model(target, arguments, labels=None, state=None):
    u = Unit('author_library.py')
    fn = u.define('calculate', (), ())
    p, cat, budget = program(u), catalogue(), Budget()
    bindings = ModelBindings(p, cat, budget)
    permit = SourcePermit(tuple(sorted(u.source.prepared.binding.items())),
        frozenset(((u.path, u.source.sha256, 'python'),)), 'e0016-pure-model/1')
    engine = RuleEngine(bindings.transform(), permit, budget, cat, bindings)
    descriptor = cat.resolve('python', target)
    request = CallRequest(fn.id, (), 'library-call', u.origin,
        Value(functions=frozenset(('model:' + descriptor['id'],))), tuple(arguments),
        tuple(labels) if labels is not None else ('',) * len(arguments), state or State(True),
        tuple('arg-proof-' + str(i) for i in range(len(arguments))))
    bindings.calls[request.site] = {'target': target, 'model': descriptor, 'origin': u.origin, 'conditions': []}
    result = engine.model(request, engine.registry.get('model:' + descriptor['id'], 'python'))
    return result, request, engine


class SourceDependencyTests(unittest.TestCase):
    def test_unknown_value_keeps_only_actual_named_source_and_unknown_marker(self):
        known = Value(sources=frozenset(('source:observed',)), types=frozenset(('str',)))
        result = known.join(Value.unknown('opaque_value'))
        self.assertEqual(result.sources, frozenset(('source:observed', '*')))
        self.assertIn('opaque_value', result.unknowns)
        self.assertIn('*', result.points)
        self.assertFalse(result.guarantees)

    def test_unknown_alone_does_not_manufacture_named_sources(self):
        self.assertEqual(Value.unknown('unknown').sources, frozenset(('*',)))
        self.assertEqual(Value.unknown('unknown', frozenset(('source:provided',))).sources,
                         frozenset(('source:provided', '*')))

    def test_original_64_population_limit_counts_unknown_slot_and_widens_whole_set(self):
        known = frozenset('source:' + str(i) for i in range(63))
        result = Value(sources=known).join(Value.unknown('unknown'))
        self.assertEqual(len(result.sources), 64)
        result = result.join(Value(sources=frozenset(('source:extra',))))
        self.assertEqual(result.sources, frozenset(('*',)))
        self.assertIn('sources_widened', result.unknowns)

    def test_points_and_callable_top_do_not_inherit_source_union_semantics(self):
        self.assertEqual(cap_union(frozenset(('known',)), frozenset(('*',)), 64), frozenset(('*',)))
        self.assertEqual(source_union(frozenset(('known',)), frozenset(('*',)), 64), frozenset(('known', '*')))

    def test_source_join_is_commutative_idempotent_and_bounded(self):
        a, b = Value(sources=frozenset(('a', '*'))), Value(sources=frozenset(('b',)))
        self.assertEqual(a.join(b), b.join(a))
        self.assertEqual(a.join(a), a)
        self.assertTrue(a.leq(a.join(b)))
        self.assertLessEqual(len(a.join(b, Bounds(sources=2)).sources), 2)

    def test_population_widened_top_is_absorbing_and_join_associative(self):
        a = Value(sources=frozenset('s' + str(i) for i in range(63)))
        b = Value(sources=frozenset(('extra-a', 'extra-b')))
        c = Value(sources=frozenset(('s0',)))
        self.assertEqual(a.join(b).join(c), a.join(b.join(c)))
        widened = a.join(b)
        self.assertEqual(widened.sources, frozenset(('*',)))
        self.assertEqual(widened.join(c).sources, frozenset(('*',)))
        self.assertIn('sources_widened', Value.unknown('unknown', a.sources | {'extra-a'}).unknowns)

    def test_repeated_evidence_record_cannot_regrow_overflowed_source_population(self):
        unit = Unit('author_evidence_population.py')
        fn = unit.define('observe', (), ())
        budget, evidence = Budget(Bounds(sources=2)), {}
        evaluator = Evaluator(fn, Resolver(program(unit), budget), Registry(()), budget,
                              State(True), fn.id, (), lambda request: None, evidence)
        expression = unit.literal('fixed')
        evaluator.record(expression, Value(sources=frozenset(('a', 'b'))))
        evaluator.record(expression, Value(sources=frozenset(('c',))))
        evaluator.record(expression, Value(sources=frozenset(('a',))))
        step = next(iter(evidence.values()))
        self.assertEqual(step.sources, frozenset(('*',)))
        self.assertIn('sources_widened', step.unknowns)


class StandardLibraryFlowTests(unittest.TestCase):
    def test_urlparts_real_heap_fields_retain_argument_dependency_without_url_execution(self):
        source = Value(sources=frozenset(('source:url',)), types=frozenset(('str',)))
        result, request, _ = model('urllib.parse.urlparse', (source,))
        self.assertTrue(result.may_throw)
        self.assertEqual(result.evidence_parents, request.argument_steps)
        fields = dict(dict(result.state.heap)[next(iter(result.value.points))].fields)
        self.assertEqual(fields['query'].sources, source.sources)
        self.assertEqual(fields['path'].types, frozenset(('str',)))
        self.assertIsNone(fields['path'].constants)
        self.assertIn('url_parse_runtime_success_required', result.state.unknowns)

    def test_query_map_contains_real_string_list_may_dependency(self):
        source = Value(sources=frozenset(('source:query',)), types=frozenset(('str',)))
        result, _, _ = model('urllib.parse.parse_qs', (source,), ('qs',))
        heap = dict(result.state.heap)
        outer = heap[next(iter(result.value.points))]
        sequence = outer.read('chosen', Bounds())
        # 未知键仍可能缺失；只检查其正常有值分支确实携带原来源，不声称必须存在。
        values = [heap[p].unknown_field for p in sequence.points if p in heap]
        self.assertTrue(values)
        self.assertTrue(all(v.sources == source.sources for v in values))
        self.assertIn('query_parse_runtime_success_required', result.value.unknowns)

    def test_query_pairs_do_not_become_host_objects_or_guaranteed_safe(self):
        source = Value(sources=frozenset(('source:query',)), types=frozenset(('str',)))
        result, _, _ = model('urllib.parse.parse_qsl', (source,))
        heap = dict(result.state.heap)
        pair = heap[next(iter(result.value.points))].unknown_field
        self.assertFalse(result.value.guarantees)
        self.assertEqual(dict(heap[next(iter(pair.points))].fields)['1'].sources, source.sources)

    def test_join_of_string_sequence_keeps_actual_dependency_and_both_argument_roots(self):
        source = Value(sources=frozenset(('source:text',)), types=frozenset(('str',)))
        result, request, _ = model('builtin.str.literal.join', (Value.literal('str', '-'), source))
        self.assertEqual(result.value.sources, source.sources)
        self.assertEqual(result.evidence_parents, request.argument_steps)
        self.assertEqual(result.value.types, frozenset(('str',)))

    def test_fixed_string_join_is_not_a_source_or_sanitizer(self):
        result, _, _ = model('builtin.str.literal.join',
                              (Value.literal('str', ''), Value.literal('str', 'approved')))
        self.assertFalse(result.value.sources)
        self.assertFalse(result.value.guarantees)

    def test_object_element_conversion_or_escaped_iterable_is_unknown(self):
        for obj in (HeapObject(fields=(('0', Value(points=frozenset(('object',)))),)),
                    HeapObject(fields=(('0', Value.literal('str', 'fixed')),), escaped=True)):
            state = State(True).object('array', obj)
            result, _, _ = model('builtin.str.literal.join',
                (Value.literal('str', ''), Value(points=frozenset(('array',)), types=frozenset(('array',)))), state=state)
            self.assertTrue(result.value.unknowns)
            self.assertFalse(result.value.guarantees)

    def test_expanded_and_duplicate_keyword_shapes_are_not_treated_as_closed_flow(self):
        for labels in (('*',), ('url', 'url')):
            result, _, _ = model('urllib.parse.urlparse', tuple(Value.literal('str', 'fixed') for _ in labels), labels)
            self.assertIn('stdlib_model_argument_shape_unknown', result.value.unknowns)
            self.assertFalse(result.evidence_parents)

    def test_explicit_development_pack_version_and_guarded_new_descriptors(self):
        rules, models = documents()
        self.assertEqual(VERSION, 'e-development-mechanisms/0.2.4-rc1')
        self.assertEqual({r['id'] for r in rules['rules']}, {'native.sql', 'native.command', 'native.path', 'native.ssrf'})
        self.assertEqual(len(models['models']), 68)
        cat = catalogue()
        self.assertEqual(cat.resolve('python', 'subprocess.check_output')['condition'], 'shell_true')
        self.assertEqual(cat.resolve('javascript', 'builtin.console.log')['role'], 'opaque')
        self.assertEqual(cat.resolve('javascript', 'builtin.AbortSignal.timeout')['role'], 'opaque')
