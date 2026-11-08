"""规则分支、标量切片及推导式边界的私有IR检查；不调用解析器入口。"""
from dataclasses import replace
from types import SimpleNamespace
import unittest
from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.engine import RuleEngine, RuleEvaluator
from security_engine.rules.evidence import candidates
from security_engine.semantics.bindings import Resolver
from security_engine.semantics.domain import Value, State, Atom
from security_engine.semantics.ir import Program, SourcePermit
from security_engine.semantics.limits import Budget, Bounds
from security_engine.semantics.models import Registry
from verification.security_engine_v2.e0007.support import Unit, program
from .test_planning import material_unit, point


def branch_analysis(kind='conditional', *, constant=False, ordinary=False):
    source = 'incoming.args["value"]' if not ordinary else 'ordinary.args["value"]'
    value_text = ('"https://example.invalid/readme"' if constant else source)
    text = 'from flask import request as incoming\nimport requests\ndef entry(flag):\n    return requests.get(' + value_text + ')\n'
    u = material_unit('branches.py', text)
    u.import_('incoming', 'flask', 'request'); u.import_('requests', 'requests', namespace=True)
    if ordinary: u.assign('ordinary', u.obj())
    point(u, value_text, 'entry')
    value = u.literal('https://example.invalid/readme') if constant else u.x('field', u.member(u.name('ordinary' if ordinary else 'incoming'), 'args'), u.literal('value'))
    if kind == 'conditional':
        value = u.x('conditional', u.name('flag'), value, u.literal('https://example.invalid/readme'))
    elif kind == 'logical':
        value = u.x('logical', u.name('flag'), value, name='and')
    elif kind == 'unreachable':
        value = u.x('conditional', u.x('literal', atom=('bool', False)), value, u.literal('https://example.invalid/readme'))
    point(u, 'requests.get(' + value_text + ')', 'entry')
    call = u.call(u.member(u.name('requests'), 'get'), value)
    u.define('entry', ('flag',), (u.stmt('return', (call,)),))
    p = program(u); c, budget = catalogue(), Budget(); b = ModelBindings(p, c, budget)
    permit = SourcePermit(tuple(sorted(u.source.prepared.binding.items())), frozenset(((u.path, u.source.sha256, 'python'),)), 'e0013-author-ir/1')
    engine = RuleEngine(b.transform(), permit, budget, c, b); private = engine.run()
    rows = candidates(engine, c, ('native.ssrf',), {u.path: {'path': u.path, 'bytes': len(u.source.raw), 'sha256': u.source.sha256}},
                      {u.path: u.source.raw}, SimpleNamespace(workspace='author', snapshot_id='author'))[0]
    return rows, engine, private


class BranchSemanticsTests(unittest.TestCase):
    def test_conditional_preserves_registered_rule_source_and_actual_model(self):
        rows, engine, _ = branch_analysis()
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]['evidence']['paths'])
        self.assertTrue(engine.bindings.sources)
        self.assertFalse(rows[0]['evidence']['security_confirmation'])

    def test_unknown_logical_branch_retains_rule_evaluator(self):
        self.assertEqual(len(branch_analysis('logical')[0]), 1)

    def test_known_false_branch_does_not_execute_its_source(self):
        self.assertEqual(branch_analysis('unreachable')[0], [])

    def test_normal_constant_does_not_become_source(self):
        self.assertEqual(branch_analysis(constant=True)[0], [])

    def test_same_named_ordinary_object_is_not_repaired_into_source(self):
        rows, engine, _ = branch_analysis(ordinary=True)
        self.assertEqual(rows, []); self.assertFalse(engine.bindings.sources)

    def format_query(self, template):
        call_text = repr(template) + '.format(incoming.args["value"])'
        raw = 'from flask import request as incoming\nimport sqlite3\ndef query():\n    connection = sqlite3.connect(":memory:")\n    cursor = connection.cursor()\n    return cursor.execute(' + call_text + ')\n'
        u = material_unit('format_query.py', raw)
        u.import_('incoming', 'flask', 'request'); u.import_('sqlite3', 'sqlite3', namespace=True)
        point(u, 'sqlite3.connect(":memory:")', 'query')
        connection = u.stmt('assign', (u.call(u.member(u.name('sqlite3'), 'connect'), u.literal(':memory:')),), (u.name('connection'),))
        point(u, 'connection.cursor()', 'query')
        cursor = u.stmt('assign', (u.call(u.member(u.name('connection'), 'cursor')),), (u.name('cursor'),))
        point(u, 'incoming.args["value"]', 'query')
        source = u.x('field', u.member(u.name('incoming'), 'args'), u.literal('value'))
        point(u, call_text, 'query')
        formatted = u.call(u.member(u.literal(template), 'format'), source)
        point(u, 'cursor.execute(' + call_text + ')', 'query')
        use = u.call(u.member(u.name('cursor'), 'execute'), formatted)
        u.define('query', (), (connection, cursor, u.stmt('return', (use,))))
        p = program(u); c, budget = catalogue(), Budget(); b = ModelBindings(p, c, budget)
        permit = SourcePermit(tuple(sorted(u.source.prepared.binding.items())), frozenset(((u.path, u.source.sha256, 'python'),)), 'e0013-author-ir/1')
        engine = RuleEngine(b.transform(), permit, budget, c, b); engine.run()
        return candidates(engine, c, ('native.sql',), {u.path: {'path': u.path, 'bytes': len(u.source.raw), 'sha256': u.source.sha256}},
                          {u.path: u.source.raw}, SimpleNamespace(workspace='author', snapshot_id='author'))[0]

    def test_format_actual_argument_flows_through_real_query_pipeline(self):
        rows = self.format_query('SELECT {}')
        self.assertEqual(len(rows), 1); self.assertTrue(rows[0]['evidence']['paths'])
        self.assertEqual(rows[0]['classification'], 'candidate_only')

    def test_format_unused_source_argument_is_normal_in_real_query_pipeline(self):
        self.assertEqual(self.format_query('SELECT 1'), [])


class ScalarAndComprehensionTests(unittest.TestCase):
    def evaluator(self, value=None):
        u = Unit('scalar.py'); f = u.define('reader', ('text',))
        resolver, budget = Resolver(program(u), Budget()), Budget()
        state = State(reachable=True)
        if value is not None: state = state.put(f.id + '#text', value)
        return u, RuleEvaluator(f, resolver, Registry(()), budget, state, f.id, (), lambda r: None, {})

    def slice(self, value, indices=(None, None, None)):
        u, evaluator = self.evaluator(value)
        args = [u.name('text'), *(u.x('literal', atom=('null', None) if n is None else ('int', n)) for n in indices)]
        result = evaluator.eval(u.x('slice_read', *args))
        return result, evaluator

    def test_literal_slice_is_exact_without_user_protocol_execution(self):
        value, _ = self.slice(Value.literal('str', 'abcdef'), (1, 5, 2))
        self.assertEqual(value.constants, frozenset((Atom('str', 'bd'),)))

    def test_string_source_survives_slice_but_safety_guarantee_does_not(self):
        source = replace(Value.parameter('actual-input'), types=frozenset(('str',)), guarantees=frozenset(('not-general-safety',)))
        value, _ = self.slice(source, (1, None, None))
        self.assertEqual(value.sources, frozenset(('actual-input',)))
        self.assertEqual(value.guarantees, frozenset())

    def test_zero_step_remains_certain_exception(self):
        value, evaluator = self.slice(Value.literal('str', 'abc'), (None, None, 0))
        self.assertFalse(evaluator.normal); self.assertTrue(evaluator.exceptional.reachable)
        self.assertIn('slice_step_zero', value.unknowns)

    def test_arbitrary_object_slice_keeps_unknown(self):
        value, _ = self.slice(Value(points=frozenset(('object',)), types=frozenset(('object',))))
        self.assertIn('slice_receiver_or_shape_unknown', value.unknowns)

    def test_unknown_index_is_not_called_or_assumed_integer(self):
        u, evaluator = self.evaluator(Value.literal('str', 'abc'))
        value = evaluator.eval(u.x('slice_read', u.name('text'), u.x('unknown', name='index'),
                                 u.x('literal', atom=('null', None)), u.x('literal', atom=('null', None))))
        self.assertTrue(value.unknowns)

    def test_comprehension_internal_target_is_not_outer_unbound_read(self):
        u, evaluator = self.evaluator()
        value = evaluator.eval(u.x('comprehension', u.x('array'), labels=('ListComp', 'sync')))
        self.assertTrue(evaluator.normal)
        self.assertIn('comprehension_effects_unknown', value.unknowns)
        self.assertNotIn('read_unbound', evaluator.state.unknowns)

    def test_missing_outer_iterable_still_raises_before_body(self):
        u, evaluator = self.evaluator()
        evaluator.eval(u.x('comprehension', u.name('ordinary_missing'), labels=('ListComp', 'sync')))
        self.assertFalse(evaluator.normal)

    def test_comprehension_named_write_is_possible_not_definitely_initialized(self):
        u = Unit('named.py')
        marker = u.x('assign_expr', u.name('changed'), u.x('unknown', name='comprehension_binding_unknown'))
        comp = u.x('comprehension', u.x('array'), marker, labels=('ListComp', 'sync'))
        f = u.define('reader', (), (u.stmt('eval', (comp,)), u.stmt('return', (u.name('changed'),))))
        p = program(u); resolver, budget = Resolver(p, Budget()), Budget()
        evaluator = RuleEvaluator(f, resolver, Registry(()), budget, State(reachable=True), f.id, (), lambda r: None, {})
        evaluator.eval(comp)
        value = evaluator.state.get(f.id + '#changed')
        self.assertIn('unbound', value.init); self.assertIn('value', value.init)
        self.assertIn('comprehension_binding_unknown', value.unknowns)

    def test_generator_body_is_deferred_not_eagerly_claimed_complete(self):
        u, evaluator = self.evaluator()
        value = evaluator.eval(u.x('comprehension', u.x('array'), labels=('GeneratorExp', 'sync')))
        self.assertEqual(value.types, frozenset(('generator',)))
        self.assertIn('comprehension_body_deferred', value.unknowns)

    def test_original_publication_round_and_summary_depth_bounds_unchanged(self):
        b = Bounds()
        self.assertEqual((b.state_publications, b.recursive_started_rounds, b.explanation_depth), (64, 8, 5))
