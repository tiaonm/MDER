"""真实复杂机制的原创IR形状：未知祖先环境、前置展示、闭包及两层format；不运行源码。"""
from dataclasses import replace
from hashlib import sha256
from types import SimpleNamespace
import unittest

from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.engine import RuleEngine
from security_engine.rules.evidence import candidates
from security_engine.rules.runner import publication_rules
from security_engine.project.build import index
from security_engine.semantics.bindings import Resolver
from security_engine.semantics.domain import State, Value
from security_engine.semantics.ir import Function, Origin, Parameter, Program, SourcePermit, stable_id
from security_engine.semantics.limits import Budget
from security_engine.semantics.models import Registry
from security_engine.semantics.transfer import Evaluator, Place
from security_engine.source import prepare_owned
from verification.security_engine_v2.e0007.support import Unit, program


ORIGINAL = '''from flask import request as arriving
import sqlite3
from launch_settings import read_preferences
VISIBLE_CATALOG = [{"group": "public", "entries": [{"label": "memo"}, {"label": "owner"}]}]

def panel():
    selected = arriving.args.get("needle")
    label_list = [entry["label"] for entry in [group for group in VISIBLE_CATALOG if group["group"] == "public"][0]["entries"]]
    heading_view = " | ".join(["<h>{}</h>".format(label) for label in label_list])
    clause = ""
    if selected:
        clause = " WHERE memo = '{}'".format(selected)
    return live_cursor.execute(shape_sql("SELECT memo FROM ledger{}".format(clause)))

if __name__ == "__main__":
    preferences = read_preferences()
    shape_sql = lambda text: text if preferences.style == "brief" else text + " "
    try:
        database = sqlite3.connect(":memory:")
        live_cursor = database.cursor()
    except:
        database = sqlite3.connect(":memory:")
        live_cursor = database.cursor()
'''


def owned(text):
    unit = Unit('ambient_panel.py')
    raw, binding = text.encode('utf-8'), dict(unit.source.prepared.binding)
    ref = {**unit.source.content.as_dict(), 'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}
    unit.source = prepare_owned({**binding, 'files': [
        {'path': unit.path, 'language_hint': 'python', 'content_ref': ref}]}, unit.path, raw)
    unit.origin = Origin('file', unit.path, unit.source.sha256)
    return unit


def point(unit, text):
    raw = text.encode('utf-8')
    begin = unit.source.data.index(raw)
    unit.origin = Origin('span', unit.path, unit.source.sha256,
                         tuple(unit.source.span(begin, begin + len(raw)).items()))


def complex_shape(*, fixed=False, local_shadow=False, undeclared=False):
    """保留前置嵌套推导/下标/未知展示调用，不能用直接source→sink短例代替。"""
    text = ORIGINAL
    if fixed:
        text = text.replace('"SELECT memo FROM ledger{}".format(clause)', '"SELECT 1".format(clause)')
    if local_shadow:
        text = text.replace('    return live_cursor.execute', '    VISIBLE_CATALOG = []\n    return live_cursor.execute')
    if undeclared:
        text = text.replace('VISIBLE_CATALOG = [{"group": "public", "entries": [{"label": "memo"}, {"label": "owner"}]}]\n', '')
    unit = owned(text)
    unit.import_('arriving', 'flask', 'request')
    unit.import_('sqlite3', 'sqlite3', namespace=True)
    unit.import_('read_preferences', 'launch_settings', 'read_preferences')
    if not undeclared:
        unit.assign('VISIBLE_CATALOG', unit.x('array', unit.obj(
            group=unit.literal('public'), entries=unit.x('array',
                unit.obj(label=unit.literal('memo')), unit.obj(label=unit.literal('owner'))))))
    point(unit, 'arriving.args.get("needle")')
    source = unit.call(unit.member(unit.member(unit.name('arriving'), 'args'), 'get'), unit.literal('needle'))
    selected = unit.stmt('assign', (source,), (unit.name('selected'),))
    point(unit, 'label_list =')
    inner = unit.x('comprehension', unit.name('VISIBLE_CATALOG'), labels=('ListComp', 'sync'))
    chosen = unit.x('field', inner, unit.x('literal', atom=('int', 0)))
    collection = unit.x('field', chosen, unit.literal('entries'))
    label_comp = unit.x('comprehension', collection, labels=('ListComp', 'sync'))
    labels = unit.stmt('assign', (label_comp,), (unit.name('label_list'),))
    point(unit, 'heading_view =')
    header_comp = unit.x('comprehension', unit.name('label_list'), labels=('ListComp', 'sync'))
    show = unit.call(unit.member(unit.literal(' | '), 'join'), header_comp)
    display = unit.stmt('assign', (show,), (unit.name('heading_view'),))
    empty = unit.stmt('assign', (unit.literal(''),), (unit.name('clause'),))
    point(unit, '" WHERE memo = \'{}\'".format(selected)')
    fragment = unit.call(unit.member(unit.literal(" WHERE memo = '{}'"), 'format'), unit.name('selected'))
    decision = unit.stmt('if', (unit.name('selected'),), body=(
        unit.stmt('assign', (fragment,), (unit.name('clause'),)),))
    template = 'SELECT 1' if fixed else 'SELECT memo FROM ledger{}'
    point(unit, '"' + template + '".format(clause)')
    formatted = unit.call(unit.member(unit.literal(template), 'format'), unit.name('clause'))
    point(unit, 'shape_sql("' + template + '".format(clause))')
    shaped = unit.call(unit.name('shape_sql'), formatted)
    point(unit, 'live_cursor.execute(shape_sql("' + template + '".format(clause)))')
    sink = unit.call(unit.member(unit.name('live_cursor'), 'execute'), shaped)
    body = [selected, labels, display, empty, decision]
    if local_shadow:
        body.append(unit.stmt('assign', (unit.x('array'),), (unit.name('VISIBLE_CATALOG'),)))
    body.append(unit.stmt('return', (sink,)))
    handler = unit.define('panel', (), tuple(body))
    # 声明体可条件分析，但装饰器的真实透传/替换没有被本例偷偷证明。
    unit.functions[-1] = replace(handler, unknowns=('decorator_replacement_unknown',))
    point(unit, 'preferences = read_preferences()')
    configuration = unit.stmt('assign', (unit.call(unit.name('read_preferences')),), (unit.name('preferences'),))
    point(unit, 'lambda text: text if preferences.style == "brief" else text + " "')
    fid = unit.path + ':function:sql-shape'
    condition = unit.x('compare_chain', unit.member(unit.name('preferences'), 'style'),
                       unit.literal('brief'), labels=('Eq',))
    returned = unit.x('conditional', condition, unit.name('text'),
                      unit.x('binary', unit.name('text'), unit.literal(' '), name='Add'))
    wrapper = Function(fid, unit.path, '<lambda>', 'python', unit.module, unit.origin,
                       (Parameter('text', 'positional', unit.origin),), (unit.stmt('return', (returned,)),))
    unit.functions.append(wrapper)
    wrapper_assignment = unit.stmt('assign', (unit.x('function', name=fid),), (unit.name('shape_sql'),))

    def connect():
        return (unit.stmt('assign', (unit.call(unit.member(unit.name('sqlite3'), 'connect'),
                    unit.literal(':memory:')),), (unit.name('database'),)),
                unit.stmt('assign', (unit.call(unit.member(unit.name('database'), 'cursor')),),
                          (unit.name('live_cursor'),)))

    from security_engine.semantics.ir import Handler
    setup = unit.stmt('try', body=connect(), handlers=(Handler(unit.origin, connect(), catch_all=True),))
    point(unit, '__name__ == "__main__"')
    main = unit.x('compare_chain', unit.name('__name__'), unit.literal('__main__'), labels=('Eq',))
    unit.body.append(unit.stmt('if', (main,), body=(configuration, wrapper_assignment, setup)))
    return unit, handler, wrapper, source, sink, label_comp, show


def project(case):
    unit = case[0]
    p, cat, budget = Program((unit.finish(),)), catalogue(), Budget()
    bound = ModelBindings(p, cat, budget)
    transformed = bound.transform()
    bind = dict(unit.source.prepared.binding)
    row = {'path': unit.path, 'bytes': len(unit.source.raw), 'sha256': unit.source.sha256, 'language': 'python'}
    job = SimpleNamespace(selected_rules=('native.sql',), task_id='e0015-ambient-author',
        workspace=bind['workspace_id'], project_id=bind['project_id'], snapshot_id=bind['snapshot_id'],
        composition_sha256='d' * 64, rule_pack_sha256=cat.rule_sha, model_pack_sha256=cat.model_sha, files=(row,))
    facts = index(bound, [{**row, 'state': 'partial', 'reasons': ['comprehension_effects_unknown']}], job, [row])
    permit = SourcePermit(tuple(sorted(bind.items())), frozenset(((unit.path, unit.source.sha256, 'python'),)),
                          'e0015-original-complex-ir/1')
    engine = RuleEngine(transformed, permit, budget, cat, bound)
    private = engine.run()
    rows, _, gaps = candidates(engine, cat, publication_rules(facts, ('native.sql',)),
                              {unit.path: row}, {unit.path: unit.source.raw}, job)
    return rows, bound, engine, private, gaps


class ComplexAmbientPipelineTests(unittest.TestCase):
    def test_preceding_nested_display_and_config_closure_keep_actual_sql_candidate(self):
        case = complex_shape()
        rows, bound, engine, private, _ = project(case)
        requests = [request for _, request in engine.sinks.values() if request.site == case[4].id]
        self.assertTrue(requests)
        tokens = {token for token, source in bound.sources.items() if source['origin'] == case[3].origin}
        self.assertTrue(tokens)
        self.assertTrue(any(set(request.arguments[0].sources) & tokens for request in requests))
        self.assertTrue(any(row['source_token'] in tokens for row in rows))
        self.assertTrue(all(row['classification'] == 'candidate_only' for row in rows))
        self.assertTrue(all(not row['evidence']['security_confirmation'] for row in rows))
        self.assertTrue(any('ambient_lexical_binding_unavailable' in result.reasons for result in private.functions))
        self.assertTrue(any('comprehension_effects_unknown' in result.reasons for result in private.functions))
        self.assertTrue(any(key[0] == case[2].id for key in engine.results))
        self.assertTrue(any(step.origin == case[6].origin for step in engine.evidence.values()))

    def test_fixed_sql_does_not_inherit_unused_clause_argument(self):
        case = complex_shape(fixed=True)
        rows, _, engine, _, _ = project(case)
        requests = [request for _, request in engine.sinks.values() if request.site == case[4].id]
        self.assertTrue(requests)
        self.assertFalse(any(request.arguments[0].sources for request in requests))
        self.assertFalse(rows)

    def test_local_shadow_still_raises_before_required_presentation_evaluation(self):
        case = complex_shape(local_shadow=True)
        rows, _, engine, _, _ = project(case)
        self.assertFalse(rows)
        self.assertFalse(any(request.site == case[4].id for _, request in engine.sinks.values()))

    def test_undeclared_external_name_is_not_ambient_ancestor(self):
        case = complex_shape(undeclared=True)
        rows, _, engine, _, _ = project(case)
        self.assertFalse(rows)
        self.assertFalse(any(request.site == case[4].id for _, request in engine.sinks.values()))


class AmbientReadBoundaryTests(unittest.TestCase):
    def reader(self, *, language='python', role=None, explicit=None, local=False):
        unit = Unit('ambient.py' if language == 'python' else 'ambient.js', language)
        assigned = unit.assign('shared', unit.obj(key=unit.literal('author-only')))
        if role is not None:
            unit.body[-1] = replace(assigned, labels=(role,))
        f = unit.define('read', (), (unit.stmt('assign', (unit.literal('later'),),
                             (unit.name('shared'),)),) if local else ())
        budget = Budget()
        resolver = Resolver(program(unit), budget)
        cell = resolver.cell(f.id, 'shared')
        state = State(reachable=True)
        if explicit is not None:
            state = state.put(cell, explicit)
        return unit, f, cell, Evaluator(f, resolver, Registry(()), budget, state, f.id, (), lambda request: None, {})

    def test_missing_declared_ancestor_is_unknown_with_possible_unbound_not_literal(self):
        unit, _, _, e = self.reader()
        result = e.eval(unit.name('shared'))
        self.assertEqual(result.init, frozenset(('value', 'unbound')))
        self.assertIsNone(result.constants)
        self.assertIn('ambient_lexical_binding_unavailable', result.unknowns)
        self.assertTrue(e.normal)
        self.assertTrue(e.exceptional.reachable)

    def test_read_place_uses_same_missing_ancestor_boundary(self):
        unit, _, cell, e = self.reader()
        result = e.read_place(Place('cell', cell=cell), unit.name('shared'))
        self.assertEqual(result.init, frozenset(('value', 'unbound')))
        self.assertTrue(e.normal)

    def test_explicit_unbound_value_is_never_replaced(self):
        unit, _, _, e = self.reader(explicit=Value.missing('unbound'))
        result = e.eval(unit.name('shared'))
        self.assertEqual(result.init, frozenset(('unbound',)))
        self.assertFalse(e.normal)
        self.assertNotIn('ambient_lexical_binding_unavailable', e.state.unknowns)

    def test_local_shadow_without_value_keeps_certain_unbound(self):
        unit, _, _, e = self.reader(local=True)
        e.eval(unit.name('shared'))
        self.assertFalse(e.normal)
        self.assertNotIn('ambient_lexical_binding_unavailable', e.state.unknowns)

    def test_module_own_read_before_assignment_does_not_get_ambient_context(self):
        unit, _, _, _ = self.reader()
        p, budget = program(unit), Budget()
        module = next(fn for fn in p.functions if fn.kind == 'module')
        e = Evaluator(module, Resolver(p, budget), Registry(()), budget, State(reachable=True), module.id, (), lambda r: None, {})
        e.eval(unit.name('shared'))
        self.assertFalse(e.normal)

    def test_javascript_ancestor_let_has_possible_tdz_but_explicit_tdz_remains_certain(self):
        unit, _, _, e = self.reader(language='javascript', role='let')
        self.assertEqual(e.eval(unit.name('shared')).init, frozenset(('value', 'tdz')))
        self.assertTrue(e.normal)
        unit, _, _, e = self.reader(language='javascript', role='let', explicit=Value.missing('tdz'))
        e.eval(unit.name('shared'))
        self.assertFalse(e.normal)

    def test_javascript_ancestor_var_is_undefined_or_value_not_tdz(self):
        unit, _, _, e = self.reader(language='javascript', role='var')
        self.assertEqual(e.eval(unit.name('shared')).init, frozenset(('value', 'undefined')))
        self.assertTrue(e.normal)
        self.assertFalse(e.exceptional.reachable)


class AbruptBranchTests(unittest.TestCase):
    def evaluator(self):
        unit = Unit('abrupt.py')
        local = unit.stmt('assign', (unit.literal('later'),), (unit.name('missing'),))
        fn = unit.define('entry', (), (local,))
        budget = Budget()
        e = Evaluator(fn, Resolver(program(unit), budget), Registry(()), budget,
                      State(reachable=True), fn.id, (), lambda r: None, {})
        return unit, fn, e

    def test_certain_conditional_condition_exception_does_not_visit_either_branch(self):
        unit, fn, e = self.evaluator()
        left, right = unit.literal('not-run-left'), unit.literal('not-run-right')
        e.eval(unit.x('conditional', unit.name('missing'), left, right))
        self.assertFalse(e.normal)
        self.assertTrue(e.exceptional.reachable)
        self.assertNotIn(stable_id('proof', fn.id, (), left.id), e.evidence)
        self.assertNotIn(stable_id('proof', fn.id, (), right.id), e.evidence)

    def test_certain_logical_left_exception_does_not_create_rhs_evaluation(self):
        unit, fn, e = self.evaluator()
        rhs = unit.literal('not-run-right')
        e.eval(unit.x('logical', unit.name('missing'), rhs, name='or'))
        self.assertFalse(e.normal)
        self.assertNotIn(stable_id('proof', fn.id, (), rhs.id), e.evidence)

    def test_required_rhs_exception_prevents_later_logical_operand(self):
        unit, fn, e = self.evaluator()
        last = unit.literal('not-run-last')
        e.eval(unit.x('logical', unit.x('literal', atom=('bool', True)), unit.name('missing'), last, name='and'))
        self.assertFalse(e.normal)
        self.assertNotIn(stable_id('proof', fn.id, (), last.id), e.evidence)
