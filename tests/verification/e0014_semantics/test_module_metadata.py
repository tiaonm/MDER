"""模块名只提供条件性元数据，不固定main入口，也不覆盖词法遮蔽。"""
import unittest

from security_engine.rules.engine import RuleEvaluator
from security_engine.semantics.bindings import Resolver
from security_engine.semantics.domain import State, Value
from security_engine.semantics.limits import Budget
from security_engine.semantics.models import Registry
from verification.security_engine_v2.e0007.support import Unit, program


def evaluator(unit, function=None, state=None):
    p, budget = program(unit), Budget()
    function = function or next(fn for fn in p.functions if fn.id == unit.module)
    return RuleEvaluator(function, Resolver(p, budget), Registry(()), budget,
                         state or State(reachable=True), function.id, (), lambda request: None, {})


class ModuleMetadataTests(unittest.TestCase):
    def test_module_name_is_unknown_string_not_main_constant_or_source(self):
        u = Unit('metadata.py')
        e = evaluator(u)
        value = e.eval(u.name('__name__'))
        self.assertEqual(value.types, frozenset(('str',)))
        self.assertIsNone(value.constants)
        self.assertFalse(value.sources)
        self.assertTrue(e.normal)
        self.assertIn('python_module_name_context_assumed', e.state.unknowns)

    def test_explicit_external_module_name_is_not_replaced(self):
        u = Unit('metadata.py')
        known = Value.literal('str', 'author.library')
        e = evaluator(u, state=State(reachable=True).put('external#__name__', known))
        self.assertEqual(e.eval(u.name('__name__')), known)
        self.assertNotIn('python_module_name_context_assumed', e.state.unknowns)

    def test_parameter_named_module_name_does_not_get_ambient_metadata(self):
        u = Unit('metadata.py')
        f = u.define('reader', ('__name__',))
        e = evaluator(u, f)
        e.eval(u.name('__name__'))
        self.assertFalse(e.normal)
        self.assertNotIn('python_module_name_context_assumed', e.state.unknowns)

    def test_local_later_assignment_preserves_read_before_binding_exception(self):
        u = Unit('metadata.py')
        f = u.define('reader', (), (u.stmt('assign', (u.literal('later'),), (u.name('__name__'),)),))
        e = evaluator(u, f)
        e.eval(u.name('__name__'))
        self.assertFalse(e.normal)
        self.assertNotIn('python_module_name_context_assumed', e.state.unknowns)

    def test_module_assignment_is_not_backfilled_by_metadata(self):
        u = Unit('metadata.py')
        u.assign('__name__', u.literal('later'))
        e = evaluator(u)
        e.eval(u.name('__name__'))
        self.assertFalse(e.normal)
        self.assertNotIn('python_module_name_context_assumed', e.state.unknowns)

    def test_javascript_same_spelling_has_no_python_metadata(self):
        u = Unit('metadata.js', 'javascript')
        e = evaluator(u)
        value = e.eval(u.name('__name__'))
        self.assertNotIn('python_module_name_context_assumed', e.state.unknowns)
        self.assertNotEqual(value.types, frozenset(('str',)))
