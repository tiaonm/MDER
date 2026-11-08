"""只检模块上下文抽象值与词法边界；不解析、导入或执行项目材料。"""
from dataclasses import replace
import unittest

from security_engine.rules.engine import RuleEvaluator
from security_engine.semantics.bindings import Resolver
from security_engine.semantics.domain import State, Value
from security_engine.semantics.limits import Budget
from security_engine.semantics.models import Registry
from ..e0007.support import Unit, program


ASSUMED = 'python_module_file_context_assumed'


class ModuleFileContextTests(unittest.TestCase):
    def evaluator(self, unit, function, *, values=()):
        # 直接用真实词法Resolver和正常初始化，不修改规则目录或注册外部函数模型。
        budget = Budget()
        resolver = Resolver(program(unit), budget)
        function = resolver.functions[function.id]
        state = State(reachable=True)
        for cell, value in resolver.initialization(function.id):
            state = state.put(cell, value)
        for cell, value in values:
            state = state.put(cell, value)
        evaluator = RuleEvaluator(function, resolver, Registry(), budget, state,
                                  function.id, (), self.unexpected_invoke, {})
        return evaluator

    def unexpected_invoke(self, *args):
        self.fail('名字求值不应调用项目函数或外部API')

    def simple(self, language='python', name='__file__'):
        unit = Unit('module_metadata.py' if language == 'python' else 'module_metadata.js', language)
        expression = unit.name(name)
        function = unit.define('reader', (), (unit.stmt('return', (expression,)),))
        return unit, expression, function

    def assert_context_value(self, value, evaluator):
        self.assertEqual(value.types, frozenset(('str',)))
        self.assertIn(ASSUMED, value.unknowns)
        self.assertIsNone(value.constants)
        self.assertEqual(value.points, frozenset())
        self.assertEqual(value.sources, frozenset())
        self.assertEqual(value.functions, frozenset())
        self.assertEqual(value.guarantees, frozenset())
        self.assertTrue(evaluator.normal)
        # 不把真实磁盘路径或文件对象放进值；未知理由也不含宿主绝对路径。
        self.assertFalse(any('C:/' in text or 'C:\\' in text for text in value.unknowns))

    def test_unshadowed_python_module_file_is_conditional_scalar_not_unbound(self):
        unit, expression, function = self.simple()
        evaluator = self.evaluator(unit, function)
        self.assertEqual(evaluator.resolver.cell(function.id, '__file__'), 'external#__file__')
        self.assert_context_value(evaluator.eval(expression), evaluator)

    def test_module_body_can_use_same_conditional_file_context_without_host_path(self):
        unit = Unit('module_metadata.py')
        expression = unit.name('__file__')
        unit.body.append(unit.stmt('eval', (expression,)))
        module = unit.finish().functions[0]
        evaluator = self.evaluator(unit, module)
        self.assert_context_value(evaluator.eval(expression), evaluator)

    def test_local_parameter_keeps_actual_parameter_value_not_module_metadata(self):
        unit = Unit('module_metadata.py')
        expression = unit.name('__file__')
        function = unit.define('reader', ('__file__',), (unit.stmt('return', (expression,)),))
        cell = function.id + '#__file__'
        actual = Value.parameter('caller_parameter')
        evaluator = self.evaluator(unit, function, values=((cell, actual),))
        self.assertEqual(evaluator.eval(expression), actual)
        self.assertNotIn(ASSUMED, evaluator.eval(expression).unknowns)

    def test_later_local_assignment_preserves_python_unbound_local_failure(self):
        unit, expression, function = self.simple()
        later = unit.stmt('assign', (unit.literal('local-replacement'),), (unit.name('__file__'),))
        unit.functions[-1] = replace(function, body=(*function.body, later))
        evaluator = self.evaluator(unit, function)
        value = evaluator.eval(expression)
        self.assertNotIn(ASSUMED, value.unknowns)
        self.assertEqual(value.init, frozenset(('unbound',)))
        self.assertFalse(evaluator.normal)
        self.assertTrue(evaluator.exceptional.reachable)

    def test_module_assignment_is_an_explicit_cell_not_an_intrinsic(self):
        unit = Unit('module_metadata.py')
        unit.assign('__file__', unit.literal('declared-module-value'))
        expression = unit.name('__file__')
        function = unit.define('reader', (), (unit.stmt('return', (expression,)),))
        actual = Value.literal('str', 'declared-module-value')
        evaluator = self.evaluator(unit, function, values=((unit.module + '#__file__', actual),))
        self.assertEqual(evaluator.eval(expression), actual)
        self.assertNotIn(ASSUMED, evaluator.eval(expression).unknowns)

    def test_module_import_binding_is_not_replaced_by_file_metadata(self):
        unit = Unit('module_metadata.py')
        unit.import_('__file__', 'external_settings', 'module_path')
        expression = unit.name('__file__')
        function = unit.define('reader', (), (unit.stmt('return', (expression,)),))
        evaluator = self.evaluator(unit, function)
        value = evaluator.eval(expression)
        self.assertNotIn(ASSUMED, value.unknowns)
        self.assertIn('missing_or_external_module', value.unknowns)

    def test_local_import_binding_is_not_replaced_by_file_metadata(self):
        unit = Unit('module_metadata.py')
        # Unit.import_先登记真实ImportSpec，再把import语句放入局部函数体。
        unit.import_('__file__', 'external_settings', 'module_path')
        imported = unit.body.pop()
        expression = unit.name('__file__')
        function = unit.define('reader', (), (imported, unit.stmt('return', (expression,))))
        evaluator = self.evaluator(unit, function)
        value = evaluator.eval(expression)
        self.assertNotIn(ASSUMED, value.unknowns)
        self.assertEqual(value.init, frozenset(('unbound',)))
        self.assertFalse(evaluator.normal)

    def test_explicit_global_cell_without_value_stays_unbound(self):
        unit, expression, function = self.simple()
        unit.functions[-1] = replace(function, globals=('__file__',))
        evaluator = self.evaluator(unit, function)
        self.assertEqual(evaluator.resolver.cell(function.id, '__file__'), unit.module + '#__file__')
        value = evaluator.eval(expression)
        self.assertNotIn(ASSUMED, value.unknowns)
        self.assertEqual(value.init, frozenset(('unbound',)))
        self.assertFalse(evaluator.normal)

    def test_explicit_global_cell_with_value_keeps_actual_value(self):
        unit, expression, function = self.simple()
        unit.functions[-1] = replace(function, globals=('__file__',))
        actual = Value.literal('str', 'explicit-global-value')
        evaluator = self.evaluator(unit, function, values=((unit.module + '#__file__', actual),))
        self.assertEqual(evaluator.eval(expression), actual)
        self.assertNotIn(ASSUMED, evaluator.eval(expression).unknowns)

    def test_ordinary_missing_name_still_stops_normal_python_evaluation(self):
        unit, expression, function = self.simple(name='ordinary_missing')
        evaluator = self.evaluator(unit, function)
        value = evaluator.eval(expression)
        self.assertEqual(value.init, frozenset(('unbound',)))
        self.assertNotIn(ASSUMED, value.unknowns)
        self.assertFalse(evaluator.normal)
        self.assertIn('read_unbound', evaluator.exceptional.get('$exception').unknowns)

    def test_javascript_file_spelling_does_not_gain_python_module_context(self):
        unit, expression, function = self.simple(language='javascript')
        evaluator = self.evaluator(unit, function)
        value = evaluator.eval(expression)
        self.assertNotIn(ASSUMED, value.unknowns)
        self.assertEqual(value.init, frozenset(('tdz',)))
        self.assertFalse(evaluator.normal)
