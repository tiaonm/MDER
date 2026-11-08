"""getattr 前置真实抽象求值→后续方法调用集成；不以开放 leaf 候选替代整链效果。"""
from types import SimpleNamespace
import unittest

from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.engine import RuleEngine
from security_engine.semantics.ir import Program, SourcePermit
from security_engine.semantics.limits import Budget
from verification.e0016_semantics.test_python_dispatch import OriginalFixture


TEXT = '''class ReviewPanel:
    def choose_default(current):
        return "preview"
    def execute(current, envelope):
        mode = getattr(envelope, "mode", "preview")
        return current.forward(envelope)
    def forward(current, envelope):
        return "Reviewed ordinary catalogue metadata"
'''


def integrated(mode='three'):
    """仅原创良性资料+显式手工 IR；无 lower、文件读取或目标调用。"""
    text = TEXT
    if mode == 'two':
        text = text.replace('getattr(envelope, "mode", "preview")', 'getattr(envelope, "mode")')
    elif mode == 'dynamic':
        text = text.replace('getattr(envelope, "mode",', 'getattr(envelope, envelope.selected_field,')
    elif mode == 'default_method':
        text = text.replace('getattr(envelope, "mode", "preview")',
                            'getattr(envelope, "mode", current.choose_default())')
    elif mode == 'shadow':
        text = text.replace('execute(current, envelope)', 'execute(current, envelope, getattr)')
    elif mode == 'unbound_receiver':
        text = text.replace('getattr(envelope,', 'getattr(missing_envelope,')
    elif mode == 'unbound_default':
        text = text.replace('getattr(envelope, "mode", "preview")',
                            'getattr(envelope, "mode", missing_fallback)')
    elif mode == 'prior_stop':
        text = text.replace('        mode = getattr', '        missing_binding\n        mode = getattr')
    elif mode != 'three':
        raise ValueError('unregistered_getattr_integration_mode')
    original = OriginalFixture('author/getattr_sequence.py', text)
    unit, facts = original.build()
    cat, budget = catalogue(), Budget()
    bound = ModelBindings(Program((unit.finish(),)), cat, budget, {unit.path: facts})
    execute_id = original.methods[('ReviewPanel', 'execute')]
    execute = bound.functions[execute_id]
    call = next(value for statement in bound.statements(execute.body)
                for value in bound.python_http._expressions(statement)
                if value.kind == 'call' and value.args[0].kind == 'name' and value.args[0].name == 'getattr')
    permit = SourcePermit(tuple(sorted(unit.source.prepared.binding.items())),
        frozenset(((unit.path, unit.source.sha256, 'python'),)), 'e0017-integrated-getattr-author/1')
    engine = RuleEngine(bound.transform(), permit, budget, cat, bound)
    engine.run()
    return SimpleNamespace(original=original, unit=unit, bound=bound, engine=engine,
                           execute_id=execute_id, call=call,
                           forward_id=original.methods[('ReviewPanel', 'forward')],
                           default_id=original.methods[('ReviewPanel', 'choose_default')])


def actual_entry_summaries(shape):
    return [summary for summary in shape.engine.summaries.values()
            if summary.function_id == shape.execute_id]


class IntegratedGetattrBeforeMethodTests(unittest.TestCase):
    def assert_normal_and_exceptional_are_preserved(self, shape):
        summaries = actual_entry_summaries(shape)
        self.assertTrue(summaries)
        self.assertTrue(any(summary.returns_normally for summary in summaries))
        self.assertTrue(any(summary.may_throw for summary in summaries),
                        '属性协议未知不能改成纯 getter 或无异常的确定字符串。')
        self.assertIn(shape.forward_id, shape.engine.graph.edges[shape.execute_id],
                      '要求 execute 本体实际到达后续方法调用，不能只看独立 forward 开放入口。')
        steps = [step for step in shape.engine.evidence.values()
                 if step.function_id == shape.execute_id and step.origin == shape.call.origin]
        self.assertTrue(steps)
        self.assertTrue(any(reason.startswith('python_getattr_')
                            for step in steps for reason in step.unknowns))
        self.assertFalse(shape.engine.sinks, '本资料无风险 sink，不用 candidate 数量宣称整链有效。')
        self.assertFalse(shape.bound.sources)

    def test_three_positional_getattr_before_method_preserves_actual_entry_normal_and_exception(self):
        self.assert_normal_and_exceptional_are_preserved(integrated())

    def test_two_positional_getattr_preserves_possible_attributeerror_and_method_path(self):
        self.assert_normal_and_exceptional_are_preserved(integrated('two'))

    def test_dynamic_selector_before_method_remains_unknown_not_definitely_unbound(self):
        shape = integrated('dynamic')
        self.assert_normal_and_exceptional_are_preserved(shape)
        self.assertTrue(any('python_getattr_selector_unknown' in step.unknowns
                            for step in shape.engine.evidence.values()
                            if step.function_id == shape.execute_id))

    def test_default_method_has_actual_call_edge_and_getattr_evidence_parent(self):
        shape = integrated('default_method')
        self.assert_normal_and_exceptional_are_preserved(shape)
        self.assertIn(shape.default_id, shape.engine.graph.edges[shape.execute_id])
        default_origin = shape.call.args[3].origin
        default_steps = {step.id for step in shape.engine.evidence.values()
                         if step.function_id == shape.execute_id and step.origin == default_origin}
        getattr_steps = [step for step in shape.engine.evidence.values()
                         if step.function_id == shape.execute_id and step.origin == shape.call.origin]
        self.assertTrue(default_steps)
        self.assertTrue(any(default_steps.intersection(step.parents) for step in getattr_steps),
                        '默认表达式必须先实际求值并支撑 getattr，不得跳过或回放。')

    def test_parameter_shadow_never_receives_external_builtin_semantics(self):
        shape = integrated('shadow')
        self.assertFalse(any(reason.startswith('python_getattr_')
                             for step in shape.engine.evidence.values()
                             if step.function_id == shape.execute_id for reason in step.unknowns))
        self.assertFalse(any('python_builtin_getattr_identity' in state.unknowns
                             for result in shape.engine.results.values()
                             if result.function_id == shape.execute_id
                             for state in (result.normal, result.returned, result.thrown)))

    def test_definitely_unbound_receiver_cannot_reach_following_method(self):
        shape = integrated('unbound_receiver')
        self.assertNotIn(shape.forward_id, shape.engine.graph.edges[shape.execute_id])
        self.assertFalse(any(summary.returns_normally for summary in actual_entry_summaries(shape)))
        self.assertTrue(any(summary.may_throw for summary in actual_entry_summaries(shape)))

    def test_definitely_unbound_default_cannot_be_skipped_even_if_attribute_might_exist(self):
        shape = integrated('unbound_default')
        self.assertNotIn(shape.forward_id, shape.engine.graph.edges[shape.execute_id])
        self.assertFalse(any(summary.returns_normally for summary in actual_entry_summaries(shape)))
        self.assertTrue(any('python_getattr_arguments_raised' in step.unknowns
                            for step in shape.engine.evidence.values()
                            if step.function_id == shape.execute_id))

    def test_preexisting_definite_stop_does_not_create_getattr_or_forward_call(self):
        shape = integrated('prior_stop')
        self.assertNotIn(shape.forward_id, shape.engine.graph.edges[shape.execute_id])
        self.assertFalse(any(step.function_id == shape.execute_id and step.origin == shape.call.origin
                             for step in shape.engine.evidence.values()))
        self.assertFalse(any(summary.returns_normally for summary in actual_entry_summaries(shape)))


if __name__ == '__main__':
    unittest.main()
