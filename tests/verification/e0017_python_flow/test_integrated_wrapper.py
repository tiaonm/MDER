"""复杂双分支包装器的实际抽象调用与出口；不借开放叶子候选宣称完整真实效果。"""
import unittest

from security_engine.rules.engine import RuleEngine
from security_engine.semantics.ir import SourcePermit
from verification.e0017_python_flow.test_real_shapes import bind_complex


def wrapper_engine():
    """消费本轮原创复杂 IR，直接运行纯引擎；不调用 lower/目标/模型服务。"""
    shape = bind_complex('branch')
    fixture = shape.fixtures['reviewkit/render.py']
    fid = fixture.methods[('CatalogueRequest', 'do_GET')]
    caller = shape.bindings.functions[fid]
    call = next(value for statement in shape.bindings.statements(caller.body)
                for value in shape.bindings.python_http._expressions(statement)
                if value.kind == 'call' and value.args[0].kind == 'field'
                and value.args[0].name == 'get_content')
    expected = {fixture.methods[(name, 'get_content')] for name in ('CataloguePanel', 'PrintedPanel')}
    permit = SourcePermit(tuple(sorted(shape.units[0].source.prepared.binding.items())),
        frozenset((unit.path, unit.source.sha256, 'python') for unit in shape.units),
        'e0017-integrated-wrapper-author/1')
    engine = RuleEngine(shape.bindings.transform(), permit, shape.budget,
                        shape.catalogue, shape.bindings)
    private = engine.run()
    return shape, caller, call, expected, engine, private


class ActualBranchedWrapperTests(unittest.TestCase):
    def test_actual_do_get_invokes_both_possible_get_content_targets_not_only_static_map(self):
        shape, caller, call, expected, engine, _private = wrapper_engine()
        self.assertEqual(set(shape.bindings.local_functions(call.args[0], caller)), expected)
        # graph.record 由本次实际 invoke 更新；不是仅凭静态 targets 或独立叶子入口。
        self.assertTrue(expected.issubset(engine.graph.edges[caller.id]),
                        'do_GET 的前置求值必须真正到达 get_content invoke，静态多目标登记不够。')
        steps = [step for step in engine.evidence.values()
                 if step.function_id == caller.id and step.origin == call.origin and step.operation == 'call']
        self.assertTrue(steps)
        self.assertTrue(any(step.summary_refs for step in steps),
                        '调用证据应包含本次目标摘要关系，不能从开放 get_content 的候选反推调用已发生。')

    def test_actual_do_get_retains_normal_exit_and_actual_return_support_after_branched_construction(self):
        _shape, caller, call, expected, engine, private = wrapper_engine()
        summaries = [summary for summary in engine.summaries.values() if summary.function_id == caller.id]
        self.assertTrue(summaries)
        self.assertTrue(any(summary.returns_normally for summary in summaries),
                        '不能因叶子已有候选而忽略入口因构造、getter 或实参前置停止。')
        self.assertTrue(any(summary.proof_roots for summary in summaries))
        self.assertTrue(expected.issubset(engine.graph.edges[caller.id]))
        self.assertTrue(any(result.function_id == caller.id and result.returned.reachable
                            for result in private.functions))
        self.assertTrue(any(step.function_id == caller.id and step.origin == call.origin
                            for step in engine.evidence.values()))
        # 此处只验证原创 IR 的确定调用/出口事实，不统计候选、更不声称真实项目原生通过。
        self.assertFalse(private.public_or_runtime_acceptance)


if __name__ == '__main__':
    unittest.main()
