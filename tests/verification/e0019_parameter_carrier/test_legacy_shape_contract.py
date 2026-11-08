"""显式历史契约对照：不改E16原件/预期，新开发对照不继承旧分数。"""
from types import SimpleNamespace
import unittest

from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.bindings import ModelBindings
from security_engine.semantics.ir import Program
from security_engine.semantics.limits import Budget
from verification.e0016_semantics.test_python_dispatch import bind_shape, evaluate, OriginalFixture, xml_config
from verification.e0016_semantics.test_python_forward import container_shape, evaluate_container


def original_forms():
    data = bind_shape()
    yield 'dispatch_unindexed', data, evaluate(data)[:2]
    for mode in ('plain', 'prior_sink', 'prior_value'):
        data = container_shape(mode)
        yield mode, data, evaluate_container(data)


def explicit_element_control(data):
    """另建作者输入，仅明确取列表元素；绝不回写原OPERATIONS或旧fixture全局。"""
    built = []
    for unit in data.units:
        text = unit.source.raw.decode('utf-8')
        if unit.path == 'sample/operations.py':
            text = text.replace('envelope.params["leaf"]', 'envelope.params["leaf"][0]')
            # 仅在读取表达式加索引，赋值LHS保持原样，保留先后写的边界。
            text = text.replace('open(bag["leaf"])', 'open(bag["leaf"][0])')
            text = text.replace('previously_read = bag["leaf"]', 'previously_read = bag["leaf"][0]')
        built.append(OriginalFixture(unit.path, text).build())
    units = tuple(row[0] for row in built)
    budget, cat = Budget(), catalogue()
    p = Program(tuple(unit.finish() for unit in units))
    bindings = ModelBindings(p, cat, budget, {unit.path: fact for unit, fact in built},
                             auxiliary_configs=(xml_config(),))
    return SimpleNamespace(units=units, bindings=bindings, program=p, budget=budget, catalogue=cat)


class LegacyListShapeContractChecks(unittest.TestCase):
    def test_four_unchanged_historical_forms_are_arrays_not_legal_path_values(self):
        for label, _data, (rows, engine) in original_forms():
            with self.subTest(form=label):
                self.assertFalse(rows)
                # 先确认真实到达了open参数，不能把早停/未绑定误作正确拒绝。
                actual = [request.arguments[0] for model, request in engine.sinks.values()
                          if model['rule'] == 'native.path' and request.arguments
                          and request.arguments[0].sources & engine.bindings.sources.keys()]
                self.assertTrue(actual)
                self.assertTrue(all(value.types == frozenset(('array',)) and value.points for value in actual))
                self.assertTrue(engine.bindings.usage_gaps)

    def test_new_explicit_element_controls_retain_source_before_future_writes(self):
        for label, data, _observation in original_forms():
            with self.subTest(form=label):
                control = explicit_element_control(data)
                rows, engine = evaluate_container(control)
                self.assertTrue(rows)
                self.assertTrue(all(row['classification'] == 'candidate_only' for row in rows))
                for row in rows:
                    actual = [request.arguments[0] for model, request in engine.sinks.values()
                              if model['rule'] == 'native.path' and request.arguments
                              and row['source_token'] in request.arguments[0].sources
                              and dict(request.origin.coordinates) == row['sink_location']['span']]
                    # 不把不同求解上下文的全部状态都要求变成闭合；先行写可能仍留下
                    # unknown。每一个已发布候选须确有同span/同token的正常标量支撑。
                    self.assertTrue(actual)
                    self.assertTrue(any(value.types == frozenset(('str',)) and not value.points
                                        and not value.unknowns for value in actual))


if __name__ == '__main__':
    unittest.main()
