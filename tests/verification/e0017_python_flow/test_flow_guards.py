"""原创前置求值/具名来源/真实支撑链检查；只构私有 IR，不 lower 或执行源码。"""
from types import SimpleNamespace
import unittest

from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.engine import RuleEngine
from security_engine.rules.evidence import candidates
from security_engine.semantics.ir import Program, SourcePermit
from security_engine.semantics.limits import Budget
from verification.e0016_semantics.test_python_dispatch import OriginalFixture, xml_config


WORKERS = '''class PreviewBase:
    def execute(current, envelope):
        return current.review(envelope)
    def review(current, envelope):
        return None
class LeafPreview(PreviewBase):
    def review(current, envelope):
        values = envelope.params
        return open(values["leaf"][0])
class SummaryPreview(PreviewBase):
    def review(current, envelope):
        return open("index.txt")
'''

ROUTER = '''import xml.etree.ElementTree as configParser
import sample
import sample.operations
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
class PreviewLedger:
    entries = []
    for configrow in configParser.parse("settings/views.xml").findall("attack"):
        selected = getattr(sample.operations, configrow.findtext("class"))()
        entries.append(selected)
    def stamp(current):
        return "revision {}".format(current.title)
    def execute(current, envelope):
        note = current.stamp()
        banner = " ".join(["preview", note])
        for item in current.entries:
            item.execute(envelope)
class PreviewHandler(BaseHTTPRequestHandler):
    def do_GET(current):
        parsed = urlparse(current.path)
        current.params = parse_qs(parsed.query)
        return PreviewLedger().execute(current)
server = HTTPServer(("localhost", 0), PreviewHandler)
'''


def flow_shape(mode='input'):
    """位置来自本文件原创文本；绝不读目标或独立留置材料。"""
    workers, router = WORKERS, ROUTER
    if mode == 'fixed':
        workers = workers.replace('open(values["leaf"][0])', 'open("notes.txt")')
    elif mode == 'unbound_prelude':
        workers = workers.replace('        values = envelope.params',
                                  '        missing_local\n        values = envelope.params')
    elif mode == 'early_return':
        workers = workers.replace('        values = envelope.params',
                                  '        return "closed"\n        values = envelope.params')
    elif mode == 'parameter_write':
        workers = workers.replace('        values = envelope.params',
                                  '        envelope = None\n        values = envelope.params')
    elif mode == 'unproved_registry':
        router = router.replace('getattr(sample.operations,', 'ordinary_selector(sample.operations,')
    elif mode == 'without_prelude':
        router = router.replace('        note = current.stamp()\n        banner = " ".join(["preview", note])\n', '')
    first = OriginalFixture('sample/operations.py', workers)
    second = OriginalFixture('sample/router.py', router)
    a, af = first.build()
    b, bf = second.build()
    p, cat, budget = Program((a.finish(), b.finish())), catalogue(), Budget()
    bound = ModelBindings(p, cat, budget, {a.path: af, b.path: bf},
                          auxiliary_configs=(xml_config(),))
    leaf = bound.functions[first.methods[('LeafPreview', 'review')]]
    sink = next(value for statement in bound.statements(leaf.body)
                for value in bound.python_http._expressions(statement)
                if value.kind == 'call' and value.args[0].kind == 'name' and value.args[0].name == 'open')
    return SimpleNamespace(units=(a, b), first=first, second=second, bindings=bound,
                           catalogue=cat, budget=budget, program=p, leaf=leaf, sink=sink)


def flow_evaluate(shape):
    """使用本轮 projection 载入的准确引擎；结果只称作者 IR 证据。"""
    permit = SourcePermit(tuple(sorted(shape.units[0].source.prepared.binding.items())),
        frozenset((u.path, u.source.sha256, 'python') for u in shape.units), 'e0017-author-flow-guards/1')
    engine = RuleEngine(shape.bindings.transform(), permit, shape.budget, shape.catalogue, shape.bindings)
    engine.run()
    entries = {u.path: {'path': u.path, 'bytes': len(u.source.raw), 'sha256': u.source.sha256}
               for u in shape.units}
    rows, _, incomplete = candidates(engine, shape.catalogue, {'native.path'}, entries,
        {u.path: u.source.raw for u in shape.units},
        SimpleNamespace(workspace='author-e0017-flow', snapshot_id='author-e0017-flow'))
    actual = [(model, request) for model, request in engine.sinks.values() if request.site == shape.sink.id]
    return rows, engine, actual, incomplete


class FlowOrderAndEvidenceTests(unittest.TestCase):
    def test_namespace_fixed_original_flow_keeps_named_source_and_actual_sink(self):
        shape = flow_shape('without_prelude')
        rows, _engine, actual, _ = flow_evaluate(shape)
        self.assertTrue(shape.bindings.python_http.dispatch.registries)
        self.assertTrue(actual, '绑定不是实际求值：必须记录 leaf sink 的真正调用请求。')
        self.assertTrue(rows)
        for row in rows:
            self.assertIn(row['source_token'], shape.bindings.sources)
            self.assertTrue(row['evidence']['paths'])
            self.assertTrue(any(step['operation'] == 'rule_source'
                                for path in row['evidence']['paths'] for step in path))
            self.assertFalse(row['evidence']['runtime_trace'])

    def test_unknown_preceding_getter_format_join_is_not_a_certain_normal_stop(self):
        shape = flow_shape()
        rows, engine, actual, _ = flow_evaluate(shape)
        self.assertTrue(actual)
        self.assertTrue(rows)
        # getter/format 的未知转换仍可抛出；不能反向证明其为纯，也不能把可能异常写成必然停止。
        self.assertTrue(any('string_format_object_conversion_unknown' in step.unknowns
                            for step in engine.evidence.values()))
        dispatcher_id = shape.second.methods[('PreviewLedger', 'execute')]
        self.assertTrue(any(result.function_id == dispatcher_id and
                            (result.normal.reachable or result.returned.reachable)
                            for result in engine.results.values()),
                        '不能仅靠独立开放 leaf 入口有候选，必须同时保留前置求值后的正常派发出口。')
        self.assertTrue(all(row['classification'] == 'candidate_only' for row in rows))

    def test_fixed_path_does_not_inherit_unused_request_or_getter_sources(self):
        rows, _engine, actual, _ = flow_evaluate(flow_shape('fixed'))
        self.assertTrue(actual)
        self.assertEqual(rows, [])

    def test_definitely_unbound_prelude_must_not_resurrect_source_or_sink(self):
        shape = flow_shape('unbound_prelude')
        rows, engine, actual, _ = flow_evaluate(shape)
        self.assertEqual(actual, [])
        self.assertEqual(rows, [])
        self.assertFalse(any(step.function_id == shape.leaf.id and step.operation == 'rule_source'
                             for step in engine.evidence.values()))

    def test_return_before_source_must_not_become_candidate(self):
        rows, _engine, actual, _ = flow_evaluate(flow_shape('early_return'))
        self.assertEqual(actual, [])
        self.assertEqual(rows, [])

    def test_reassigned_second_parameter_keeps_identity_unproved(self):
        shape = flow_shape('parameter_write')
        rows, _engine, _actual, _ = flow_evaluate(shape)
        self.assertFalse(any(source.get('function_id') == shape.leaf.id
                             for source in shape.bindings.sources.values()))
        self.assertEqual(rows, [])

    def test_selector_spelling_without_approved_getattr_shape_grants_no_source(self):
        shape = flow_shape('unproved_registry')
        rows, _engine, _actual, _ = flow_evaluate(shape)
        self.assertFalse(shape.bindings.python_http.dispatch.registries)
        self.assertEqual(rows, [])


if __name__ == '__main__':
    unittest.main()
