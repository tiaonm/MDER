"""原创配置分发的第二形参REQUEST→server/数据库字段，以及同参数改写失效。"""
from types import SimpleNamespace
import unittest

from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.engine import RuleEngine
from security_engine.rules.evidence import candidates
from security_engine.rules.python_http import INSTANCE_PREFIX
from security_engine.semantics.ir import Program, SourcePermit
from security_engine.semantics.limits import Budget
from verification.e0016_semantics.test_python_dispatch import OriginalFixture, DISPATCHER, OPERATIONS, xml_config


SQL_TEXT = '"SELECT title FROM records WHERE code = \'{}\'".format(envelope.params["leaf"][0])'
HOST = '''class RecordsHost(HTTPServer):
    def __init__(current, address, handler):
        super().__init__(address, handler)
        current.storage = sqlite3.connect(":memory:")
'''
SECOND = '''class SecondaryHandler(BaseHTTPRequestHandler):
    def do_GET(current):
        parsed = urlparse(current.path)
        current.params = parse_qs(parsed.query)
        return ReviewLedger().execute(current)
'''


def shape(mode='input', *, provided=True):
    call = 'live_cursor.execute(' + SQL_TEXT + ')'
    if mode == 'parameterized':
        call = 'live_cursor.execute("SELECT title FROM records WHERE code = ?", [envelope.params["leaf"][0]])'
    prefix = {
        'server_write': '        envelope.server = ordinary_server()\n',
        'params_write': '        envelope.params = ordinary_parameters()\n',
        'dynamic_server': '        setattr(envelope, "server", ordinary_server())\n',
        'dynamic_key': '        setattr(envelope, selected_field, ordinary_parameters())\n',
        'delete_params': '        delattr(envelope, "params")\n',
        'alias_server': '        forwarded = envelope\n        forwarded.server = ordinary_server()\n',
    }.get(mode, '')
    replacement = prefix + '        live_cursor = envelope.server.storage.cursor()\n'
    replacement += '        query_result = ' + call + '\n'
    if mode == 'post_write':
        replacement += '        envelope.params = ordinary_parameters()\n'
    replacement += '        return query_result'
    operations = OPERATIONS.replace('        return open(envelope.params["leaf"])', replacement)
    dispatcher = 'import sqlite3\n' + DISPATCHER.replace('class PreviewHandler', HOST + 'class PreviewHandler')
    dispatcher = dispatcher.replace('server = HTTPServer(', 'server = RecordsHost(')
    if mode in ('two_same_servers', 'two_different_servers'):
        dispatcher += SECOND
        if mode == 'two_different_servers':
            dispatcher += HOST.replace('RecordsHost', 'OtherRecordsHost')
        dispatcher += 'second_server = ' + ('OtherRecordsHost' if mode == 'two_different_servers' else 'RecordsHost')
        dispatcher += '(("localhost", 0), SecondaryHandler)\n'
    first, second = OriginalFixture('sample/operations.py', operations), OriginalFixture('sample/dispatcher.py', dispatcher)
    a, af = first.build(); b, bf = second.build()
    p, cat, budget = Program((a.finish(), b.finish())), catalogue(), Budget()
    bindings = ModelBindings(p, cat, budget, {a.path: af, b.path: bf},
                             auxiliary_configs=(xml_config(),) if provided else ())
    fn = bindings.functions[first.methods[('LeafPreview', 'review')]]
    query = next(expr for statement in bindings.statements(fn.body)
                 for expr in bindings.python_http._expressions(statement)
                 if expr.kind == 'call' and expr.args[0].kind == 'field' and expr.args[0].name == 'execute')
    return SimpleNamespace(units=(a, b), first=first, second=second, program=p, catalogue=cat,
                           budget=budget, bindings=bindings, function=fn, query=query)


def evaluate(data):
    a, b = data.units
    transformed = data.bindings.transform()
    permit = SourcePermit(tuple(sorted(a.source.prepared.binding.items())),
                          frozenset((u.path, u.source.sha256, 'python') for u in data.units), 'e0016-forward/1')
    engine = RuleEngine(transformed, permit, data.budget, data.catalogue, data.bindings)
    engine.run()
    entries = {u.path: {'path': u.path, 'bytes': len(u.source.raw), 'sha256': u.source.sha256} for u in data.units}
    rows, _, _ = candidates(engine, data.catalogue, {'native.sql'}, entries,
                            {u.path: u.source.raw for u in data.units},
                            SimpleNamespace(workspace='author-e0016-forward', snapshot_id='author-e0016-forward'))
    return rows, engine


def container_shape(mode='plain'):
    statements = ['        bag = envelope.params']
    if mode == 'fixed':
        statements += ['        bag["leaf"] = "fixed"']
    elif mode == 'alias':
        statements += ['        duplicate = bag', '        duplicate["leaf"] = "fixed"']
    elif mode == 'nested':
        statements += ['        bag["group"]["leaf"] = "fixed"']
    elif mode == 'unknown':
        statements += ['        bag[selected_field] = "fixed"']
    elif mode == 'prior_sink':
        statements += ['        open(bag["leaf"])', '        bag["leaf"] = "fixed"']
    elif mode == 'prior_value':
        statements += ['        previously_read = bag["leaf"]', '        bag["leaf"] = "fixed"',
                       '        return open(previously_read)']
    statements += ['        return open(bag["leaf"])']
    operations = OPERATIONS.replace('        return open(envelope.params["leaf"])', '\n'.join(statements))
    first, second = OriginalFixture('sample/operations.py', operations), OriginalFixture('sample/dispatcher.py', DISPATCHER)
    a, af = first.build(); b, bf = second.build()
    p, cat, budget = Program((a.finish(), b.finish())), catalogue(), Budget()
    bindings = ModelBindings(p, cat, budget, {a.path: af, b.path: bf}, auxiliary_configs=(xml_config(),))
    fn = bindings.functions[first.methods[('LeafPreview', 'review')]]
    reads = [expr for statement in bindings.statements(fn.body) for expr in bindings.python_http._expressions(statement)
             if expr.kind == 'call' and expr.args[0].kind == 'name' and expr.args[0].name == 'open']
    return SimpleNamespace(units=(a, b), first=first, second=second, program=p, catalogue=cat,
                           budget=budget, bindings=bindings, function=fn, reads=reads)


def evaluate_container(data):
    a, _b = data.units
    permit = SourcePermit(tuple(sorted(a.source.prepared.binding.items())),
                          frozenset((u.path, u.source.sha256, 'python') for u in data.units), 'e0016-container/1')
    engine = RuleEngine(data.bindings.transform(), permit, data.budget, data.catalogue, data.bindings)
    engine.run()
    entries = {u.path: {'path': u.path, 'bytes': len(u.source.raw), 'sha256': u.source.sha256} for u in data.units}
    rows, _, _ = candidates(engine, data.catalogue, {'native.path'}, entries,
                            {u.path: u.source.raw for u in data.units},
                            SimpleNamespace(workspace='author-e0016-container', snapshot_id='author-e0016-container'))
    return rows, engine


class RequestForwardingTests(unittest.TestCase):
    def test_second_parameter_request_server_database_and_actual_sql_source(self):
        data = shape()
        self.assertEqual(data.bindings.qualify(data.query.args[0], data.function), 'sqlite3.cursor.execute')
        rows, engine = evaluate(data)
        self.assertTrue(rows)
        self.assertTrue(all(row['classification'] == 'candidate_only' for row in rows))
        self.assertTrue(any(model['rule'] == 'native.sql' and any(v.sources - {'*'} for v in request.arguments)
                            for model, request in engine.sinks.values()))

    def test_parameterized_query_keeps_bound_sink_without_text_source_candidate(self):
        data = shape('parameterized')
        self.assertEqual(data.bindings.qualify(data.query.args[0], data.function), 'sqlite3.cursor.execute')
        self.assertFalse(evaluate(data)[0])


    # 派生容器只保留未被先行写失效的来源能力；旧8项仍保留原具名身份。
    def test_plain_container_alias_is_not_itself_a_container_mutation(self):
        data = container_shape()
        self.assertFalse(data.bindings.python_http.invalidated_container(data.reads[-1].args[1], data.function))
        self.assertTrue(evaluate_container(data)[0])

    def test_fixed_alias_item_write_revokes_new_source_capability_and_candidate(self):
        data = container_shape('fixed')
        self.assertTrue(data.bindings.python_http.invalidated_container(data.reads[-1].args[1], data.function))
        self.assertIsNone(data.bindings.qualify(data.reads[-1].args[1], data.function))
        self.assertFalse(evaluate_container(data)[0])

    def test_nested_or_second_alias_write_cannot_keep_old_framework_source_role(self):
        for mode in ('nested', 'alias', 'unknown'):
            with self.subTest(mode=mode):
                data = container_shape(mode)
                self.assertTrue(data.bindings.python_http.invalidated_container(data.reads[-1].args[1], data.function))
                self.assertIsNone(data.bindings.qualify(data.reads[-1].args[1], data.function))
                self.assertFalse(evaluate_container(data)[0])

    def test_future_write_does_not_remove_an_earlier_actual_sink_candidate(self):
        data = container_shape('prior_sink')
        self.assertFalse(data.bindings.python_http.invalidated_container(data.reads[0].args[1], data.function))
        self.assertTrue(data.bindings.python_http.invalidated_container(data.reads[-1].args[1], data.function))
        self.assertTrue(evaluate_container(data)[0])

    def test_value_actually_read_before_write_keeps_real_dataflow_not_new_capability(self):
        data = container_shape('prior_value')
        self.assertTrue(evaluate_container(data)[0])

    def test_same_parameter_server_or_dynamic_write_cannot_retain_old_binding(self):
        for mode in ('server_write', 'dynamic_server', 'dynamic_key', 'alias_server'):
            with self.subTest(mode=mode):
                data = shape(mode)
                self.assertIsNone(data.bindings.qualify(data.query.args[0], data.function))
                self.assertFalse(evaluate(data)[0])

    def test_same_parameter_params_write_cannot_restore_derived_source(self):
        for mode in ('params_write', 'delete_params'):
            with self.subTest(mode=mode):
                data = shape(mode)
                self.assertEqual(data.bindings.qualify(data.query.args[0], data.function), 'sqlite3.cursor.execute')
                self.assertFalse(evaluate(data)[0])

    def test_write_after_query_does_not_retroactively_erase_actual_prior_source(self):
        self.assertTrue(evaluate(shape('post_write'))[0])

    def test_all_known_request_classes_must_agree_on_single_server_class(self):
        data = shape('two_same_servers')
        self.assertEqual(data.bindings.qualify(data.query.args[0], data.function), 'sqlite3.cursor.execute')
        self.assertTrue(evaluate(data)[0])

    def test_two_different_server_classes_are_not_arbitrarily_first_selected(self):
        data = shape('two_different_servers')
        self.assertIsNone(data.bindings.qualify(data.query.args[0], data.function))
        self.assertFalse(evaluate(data)[0])

    def test_without_auxiliary_config_second_argument_does_not_become_request(self):
        data = shape(provided=False)
        self.assertIsNone(data.bindings.qualify(data.query.args[0], data.function))
        self.assertFalse(evaluate(data)[0])


if __name__ == '__main__':
    unittest.main()
