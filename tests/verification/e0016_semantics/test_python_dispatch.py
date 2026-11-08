"""原创XML选择→实例族→继承覆盖→请求实参链；只用安全AST与手工IR，不调用生产lower。"""
import ast
from dataclasses import replace
from hashlib import sha256
from types import SimpleNamespace
import unittest

from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.config_inputs import AuxiliaryConfig, parse_xml_fact
from security_engine.rules.engine import RuleEngine
from security_engine.rules.evidence import candidates
from security_engine.rules.python_dispatch import FiniteDispatch
from security_engine.rules.python_http import collect, REQUEST
from security_engine.project.build import index as project_index
from security_engine.semantics.ir import Function, Origin, Parameter, Program, SourcePermit
from security_engine.semantics.limits import Budget
from security_engine.source import prepare_owned
from verification.security_engine_v2.e0007.support import Unit


OPERATIONS = '''class ReviewBase:
    def execute(current, envelope):
        return current.review(envelope)
    def review(current, envelope):
        return None
class LeafPreview(ReviewBase):
    def review(current, envelope):
        return open(envelope.params["leaf"])
class SummaryPreview(ReviewBase):
    def review(current, envelope):
        return open("summary.txt")
'''

DISPATCHER = '''import xml.etree.ElementTree as configParser
from . import operations
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
class ReviewLedger:
    entries = []
    for configrow in configParser.parse("settings/views.xml").findall("attack"):
        selected = getattr(operations, configrow.findtext("class"))()
        entries.append(selected)
    def execute(current, envelope):
        for item in current.entries:
            item.execute(envelope)
class PreviewHandler(BaseHTTPRequestHandler):
    def do_GET(current):
        parsed = urlparse(current.path)
        current.params = parse_qs(parsed.query)
        return ReviewLedger().execute(current)
server = HTTPServer(("localhost", 0), PreviewHandler)
'''


def xml_config(names=('LeafPreview', 'SummaryPreview')):
    text = '<attacks>\n' + ''.join('<attack><class>' + name + '</class></attack>\n' for name in names) + '</attacks>\n'
    raw = text.encode('utf-8')
    return AuxiliaryConfig('settings/views.xml', raw, sha256(raw).hexdigest())


class OriginalFixture:
    """只为上面原创固定结构手工造IR，AST用来保留真实位置与类头审查事实。"""
    def __init__(self, path, text):
        self.unit = Unit(path)
        self.text, self.tree = text, ast.parse(text)
        raw = text.encode('utf-8')
        binding = dict(self.unit.source.prepared.binding)
        ref = {**self.unit.source.content.as_dict(), 'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}
        self.unit.source = prepare_owned({**binding, 'files': [
            {'path': path, 'language_hint': 'python', 'content_ref': ref}]}, path, raw)
        self.unit.origin = Origin('file', path, self.unit.source.sha256)
        self.ir_nodes = {}
        self.class_ids, self.methods = {}, {}

    def origin(self, node):
        lines = self.unit.source.data.splitlines(keepends=True)
        start = sum(map(len, lines[:node.lineno - 1])) + node.col_offset
        end = sum(map(len, lines[:node.end_lineno - 1])) + node.end_col_offset
        return Origin('span', self.unit.path, self.unit.source.sha256,
                      tuple(self.unit.source.span(start, end).items()))

    def expression(self, node):
        u = self.unit
        u.origin = self.origin(node)
        if isinstance(node, ast.Name):
            value = u.name(node.id)
        elif isinstance(node, ast.Constant):
            kind = 'null' if node.value is None else 'bool' if type(node.value) is bool else 'int' if type(node.value) is int else 'str'
            value = u.x('literal', atom=(kind, node.value))
        elif isinstance(node, ast.Attribute):
            owner = self.expression(node.value); u.origin = self.origin(node)
            value = u.member(owner, node.attr)
        elif isinstance(node, ast.Subscript):
            owner, key = self.expression(node.value), self.expression(node.slice)
            u.origin = self.origin(node)
            value = u.x('field', owner, key)
        elif isinstance(node, ast.Call):
            callee = self.expression(node.func)
            args = [self.expression(arg) for arg in node.args]
            labels = [''] * len(args)
            for keyword in node.keywords:
                args.append(self.expression(keyword.value)); labels.append(keyword.arg or '**')
            u.origin = self.origin(node)
            value = u.call(callee, *args, labels=tuple(labels))
        elif isinstance(node, (ast.List, ast.Tuple)):
            items = tuple(self.expression(item) for item in node.elts)
            u.origin = self.origin(node)
            value = u.x('array', *items)
        else:
            raise AssertionError('原创fixture未登记的表达式结构')
        self.ir_nodes[id(node)] = value
        return value

    def statement(self, node):
        u = self.unit
        if isinstance(node, ast.Assign):
            value = self.expression(node.value)
            targets = tuple(self.expression(target) for target in node.targets)
            u.origin = self.origin(node)
            return u.stmt('assign', (value,), targets)
        if isinstance(node, ast.Expr):
            value = self.expression(node.value); u.origin = self.origin(node)
            return u.stmt('eval', (value,))
        if isinstance(node, ast.Return):
            value = self.expression(node.value) if node.value is not None else None
            u.origin = self.origin(node)
            return u.stmt('return', (value,) if value else ())
        if isinstance(node, ast.For):
            target, iterable = self.expression(node.target), self.expression(node.iter)
            body = tuple(self.statement(child) for child in node.body)
            u.origin = self.origin(node)
            return u.stmt('for_each', (iterable,), (target,), body=body)
        if isinstance(node, ast.Pass):
            u.origin = self.origin(node)
            return u.stmt('pass')
        raise AssertionError('原创fixture未登记的语句结构')

    def class_(self, node):
        u = self.unit
        identity = u.path + ':class:' + node.name
        self.class_ids[node.name] = identity
        body = []
        for child in node.body:
            if isinstance(child, ast.FunctionDef):
                fid = identity + ':method:' + child.name
                params = tuple(Parameter(p.arg, 'positional', self.origin(p)) for p in child.args.args)
                function_body = tuple(self.statement(statement) for statement in child.body)
                u.functions.append(Function(fid, u.path, child.name, 'python', identity,
                                            self.origin(child), params, function_body))
                self.methods[(node.name, child.name)] = fid
                u.origin = self.origin(child)
                body.append(u.stmt('function', targets=(u.name(child.name),), name=fid))
            else:
                body.append(self.statement(child))
        u.functions.append(Function(identity, u.path, node.name, 'python', u.module, self.origin(node),
                                    (), tuple(body), 'class_body', unknowns=('class_creation_unknown',)))
        bases = tuple(self.expression(base) for base in node.bases)
        u.origin = self.origin(node)
        u.body.append(u.stmt('class', bases, (u.name(node.name),), name=identity))

    def build(self):
        u = self.unit
        for node in self.tree.body:
            if isinstance(node, ast.Import):
                u.origin = self.origin(node)
                for alias in node.names:
                    u.import_(alias.asname or alias.name.split('.')[0], alias.name, namespace=True)
            elif isinstance(node, ast.ImportFrom):
                u.origin = self.origin(node)
                for alias in node.names:
                    u.import_(alias.asname or alias.name, node.module, alias.name, level=node.level)
            elif isinstance(node, ast.ClassDef):
                self.class_(node)
            else:
                u.body.append(self.statement(node))
        facts = {'python_http': collect(self.tree, Budget())}
        return u, facts


def bind_shape(mode='input', *, names=('LeafPreview', 'SummaryPreview'), with_config=True):
    operations, dispatcher = OPERATIONS, DISPATCHER
    if mode == 'fixed':
        operations = operations.replace('open(envelope.params["leaf"])', 'open("catalogue.txt")')
    elif mode == 'no_registration':
        dispatcher = dispatcher.replace('server = HTTPServer(("localhost", 0), PreviewHandler)\n', '')
    elif mode == 'unproved_getattr':
        dispatcher = dispatcher.replace('getattr(operations,', 'choose_class(operations,')
    elif mode == 'fixed_parse_input':
        dispatcher = dispatcher.replace('parse_qs(parsed.query)', 'parse_qs("fixed=value")')
    elif mode == 'registry_escape':
        dispatcher = dispatcher.replace('    def execute(current, envelope):',
                                        '    observe(entries)\n    def execute(current, envelope):', 1)
    first = OriginalFixture('sample/operations.py', operations)
    second = OriginalFixture('sample/dispatcher.py', dispatcher)
    unit_a, facts_a = first.build(); unit_b, facts_b = second.build()
    cat, budget = catalogue(), Budget()
    p = Program((unit_a.finish(), unit_b.finish()))
    config = xml_config(names)
    bindings = ModelBindings(p, cat, budget, {unit_a.path: facts_a, unit_b.path: facts_b},
                             auxiliary_configs=(config,) if with_config else ())
    return SimpleNamespace(first=first, second=second, units=(unit_a, unit_b), bindings=bindings,
                           catalogue=cat, budget=budget, program=p, config=config)


def evaluate(shape):
    units, bindings = shape.units, shape.bindings
    transformed = bindings.transform()
    permit = SourcePermit(tuple(sorted(units[0].source.prepared.binding.items())),
                          frozenset((u.path, u.source.sha256, 'python') for u in units), 'e0016-author-dispatch/1')
    engine = RuleEngine(transformed, permit, shape.budget, shape.catalogue, bindings)
    engine.run()
    entries = {u.path: {'path': u.path, 'bytes': len(u.source.raw), 'sha256': u.source.sha256} for u in units}
    rows, _, _ = candidates(engine, shape.catalogue, {'native.path'}, entries,
                            {u.path: u.source.raw for u in units},
                            SimpleNamespace(workspace='author-e0016-dispatch', snapshot_id='author-e0016-dispatch'))
    return rows, engine, transformed


class FiniteDispatchBindingTests(unittest.TestCase):
    def test_actual_xml_relative_module_builds_complete_class_family_not_unique_receiver(self):
        shape = bind_shape()
        helper = shape.bindings.python_http.dispatch
        self.assertIsNotNone(helper)
        self.assertTrue(helper.converged)
        self.assertEqual(len(helper.registries), 1)
        family, config = next(iter(helper.registries.values()))
        self.assertEqual(set(helper._classes(family)),
                         {shape.first.class_ids['LeafPreview'], shape.first.class_ids['SummaryPreview']})
        self.assertEqual(config.classes, ('LeafPreview', 'SummaryPreview'))
        self.assertEqual(config.sha256, shape.config.sha256)

    def test_config_fact_has_original_lines_but_no_source_or_target_capability(self):
        fact = parse_xml_fact(xml_config(), Budget())
        self.assertEqual([(row.start_line, row.end_line) for row in fact.selections], [(2, 2), (3, 3)])
        self.assertFalse(hasattr(fact, 'sources'))
        self.assertFalse(hasattr(fact, 'targets'))

    def test_inherited_execute_dispatches_to_both_actual_overrides(self):
        shape = bind_shape()
        helper, b = shape.bindings.python_http.dispatch, shape.bindings
        fid = shape.first.methods[('ReviewBase', 'execute')]
        fn = b.functions[fid]
        call = fn.body[0].expressions[0]
        self.assertEqual(set(helper.targets(call.args[0], fn)),
                         {shape.first.methods[('LeafPreview', 'review')],
                          shape.first.methods[('SummaryPreview', 'review')]})
        self.assertEqual(b.parameter_roles[b.resolver.cell(fid, 'envelope')][0], REQUEST)

    def test_public_map_preserves_two_override_targets_without_model_or_unique_claim(self):
        shape = bind_shape()
        bindings = shape.bindings
        bindings.transform()  # 只登记本次模型/来源，不运行求解器或公开wire造假。
        coverage = [{'path': u.path, 'language': 'python', 'state': 'complete', 'reasons': []}
                    for u in shape.units]
        inventory = [{'path': u.path, 'bytes': len(u.source.raw), 'sha256': u.source.sha256}
                     for u in shape.units]
        facts = project_index(bindings, coverage, SimpleNamespace(selected_rules=('native.path',)), inventory)
        fid = shape.first.methods[('ReviewBase', 'execute')]
        call = bindings.functions[fid].body[0].expressions[0]
        row = next(item for item in facts['calls'] if item['id'] == call.id)
        self.assertEqual(row['resolution'], 'static_multiple')
        self.assertEqual(set(row['targets']), {shape.first.methods[('LeafPreview', 'review')],
                                               shape.first.methods[('SummaryPreview', 'review')]})
        self.assertIsNone(row['model_id'])
        self.assertIsNone(row['model_role'])

    def test_http_path_to_parse_qs_field_provenance_reaches_actual_review_parameter(self):
        shape = bind_shape()
        b, helper = shape.bindings, shape.bindings.python_http.dispatch
        fid = shape.first.methods[('LeafPreview', 'review')]
        fn = b.functions[fid]
        path = fn.body[0].expressions[0].args[1]
        container = path.args[0]
        self.assertEqual(helper.role(container, fn), REQUEST + '.parameters')
        self.assertTrue(helper.parameter_requests[b.resolver.cell(fid, 'envelope')])
        self.assertTrue(helper.conditions(container, fn))

    def test_actual_engine_produces_candidate_only_after_known_parameter_evaluation(self):
        shape = bind_shape()
        rows, engine, _transformed = evaluate(shape)
        self.assertTrue(rows)
        self.assertTrue(any(row['rule_id'] == 'native.path' for row in rows))
        actual = [request for descriptor, request in engine.sinks.values()
                  if descriptor['rule'] == 'native.path' and any(v.sources - {'*'} for v in request.arguments)]
        self.assertTrue(actual)
        self.assertTrue(all(row['classification'] == 'candidate_only' for row in rows))

    def test_nearby_fixed_path_does_not_inherit_unused_request_source(self):
        rows, _engine, _transformed = evaluate(bind_shape('fixed'))
        self.assertFalse(rows)

    def test_any_unknown_configured_class_invalidates_whole_registry_not_filtered_subset(self):
        shape = bind_shape(names=('LeafPreview', 'MissingPreview'))
        self.assertFalse(shape.bindings.python_http.dispatch.registries)
        self.assertFalse(evaluate(shape)[0])

    def test_unprovided_config_cannot_be_guessed_from_path_or_class_names(self):
        shape = bind_shape(with_config=False)
        self.assertIsNone(shape.bindings.python_http.dispatch)
        self.assertFalse(evaluate(shape)[0])

    def test_missing_http_registration_or_unproved_parse_input_has_no_derived_request(self):
        for mode in ('no_registration', 'fixed_parse_input'):
            with self.subTest(mode=mode):
                shape = bind_shape(mode)
                self.assertFalse(shape.bindings.python_http.dispatch.derived_fields)
                self.assertFalse(evaluate(shape)[0])

    def test_non_builtin_getattr_or_registry_escape_does_not_establish_closed_family(self):
        for mode in ('unproved_getattr', 'registry_escape'):
            with self.subTest(mode=mode):
                shape = bind_shape(mode)
                self.assertFalse(shape.bindings.python_http.dispatch.registries)
                self.assertFalse(evaluate(shape)[0])


class FiniteDispatchAlgorithmGuards(unittest.TestCase):
    def test_family_does_not_accept_empty_unknown_or_over_limit_population(self):
        helper = bind_shape().bindings.python_http.dispatch
        self.assertIsNone(helper._family(()))
        self.assertIsNone(helper._family(('unprovided-class',)))
        self.assertIsNone(helper._family(tuple('unknown-' + str(i) for i in range(65))))

    def test_slots_reject_expansion_duplicate_keywords_and_unknown_parameter_shapes(self):
        shape = bind_shape()
        fn = shape.bindings.functions[shape.first.methods[('ReviewBase', 'execute')]]
        u = shape.units[0]
        receiver, argument = u.name('receiver'), u.name('argument')
        call = u.call(u.name('invoke'), argument)
        self.assertEqual(FiniteDispatch._slots(fn, call, receiver), (receiver, argument))
        self.assertIsNone(FiniteDispatch._slots(fn, replace(call, labels=('*',)), receiver))
        self.assertIsNone(FiniteDispatch._slots(fn, replace(call, args=(*call.args, argument),
                                                       labels=('envelope', 'envelope')), receiver))
        odd = replace(fn, parameters=(replace(fn.parameters[0], kind='vararg'), fn.parameters[1]))
        self.assertIsNone(FiniteDispatch._slots(odd, call, receiver))

    def test_method_assignment_override_never_falls_back_to_inherited_method(self):
        shape = bind_shape()
        helper = shape.bindings.python_http.dispatch
        identity = shape.first.class_ids['SummaryPreview']
        current = helper.h.classes[identity]
        altered = ast.parse('class SummaryPreview(ReviewBase):\n    execute = ordinary\n').body[0]
        helper.h.classes[identity] = replace(current, syntax=altered)
        self.assertIsNone(helper._method(identity, 'execute'))

    def test_registry_safe_rejects_dynamic_field_mutation_and_argument_escape(self):
        for extra in ('rewrite(entries)', 'holder.entries = []', 'setattr(holder, "entries", [])',
                      'delattr(holder, "entries")', 'setattr(holder, fieldName, [])',
                      'entries[0] = ordinary', 'del entries[0]', 'alias = entries',
                      'def reveal(current):\n    return current.entries'):
            with self.subTest(extra=extra):
                node = ast.parse('class Registry:\n    entries = []\n    for row in configured:\n'
                                 '        entries.append(row)\n    ' + extra.replace('\n', '\n    ') + '\n').body[0]
                loop = next(child for child in node.body if isinstance(child, ast.For))
                self.assertFalse(FiniteDispatch._registry_safe(node, 'entries', loop))


if __name__ == '__main__':
    unittest.main()
