"""E0019原创安全AST/手工IR作者检查，不执行源码或生产lower。

函数kind、参数、标签、Origin均按准确父lower的结构构造；它不是原生解析器
或独立泛化证据。候选只表示具名来源的静态支撑，不能标成确认漏洞。
"""
import ast
from hashlib import sha256
from types import SimpleNamespace
import unittest

from security_engine.development.catalogue_i3 import catalogue
from security_engine.project.build import index as project_index
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.config_inputs import AuxiliaryConfig
from security_engine.rules.engine import RuleEngine
from security_engine.rules.evidence import candidates
from security_engine.semantics.ir import Program, SourcePermit
from security_engine.semantics.limits import Budget
from verification.e0017_python_flow.test_real_shapes import ComplexOriginalFixture
from verification.e0019_parameter_carrier.prepare_carrier_materials import make_texts, RULES


def shape(*, mechanism='path', access='list', guard=None):
    """只用原创文本和手工IR，全部实际绑定/求解来自本轮准确源码投影。"""
    texts, xml = make_texts(mechanism=mechanism, access=access, guard=guard)
    fixtures = {path: ComplexOriginalFixture(path, text) for path, text in texts.items()}
    built = [fixture.build() for fixture in fixtures.values()]
    units, facts = tuple(row[0] for row in built), {row[0].path: row[1] for row in built}
    raw = xml.encode('utf-8')
    config = AuxiliaryConfig('settings/reading.xml', raw, sha256(raw).hexdigest())
    p, cat, budget = Program(tuple(unit.finish() for unit in units)), catalogue(), Budget()
    b = ModelBindings(p, cat, budget, facts, auxiliary_configs=(config,))
    selected = fixtures['journal/entries.py']
    fid = selected.methods[('SelectedEntry', 'preview')]
    fn = b.functions[fid]
    chosen = next(statement for statement in fn.body if statement.kind == 'assign'
                  and any(target.kind == 'name' and target.name == 'chosen' for target in statement.targets))
    return SimpleNamespace(texts=texts, fixtures=fixtures, units=units, facts=facts,
                           config=config, program=p, catalogue=cat, budget=budget,
                           bindings=b, function=fn, access=chosen.expressions[0], rule=RULES[mechanism])


def nodes(bindings, function):
    return {value.id: value for statement in bindings.statements(function.body)
            for value in bindings.python_http._expressions(statement)}


def prepared(data):
    transformed = data.bindings.transform()
    fn = next(fn for fn in transformed.functions if fn.id == data.function.id)
    return transformed, fn, nodes(data.bindings, fn)


def evaluate(data):
    transformed = data.bindings.transform()
    permit = SourcePermit(tuple(sorted(data.units[0].source.prepared.binding.items())),
                          frozenset((u.path, u.source.sha256, 'python') for u in data.units),
                          'e0019-original-parameter-shapes/1')
    engine = RuleEngine(transformed, permit, data.budget, data.catalogue, data.bindings)
    engine.run()
    entries = {u.path: {'path': u.path, 'bytes': len(u.source.raw), 'sha256': u.source.sha256}
               for u in data.units}
    rows, _suppressed, incomplete = candidates(engine, data.catalogue, {data.rule}, entries,
                                              {u.path: u.source.raw for u in data.units},
                                              SimpleNamespace(workspace='e0019-author-carrier',
                                                              snapshot_id='e0019-author-carrier'))
    return rows, engine, incomplete


def call_map(data):
    data.bindings.transform()
    coverage = [{'path': u.path, 'language': 'python', 'state': 'complete', 'reasons': []}
                for u in data.units]
    inventory = [{'path': u.path, 'bytes': len(u.source.raw), 'sha256': u.source.sha256} for u in data.units]
    return project_index(data.bindings, coverage, SimpleNamespace(selected_rules=(data.rule,)), inventory)


class RealParameterCarrierShapeChecks(unittest.TestCase):
    def test_raw_get_calls_keep_exact_positional_labels_outer_index_and_origin(self):
        for access, argument_count in (('string', 2), ('list', 2), ('none', 1)):
            with self.subTest(access=access):
                data = shape(access=access)
                outer, getter = data.access, data.access.args[0]
                self.assertEqual(outer.kind, 'field')
                self.assertEqual(outer.args[1].atom, ('int', 0))
                self.assertEqual(getter.kind, 'call')
                self.assertEqual(getter.args[0].name, 'get')
                self.assertEqual(getter.labels, ('',) * argument_count)
                self.assertEqual(len(getter.args) - 1, argument_count)
                self.assertEqual(outer.origin.path, 'journal/entries.py')
                raw = data.fixtures['journal/entries.py'].unit.source.raw
                span = dict(outer.origin.coordinates)
                original = raw[span['start_byte']:span['end_byte']].decode('utf-8')
                self.assertTrue(original.endswith('[0]'))
                self.assertIn('.params.get("note"', original)

    def test_class_function_parameter_kinds_and_registry_loop_match_original_ast(self):
        data = shape()
        self.assertEqual(data.function.kind, 'function')
        self.assertEqual([(p.name, p.kind) for p in data.function.parameters],
                         [('current', 'positional'), ('envelope', 'positional')])
        for fixture in data.fixtures.values():
            for cls in (node for node in fixture.tree.body if isinstance(node, ast.ClassDef)):
                function = data.bindings.functions[fixture.class_ids[cls.name]]
                self.assertEqual((function.kind, function.origin.point('start_line')), ('class_body', cls.lineno))
                for statement in data.bindings.statements(function.body):
                    if statement.kind == 'for_each':
                        self.assertEqual((len(statement.expressions), len(statement.targets)), (1, 1))
        helper = data.bindings.python_http.dispatch
        self.assertTrue(helper.converged)
        self.assertEqual(len(helper.registries), 1)

    def test_three_get_default_shapes_publish_outer_identity_not_container_as_source(self):
        for access in ('string', 'list', 'none'):
            with self.subTest(access=access):
                data = shape(access=access)
                _program, _fn, transformed = prepared(data)
                expression = transformed[data.access.id]
                self.assertEqual(expression.kind, 'rule_parameter_access')
                self.assertEqual(expression.labels, ('get', 'default_absent' if access == 'none'
                                                     else 'default_present', 'index'))
                self.assertEqual(len(expression.args), 3 if access == 'none' else 4)
                self.assertEqual(expression.origin, data.access.origin)
                self.assertIn(expression.name, data.bindings.sources)
                source = data.bindings.sources[expression.name]
                self.assertEqual(source['origin'], data.access.origin)
                self.assertEqual(source['function_id'], data.function.id)
                self.assertEqual(source['model']['id'], 'e-i3.httpserver-parameters')
                self.assertEqual(len([row for row in data.bindings.sources.values()
                                      if row['function_id'] == data.function.id]), 1)

    def test_get_access_real_values_reach_path_url_sql_and_shell_join_candidates(self):
        for mechanism, access in (('path', 'string'), ('path', 'list'), ('url', 'none'),
                                  ('sql', 'list'), ('shell', 'list')):
            with self.subTest(mechanism=mechanism, access=access):
                data = shape(mechanism=mechanism, access=access)
                rows, engine, _incomplete = evaluate(data)
                self.assertTrue(rows)
                self.assertEqual({row['rule_id'] for row in rows}, {data.rule})
                self.assertTrue(all(row['classification'] == 'candidate_only' for row in rows))
                self.assertTrue(any(model['rule'] == data.rule
                                    and any(value.sources & data.bindings.sources.keys() for value in request.arguments)
                                    for model, request in engine.sinks.values()))

    def test_no_default_preserves_possible_exception_without_erasing_present_normal_source(self):
        data = shape(access='none')
        rows, engine, _incomplete = evaluate(data)
        self.assertTrue(rows)
        leaf = [result for (fid, _context), result in engine.results.items() if fid == data.function.id]
        self.assertTrue(leaf)
        self.assertTrue(any(result.thrown.reachable for result in leaf))
        # 缺省None的具体异常/分支由纯核检查隔离；不能把整个正常present分支删掉。

    def test_plain_container_alias_remains_non_source_but_its_exact_get_is_supported(self):
        data = shape(guard='plain_alias')
        _program, function, transformed = prepared(data)
        statement = next(statement for statement in function.body if statement.kind == 'assign'
                         and any(target.kind == 'name' and target.name == 'notes' for target in statement.targets))
        container = statement.expressions[0]
        self.assertEqual(container.kind, 'rule_parameter_container')
        self.assertFalse(container.name)
        self.assertEqual(transformed[data.access.id].kind, 'rule_parameter_access')
        self.assertTrue(evaluate(shape(guard='plain_alias'))[0])

    def test_legacy_direct_sql_index_retains_source_id_origin_and_registered_api(self):
        data = shape(mechanism='sql', access='direct')
        original = data.access
        expected = 'source:' + sha256((original.origin.file_sha256 + original.id
                                      + 'e-i3.httpserver-parameters').encode()).hexdigest()
        _program, _fn, transformed = prepared(data)
        actual = transformed[original.id]
        self.assertEqual(actual.name, expected)
        self.assertEqual(actual.origin, original.origin)
        self.assertIn(expected, data.bindings.sources)
        facts = call_map(data)
        self.assertTrue(any(row['model_id'] == 'e-dev.sqlite-query'
                            and row['target_api'] == 'sqlite3.cursor.execute' for row in facts['calls']))
        self.assertTrue(evaluate(shape(mechanism='sql', access='direct'))[0])

    def test_fixed_destination_and_missing_key_constant_query_have_no_request_candidate(self):
        for guard in ('fixed_destination', 'fixed_query'):
            with self.subTest(guard=guard):
                self.assertFalse(evaluate(shape(guard=guard))[0])

    def test_unknown_same_named_get_shadow_and_reassignment_never_gain_parameter_access(self):
        for guard in ('unknown_get', 'same_named_get', 'shadow_parameter', 'reassigned_local', 'alias_write'):
            with self.subTest(guard=guard):
                data = shape(guard=guard)
                _program, _fn, transformed = prepared(data)
                self.assertNotEqual(transformed[data.access.id].kind, 'rule_parameter_access')
                self.assertFalse(evaluate(shape(guard=guard))[0])

    def test_headers_get_does_not_borrow_query_parameter_container_semantics(self):
        data = shape(guard='headers_get')
        _program, _fn, transformed = prepared(data)
        self.assertNotEqual(transformed[data.access.id].kind, 'rule_parameter_access')
        self.assertFalse(any(value.kind == 'rule_parameter_container' for value in transformed.values()))
        # headers仍可能是原批准来源，不以“全项目无候选”替代专用协议边界检查。

    def test_non_integer_index_keeps_possible_type_error_not_successful_source(self):
        data = shape(guard='non_integer_index')
        _program, _fn, transformed = prepared(data)
        # 协议完整不等于读取成功：允许登记待求值访问，错误必须由真实索引值决定。
        self.assertEqual(transformed[data.access.id].kind, 'rule_parameter_access')
        rows, engine, _incomplete = evaluate(shape(guard='non_integer_index'))
        self.assertFalse(rows)
        self.assertTrue(any(result.thrown.reachable for (fid, _context), result in engine.results.items()
                            if fid == data.function.id))

    def test_second_index_reads_prior_scalar_not_a_fabricated_parameter_mapping(self):
        data = shape(guard='repeated_index')
        _program, _fn, transformed = prepared(data)
        self.assertEqual(transformed[data.access.id].kind, 'rule_parameter_access')
        self.assertEqual(transformed[data.access.id].labels,
                         ('get', 'default_present', 'index', 'index'))
        self.assertEqual(len([row for row in data.bindings.sources.values()
                              if row['function_id'] == data.function.id]), 1)
        self.assertEqual(data.bindings.sources[transformed[data.access.id].name]['origin'], data.access.origin)
        rows, engine, _incomplete = evaluate(shape(guard='repeated_index'))
        self.assertTrue(rows)
        values = [value for model, request in engine.sinks.values() if model['rule'] == data.rule
                  for value in request.arguments if value.sources & engine.bindings.sources.keys()]
        self.assertTrue(values)
        self.assertTrue(all(value.types == frozenset(('str',)) and not value.points for value in values))

    def test_keyword_get_and_parse_qsl_do_not_gain_parameter_map_protocol(self):
        for guard in ('keyword_get', 'pairs_not_mapping'):
            with self.subTest(guard=guard):
                data = shape(guard=guard)
                _program, _fn, transformed = prepared(data)
                self.assertNotEqual(transformed[data.access.id].kind, 'rule_parameter_access')
                self.assertFalse(any(source['origin'] == data.access.origin
                                     for source in data.bindings.sources.values()))

    def test_known_literal_out_of_bounds_never_invents_parameter_source(self):
        data = shape(guard='literal_oob')
        _program, _fn, transformed = prepared(data)
        self.assertNotEqual(transformed[data.access.id].kind, 'rule_parameter_access')
        self.assertFalse(evaluate(shape(guard='literal_oob'))[0])

    def test_distinct_field_reread_after_unknown_escape_cannot_mint_a_clean_parameter_map(self):
        data = shape(mechanism='url', guard='reread_after_escape')
        original_reads = [statement.expressions[0] for statement in data.function.body
                          if statement.kind == 'assign' and any(target.kind == 'name'
                          and target.name in ('first', 'second') for target in statement.targets)]
        self.assertEqual(len(original_reads), 2)
        self.assertNotEqual(original_reads[0].id, original_reads[1].id)
        self.assertNotEqual(original_reads[0].origin, original_reads[1].origin)
        rows, engine, _incomplete = evaluate(data)
        self.assertFalse(rows)
        requests = [request for model, request in engine.sinks.values()
                    if model['rule'] == 'native.ssrf' and request.caller == data.function.id]
        # 必须实际到达目的槽，不能用observer未绑定而确定停工来假装逃逸守卫通过。
        self.assertTrue(requests)
        values = [request.arguments[0] for request in requests]
        self.assertTrue(all('*' in value.points and value.unknowns for value in values))
        self.assertFalse(any(value.sources & data.bindings.sources.keys() for value in values))
        self.assertFalse(any(step.function_id == data.function.id and step.origin == data.access.origin
                             and step.operation == 'rule_source'
                             for step in engine.evidence.values()))


if __name__ == '__main__':
    unittest.main()
