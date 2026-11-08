"""E0020原创真实前缀作者检查：安全AST/手工IR，不执行资料或生产lower。

所有候选断言非空且核来源位置/token/model/证据；当前实现不足就实际失败，
不能由模型标签、跳过前缀、固定type或另一个来源冒充已闭合。
"""
import ast
import json
from hashlib import sha256
from types import SimpleNamespace
import unittest

from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.config_inputs import AuxiliaryConfig
from security_engine.rules.engine import RuleEngine
from security_engine.rules.evidence import candidates
from security_engine.semantics.ir import Program, SourcePermit
from security_engine.semantics.limits import Budget
from verification.e0017_python_flow.test_real_shapes import ComplexOriginalFixture
from verification.e0020_parameter_identity.prepare_identity_materials import (
    make_texts, build, SOURCE_PATHS, XML_PATH, RULES)


class PrefixOriginalFixture(ComplexOriginalFixture):
    """只补资料实际需要的lower同形：set/conditional/logical/unary，不增加引擎能力。"""
    def expression(self, node):
        unit = self.unit
        if isinstance(node, ast.Set):
            parts = tuple(self.expression(value) for value in node.elts)
            unit.origin = self.origin(node)
            value = unit.x('set', *parts)
        elif isinstance(node, ast.IfExp):
            parts = tuple(self.expression(value) for value in (node.test, node.body, node.orelse))
            unit.origin = self.origin(node)
            value = unit.x('conditional', *parts)
        elif isinstance(node, ast.BoolOp):
            parts = tuple(self.expression(value) for value in node.values)
            unit.origin = self.origin(node)
            value = unit.x('logical', *parts, name='and' if isinstance(node.op, ast.And) else 'or')
        elif isinstance(node, ast.UnaryOp):
            part = self.expression(node.operand)
            unit.origin = self.origin(node)
            value = unit.x('unary', part, name=type(node.op).__name__)
        else:
            return super().expression(node)
        self.ir_nodes[id(node)] = value
        return value


def _note_access(node):
    if not isinstance(node, ast.Subscript) or not isinstance(node.slice, ast.Constant) or node.slice.value != 0:
        return False
    base = node.value
    if isinstance(base, ast.Call) and isinstance(base.func, ast.Attribute) and base.func.attr == 'get':
        return bool(base.args and isinstance(base.args[0], ast.Constant) and base.args[0].value == 'note')
    return isinstance(base, ast.Subscript) and isinstance(base.slice, ast.Constant) and base.slice.value == 'note'


def shape(*, mechanism='sql', variant='combined', guard=None):
    texts, xml = make_texts(mechanism=mechanism, variant=variant, guard=guard)
    fixtures = {path: PrefixOriginalFixture(path, text) for path, text in texts.items()}
    built = [fixture.build() for fixture in fixtures.values()]
    units = tuple(row[0] for row in built)
    facts = {row[0].path: row[1] for row in built}
    raw = xml.encode('utf-8')
    config = AuxiliaryConfig(XML_PATH, raw, sha256(raw).hexdigest())
    p, cat, budget = Program(tuple(unit.finish() for unit in units)), catalogue(), Budget()
    bindings = ModelBindings(p, cat, budget, facts, auxiliary_configs=(config,))
    formal_http = mechanism == 'http_path' and guard != 'forwarded_http_path'
    selected = fixtures['folio/reader.py' if formal_http else 'folio/entries.py']
    class_name, method_name = ('FolioHandler', 'do_REPORT') if formal_http else ('SelectedEntry', 'preview')
    method = next(node for cls in selected.tree.body if isinstance(cls, ast.ClassDef) and cls.name == class_name
                  for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == method_name)
    source_nodes = sorted((node for node in ast.walk(method) if _note_access(node)),
                          key=lambda node: (node.lineno, node.col_offset))
    if mechanism == 'http_path':
        source_nodes = [node for node in ast.walk(method) if isinstance(node, ast.Attribute) and node.attr == 'path']
    access = selected.ir_nodes[id(source_nodes[-1])] if source_nodes else None
    function = bindings.functions[selected.methods[(class_name, method_name)]]
    return SimpleNamespace(texts=texts, fixtures=fixtures, units=units, facts=facts, config=config,
                           program=p, catalogue=cat, budget=budget, bindings=bindings,
                           function=function, access=access, rule=RULES[mechanism], mechanism=mechanism)


def evaluate(data):
    transformed = data.bindings.transform()
    permit = SourcePermit(tuple(sorted(data.units[0].source.prepared.binding.items())),
                          frozenset((unit.path, unit.source.sha256, 'python') for unit in data.units),
                          'e0020-original-prefix-author/1')
    engine = RuleEngine(transformed, permit, data.budget, data.catalogue, data.bindings)
    engine.run()
    entries = {unit.path: {'path': unit.path, 'bytes': len(unit.source.raw), 'sha256': unit.source.sha256}
               for unit in data.units}
    rows, _suppressed, gaps = candidates(engine, data.catalogue, {data.rule}, entries,
        {unit.path: unit.source.raw for unit in data.units},
        SimpleNamespace(workspace='e0020-author-prefix', snapshot_id='e0020-author-prefix'))
    return rows, engine, gaps


def failure_diagnostics(data, engine, rows, gaps):
    """只给当前函数的有界作者求值诊断，不采集其他项目或扩大生产诊断预算。"""
    function = engine.resolver.functions[data.function.id]
    typed = []
    for statement in data.bindings.statements(function.body):
        for value in data.bindings.python_http._expressions(statement):
            if value.kind in ('rule_plain_slot', 'rule_builtin_library', 'rule_library_call'):
                typed.append({'id': value.id, 'operation': value.kind, 'labels': list(value.labels),
                              'line': value.origin.point('start_line')})
    steps = []
    for step in engine.evidence.values():
        if step.function_id == data.function.id and (step.unknowns or step.operation == 'rule_plain_slot'):
            steps.append({'id': step.id, 'operation': step.operation,
                          'line': step.origin.point('start_line'), 'sources': sorted(step.sources),
                          'unknowns': sorted(step.unknowns)})
    sinks = []
    for model, request in engine.sinks.values():
        if request.caller != data.function.id:
            continue
        sinks.append({'model': model['id'], 'site': request.site, 'context': request.context,
            'state_unknowns': sorted(request.state.unknowns),
            'args': [{'sources': sorted(value.sources), 'types': sorted(value.types),
                      'points': sorted(value.points), 'unknowns': sorted(value.unknowns)}
                     for value in request.arguments[:4]]})
    body = {'function_id': data.function.id, 'source_id': data.access.id if data.access else None,
            'candidate_count': len(rows), 'gaps': gaps[:12], 'typed_slots': typed[:10],
            'unknown_or_slot_steps': steps[:16], 'sinks': sinks[:6],
            'counts_before_display_limit': {'typed': len(typed), 'steps': len(steps), 'sinks': len(sinks)}}
    raw = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8')
    # 总消息≤8KiB，截断只影响错误展示，不改变引擎值、候选断言或生产采集。
    return raw[:7900].decode('utf-8', errors='replace') + (' [display truncated]' if len(raw) > 7900 else '')


class RealPrefixAuthorChecks(unittest.TestCase):
    def assert_exact_candidate(self, data):
        rows, engine, gaps = evaluate(data)
        self.assertIsNotNone(data.access)
        target = 'http.server.request.path' if data.mechanism == 'http_path' else 'http.server.request.parameters'
        source_model = data.catalogue.resolve('python', target, roles={'source'})
        self.assertIsNotNone(source_model)
        model = source_model['id']
        token = 'source:' + sha256((data.access.origin.file_sha256 + data.access.id + model).encode()).hexdigest()
        actual = [row for row in rows if row['source_token'] == token]
        self.assertTrue(actual, '必须由目标读取的原token产生非空候选；不能只查模型已绑定\n'
                        + (failure_diagnostics(data, engine, rows, gaps) if not actual else ''))
        for row in actual:
            self.assertEqual(row['rule_id'], data.rule)
            self.assertEqual(row['classification'], 'candidate_only')
            self.assertEqual(row['input_location']['span'], dict(data.access.origin.coordinates))
            self.assertEqual(row['input_location']['sha256'], data.access.origin.file_sha256)
            self.assertEqual(row['source_model']['id'], model)
            self.assertTrue(row['evidence']['paths'])
            for route in row['evidence']['paths']:
                self.assertEqual(route[0]['operation'], 'rule_source')
                self.assertEqual(route[0]['location'], row['input_location'])
                self.assertIn(data.catalogue.model_sha, route[0]['model_refs'])
                self.assertEqual(route[-1]['location']['path'], row['sink_location']['path'])
                self.assertGreaterEqual(route[-1]['location']['span']['start_byte'], row['sink_location']['span']['start_byte'])
                self.assertLessEqual(route[-1]['location']['span']['end_byte'], row['sink_location']['span']['end_byte'])
            self.assertFalse(row['evidence']['runtime_trace'])
            self.assertFalse(row['evidence']['security_confirmation'])
            if data.rule == 'native.sql':
                self.assertEqual(row['sink_model'], {'id': 'e-dev.sqlite-query', 'target': 'sqlite3.cursor.execute'})
        return actual, engine

    def test_sql_alias_then_server_cursor_preserves_direct_index_and_exact_api(self):
        self.assert_exact_candidate(shape(variant='cursor_only'))

    def test_membership_conditional_keeps_both_normal_default_and_parameter_branches(self):
        self.assert_exact_candidate(shape(variant='membership_only'))

    def test_combined_and_notin_prefixes_keep_actual_source_witness_not_just_model_label(self):
        for variant in ('combined', 'not_in'):
            with self.subTest(variant=variant):
                self.assert_exact_candidate(shape(variant=variant))

    def test_literal_scalar_attribute_format_membership_then_string_default_join(self):
        data = shape(mechanism='shell')
        self.assertIn('level = 3', data.texts['folio/reader.py'])
        self.assertIn('notes.get("note", "/")[0]', data.texts['folio/entries.py'])
        self.assert_exact_candidate(data)

    def test_cli_namespace_typed_choices_shape_is_not_replaced_with_a_literal_scalar(self):
        data = shape(mechanism='shell', guard='cli_scalar')
        reader = data.texts['folio/reader.py']
        self.assertIn('type=int, choices=(1, 2, 3), default=3', reader)
        self.assertIn('server.RequestHandlerClass.level = options.level', reader)
        self.assertNotIn('    level = 3', reader)
        self.assert_exact_candidate(data)

    def test_cookie_keys_set_and_literal_replacement_precede_password_get_and_sql(self):
        data = shape(mechanism='password')
        reader, entries = data.texts['folio/reader.py'], data.texts['folio/entries.py']
        self.assertIn('current.cookie = SimpleCookie()', reader)
        self.assertIn('current.cookie.load(', reader)
        self.assertIn('envelope.cookie["EDITION"].value', entries)
        self.assertIn('notes.keys() == {"reader", "note"}', entries)
        self.assertIn('re.sub(r"[^a-zA-Z]", "", notes.get("reader")[0])', entries)
        self.assertIn('chosen = notes.get("note")[0]', entries)
        self.assert_exact_candidate(data)

    def test_approved_xml_constructor_metadata_keeps_nullable_shape_before_shell_read(self):
        data = shape(mechanism='shell', guard='xml_metadata')
        reader, entries = data.texts['folio/reader.py'], data.texts['folio/entries.py']
        self.assertIn('heading=row.findtext("heading"), caption=row.findtext("caption")', reader)
        self.assertIn('def __init__(current, heading, caption=None):', entries)
        self.assertIn('message = "{} {}".format(current.heading, current.caption)', entries)
        self.assertNotIn('<caption>', data.config.raw.decode('utf-8') if hasattr(data.config, 'raw')
                         else make_texts(mechanism='shell', guard='xml_metadata')[1])
        rows, engine = self.assert_exact_candidate(data)
        actual = engine.resolver.functions[data.function.id]
        slots = {value.labels[4]: value for statement in data.bindings.statements(actual.body)
                 for value in data.bindings.python_http._expressions(statement)
                 if value.kind == 'rule_plain_slot' and len(value.labels) >= 7
                 and value.labels[4] in ('heading', 'caption')}
        self.assertEqual(set(slots), {'heading', 'caption'})
        self.assertTrue(all(value.labels[1:3] == ('scalar', 'null|str') for value in slots.values()))
        self.assertTrue(all(any(data.config.sha256 in condition and 'XML' in condition
                                for condition in row['conditions']) for row in rows))

    def test_unknown_factory_argument_does_not_inherit_xml_scalar_metadata_proof(self):
        data = shape(mechanism='shell', guard='xml_unknown_argument')
        self.assertIn('heading=folio_metadata.heading()', data.texts['folio/reader.py'])
        self.assertFalse(evaluate(data)[0])

    def test_prior_http_path_file_and_url_candidates_remain_precise(self):
        for mechanism in ('http_path', 'path', 'url'):
            with self.subTest(mechanism=mechanism):
                self.assert_exact_candidate(shape(mechanism=mechanism))

    def test_forwarded_non_do_method_path_does_not_borrow_formal_handler_source(self):
        data = shape(mechanism='http_path', guard='forwarded_http_path')
        self.assertEqual(data.function.name, 'preview')
        self.assertFalse(evaluate(data)[0])

    def test_actual_unknown_function_escape_alias_write_and_unknown_receiver_never_close(self):
        for guard in ('unknown_call', 'alias_write', 'unknown_receiver'):
            with self.subTest(guard=guard):
                data = shape(guard=guard)
                rows, _engine, _gaps = evaluate(data)
                self.assertFalse(rows)

    def test_custom_property_and_hook_do_not_borrow_plain_scalar_facts(self):
        for guard in ('descriptor', 'plain_hook'):
            with self.subTest(guard=guard):
                self.assertFalse(evaluate(shape(mechanism='shell', guard=guard))[0])

    def test_wrong_cli_type_does_not_borrow_integer_compare_purity(self):
        data = shape(mechanism='shell', guard='cli_str')
        self.assertIn('type=str', data.texts['folio/reader.py'])
        self.assertNotIn('    level = 3', data.texts['folio/reader.py'])
        self.assertFalse(evaluate(data)[0])

    def test_plain_cookie_dictionary_does_not_mint_stdlib_morsel_identity(self):
        self.assertFalse(evaluate(shape(mechanism='password', guard='plain_cookie'))[0])

    def test_parameterized_shell_false_and_constant_overrides_are_normal_controls(self):
        for mechanism, guard in (('sql', 'parameterized'), ('shell', 'shell_false'),
                                  ('sql', 'fixed_value'), ('shell', 'fixed_value')):
            with self.subTest(mechanism=mechanism, guard=guard):
                self.assertFalse(evaluate(shape(mechanism=mechanism, guard=guard))[0])

    def test_safe_ast_fixture_preserves_set_comparison_and_conditional_lower_shapes(self):
        password = shape(mechanism='password')
        values = password.fixtures['folio/entries.py'].ir_nodes.values()
        self.assertTrue(any(value.kind == 'set' for value in values))
        self.assertTrue(any(value.kind == 'compare_chain' and value.labels == ('Eq',) for value in values))
        combined = shape()
        self.assertTrue(any(value.kind == 'conditional' for value in combined.fixtures['folio/entries.py'].ir_nodes.values()))
        self.assertTrue(any(value.kind == 'compare_chain' and value.labels == ('In',)
                            for value in combined.fixtures['folio/entries.py'].ir_nodes.values()))

    def test_original_native_groups_are_explicitly_isolated_sha_bound_and_not_executed(self):
        material = build()
        self.assertEqual(material['schema'], 'e0016-native-materials/1')
        self.assertTrue(material['not_independent_holdout'])
        self.assertFalse(material['source_execution'])
        self.assertFalse(material['native_executed'])
        self.assertEqual(len(material['groups']), 9)
        purposes = [case['purpose'] for group in material['groups'] for case in group['cases']]
        self.assertEqual([purposes.count(p) for p in ('positive', 'normal', 'unsupported_guard')], [5, 2, 2])
        for group in material['groups']:
            self.assertEqual(group['language'], 'python')
            self.assertTrue(group['one_group_per_job'])
            self.assertEqual(len(group['cases']), 1)
            self.assertEqual(tuple(row['path'] for row in group['files']), SOURCE_PATHS)
            self.assertEqual([row['path'] for row in group['context_files']], [XML_PATH])
            for row in group['files'] + group['context_files']:
                raw = row['content'].encode('utf-8')
                self.assertEqual((row['bytes'], row['sha256']), (len(raw), sha256(raw).hexdigest()))
                self.assertFalse(row['path'].startswith(('/', '../', 'C:')))


if __name__ == '__main__':
    unittest.main()
