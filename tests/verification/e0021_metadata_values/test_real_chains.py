"""E0021完整原创链的安全AST/手工IR检查，不调用生产lower或执行源码。"""
import ast
from hashlib import sha256
import unittest
from types import SimpleNamespace

from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.config_inputs import AuxiliaryConfig
from security_engine.rules.engine import RuleEngine
from security_engine.rules.evidence import candidates
from security_engine.rules.python_http import collect
from security_engine.semantics.ir import Function, Parameter, Program, SourcePermit
from security_engine.semantics.limits import Budget
from verification.e0020_parameter_identity.test_real_prefixes import PrefixOriginalFixture, failure_diagnostics
from verification.e0021_metadata_values.prepare_metadata_materials import make_texts, build, SOURCE_PATHS, XML_PATH, RULES


class MetadataOriginalFixture(PrefixOriginalFixture):
    """忠实保留native私有IR的vararg/kwarg、调用展开标签与模块main函数。

    Call里的*arg以裸arg加label '*'表示，**arg以label '**'表示；只有独立
    ast.Starred表达式生成spread，不能把调用实参重复包spread而形成假协议。
    """
    def expression(self, node):
        unit = self.unit
        if isinstance(node, ast.Call):
            callee = self.expression(node.func)
            args, labels = [], []
            for child in node.args:
                args.append(self.expression(child.value if isinstance(child, ast.Starred) else child))
                labels.append('*' if isinstance(child, ast.Starred) else '')
            for child in node.keywords:
                args.append(self.expression(child.value)); labels.append(child.arg or '**')
            unit.origin = self.origin(node)
            value = unit.call(callee, *args, labels=tuple(labels))
        elif isinstance(node, ast.Starred):
            inner = self.expression(node.value)
            unit.origin = self.origin(node)
            value = unit.x('spread', inner)
        else:
            return super().expression(node)
        self.ir_nodes[id(node)] = value
        return value

    def _function(self, node, parent, fid):
        unit = self.unit
        positional = (*node.args.posonlyargs, *node.args.args)
        defaults = (None,) * (len(positional) - len(node.args.defaults)) + tuple(node.args.defaults)
        params = [Parameter(arg.arg, 'positional_only' if index < len(node.args.posonlyargs) else 'positional',
                            self.origin(arg), self.expression(default) if default is not None else None)
                  for index, (arg, default) in enumerate(zip(positional, defaults))]
        if node.args.vararg:
            params.append(Parameter(node.args.vararg.arg, 'vararg', self.origin(node.args.vararg)))
        for arg, default in zip(node.args.kwonlyargs, node.args.kw_defaults):
            params.append(Parameter(arg.arg, 'keyword_only', self.origin(arg),
                                    self.expression(default) if default is not None else None))
        if node.args.kwarg:
            params.append(Parameter(node.args.kwarg.arg, 'kwarg', self.origin(node.args.kwarg)))
        suite = tuple(self.statement(child) for child in node.body)
        unit.functions.append(Function(fid, unit.path, node.name, 'python', parent,
                                       self.origin(node), tuple(params), suite, 'function'))
        decorators = tuple(self.expression(child) for child in node.decorator_list)
        unit.origin = self.origin(node)
        return unit.stmt('function', decorators, (unit.name(node.name),), name=fid,
                         labels=('decorated',) if decorators else ())

    def class_(self, node):
        unit, body = self.unit, []
        identity = unit.path + ':class:' + node.name
        self.class_ids[node.name] = identity
        for child in node.body:
            if isinstance(child, ast.FunctionDef):
                fid = identity + ':method:' + child.name
                body.append(self._function(child, identity, fid))
                self.methods[(node.name, child.name)] = fid
            else:
                body.append(self.statement(child))
        unit.functions.append(Function(identity, unit.path, node.name, 'python', unit.module,
                                       self.origin(node), (), tuple(body), 'class_body',
                                       unknowns=('class_creation_unknown',)))
        bases = tuple(self.expression(base) for base in node.bases)
        unit.origin = self.origin(node)
        unit.body.append(unit.stmt('class', bases, (unit.name(node.name),), name=identity))

    def build(self):
        unit = self.unit
        for node in self.tree.body:
            if isinstance(node, ast.Import):
                unit.origin = self.origin(node)
                for alias in node.names:
                    unit.import_(alias.asname or alias.name.split('.')[0], alias.name, namespace=True)
            elif isinstance(node, ast.ImportFrom):
                unit.origin = self.origin(node)
                for alias in node.names:
                    unit.import_(alias.asname or alias.name, node.module, alias.name, level=node.level)
            elif isinstance(node, ast.ClassDef):
                self.class_(node)
            elif isinstance(node, ast.FunctionDef):
                unit.body.append(self._function(node, unit.module, unit.path + ':function:' + node.name))
            else:
                unit.body.append(self.statement(node))
        return unit, {'python_http': collect(self.tree, Budget())}


def _note(node):
    if not isinstance(node, ast.Subscript) or not isinstance(node.slice, ast.Constant) or node.slice.value != 0:
        return False
    base = node.value
    return ((isinstance(base, ast.Call) and isinstance(base.func, ast.Attribute) and base.func.attr == 'get'
             and base.args and isinstance(base.args[0], ast.Constant) and base.args[0].value == 'note')
            or isinstance(base, ast.Subscript) and isinstance(base.slice, ast.Constant) and base.slice.value == 'note')


def shape(*, mechanism='shell', guard=None):
    texts, xml = make_texts(mechanism=mechanism, guard=guard)
    fixtures = {name: MetadataOriginalFixture(name, text) for name, text in texts.items()}
    built = [fixture.build() for fixture in fixtures.values()]
    units = tuple(row[0] for row in built)
    facts = {row[0].path: row[1] for row in built}
    raw, cat, budget = xml.encode('utf-8'), catalogue(), Budget()
    config = AuxiliaryConfig(XML_PATH, raw, sha256(raw).hexdigest())
    p = Program(tuple(unit.finish() for unit in units))
    bindings = ModelBindings(p, cat, budget, facts, auxiliary_configs=(config,))
    selected = fixtures['catalogue/http_ui.py' if mechanism == 'http_path' else 'catalogue/actions.py']
    cls, name = ('ReaderHandler', 'do_REPORT') if mechanism == 'http_path' else ('SelectedEntry', 'preview')
    method = next(child for node in selected.tree.body if isinstance(node, ast.ClassDef) and node.name == cls
                  for child in node.body if isinstance(child, ast.FunctionDef) and child.name == name)
    source_nodes = [node for node in ast.walk(method) if (isinstance(node, ast.Attribute) and node.attr == 'path'
                    if mechanism == 'http_path' else _note(node))]
    source_nodes.sort(key=lambda node: (node.lineno, node.col_offset))
    access = selected.ir_nodes[id(source_nodes[-1])] if source_nodes else None
    fn = bindings.functions[selected.methods[(cls, name)]]
    return SimpleNamespace(texts=texts, fixtures=fixtures, units=units, facts=facts, config=config,
        program=p, catalogue=cat, budget=budget, bindings=bindings, function=fn,
        access=access, rule=RULES[mechanism], mechanism=mechanism)


def evaluate(data):
    transformed = data.bindings.transform()
    permit = SourcePermit(tuple(sorted(data.units[0].source.prepared.binding.items())),
                          frozenset((unit.path, unit.source.sha256, 'python') for unit in data.units),
                          'e0021-original-metadata-author/1')
    engine = RuleEngine(transformed, permit, data.budget, data.catalogue, data.bindings)
    engine.run()
    entries = {unit.path: {'path': unit.path, 'bytes': len(unit.source.raw), 'sha256': unit.source.sha256}
               for unit in data.units}
    all_rows, _suppressed, gaps = candidates(engine, data.catalogue, {data.rule}, entries,
        {unit.path: unit.source.raw for unit in data.units},
        SimpleNamespace(workspace='e0021-author-metadata', snapshot_id='e0021-author-metadata'))
    # 一个Job故意保留正式do_REPORT控制，规则全量候选不等于当前preview用例候选。
    # 以实际函数字节区间/文件SHA限域，绝不按期望token过滤来藏掉函数内错误来源。
    # 全量原行完整保留在作者data对象，诊断/对照可继续读取，不回写生产或原结果。
    data.all_candidate_rows = tuple(all_rows)
    origin, scope = data.function.origin, dict(data.function.origin.coordinates)
    rows = [row for row in all_rows if row['sink_location']['path'] == origin.path
            and row['sink_location']['sha256'] == origin.file_sha256
            and scope['start_byte'] <= row['sink_location']['span']['start_byte']
            and row['sink_location']['span']['end_byte'] <= scope['end_byte']]
    return rows, engine, gaps


class FullMetadataChainChecks(unittest.TestCase):
    def assert_source(self, data):
        rows, engine, gaps = evaluate(data)
        self.assertIsNotNone(data.access)
        target = 'http.server.request.path' if data.mechanism == 'http_path' else 'http.server.request.parameters'
        model = data.catalogue.resolve('python', target, roles={'source'})
        self.assertIsNotNone(model)
        token = 'source:' + sha256((data.access.origin.file_sha256 + data.access.id + model['id']).encode()).hexdigest()
        actual = [row for row in rows if row['source_token'] == token]
        self.assertTrue(actual, '需要原读取token的真实非空候选与证据\n'
                        + (failure_diagnostics(data, engine, rows, gaps) if not actual else ''))
        for row in actual:
            self.assertEqual(row['classification'], 'candidate_only')
            self.assertEqual(row['input_location']['span'], dict(data.access.origin.coordinates))
            self.assertEqual(row['source_model']['id'], model['id'])
            self.assertEqual(row['input_location']['sha256'], data.access.origin.file_sha256)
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

    def test_forwarding_constructor_override_cli_metadata_then_strict_join_has_actual_source(self):
        data = shape()
        self.assertIn('default=os.getenv("READING_LEVEL", 1), choices=range(1, 4)', data.texts['catalogue/http_ui.py'])
        self.assertIn('super().__init__(*arguments, **keywords)', data.texts['catalogue/actions.py'])
        self.assert_source(data)

    def test_other_httpstatus_consumer_does_not_poison_cookie_keys_native_regex_sql(self):
        data = shape(mechanism='password')
        self.assertNotIn('envelope.send_response(', data.texts['catalogue/actions.py'])
        self.assertIn('def do_HEAD(current):', data.texts['catalogue/http_ui.py'])
        self.assertIn('current.send_response(HTTPStatus.OK)', data.texts['catalogue/http_ui.py'])
        fixture = data.fixtures['catalogue/actions.py']
        patterns = [node.args[0] for node in ast.walk(fixture.tree) if isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute) and node.func.attr == 'sub']
        self.assertEqual(len(patterns), 1)
        self.assertEqual(patterns[0].value, '[^\\w]')
        self.assertEqual(fixture.ir_nodes[id(patterns[0])].atom, ('str', '[^\\w]'))
        self.assert_source(data)

    def test_fixture_vararg_kwarg_super_labels_are_exact_native_lower_shapes(self):
        data = shape()
        fixture = data.fixtures['catalogue/actions.py']
        fn = data.bindings.functions[fixture.methods[('SelectedEntry', '__init__')]]
        self.assertEqual([(p.name, p.kind) for p in fn.parameters],
                         [('current', 'positional'), ('arguments', 'vararg'), ('keywords', 'kwarg')])
        call = fn.body[0].expressions[0]
        self.assertEqual(call.labels, ('*', '**'))
        self.assertEqual([(value.kind, value.name) for value in call.args[1:]], [('name', 'arguments'), ('name', 'keywords')])
        self.assertEqual(call.args[0].kind, 'field')
        self.assertEqual(call.args[0].name, '__init__')
        self.assertTrue(any(fn.name == 'main' and fn.kind == 'function' for fn in data.program.functions))

    def test_existing_http_path_url_and_sql_direct_index_still_have_precise_candidates(self):
        for mechanism in ('http_path', 'path', 'url', 'sql'):
            with self.subTest(mechanism=mechanism):
                self.assert_source(shape(mechanism=mechanism))

    def test_real_module_and_function_escape_do_not_borrow_string_protocol(self):
        for guard in ('module_escape', 'function_escape'):
            with self.subTest(guard=guard):
                self.assertFalse(evaluate(shape(guard=guard))[0])

    def test_unknown_super_pack_rewrite_and_opaque_override_preserve_gaps(self):
        for guard in ('unknown_super', 'pack_modified', 'opaque_override'):
            with self.subTest(guard=guard):
                self.assertFalse(evaluate(shape(guard=guard))[0])

    def test_descriptor_and_wrong_quote_type_do_not_acquire_scalar_field_fact(self):
        for guard in ('descriptor', 'quote_type'):
            with self.subTest(guard=guard):
                self.assertFalse(evaluate(shape(guard=guard))[0])

    def test_unknown_status_or_overridden_response_does_not_get_builtin_http_contract(self):
        for guard in ('status_unknown', 'response_override'):
            with self.subTest(guard=guard):
                data = shape(mechanism='password', guard=guard)
                self.assertIn('envelope.send_response(', data.texts['catalogue/actions.py'])
                if guard == 'response_override':
                    self.assertIn('current.params["note"] = ["Printed"]', data.texts['catalogue/http_ui.py'])
                self.assertFalse(evaluate(data)[0])

    def test_unknown_call_and_alias_write_remain_real_carrier_invalidations(self):
        for guard in ('unknown_call', 'alias_write'):
            with self.subTest(guard=guard):
                self.assertFalse(evaluate(shape(mechanism='sql', guard=guard))[0])

    def test_case_scope_keeps_unrelated_http_control_without_treating_it_as_guard_failure(self):
        data = shape(guard='shell_false')
        rows, _engine, _gaps = evaluate(data)
        self.assertFalse(rows)
        controls = [row for row in data.all_candidate_rows
                    if row['sink_location']['path'] == 'catalogue/http_ui.py'
                    and row['source_model']['id'] == 'e-i3.httpserver-path']
        self.assertTrue(controls, '全量控制必须仍真实产生候选，不能删HTTP方法消除断言冲突')
        self.assertTrue(all(row['evidence']['paths'] for row in controls))
        self.assertTrue(all(row['sink_location']['sha256'] != data.function.origin.file_sha256 for row in controls))

    def test_fixed_values_shell_false_and_parameterized_query_remain_normal(self):
        for mechanism, guard in (('shell', 'fixed_value'), ('shell', 'shell_false'),
                                  ('password', 'parameterized'), ('sql', 'parameterized')):
            with self.subTest(mechanism=mechanism, guard=guard):
                self.assertFalse(evaluate(shape(mechanism=mechanism, guard=guard))[0])

    def test_six_new_native_jobs_are_isolated_sha_bound_and_not_run(self):
        material = build()
        self.assertEqual(material['schema'], 'e0016-native-materials/1')
        self.assertFalse(material['native_executed'])
        self.assertFalse(material['source_execution'])
        self.assertTrue(material['not_independent_holdout'])
        self.assertEqual(len(material['groups']), 6)
        purposes = [case['purpose'] for group in material['groups'] for case in group['cases']]
        self.assertEqual([purposes.count(p) for p in ('positive', 'normal', 'unsupported_guard')], [2, 2, 2])
        for group in material['groups']:
            self.assertEqual(group['language'], 'python')
            self.assertTrue(group['one_group_per_job'])
            self.assertEqual(len(group['cases']), 1)
            self.assertEqual(tuple(row['path'] for row in group['files']), SOURCE_PATHS)
            self.assertEqual([row['path'] for row in group['context_files']], [XML_PATH])
            case = group['cases'][0]
            self.assertEqual(case['path'], 'catalogue/actions.py')
            source = next(row['content'] for row in group['files'] if row['path'] == case['path'])
            method = next(node for cls in ast.parse(source).body
                          if isinstance(cls, ast.ClassDef) and cls.name == 'SelectedEntry'
                          for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == 'preview')
            self.assertEqual((case['start_line'], case['end_line']), (method.lineno, method.end_lineno))
            for row in group['files'] + group['context_files']:
                raw = row['content'].encode('utf-8')
                self.assertEqual((row['bytes'], row['sha256']), (len(raw), sha256(raw).hexdigest()))
                self.assertFalse(row['path'].startswith(('/', '../', 'C:')))


if __name__ == '__main__':
    unittest.main()
