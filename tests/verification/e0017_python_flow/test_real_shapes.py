"""E0017原创复杂作者形状；安全AST+手工IR，不调用生产lower或执行资料。"""
import ast
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
import unittest

from security_engine.development.catalogue_i3 import catalogue
from security_engine.project.build import index as project_index
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.config_inputs import AuxiliaryConfig
from security_engine.rules.engine import RuleEngine
from security_engine.rules.evidence import candidates
from security_engine.rules.python_http import REQUEST
from security_engine.semantics.ir import Function, Handler, Parameter, Program, SourcePermit
from security_engine.semantics.limits import Budget
from verification.e0016_semantics.test_python_dispatch import OriginalFixture


MATERIALS = Path(__file__).parent / 'materials' / 'real_shapes'
SOURCE_PATHS = ('reviewkit.py', 'reviewkit/__init__.py', 'reviewkit/activities.py', 'reviewkit/render.py')

CONSTANT_PANEL = '''class PrintedPanel(PanelBase):
    def __init__(current, label):
        current.label = label
    def get_content(current):
        return "Printed catalogue summary"


'''

BRANCHED_RENDER = '''        if current.path == "/catalogue":
            panel = CataloguePanel(current)
        else:
            panel = PrintedPanel("Printed edition")
        try:
            return panel.get_content()
        except LookupError:
            return "No printed entry"
'''

SHADOW_METHOD = '''    def unrelated(current, panel):
        return panel.get_content()


'''


class ComplexOriginalFixture(OriginalFixture):
    """仅补本资料所需的私有IR形状；规则/求解仍调用准确候选源码。

    compare_chain、for_each、try和decorated标签与父版本生产lower的协议一致，
    但这是作者手工资料，不能充当真实解析器或原生运行验收。
    """
    def expression(self, node):
        u = self.unit
        if isinstance(node, ast.BinOp):
            left, right = self.expression(node.left), self.expression(node.right)
            u.origin = self.origin(node)
            value = u.x('binary', left, right, name=type(node.op).__name__)
        elif isinstance(node, ast.Compare):
            parts = tuple(self.expression(part) for part in (node.left, *node.comparators))
            u.origin = self.origin(node)
            value = u.x('compare_chain', *parts, labels=tuple(type(op).__name__ for op in node.ops))
        elif isinstance(node, ast.Dict):
            parts = tuple(part for key, item in zip(node.keys, node.values)
                          for part in (self.expression(key), self.expression(item)))
            u.origin = self.origin(node)
            value = u.x('object', *parts, labels=('pair',) * len(node.keys))
        else:
            return super().expression(node)
        self.ir_nodes[id(node)] = value
        return value

    def statement(self, node):
        u = self.unit
        if isinstance(node, ast.AugAssign):
            target, value = self.expression(node.target), self.expression(node.value)
            u.origin = self.origin(node)
            return u.stmt('augment', (value,), (target,), name=type(node.op).__name__)
        if isinstance(node, ast.If):
            condition = self.expression(node.test)
            body = tuple(self.statement(child) for child in node.body)
            alternate = tuple(self.statement(child) for child in node.orelse)
            u.origin = self.origin(node)
            return u.stmt('if', (condition,), body=body, alternate=alternate)
        if isinstance(node, ast.Break):
            u.origin = self.origin(node)
            return u.stmt('break')
        if isinstance(node, ast.Try):
            body = tuple(self.statement(child) for child in node.body)
            alternate = tuple(self.statement(child) for child in node.orelse)
            cleanup = tuple(self.statement(child) for child in node.finalbody)
            handlers = tuple(Handler(self.origin(handler),
                                     tuple(self.statement(child) for child in handler.body),
                                     handler.name or '',
                                     self.expression(handler.type) if handler.type is not None else None,
                                     handler.type is None) for handler in node.handlers)
            u.origin = self.origin(node)
            return u.stmt('try', body=body, alternate=alternate, cleanup=cleanup, handlers=handlers)
        return super().statement(node)

    def class_(self, node):
        """函数Origin取完整函数节点，类Origin取完整类节点，绝不用首语句代替。"""
        u, body = self.unit, []
        identity = u.path + ':class:' + node.name
        self.class_ids[node.name] = identity
        for child in node.body:
            if not isinstance(child, ast.FunctionDef):
                body.append(self.statement(child))
                continue
            fid = identity + ':method:' + child.name
            positional = (*child.args.posonlyargs, *child.args.args)
            defaults = (None,) * (len(positional) - len(child.args.defaults)) + tuple(child.args.defaults)
            parameters = tuple(Parameter(arg.arg,
                                         'positional_only' if index < len(child.args.posonlyargs) else 'positional',
                                         self.origin(arg), self.expression(default) if default is not None else None)
                               for index, (arg, default) in enumerate(zip(positional, defaults)))
            # 本资料不使用任意扩展参数；出现新形状须显式扩展资料而不是静默伪造普通参数。
            if child.args.vararg or child.args.kwarg or child.args.kwonlyargs:
                raise AssertionError('complex_author_parameter_shape_not_registered')
            suite = tuple(self.statement(statement) for statement in child.body)
            u.functions.append(Function(fid, u.path, child.name, 'python', identity,
                                        self.origin(child), parameters, suite, 'function'))
            self.methods[(node.name, child.name)] = fid
            decorators = tuple(self.expression(item) for item in child.decorator_list)
            u.origin = self.origin(child)
            body.append(u.stmt('function', decorators, (u.name(child.name),), name=fid,
                               labels=('decorated',) if decorators else ()))
        u.functions.append(Function(identity, u.path, node.name, 'python', u.module,
                                    self.origin(node), (), tuple(body), 'class_body',
                                    unknowns=('class_creation_unknown',)))
        bases = tuple(self.expression(base) for base in node.bases)
        u.origin = self.origin(node)
        u.body.append(u.stmt('class', bases, (u.name(node.name),), name=identity))


def material_texts(mode='input'):
    """变体仅修改原创作者资料；不读取项目目标、保留集或旧成绩。"""
    texts = {path: (MATERIALS / path).read_text(encoding='utf-8') for path in SOURCE_PATHS}
    render, actions = texts['reviewkit/render.py'], texts['reviewkit/activities.py']
    if mode.startswith('branch'):
        render = render.replace('class CatalogueRequest(BaseHTTPRequestHandler):',
                                CONSTANT_PANEL + 'class CatalogueRequest(BaseHTTPRequestHandler):')
        render = render.replace('        panel = CataloguePanel(current)\n        return panel.get_content()\n',
                                BRANCHED_RENDER)
        if mode == 'branch_unknown':
            render = render.replace('panel = PrintedPanel("Printed edition")', 'panel = provide_panel()')
        elif mode == 'branch_reassign':
            render = render.replace('        try:\n            return panel.get_content()',
                                    '        panel = "Printed edition"\n        try:\n            return panel.get_content()')
        elif mode == 'branch_overwrite':
            render = render.replace('            panel = CataloguePanel(current)',
                                    '            current.fields = {"entry": ["printed-entry.txt"], "title": ["printed"]}\n'
                                    '            panel = CataloguePanel(current)')
        elif mode == 'branch_shadow':
            render = render.replace('server = HTTPServer(', SHADOW_METHOD + 'server = HTTPServer(')
        elif mode != 'branch':
            raise ValueError('unregistered_branched_author_mode')
    elif mode == 'fixed':
        actions = actions.replace('open(envelope.fields["entry"][0])', 'open("catalogue-entry.txt")')
        actions = actions.replace('"SELECT title FROM catalogue WHERE title = " + envelope.fields["title"][0]',
                                  '"SELECT title FROM catalogue WHERE title = ?", ("printed catalogue",)')
    elif mode == 'overwrite':
        render = render.replace('        panel = CataloguePanel(current)',
                                '        current.fields = {"entry": ["catalogue-entry.txt"], "title": ["printed catalogue"]}\n'
                                '        panel = CataloguePanel(current)')
    elif mode == 'different_field':
        actions = actions.replace('envelope.fields[', 'envelope.unparsed[')
    elif mode == 'unknown_module':
        render = render.replace('reviewkit.activities', 'reviewkit.unprovided')
    elif mode == 'alias_conflict':
        render = render.replace('import reviewkit.activities\n',
                                'import reviewkit.activities as chosen\nimport elsewhere as chosen\n')
        render = render.replace('getattr(reviewkit.activities,', 'getattr(chosen,')
    elif mode == 'root_rebound':
        render = render.replace('class PanelBase:', 'reviewkit = ordinary_namespace\n\nclass PanelBase:')
    elif mode == 'fixed_parse':
        render = render.replace('parse_qs(parsed.query)', 'parse_qs("title=printed")')
    elif mode == 'path_after_parse':
        render = render.replace('        current.fields = parse_qs(parsed.query)',
                                '        current.fields = parse_qs(parsed.query)\n        current.path = parsed.path')
    elif mode != 'input':
        raise ValueError('unregistered_complex_author_mode')
    texts['reviewkit/render.py'], texts['reviewkit/activities.py'] = render, actions
    return texts


def bind_complex(mode='input', *, selected=('FileCatalogue', 'QueryCatalogue', 'FixedCatalogue')):
    fixtures = {path: ComplexOriginalFixture(path, text) for path, text in material_texts(mode).items()}
    built = [fixture.build() for fixture in fixtures.values()]
    units, facts = tuple(row[0] for row in built), {row[0].path: row[1] for row in built}
    raw = (MATERIALS / 'settings/catalogue.xml').read_bytes()
    if selected != ('FileCatalogue', 'QueryCatalogue', 'FixedCatalogue'):
        raw = ('<attacks>' + ''.join('<attack><class>' + name + '</class></attack>'
                                     for name in selected) + '</attacks>').encode('utf-8')
    config = AuxiliaryConfig('settings/catalogue.xml', raw, sha256(raw).hexdigest())
    cat, budget, p = catalogue(), Budget(), Program(tuple(unit.finish() for unit in units))
    bindings = ModelBindings(p, cat, budget, facts, auxiliary_configs=(config,))
    return SimpleNamespace(fixtures=fixtures, units=units, facts=facts, program=p,
                           catalogue=cat, budget=budget, bindings=bindings, config=config)


def evaluate_complex(shape):
    """执行纯抽象引擎，不执行源码、SQL、文件读取、网络或真实lower。"""
    transformed = shape.bindings.transform()
    permit = SourcePermit(tuple(sorted(shape.units[0].source.prepared.binding.items())),
                          frozenset((u.path, u.source.sha256, 'python') for u in shape.units),
                          'e0017-complex-author-shape/1')
    engine = RuleEngine(transformed, permit, shape.budget, shape.catalogue, shape.bindings)
    engine.run()
    entries = {u.path: {'path': u.path, 'bytes': len(u.source.raw), 'sha256': u.source.sha256}
               for u in shape.units}
    rows, _, _ = candidates(engine, shape.catalogue, {'native.path', 'native.sql'}, entries,
                            {u.path: u.source.raw for u in shape.units},
                            SimpleNamespace(workspace='author-e0017-complex', snapshot_id='author-e0017-complex'))
    return rows, engine


class ComplexRealStructureAuthorChecks(unittest.TestCase):
    def test_handmade_origins_kinds_and_loop_protocol_match_declared_ast(self):
        shape = bind_complex()
        for fixture in shape.fixtures.values():
            by_id = shape.bindings.functions
            for node in fixture.tree.body:
                if isinstance(node, ast.ClassDef):
                    cls = by_id[fixture.class_ids[node.name]]
                    self.assertEqual((cls.kind, cls.origin.point('start_line')), ('class_body', node.lineno))
                    for child in node.body:
                        if isinstance(child, ast.FunctionDef):
                            fn = by_id[fixture.methods[(node.name, child.name)]]
                            self.assertEqual((fn.kind, fn.origin.point('start_line')), ('function', child.lineno))
            for fn in fixture.unit.functions:
                for statement in shape.bindings.statements(fn.body):
                    if statement.kind == 'for_each':
                        self.assertEqual((len(statement.expressions), len(statement.targets)), (1, 1))

    def test_full_registry_metadata_and_wrapper_produce_finite_family(self):
        shape = bind_complex()
        helper = shape.bindings.python_http.dispatch
        self.assertTrue(helper.converged)
        self.assertEqual(len(helper.registries), 1)
        family, config = next(iter(helper.registries.values()))
        actions = shape.fixtures['reviewkit/activities.py']
        self.assertEqual(set(helper._classes(family)), {actions.class_ids[name] for name in
                         ('FileCatalogue', 'QueryCatalogue', 'FixedCatalogue')})
        self.assertEqual(config.sha256, shape.config.sha256)

    def test_prelude_navigation_and_lesson_preserve_inherited_execute_dispatch(self):
        shape = bind_complex()
        b, actions = shape.bindings, shape.fixtures['reviewkit/activities.py']
        fn = b.functions[actions.methods[('CatalogueAction', 'execute')]]
        call = next(value for statement in b.statements(fn.body)
                    for value in b.python_http._expressions(statement)
                    if value.kind == 'call' and value.args[0].kind == 'field' and value.args[0].name == 'preview')
        self.assertEqual(set(b.python_http.dispatch.targets(call.args[0], fn)),
                         {actions.methods[(name, 'preview')] for name in
                          ('FileCatalogue', 'QueryCatalogue', 'FixedCatalogue')})
        self.assertEqual(b.parameter_roles[b.resolver.cell(fn.id, 'envelope')][0], REQUEST)
        self.assertTrue(b.python_http.dispatch.parameter_requests[b.resolver.cell(fn.id, 'envelope')])

    def test_exact_parsed_field_reaches_both_mechanisms_as_candidates_only(self):
        rows, _engine = evaluate_complex(bind_complex())
        self.assertEqual({row['rule_id'] for row in rows}, {'native.path', 'native.sql'})
        self.assertTrue(all(row['classification'] == 'candidate_only' for row in rows))

    def test_nearby_fixed_destinations_and_prepared_query_have_no_candidates(self):
        self.assertFalse(evaluate_complex(bind_complex('fixed'))[0])

    def test_overwritten_or_unparsed_field_never_borrows_the_known_source(self):
        for mode in ('overwrite', 'different_field', 'fixed_parse'):
            with self.subTest(mode=mode):
                self.assertFalse(evaluate_complex(bind_complex(mode))[0])

    def test_unknown_namespace_conflicting_alias_or_non_import_rebind_stays_open(self):
        for mode in ('unknown_module', 'alias_conflict', 'root_rebound'):
            with self.subTest(mode=mode):
                shape = bind_complex(mode)
                self.assertFalse(shape.bindings.python_http.dispatch.registries)
                self.assertFalse(evaluate_complex(shape)[0])

    def test_unknown_selected_class_invalidates_whole_family_not_filtered_subset(self):
        shape = bind_complex(selected=('FileCatalogue', 'UnprovidedCatalogue'))
        self.assertFalse(shape.bindings.python_http.dispatch.registries)
        self.assertFalse(evaluate_complex(shape)[0])

    def test_public_call_map_retains_multiple_targets_without_a_model_claim(self):
        shape = bind_complex()
        b, actions = shape.bindings, shape.fixtures['reviewkit/activities.py']
        b.transform()
        inventory = [{'path': u.path, 'bytes': len(u.source.raw), 'sha256': u.source.sha256} for u in shape.units]
        coverage = [{'path': u.path, 'language': 'python', 'state': 'complete', 'reasons': []} for u in shape.units]
        facts = project_index(b, coverage, SimpleNamespace(selected_rules=('native.path', 'native.sql')), inventory)
        fn = b.functions[actions.methods[('CatalogueAction', 'execute')]]
        calls = {value.id for statement in b.statements(fn.body)
                 for value in b.python_http._expressions(statement)
                 if value.kind == 'call' and value.args[0].kind == 'field' and value.args[0].name == 'preview'}
        row = next(item for item in facts['calls'] if item['id'] in calls)
        self.assertEqual(row['resolution'], 'static_multiple')
        self.assertEqual(len(row['targets']), 3)
        self.assertIsNone(row['model_id'])
        self.assertIsNone(row['model_role'])


class BranchedWrapperAuthorChecks(unittest.TestCase):
    @staticmethod
    def get_content_call(shape, method='do_GET'):
        fixture = shape.fixtures['reviewkit/render.py']
        fn = shape.bindings.functions[fixture.methods[('CatalogueRequest', method)]]
        call = next(value for statement in shape.bindings.statements(fn.body)
                    for value in shape.bindings.python_http._expressions(statement)
                    if value.kind == 'call' and value.args[0].kind == 'field'
                    and value.args[0].name == 'get_content')
        return fn, call

    def test_both_wrapper_branches_reach_common_try_with_two_actual_method_targets(self):
        shape = bind_complex('branch')
        fixture = shape.fixtures['reviewkit/render.py']
        fn, call = self.get_content_call(shape)
        expected = {fixture.methods[('CataloguePanel', 'get_content')],
                    fixture.methods[('PrintedPanel', 'get_content')]}
        self.assertEqual(set(shape.bindings.local_functions(call.args[0], fn)), expected)
        self.assertEqual({row['rule_id'] for row in evaluate_complex(shape)[0]}, {'native.path', 'native.sql'})

    def test_unknown_else_does_not_claim_exhaustive_known_wrapper_targets(self):
        shape = bind_complex('branch_unknown')
        fn, call = self.get_content_call(shape)
        self.assertFalse(shape.bindings.local_functions(call.args[0], fn))
        # 未知分支不能从已知分支借用完整闭合；来源候选是否保留由确定性may证据决定。
        self.assertIsNone(shape.bindings.python_http.role(call.args[0].args[0], fn))

    def test_literal_reassignment_does_not_reuse_previous_branch_family(self):
        shape = bind_complex('branch_reassign')
        fn, call = self.get_content_call(shape)
        self.assertFalse(shape.bindings.local_functions(call.args[0], fn))
        # 负例只约束被重赋值的这一次调用，不假装已经实现全程序入口可达性。
        # 前面的显式constructor仍可为独立函数分析建立条件入口，不能为消候选删掉。
        shape.bindings.transform()
        inventory = [{'path': u.path, 'bytes': len(u.source.raw), 'sha256': u.source.sha256}
                     for u in shape.units]
        coverage = [{'path': u.path, 'language': 'python', 'state': 'complete', 'reasons': []}
                    for u in shape.units]
        facts = project_index(shape.bindings, coverage,
                              SimpleNamespace(selected_rules=('native.path', 'native.sql')), inventory)
        row = next(item for item in facts['calls'] if item['id'] == call.id)
        self.assertEqual(row['resolution'], 'unknown')
        self.assertEqual(row['targets'], [])
        self.assertIsNone(row['model_id'])
        self.assertIsNone(row['model_role'])
        self.assertNotIn(call.id, shape.bindings.calls)

    def test_same_spelling_parameter_in_other_method_does_not_inherit_local_family(self):
        shape = bind_complex('branch_shadow')
        fn, call = self.get_content_call(shape, 'unrelated')
        self.assertFalse(shape.bindings.local_functions(call.args[0], fn))
        self.assertIsNone(shape.bindings.python_http.role(call.args[0].args[0], fn))

    def test_branch_internal_field_overwrite_cannot_become_original_query_source(self):
        shape = bind_complex('branch_overwrite')
        self.assertFalse(shape.bindings.python_http.dispatch.derived_fields)
        self.assertFalse(evaluate_complex(shape)[0])

    def test_original_path_written_only_after_parse_preserves_derived_field_source(self):
        shape = bind_complex('path_after_parse')
        self.assertTrue(shape.bindings.python_http.dispatch.derived_fields)
        self.assertEqual({row['rule_id'] for row in evaluate_complex(shape)[0]}, {'native.path', 'native.sql'})


if __name__ == '__main__':
    unittest.main()
