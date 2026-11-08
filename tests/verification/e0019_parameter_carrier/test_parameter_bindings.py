"""原创参数承载绑定检查：只核私有IR/源身份，不运行目标或生产lower。"""
import ast
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
import unittest

from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.config_inputs import AuxiliaryConfig
from security_engine.rules.parameter_bindings import MODEL, ParameterBindings
from security_engine.semantics.ir import Program
from security_engine.semantics.limits import Budget
from verification.e0017_python_flow.test_namespace_dispatch import NamespaceFixture


DISPATCH = Path(__file__).parents[1] / 'e0017_python_flow/materials/namespace_dispatcher.py.txt'
OPERATIONS = '''class PreviewBase:
    def execute(current, envelope):
        return current.preview(envelope)
    def preview(current, envelope):
        return None
class LeafPreview(PreviewBase):
    def preview(current, envelope):
        values = envelope.params
        return open(READ_EXPRESSION)
class SummaryPreview(PreviewBase):
    def preview(current, envelope):
        return open("printed-catalogue.txt")
'''


class ParameterFixture(NamespaceFixture):
    def expression(self, node):
        if isinstance(node, ast.Dict):
            items = tuple(part for key, value in zip(node.keys, node.values)
                          for part in (self.expression(key), self.expression(value)))
            self.unit.origin = self.origin(node)
            value = self.unit.x('object', *items, labels=('pair',) * len(node.keys))
            self.ir_nodes[id(node)] = value
            return value
        return super().expression(node)


def parameter_shape(expression='values["leaf"][0]', *, statements='', dispatcher=None,
                    initializer='envelope.params', shadow=False):
    """复用既有原创HTTP+XML支撑形状，新增表达式均为本文件良性资料。"""
    workers = OPERATIONS.replace('READ_EXPRESSION', expression).replace('values = envelope.params',
                                                                     'values = ' + initializer)
    if statements:
        workers = workers.replace('        return open(' + expression + ')',
                                  ''.join('        ' + line + '\n' for line in statements.splitlines())
                                  + '        return open(' + expression + ')')
    if shadow:
        workers = workers.replace('class LeafPreview(PreviewBase):\n    def preview(current, envelope):',
                                  'class LeafPreview(PreviewBase):\n    def preview(current, envelope, values):')
    driver = dispatcher if dispatcher is not None else DISPATCH.read_text(encoding='utf-8')
    first, second = ParameterFixture('story/tasks.py', workers), ParameterFixture('story/dispatcher.py', driver)
    a, af = first.build(); b, bf = second.build()
    raw = b'<attacks><attack><class>LeafPreview</class></attack><attack><class>SummaryPreview</class></attack></attacks>'
    config = AuxiliaryConfig('settings/views.xml', raw, sha256(raw).hexdigest())
    budget, cat = Budget(), catalogue()
    program = Program((a.finish(), b.finish()))
    bound = ModelBindings(program, cat, budget, {a.path: af, b.path: bf}, auxiliary_configs=(config,))
    leaf = bound.functions[first.methods[('LeafPreview', 'preview')]]
    statement = next(item for item in leaf.body if item.kind == 'return')
    original = statement.expressions[0].args[1]
    return SimpleNamespace(bindings=bound, first=first, second=second, units=(a, b),
                           program=program, leaf=leaf, original=original, catalogue=cat, budget=budget)


def transformed_values(shape):
    program = shape.bindings.transform()
    function = next(item for item in program.functions if item.id == shape.leaf.id)
    values = [value for statement in shape.bindings.statements(function.body)
              for value in shape.bindings.python_http._expressions(statement)]
    return function, values


class ParameterBindingAuthorChecks(unittest.TestCase):
    def test_direct_item_source_preserves_outer_id_origin_target_and_token(self):
        shape = parameter_shape()
        expected = 'source:' + sha256((shape.original.origin.file_sha256 + shape.original.id + MODEL).encode()).hexdigest()
        _fn, values = transformed_values(shape)
        access = next(value for value in values if value.id == shape.original.id)
        self.assertEqual((access.kind, access.id, access.origin, access.name),
                         ('rule_parameter_access', shape.original.id, shape.original.origin, expected))
        self.assertEqual(access.labels, ('item', 'default_absent', 'index'))
        sources = [row for row in shape.bindings.sources.values() if row['function_id'] == shape.leaf.id]
        self.assertEqual(len(sources), 1)
        self.assertEqual((sources[0]['token'], sources[0]['origin']), (expected, shape.original.origin))
        self.assertEqual(sources[0]['target'], 'http.server.request.parameters.leaf.0')

    def test_parameter_assignment_is_anonymous_container_not_relocated_source(self):
        shape = parameter_shape()
        function, values = transformed_values(shape)
        assignment = next(statement for statement in function.body if statement.kind == 'assign')
        carrier = assignment.expressions[0]
        self.assertEqual((carrier.kind, carrier.name, carrier.labels[0]), ('rule_parameter_container', '', 'parse_qs'))
        self.assertEqual(len(carrier.labels), 2)
        self.assertTrue(carrier.labels[1].startswith('http_parse_qs_authority.'))
        self.assertEqual(len(carrier.args), 1)
        self.assertFalse(any(row['function_id'] == shape.leaf.id and row['origin'] == carrier.origin
                             for row in shape.bindings.sources.values()))
        self.assertEqual(len([value for value in values if value.kind == 'rule_parameter_access']), 1)

    def test_get_string_list_and_absent_defaults_keep_explicit_layout(self):
        for expression, labels, count in (
                ('values.get("leaf", "/")[0]', ('get', 'default_present', 'index'), 4),
                ('values.get("leaf", ["printed.txt"])[0]', ('get', 'default_present', 'index'), 4),
                ('values.get("leaf")[0]', ('get', 'default_absent', 'index'), 3)):
            with self.subTest(expression=expression):
                shape = parameter_shape(expression)
                _fn, values = transformed_values(shape)
                access = next(value for value in values if value.id == shape.original.id)
                self.assertEqual((access.kind, access.labels, len(access.args)), ('rule_parameter_access', labels, count))

    def test_multiple_and_exceptional_indices_are_plans_not_proven_success(self):
        for expression in ('values.get("leaf", "/")[0][0]', 'values["leaf"][0][4]',
                           'values.get("leaf")[None]', 'values.get("leaf", ["printed.txt"])[7]'):
            with self.subTest(expression=expression):
                shape = parameter_shape(expression)
                _fn, values = transformed_values(shape)
                access = next(value for value in values if value.id == shape.original.id)
                self.assertEqual(access.kind, 'rule_parameter_access')
                self.assertTrue(all(label == 'index' for label in access.labels[2:]))
                self.assertEqual(len([value for value in values if value.kind == 'rule_parameter_access']), 1)
                # 此处只登记读取协议；None/越界的正常与异常结果由运行纯核另验。

    def test_receiver_key_default_and_indices_occur_once_in_transformed_ir(self):
        shape = parameter_shape('values.get(read_key(), read_default())[read_index()]')
        original_calls = [value for value in shape.bindings.python_http._expressions(
            next(statement for statement in shape.leaf.body if statement.kind == 'return'))
            if value.kind == 'call' and value.args[0].kind == 'name'
            and value.args[0].name in ('read_key', 'read_default', 'read_index')]
        _fn, values = transformed_values(shape)
        for call in original_calls:
            self.assertEqual(sum(value.id == call.id for value in values), 1)

    def test_default_source_keeps_its_own_token_and_origin(self):
        # 不以未获当前catalogue批准的input()伪造默认来源；在真实登记HTTP方法
        # 内使用既有headers.get来源，并要求默认与参数读取均真实登记非空token。
        # do_GET的已完成params赋值受既有先行写守卫保护，不能为测试绕开；
        # 保留其初始化/registry调用，在无本地params写的另一正式do_方法核绑定。
        # 这只是类级协议及正常读取分支的静态注册，不声称POST前已实际执行GET。
        driver = DISPATCH.read_text(encoding='utf-8').replace('\nserver = HTTPServer(',
            '\n    def do_POST(current):\n'
            '        default_read = current.params.get("leaf", current.headers.get("X-Printed", "/"))[0]\n'
            '        return "Printed summary"\n\nserver = HTTPServer(', 1)
        shape = parameter_shape(dispatcher=driver)
        program = shape.bindings.transform()
        fid = shape.second.methods[('PreviewHandler', 'do_POST')]
        function = next(item for item in program.functions if item.id == fid)
        assignment = next(statement for statement in function.body if statement.kind == 'assign'
                          and any(target.kind == 'name' and target.name == 'default_read' for target in statement.targets))
        access = assignment.expressions[0]
        self.assertEqual(access.kind, 'rule_parameter_access')
        default = access.args[2]
        self.assertEqual(default.kind, 'rule_source')
        self.assertNotEqual(default.name, access.name)
        self.assertNotEqual(default.origin, access.origin)
        self.assertIn(default.name, shape.bindings.sources)
        self.assertIn(access.name, shape.bindings.sources)
        self.assertEqual(shape.bindings.sources[default.name]['model']['id'], 'e-i3.httpserver-headers')

    def test_parse_qsl_is_not_promoted_to_query_map_protocol(self):
        dispatcher = DISPATCH.read_text(encoding='utf-8').replace('parse_qs', 'parse_qsl')
        shape = parameter_shape(dispatcher=dispatcher)
        _fn, values = transformed_values(shape)
        self.assertFalse(any(value.kind.startswith('rule_parameter_') for value in values))

    def test_headers_ordinary_dict_and_unknown_fields_do_not_mint_parameter_access(self):
        for initializer in ('envelope.headers', '{"leaf": ["printed.txt"]}', 'envelope.unparsed'):
            with self.subTest(initializer=initializer):
                shape = parameter_shape(initializer=initializer)
                _fn, values = transformed_values(shape)
                self.assertFalse(any(value.kind.startswith('rule_parameter_') for value in values))

    def test_reassignment_member_write_and_parameter_shadow_do_not_reuse_old_identity(self):
        for statements in ('values = {"leaf": ["printed.txt"]}',
                           'values["leaf"] = ["printed.txt"]', 'values.get = ordinary', 'envelope = None'):
            with self.subTest(statements=statements):
                shape = parameter_shape('values.get("leaf", "/")[0]', statements=statements)
                _fn, values = transformed_values(shape)
                self.assertFalse(any(value.kind == 'rule_parameter_access' for value in values))

    def test_keyword_get_unsupported_member_and_nested_nonmap_get_remain_unproved(self):
        for expression in ('values.get("leaf", default="/")[0]', 'values.getlist("leaf")[0]',
                           'values["leaf"].get("item")', 'ordinary.get("leaf", "/")[0]'):
            with self.subTest(expression=expression):
                shape = parameter_shape(expression)
                plan = ParameterBindings(shape.bindings).access(shape.original, shape.leaf)
                self.assertIsNone(plan)
                _fn, values = transformed_values(shape)
                # 不假装已经完成全局reach；只看此最外层是否被误授专属读取。
                outer = next(value for value in values if value.id == shape.original.id)
                self.assertNotEqual(outer.kind, 'rule_parameter_access')

    def test_parameter_shadow_does_not_replay_same_spelled_assignment(self):
        shape = parameter_shape(shadow=True)
        _fn, values = transformed_values(shape)
        outer = next(value for value in values if value.id == shape.original.id)
        self.assertNotEqual(outer.kind, 'rule_parameter_access')

    def test_two_root_reads_share_authority_and_alias_does_not_remint(self):
        shape = parameter_shape(statements='other = envelope.params')
        helper = ParameterBindings(shape.bindings)
        original_alias = shape.original.args[0].args[0]
        self.assertEqual(original_alias.kind, 'name')
        self.assertTrue(helper.container(original_alias, shape.leaf))
        self.assertIsNone(helper.container_identity(original_alias, shape.leaf))
        _fn, values = transformed_values(shape)
        carriers = [value for value in values if value.kind == 'rule_parameter_container']
        self.assertEqual(len(carriers), 2)
        self.assertNotEqual(carriers[0].id, carriers[1].id)
        self.assertEqual(carriers[0].labels, carriers[1].labels)

    def test_different_proven_field_or_request_class_set_has_different_authority(self):
        base = parameter_shape()
        _fn, values = transformed_values(base)
        base_id = next(value for value in values if value.kind == 'rule_parameter_container').labels[1]
        driver = DISPATCH.read_text(encoding='utf-8').replace('        current.params = parse_qs(parsed.query)',
            '        current.params = parse_qs(parsed.query)\n        current.extras = parse_qs(parsed.query)')
        fields = parameter_shape(statements='other = envelope.extras', dispatcher=driver)
        _fn, values = transformed_values(fields)
        self.assertEqual(len({value.labels[1] for value in values if value.kind == 'rule_parameter_container'}), 2)
        driver = DISPATCH.read_text(encoding='utf-8') + '''
class SecondHandler(BaseHTTPRequestHandler):
    def do_GET(current):
        parsed = urlparse(current.path)
        current.params = parse_qs(parsed.query)
        return PreviewLedger().execute(current)
secondary = HTTPServer(("localhost", 1), SecondHandler)
'''
        classes = parameter_shape(dispatcher=driver)
        _fn, values = transformed_values(classes)
        family_id = next(value for value in values if value.kind == 'rule_parameter_container').labels[1]
        self.assertNotEqual(base_id, family_id)
