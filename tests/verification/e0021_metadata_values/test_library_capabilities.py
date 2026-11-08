"""E21库能力与普通值、quote_plus的原创作者检查；不执行资料/quote/目标。"""
from dataclasses import replace
import ast
from hashlib import sha256
import unittest

from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.config_inputs import AuxiliaryConfig
from security_engine.rules.library_bindings import LibraryBindings
from security_engine.rules.library_capabilities import LibraryCapabilities, quote_plus_shape
from security_engine.rules.python_slots import SlotBindings
from security_engine.semantics.domain import Value
from security_engine.semantics.ir import Program
from security_engine.semantics.limits import Budget
from verification.e0020_parameter_identity.test_library_boundaries import (
    LibraryOriginalFixture, fixture, library, save, jar_and_morsel, DISPATCH, OPERATIONS)


class CapabilityOriginalFixture(LibraryOriginalFixture):
    """只补本轮条件别名的真实IR，不把不支持AST造成的早停当逃逸守卫成功。"""
    def expression(self, node):
        if isinstance(node, ast.IfExp):
            parts = tuple(self.expression(value) for value in (node.test, node.body, node.orelse))
            self.unit.origin = self.origin(node)
            result = self.unit.x('conditional', *parts)
        elif isinstance(node, ast.BoolOp):
            parts = tuple(self.expression(value) for value in node.values)
            self.unit.origin = self.origin(node)
            result = self.unit.x('logical', *parts, name='and' if isinstance(node.op, ast.And) else 'or')
        else:
            return super().expression(node)
        self.ir_nodes[id(node)] = result
        return result


def context(expression='http.cookies.SimpleCookie()', *, prefix='import http.cookies\n', statements=()):
    workers = prefix + OPERATIONS.replace('READ_EXPRESSION', expression)
    if statements:
        workers = workers.replace('        values = envelope.params',
            '        values = envelope.params\n' + '\n'.join('        ' + line for line in statements), 1)
    builders = (CapabilityOriginalFixture('story/tasks.py', workers),
                CapabilityOriginalFixture('story/dispatcher.py', DISPATCH.read_text(encoding='utf-8')))
    built = [builder.build() for builder in builders]
    units = tuple(row[0] for row in built)
    raw = b'<attacks><attack><class>LeafPreview</class></attack><attack><class>SummaryPreview</class></attack></attacks>'
    config = AuxiliaryConfig('settings/views.xml', raw, sha256(raw).hexdigest())
    bound = ModelBindings(Program(tuple(unit.finish() for unit in units)), catalogue(), Budget(),
                          {unit.path: facts for unit, facts in built}, auxiliary_configs=(config,))
    function = bound.functions[builders[0].methods[('LeafPreview', 'preview')]]
    returned = next(statement for statement in function.body if statement.kind == 'return')
    return bound, function, returned.expressions[0].args[1]


def producer_plan(expression='http.cookies.SimpleCookie()', *, prefix='import http.cookies\n'):
    bound, function, original = context(expression, prefix=prefix)
    return LibraryBindings(bound, SlotBindings(bound)).plan(original, function)


def observed_argument(bound):
    module = bound.functions[bound.units['story/tasks.py'].module_id]
    return next(expression.args[1] for statement in module.body
                for expression in bound.python_http._expressions(statement)
                if expression.kind == 'call' and expression.args and expression.args[0].kind == 'name'
                and expression.args[0].name == 'observe')


def quote_node(unit, text, *, extras=(), names=('string',)):
    return unit.x('rule_library_value', unit.name('guard'), text, *extras,
                  labels=('library-v1', 'quote_plus', *names))


class LibraryCapabilityBindingChecks(unittest.TestCase):
    def test_known_http_status_member_consumption_keeps_cookie_identity_without_package_wildcard(self):
        for member in ('OK', 'BAD_REQUEST', 'EARLY_HINTS', 'NETWORK_AUTHENTICATION_REQUIRED'):
            with self.subTest(member=member):
                prefix = 'import http.cookies\nfrom http import HTTPStatus\nobserve(HTTPStatus.' + member + ')\n'
                bound, function, original = context(prefix=prefix)
                capability = LibraryCapabilities(bound)
                self.assertEqual(capability.category(observed_argument(bound), bound.functions[bound.units['story/tasks.py'].module_id]), 'value')
                self.assertTrue(capability.intact('http.cookies.SimpleCookie'))
                self.assertIsNotNone(LibraryBindings(bound, SlotBindings(bound)).plan(original, function))

    def test_known_enum_value_aliases_are_values_not_module_aliases(self):
        prefix = ('import http.cookies\nfrom http import HTTPStatus\n'
                  'first = HTTPStatus.OK\nsecond = first\nobserve(second)\n')
        bound, _function, _original = context(prefix=prefix)
        module = bound.functions[bound.units['story/tasks.py'].module_id]
        capability = LibraryCapabilities(bound)
        self.assertEqual(capability.category(observed_argument(bound), module), 'value')
        self.assertTrue(capability.intact('http.cookies.SimpleCookie'))

    def test_real_module_constructor_function_class_and_unknown_member_escapes_remain_rejected(self):
        for reference in ('http', 'http.cookies', 'http.cookies.SimpleCookie', 'http.cookies.Morsel',
                          'HTTPStatus', 'HTTPStatus.NOT_A_REAL_STATUS'):
            with self.subTest(reference=reference):
                prefix = 'import http.cookies\nfrom http import HTTPStatus\nobserve(' + reference + ')\n'
                self.assertIsNone(producer_plan(prefix=prefix))

    def test_module_field_alias_and_second_alias_escape_or_write_are_not_scalar_values(self):
        for body in ('first = http.cookies\nobserve(first)\n',
                     'first = http.cookies\nsecond = first\nobserve(second)\n',
                     'first = http.cookies\nsecond = first\nsecond.SimpleCookie = ordinary\n'):
            with self.subTest(body=body):
                self.assertIsNone(producer_plan(prefix='import http.cookies\n' + body))

    def test_library_capability_inside_explicit_container_is_not_hidden_by_a_dict_wrapper(self):
        self.assertIsNone(producer_plan(prefix='import http.cookies\nobserve({"module": http.cookies})\n'))

    def test_alias_containers_conditionals_cycles_or_ambiguous_definitions_cannot_hide_capabilities(self):
        for body in ('bundle = [http.cookies]\nobserve(bundle)\n',
                     'bundle = {"module": http.cookies}\nsecond = bundle\nobserve(second)\n',
                     'bundle = {"module": [http.cookies]}\nsecond = bundle\nobserve(second)\n',
                     'bundle = {"class": [HTTPStatus]}\nsecond = bundle\nobserve(second)\n',
                     'choose = True\nbundle = [http.cookies] if choose else [HTTPStatus.OK]\nobserve(bundle)\n',
                     'bundle = [HTTPStatus.OK]\nbundle = [http.cookies]\nobserve(bundle)\n',
                     'bundle = [http.cookies]\nsecond = bundle\nbundle = second\nobserve(second)\n',
                     'bundle = [http.cookies]\nbundle[0].SimpleCookie = ordinary\n',
                     'class Holder:\n    pass\nholder = Holder()\nholder.cap = http.cookies\nobserve(holder.cap)\n'):
            with self.subTest(body=body):
                self.assertIsNone(producer_plan(prefix='import http.cookies\nfrom http import HTTPStatus\n' + body))
        self.assertIsNone(producer_plan('re.sub("Printed", "", "Printed note")',
            prefix='import re\nbundle = {"function": [re.sub]}\nsecond = bundle\nobserve(second)\n'))

    def test_alias_containers_of_known_status_values_do_not_create_false_capability_escapes(self):
        for body in ('bundle = [HTTPStatus.OK]\nsecond = bundle\nobserve(second)\n',
                     'choose = True\nbundle = [HTTPStatus.OK] if choose else [HTTPStatus.BAD_REQUEST]\nobserve(bundle)\n',
                     'bundle = [HTTPStatus.OK]\nbundle = [HTTPStatus.BAD_REQUEST]\nobserve(bundle)\n',
                     'class Holder:\n    pass\nholder = Holder()\nholder.status = HTTPStatus.OK\nobserve(holder.status)\n'):
            with self.subTest(body=body):
                self.assertIsNotNone(producer_plan(prefix='import http.cookies\nfrom http import HTTPStatus\n' + body))

    def test_http_status_member_or_parent_mutation_revokes_cookie_protocol(self):
        for body in ('HTTPStatus.OK = ordinary\n', 'HTTPStatus = ordinary\nobserve(HTTPStatus.OK)\n',
                     'setattr(HTTPStatus, "OK", ordinary)\n', 'setattr(HTTPStatus.OK, "phrase", "Printed")\n'):
            with self.subTest(body=body):
                self.assertIsNone(producer_plan(prefix='import http.cookies\nfrom http import HTTPStatus\n' + body))

    def test_fake_http_status_class_is_not_promoted_from_its_name_or_numeric_member(self):
        prefix = ('import http.cookies\nclass HTTPStatus:\n    OK = 200\nobserve(HTTPStatus.OK)\n')
        bound, _function, _original = context(prefix=prefix)
        capability = LibraryCapabilities(bound)
        module = bound.functions[bound.units['story/tasks.py'].module_id]
        self.assertNotEqual(capability.category(observed_argument(bound), module), 'value')

    def test_proved_http_request_field_alias_does_not_turn_into_a_library_module(self):
        bound, function, original = context(statements=('forwarded = envelope.params', 'observe(forwarded)'))
        alias = next(target for statement in function.body for target in statement.targets
                     if target.kind == 'name' and target.name == 'forwarded')
        self.assertEqual(bound.qualify(alias, function), 'http.server.request.parameters')
        self.assertEqual(LibraryCapabilities(bound).category(alias, function), 'nonlibrary')
        self.assertIsNotNone(LibraryBindings(bound, SlotBindings(bound)).plan(original, function))

    def test_quote_plus_shape_keeps_original_argument_order_and_exact_stdlib_identity(self):
        expression = 'urllib.parse.quote_plus("Printed note", errors="replace", safe="/", encoding="utf-8")'
        bound, function, original = context(expression, prefix='import urllib.parse\n')
        shape = quote_plus_shape(bound, original, function, capabilities=LibraryCapabilities(bound))
        self.assertIsNotNone(shape)
        self.assertEqual(shape.arguments, original.args[1:])
        self.assertEqual(shape.argument_names, ('string', 'errors', 'safe', 'encoding'))
        self.assertEqual(shape.text, original.args[1])
        self.assertEqual(shape.errors, original.args[2])
        self.assertEqual(shape.safe, original.args[3])
        self.assertEqual(shape.encoding, original.args[4])
        self.assertEqual(shape.guard.kind, 'name')
        plan = LibraryBindings(bound, SlotBindings(bound)).plan(original, function)
        self.assertIsNotNone(plan)
        self.assertEqual(plan.labels, ('library-v1', 'quote_plus', *shape.argument_names))

    def test_quote_plus_wrong_shadowed_or_escaped_library_does_not_gain_pure_shape(self):
        for prefix in ('import urllib.parse\nurllib.parse.quote_plus = ordinary\n',
                       'import urllib.parse\nforwarded = urllib.parse\nobserve(forwarded)\n',
                       'import urllib.parse\nforwarded = urllib.parse.quote_plus\nobserve(forwarded)\n'):
            with self.subTest(prefix=prefix):
                bound, function, original = context('urllib.parse.quote_plus("Printed note")', prefix=prefix)
                self.assertIsNone(quote_plus_shape(bound, original, function))

    def test_quote_plus_spread_duplicate_or_unknown_keyword_is_not_normalized_away(self):
        bound, function, original = context('urllib.parse.quote_plus("Printed", safe="/", encoding="utf8")',
                                            prefix='import urllib.parse\n')
        # 纯IR协议反例，不冒充生产lower已经运行过含展开或重复关键字的源码。
        for labels in (('', '*', 'encoding'), ('', 'safe', 'safe'), ('', 'unknown', 'encoding')):
            with self.subTest(labels=labels):
                self.assertIsNone(quote_plus_shape(bound, replace(original, labels=labels), function))

    def test_quote_plus_nonliteral_or_custom_codec_options_and_callbacks_are_not_pure(self):
        for arguments in ('"Printed", encoding=selected', '"Printed", encoding="printed-codec"',
                          '"Printed", errors="printed-handler"', '"Printed", safe=selected',
                          '"Printed", encoding=None'):
            with self.subTest(arguments=arguments):
                bound, function, original = context('urllib.parse.quote_plus(' + arguments + ')',
                    prefix='import urllib.parse\nselected = "utf8"\n')
                self.assertIsNone(quote_plus_shape(bound, original, function))

    def test_codec_registration_or_codec_capability_escape_revokes_quote_purity(self):
        for body in ('codecs.register(ordinary)\n', 'codecs.register_error("printed", ordinary)\n',
                     'observe(codecs)\n', 'forwarded = codecs.register_error\nobserve(forwarded)\n'):
            with self.subTest(body=body):
                bound, function, original = context('urllib.parse.quote_plus("Printed note")',
                    prefix='import urllib.parse\nimport codecs\n' + body)
                self.assertIsNone(quote_plus_shape(bound, original, function))

    def test_possible_codec_installer_callee_via_conditional_multiple_definitions_or_container_revokes_quote(self):
        for body in ('choice = True\ninstaller = codecs.register_error if choice else ordinary\ninstaller("replace", callback)\n',
                     'choice = True\nif choice:\n    installer = codecs.register_error\nelse:\n    installer = ordinary\ninstaller("replace", callback)\n',
                     'installers = [codecs.register_error]\ninstallers[0]("replace", callback)\n'):
            with self.subTest(body=body):
                bound, function, original = context('urllib.parse.quote_plus("Printed note")',
                    prefix='import urllib.parse\nimport codecs\n' + body)
                self.assertIsNone(quote_plus_shape(bound, original, function))


class QuotePlusValueChecks(unittest.TestCase):
    def test_quote_plus_plain_string_keeps_source_and_encoding_exception_without_sanitizer_guarantee(self):
        unit, fn, evaluator = fixture()
        text = save(unit, fn, evaluator, 'plain_text', Value(types=frozenset(('str',)),
            sources=frozenset(('source:author-printed-note',)), unknowns=frozenset(('author_prior_value_gap',))))
        result = evaluator.eval(quote_node(unit, text))
        self.assertEqual(result.types, frozenset(('str',)))
        self.assertIn('source:author-printed-note', result.sources)
        self.assertIn('author_prior_value_gap', result.unknowns)
        self.assertFalse(result.guarantees)
        self.assertFalse(result.points)
        self.assertTrue(evaluator.exceptional.reachable)

    def test_quote_plus_supported_literal_options_do_not_escape_unrelated_cookie_objects(self):
        unit, fn, evaluator, jar, _jar_ref, _morsel, _morsel_ref = jar_and_morsel()
        text = save(unit, fn, evaluator, 'plain_text', Value(types=frozenset(('str',))))
        result = evaluator.eval(quote_node(unit, text, extras=(unit.literal('/'), unit.literal('ascii'), unit.literal('strict')),
                                          names=('string', 'safe', 'encoding', 'errors')))
        self.assertEqual(result.types, frozenset(('str',)))
        self.assertTrue(all(not dict(evaluator.state.heap)[point].escaped for point in jar.points))

    def test_quote_plus_custom_string_or_bytes_input_keeps_unknown_effect_and_points(self):
        for supplied in (Value(types=frozenset(('bytes',))), Value(types=frozenset(('str',)), points=frozenset(('*',)))):
            with self.subTest(supplied=supplied):
                unit, fn, evaluator, jar, _jar_ref, _morsel, _morsel_ref = jar_and_morsel()
                text = save(unit, fn, evaluator, 'plain_text', supplied)
                result = evaluator.eval(quote_node(unit, text))
                self.assertTrue(result.unknowns)
                self.assertTrue(result.points)
                self.assertTrue(all(dict(evaluator.state.heap)[point].escaped for point in jar.points))

    def test_quote_plus_forged_custom_codec_literal_is_not_a_pure_runtime_conversion(self):
        unit, _fn, evaluator, jar, _jar_ref, _morsel, _morsel_ref = jar_and_morsel()
        result = evaluator.eval(quote_node(unit, unit.literal('Printed'), extras=(unit.literal('printed-codec'),),
                                          names=('string', 'encoding')))
        self.assertTrue(result.unknowns)
        self.assertTrue(result.points)
        self.assertTrue(all(dict(evaluator.state.heap)[point].escaped for point in jar.points))

    def test_quote_plus_argument_certain_error_stops_before_normal_result(self):
        unit, _fn, evaluator = fixture()
        result = evaluator.eval(quote_node(unit, unit.name('missing_text')))
        self.assertFalse(evaluator.normal)
        self.assertTrue(result.unknowns)
        self.assertNotEqual(result.types, frozenset(('str',)))

    def test_cookie_content_top_and_backing_jar_escape_remain_unresolved_after_capability_fix(self):
        unit, _fn, evaluator, jar, _jar_ref, _morsel, morsel_ref = jar_and_morsel()
        value = evaluator.eval(library(unit, 'morsel_value', morsel_ref))
        self.assertIn('*', value.sources)
        self.assertIn('cookie_content_provenance_unresolved', value.unknowns)
        evaluator.unknown_effect('author_opaque_cookie_consumer', (jar,))
        dirty = evaluator.eval(library(unit, 'morsel_value', morsel_ref))
        self.assertTrue(dirty.points)
        self.assertTrue(dirty.unknowns)
        self.assertNotEqual(dirty.types, frozenset(('str',)))


if __name__ == '__main__':
    unittest.main()
