"""E20必要stdlib协议边界：原创AST/直接IR，不运行资料或真实库操作。"""
import ast
from hashlib import sha256
import unittest

from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.config_inputs import AuxiliaryConfig
from security_engine.rules.library_bindings import LibraryBindings
from security_engine.rules.library_values import evaluate_library
from security_engine.rules.python_slots import SlotBindings
from security_engine.rules.slot_values import evaluate_slot
from security_engine.semantics.bindings import Resolver
from security_engine.semantics.domain import State, Value
from security_engine.semantics.ir import Program
from security_engine.semantics.limits import Budget
from security_engine.semantics.models import Registry
from security_engine.semantics.transfer import Evaluator
from verification.e0019_parameter_carrier.test_parameter_bindings import ParameterFixture, DISPATCH, OPERATIONS
from verification.security_engine_v2.e0007.support import Unit, program


class LibraryOriginalFixture(ParameterFixture):
    """补本资料需要的内建set形状，避免AST是set而IR落unknown导致假负例。"""
    def expression(self, node):
        if isinstance(node, ast.Set):
            parts = tuple(self.expression(value) for value in node.elts)
            self.unit.origin = self.origin(node)
            value = self.unit.x('set', *parts)
            self.ir_nodes[id(node)] = value
            return value
        return super().expression(node)


def bound_program(expression, driver, *, worker_prefix='', worker_statements=()):
    workers = worker_prefix + OPERATIONS.replace('READ_EXPRESSION', expression)
    if worker_statements:
        workers = workers.replace('        values = envelope.params',
            '        values = envelope.params\n' + '\n'.join('        ' + line for line in worker_statements), 1)
    first, second = (LibraryOriginalFixture(path, text) for path, text in
                     (('story/tasks.py', workers), ('story/dispatcher.py', driver)))
    a, af = first.build(); b, bf = second.build()
    raw = b'<attacks><attack><class>LeafPreview</class></attack><attack><class>SummaryPreview</class></attack></attacks>'
    config = AuxiliaryConfig('settings/views.xml', raw, sha256(raw).hexdigest())
    bound = ModelBindings(Program((a.finish(), b.finish())), catalogue(), Budget(),
                          {a.path: af, b.path: bf}, auxiliary_configs=(config,))
    function = bound.functions[first.methods[('LeafPreview', 'preview')]]
    returned = next(statement for statement in function.body if statement.kind == 'return')
    original = returned.expressions[0].args[1]
    return bound, function, original


def bound_plan(expression, driver, *, worker_prefix=''):
    bound, function, original = bound_program(expression, driver, worker_prefix=worker_prefix)
    return LibraryBindings(bound, SlotBindings(bound)).plan(original, function)


def cli_plan(*, argument='"--level", type=int, default=7', constructor='', prelude='',
             future=False, conditional=False, between=''):
    """在既有原创注册HTTP结构后添加CLI事实，始终保留原派发/参数初始化。"""
    registration = 'parser.add_argument(' + argument + ')'
    if conditional:
        registration = 'if external_choice:\n    ' + registration
    parts = ['import argparse', 'import os', prelude,
             'parser = argparse.ArgumentParser(' + constructor + ')']
    if not future:
        parts.append(registration)
    parts.append('arguments = parser.parse_args()')
    if future:
        parts.append(registration)
    if between:
        parts.append(between)
    parts.append('server.RequestHandlerClass.rating = arguments.level')
    driver = DISPATCH.read_text(encoding='utf-8') + '\n' + '\n'.join(parts) + '\n'
    return bound_plan('envelope.rating', driver)


def library_plan(expression, *, prefix=''):
    # 表达式位于workers模块，库import/mutation/escape也必须在同一模块；
    # 不能让正例缺import、反例靠未绑定而假装守卫生效。
    driver = DISPATCH.read_text(encoding='utf-8')
    return bound_plan(expression, driver, worker_prefix=prefix)


class LibraryEvaluator(Evaluator):
    def eval(self, expression, depth=0):
        result = evaluate_library(self, expression, depth)
        if result is None:
            result = evaluate_slot(self, expression, depth)
        return super().eval(expression, depth) if result is None else result


def fixture():
    unit = Unit('author_library_boundaries.py')
    fn = unit.define('review', ('guard', 'jar', 'morsel', 'plain_text', 'replacement', 'pattern'), ())
    budget, evidence = Budget(), {}
    resolver = Resolver(program(unit), budget)
    state = State(True).put(resolver.cell(fn.id, 'guard'), Value(types=frozenset(('object',))))
    evaluator = LibraryEvaluator(fn, resolver, Registry(()), budget, state, fn.id, (), None, evidence)
    return unit, fn, evaluator


def save(unit, fn, evaluator, name, value):
    # 必须用真实本地参数单元，避免unknown_effect扰动external cell掩盖jar→Morsel依赖缺口。
    evaluator.state = evaluator.state.put(evaluator.resolver.cell(fn.id, name, for_write=True), value)
    return unit.name(name)


def library(unit, mode, *arguments):
    return unit.x('rule_library_value', *arguments, labels=('library-v1', mode))


def jar_and_morsel():
    unit, fn, evaluator = fixture()
    jar = evaluator.eval(library(unit, 'cookie_new', unit.name('guard')))
    jar_ref = save(unit, fn, evaluator, 'jar', jar)
    morsel = evaluator.eval(library(unit, 'cookie_item', jar_ref, unit.literal('edition')))
    morsel_ref = save(unit, fn, evaluator, 'morsel', morsel)
    return unit, fn, evaluator, jar, jar_ref, morsel, morsel_ref


class LibraryBindingBoundaryChecks(unittest.TestCase):
    def test_optional_integer_without_default_or_required_does_not_erase_none(self):
        self.assertIsNone(cli_plan(argument='"--level", type=int'))

    def test_explicit_none_and_arbitrary_object_defaults_do_not_become_integer(self):
        for default in ('None', '[]', 'object()'):
            with self.subTest(default=default):
                self.assertIsNone(cli_plan(argument='"--level", type=int, default=' + default))

    def test_getenv_without_fallback_cannot_supply_nonoptional_integer_default(self):
        self.assertIsNone(cli_plan(argument='"--level", type=int, default=os.getenv("AUTHOR_LEVEL")'))

    def test_proven_integer_or_string_default_and_required_option_keep_integer_fact(self):
        for argument in ('"--level", type=int, default=7', '"--level", type=int, default="7"',
                         '"--level", type=int, required=True',
                         '"--level", type=int, default=os.getenv("AUTHOR_LEVEL", 7)'):
            with self.subTest(argument=argument):
                plan = cli_plan(argument=argument)
                self.assertIsNotNone(plan)
                self.assertEqual(plan.labels[1:3], ('scalar', 'int'))

    def test_custom_converter_and_shadowed_builtin_cannot_acquire_integer_fact(self):
        custom = 'def convert(value):\n    return "Printed"'
        self.assertIsNone(cli_plan(argument='"--level", type=convert, default=7', prelude=custom))
        shadow = 'def int(value):\n    return "Printed"'
        self.assertIsNone(cli_plan(prelude=shadow))

    def test_custom_choices_and_user_equality_objects_are_not_silently_accepted(self):
        custom = 'class ChoiceGate:\n    def __contains__(current, value):\n        return True\nchoices = ChoiceGate()'
        self.assertIsNone(cli_plan(argument='"--level", type=int, default=7, choices=choices', prelude=custom))

    def test_finite_builtin_integer_choices_can_support_the_normal_integer_path(self):
        for choices in ('[1, 2, 7]', '{1, 2, 7}', 'range(1, 8)'):
            with self.subTest(choices=choices):
                plan = cli_plan(argument='"--level", type=int, default=7, choices=' + choices)
                self.assertIsNotNone(plan)
                self.assertEqual(plan.labels[1:3], ('scalar', 'int'))

    def test_constructor_global_defaults_or_custom_parents_are_not_ignored(self):
        for constructor in ('argument_default=[]', 'parents=external_parents', 'argument_default=None'):
            with self.subTest(constructor=constructor):
                self.assertIsNone(cli_plan(argument='"--level", type=int', constructor=constructor))

    def test_future_or_conditional_registration_cannot_type_an_earlier_parse(self):
        self.assertIsNone(cli_plan(future=True))
        self.assertIsNone(cli_plan(conditional=True))

    def test_namespace_field_overwrite_before_publication_revokes_integer_fact(self):
        for between in ('arguments.level = "Printed edition"',
                        'forwarded = arguments\nforwarded.level = "Printed edition"',
                        'observe(arguments)', 'setattr(arguments, "level", "Printed edition")'):
            with self.subTest(between=between):
                self.assertIsNone(cli_plan(between=between))

    def test_stdlib_os_name_identity_rejects_source_module_and_api_mutation(self):
        plan = library_plan('os.name', prefix='import os\n')
        self.assertIsNotNone(plan)
        self.assertEqual(plan.labels, ('library-v1', 'os_name'))
        self.assertIsNone(library_plan('os.name', prefix='import os\nos.name = "printed"\n'))

    def test_regex_module_escape_or_member_write_revokes_exact_intrinsic(self):
        for prefix in ('import re\nre.sub = ordinary\n', 'import re\nobserve(re)\n'):
            with self.subTest(prefix=prefix):
                self.assertIsNone(library_plan('re.sub("Printed", "", "Printed note")', prefix=prefix))

    def test_http_cookie_module_field_alias_escape_and_second_alias_write_revoke_intrinsic(self):
        expression = 'http.cookies.SimpleCookie()'
        self.assertIsNotNone(library_plan(expression, prefix='import http.cookies\n'))
        for mutation in ('forwarded = http.cookies\nobserve(forwarded)\n',
                         'forwarded = http.cookies\nsecond = forwarded\nobserve(second)\n',
                         'forwarded = http.cookies\nsecond = forwarded\nsecond.SimpleCookie = ordinary\n'):
            with self.subTest(mutation=mutation):
                self.assertIsNone(library_plan(expression, prefix='import http.cookies\n' + mutation))

    def test_true_os_module_or_regex_function_alias_escape_is_not_exempted_as_scalar(self):
        self.assertIsNotNone(library_plan('os.name', prefix='import os\n'))
        self.assertIsNone(library_plan('os.name', prefix='import os\nforwarded = os\nobserve(forwarded)\n'))
        self.assertIsNone(library_plan('re.sub("Printed", "", "Printed note")',
                                      prefix='import re\nforwarded = re.sub\nobserve(forwarded)\n'))

    def test_actual_request_field_alias_escape_is_not_mistaken_for_http_module_escape(self):
        driver = DISPATCH.read_text(encoding='utf-8')
        bound, function, original = bound_program('http.cookies.SimpleCookie()', driver,
            worker_prefix='import http.cookies\n',
            worker_statements=('forwarded = envelope.params', 'observe(forwarded)'))
        alias = next(target for statement in function.body for target in statement.targets
                     if target.kind == 'name' and target.name == 'forwarded')
        self.assertEqual(bound.qualify(alias, function), 'http.server.request.parameters')
        helper = LibraryBindings(bound, SlotBindings(bound))
        self.assertTrue(helper.intact_library('http.cookies.SimpleCookie'))
        self.assertIsNotNone(helper.plan(original, function))


class LibraryValueBoundaryChecks(unittest.TestCase):
    def test_jar_opaque_after_item_invalidates_saved_morsel_value_without_alias_cell_havoc(self):
        unit, fn, evaluator, jar, _jar_ref, morsel, morsel_ref = jar_and_morsel()
        self.assertTrue(morsel.points)
        evaluator.unknown_effect('author_opaque_jar_consumer', (jar,))
        # local saved morsel本身应仍是原值，证明测试确在检查backing jar而非读到了TOP alias。
        self.assertEqual(evaluator.state.get(evaluator.resolver.cell(fn.id, 'morsel')), morsel)
        result = evaluator.eval(library(unit, 'morsel_value', morsel_ref))
        self.assertTrue(result.unknowns)
        self.assertTrue(result.points)
        self.assertNotEqual(result.types, frozenset(('str',)))

    def test_opaque_morsel_revokes_backing_jar_and_cannot_remint_another_clean_item(self):
        unit, _fn, evaluator, jar, jar_ref, morsel, _morsel_ref = jar_and_morsel()
        evaluator.unknown_effect('author_opaque_morsel_consumer', (morsel,))
        self.assertTrue(all(dict(evaluator.state.heap)[address].escaped for address in jar.points))
        result = evaluator.eval(library(unit, 'cookie_item', jar_ref, unit.literal('edition')))
        self.assertTrue(result.unknowns)
        self.assertNotEqual(result.types, frozenset(('object', 'http.cookies.Morsel')))

    def test_simplecookie_pointer_alone_cannot_be_relabelled_as_a_morsel(self):
        unit, fn, evaluator, jar, _jar_ref, _morsel, _morsel_ref = jar_and_morsel()
        fake = Value(points=jar.points, types=frozenset(('object', 'http.cookies.Morsel')))
        fake_ref = save(unit, fn, evaluator, 'morsel', fake)
        result = evaluator.eval(library(unit, 'morsel_value', fake_ref))
        self.assertTrue(result.unknowns)
        self.assertNotEqual(result.types, frozenset(('str',)))

    def test_real_clean_morsel_value_is_string_but_missing_item_exception_is_preserved(self):
        unit, _fn, evaluator, _jar, _jar_ref, _morsel, morsel_ref = jar_and_morsel()
        result = evaluator.eval(library(unit, 'morsel_value', morsel_ref))
        self.assertEqual(result.types, frozenset(('str',)))
        self.assertFalse(result.points)
        self.assertTrue(evaluator.exceptional.reachable)
        # 类型闭合不等于内容已无来源；尚未建立Cookie内容的精确具名source模型时必须显式TOP。
        self.assertIn('*', result.sources)
        self.assertIn('cookie_content_provenance_unresolved', result.unknowns)

    def test_regex_plain_string_input_retains_real_source_and_possible_regex_exception(self):
        unit, fn, evaluator = fixture()
        text = save(unit, fn, evaluator, 'plain_text', Value(sources=frozenset(('source:author-comment',)),
                                                           types=frozenset(('str',))))
        result = evaluator.eval(library(unit, 're_sub', unit.name('guard'), unit.literal('[A-Za-z]'),
                                        unit.literal(''), text))
        self.assertEqual(result.types, frozenset(('str',)))
        self.assertIn('source:author-comment', result.sources)
        self.assertFalse(result.guarantees)
        self.assertTrue(evaluator.exceptional.reachable)

    def test_regex_callback_replacement_or_custom_string_shape_keeps_opaque_effect(self):
        for role in ('callback', 'custom_text', 'dynamic_pattern'):
            with self.subTest(role=role):
                unit, fn, evaluator, jar, _jar_ref, _morsel, _morsel_ref = jar_and_morsel()
                replacement = unit.literal('')
                text = unit.literal('Printed note')
                pattern = unit.literal('Printed')
                if role == 'callback':
                    replacement = save(unit, fn, evaluator, 'replacement', Value(functions=frozenset(('author.callback',)),
                                                                                 types=frozenset(('function',))))
                elif role == 'custom_text':
                    text = save(unit, fn, evaluator, 'plain_text', Value(points=frozenset(('*',)),
                                                                        types=frozenset(('str',))))
                else:
                    pattern = save(unit, fn, evaluator, 'pattern', Value(types=frozenset(('str',))))
                result = evaluator.eval(library(unit, 're_sub', unit.name('guard'), pattern, replacement, text))
                self.assertTrue(result.unknowns)
                self.assertTrue(result.points)
                self.assertTrue(all(dict(evaluator.state.heap)[address].escaped for address in jar.points))

    def test_prior_definite_abrupt_completion_cannot_create_library_objects_or_types(self):
        unit, _fn, evaluator = fixture()
        evaluator.normal = False
        self.assertIsNone(evaluate_library(evaluator, library(unit, 'cookie_new', unit.name('guard'))))
        self.assertFalse(evaluator.state.heap)


if __name__ == '__main__':
    unittest.main()
