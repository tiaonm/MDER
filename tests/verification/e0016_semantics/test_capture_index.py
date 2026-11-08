"""模块const捕获仅给语法候选；证明纯度/真实求值仍属规则层，不代替原生效果。"""
from dataclasses import replace
import unittest

from security_engine.semantics.bindings import Resolver
from security_engine.semantics.ir import Diagnostic, Program
from security_engine.semantics.limits import Budget
from security_engine.semantics.static_exports import StaticExports
from verification.security_engine_v2.e0007.support import Unit


def index(unit, state='complete', diagnostics=()):
    lowered = replace(unit.finish(state), diagnostics=tuple(diagnostics))
    resolver = Resolver(Program((lowered,)), Budget())
    return StaticExports(resolver), resolver


def shape(role='const', *, after=False, shadow=False):
    u = Unit('capture-ledger.js', 'javascript')
    value = u.call(u.member(u.name('directoryOps'), 'join'), u.name('__dirname'), u.literal('records'))
    declaration = u.assign('BASE_ROOT', value)
    u.body[-1] = replace(declaration, labels=(role,))
    child = u.define('renderDocument', ('BASE_ROOT',) if shadow else (),
                     (u.stmt('return', (u.name('BASE_ROOT'),)),))
    if after:
        u.body[:] = [u.body[1], u.body[0]]
    return u, child, declaration, value


class CaptureIndexTests(unittest.TestCase):
    def test_unique_prior_const_exposes_original_expression_owner_and_origin(self):
        u, child, declaration, value = shape()
        links, resolver = index(u)
        found = links.capture_initializer(child, 'BASE_ROOT')
        self.assertIsNotNone(found)
        self.assertEqual(found, (value, resolver.functions[u.module], declaration.origin))
        # 索引从不把调用冒充已执行值或来源；规则层必须另核directoryOps的身份。
        self.assertEqual(found[0].kind, 'call')
        self.assertEqual(found[0].args[0].args[0].name, 'directoryOps')

    def test_actual_parameter_shadow_does_not_fall_back_to_module_const(self):
        u, child, _, _ = shape(shadow=True)
        links, _ = index(u)
        self.assertIsNone(links.capture_initializer(child, 'BASE_ROOT'))

    def test_const_after_creation_retains_tdz_unknown(self):
        u, child, _, _ = shape(after=True)
        links, _ = index(u)
        self.assertIsNone(links.capture_initializer(child, 'BASE_ROOT'))

    def test_let_and_var_are_not_stable_lexical_capture(self):
        for role in ('let', 'var'):
            with self.subTest(role=role):
                u, child, _, _ = shape(role)
                links, _ = index(u)
                self.assertIsNone(links.capture_initializer(child, 'BASE_ROOT'))

    def test_explicit_second_module_write_is_not_recovered(self):
        u, child, _, _ = shape()
        u.write(u.name('BASE_ROOT'), u.literal('changed'))
        links, _ = index(u)
        self.assertIsNone(links.capture_initializer(child, 'BASE_ROOT'))

    def test_nested_function_write_invalidates_const_candidate(self):
        u, child, _, _ = shape()
        write = u.stmt('eval', (u.x('assign_expr', u.name('BASE_ROOT'), u.literal('changed')),))
        u.define('replaceCaptured', (), (write,))
        links, _ = index(u)
        self.assertIsNone(links.capture_initializer(child, 'BASE_ROOT'))

    def test_conditional_const_declaration_is_not_proved_initialized(self):
        u, child, declaration, _ = shape()
        u.body[0] = u.stmt('if', (u.name('featureToggle'),), body=(declaration,))
        links, _ = index(u)
        self.assertIsNone(links.capture_initializer(child, 'BASE_ROOT'))

    def test_nested_capture_uses_real_parent_creation_chain(self):
        u, child, declaration, value = shape()
        inner = replace(child, id='capture-ledger.js:function:innerView', name='innerView', parent=child.id)
        u.functions.append(inner)
        links, resolver = index(u)
        found = links.capture_initializer(inner.id, 'BASE_ROOT')
        self.assertEqual(found, (value, resolver.functions[u.module], declaration.origin))

    def test_local_block_shadow_uses_supplied_scope(self):
        u, child, _, _ = shape()
        local = u.stmt('declare', (u.literal('local'),), (u.name('BASE_ROOT'),), labels=('const',))
        block = u.stmt('block', body=(local, u.stmt('return', (u.name('BASE_ROOT'),))))
        child = replace(child, body=(block,))
        u.functions[0] = child
        links, _ = index(u)
        self.assertIsNone(links.capture_initializer(child, 'BASE_ROOT', block.id))

    def test_module_function_or_external_name_is_not_a_capture(self):
        u, child, _, _ = shape()
        links, resolver = index(u)
        self.assertIsNone(links.capture_initializer(resolver.functions[u.module], 'BASE_ROOT'))
        self.assertIsNone(links.capture_initializer(child, 'missingRoot'))

    def test_missing_or_ambiguous_creation_is_not_assumed(self):
        u, child, _, _ = shape()
        u.body.append(u.stmt('eval', (u.x('function', name=child.id),)))
        links, _ = index(u)
        self.assertIsNone(links.capture_initializer(child, 'BASE_ROOT'))
        u, child, _, _ = shape()
        u.body.pop()
        links, _ = index(u)
        self.assertIsNone(links.capture_initializer(child, 'BASE_ROOT'))

    def test_resource_partial_not_confused_with_unrelated_unsupported_expression(self):
        u, child, _, _ = shape()
        links, _ = index(u, 'partial')
        self.assertIsNotNone(links.capture_initializer(child, 'BASE_ROOT'))
        for reason in ('parse_lower_deadline', 'diagnostic_limit', 'javascript_parse_failed'):
            with self.subTest(reason=reason):
                links, _ = index(u, 'partial', (Diagnostic(reason, u.origin),))
                self.assertIsNone(links.capture_initializer(child, 'BASE_ROOT'))

    def test_non_js_and_failed_units_are_not_recovered(self):
        u, child, _, _ = shape()
        links, _ = index(u, 'failed')
        self.assertIsNone(links.capture_initializer(child, 'BASE_ROOT'))
        u = Unit('capture-ledger.py', 'python')
        u.assign('BASE_ROOT', u.literal('records'))
        fn = u.define('renderDocument', (), (u.stmt('return', (u.name('BASE_ROOT'),)),))
        links, _ = index(u)
        self.assertIsNone(links.capture_initializer(fn, 'BASE_ROOT'))


if __name__ == '__main__':
    unittest.main()
