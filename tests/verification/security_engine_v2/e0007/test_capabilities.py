"""包装器参数、透明返回及未知边界的开发回归；不使用保留评价资料。"""
from dataclasses import replace
import unittest

from security_engine.rules.capabilities import actual_slots
from security_engine.semantics.ir import Parameter
from .support import Unit, bindings


class CapabilityTests(unittest.TestCase):
    def fixture(self, language='python', *, extra_actual=None, keyword=False, mutate=False):
        u = Unit('views.py' if language == 'python' else 'routes.js', language)
        u.import_('django' if language == 'python' else 'express', 'django.http' if language == 'python' else 'express', namespace=True)
        f = u.define('wrapped', ('ctx',))
        value = u.name('request' if language == 'python' else 'req')
        call = u.call(u.name('wrapped'), value, labels=('ctx',) if keyword else ('',))
        handler = u.define('handler', ('request' if language == 'python' else 'req',), (u.stmt('eval', (call,)),))
        if extra_actual is not None:
            u.body.append(u.stmt('eval', (u.call(u.name('wrapped'), extra_actual(u)),)))
        if mutate:
            u.functions[0] = replace(f, body=(u.stmt('assign', (u.literal('rebound'),), (u.name('ctx'),)),))
        return u, f, handler, call

    def test_python_parameter_receives_framework_role(self):
        u, f, _, _ = self.fixture(); b = bindings(u)
        cell = b.resolver.cell(f.id, 'ctx', for_write=True)
        self.assertEqual(b.parameter_roles[cell][0], 'django.request')
        self.assertTrue(b.capability_links.proof[cell])

    def test_javascript_parameter_receives_framework_role(self):
        u, f, _, _ = self.fixture('javascript'); b = bindings(u)
        self.assertEqual(b.parameter_roles[b.resolver.cell(f.id, 'ctx', for_write=True)][0], 'express.request')

    def test_python_keyword_not_position_guessed(self):
        u, f, _, _ = self.fixture(keyword=True); b = bindings(u)
        self.assertEqual(b.parameter_roles[b.resolver.cell(f.id, 'ctx', for_write=True)][0], 'django.request')

    def test_unknown_incoming_blocks_promotion(self):
        u, f, _, _ = self.fixture(extra_actual=lambda u: u.name('other')); b = bindings(u)
        self.assertNotIn(b.resolver.cell(f.id, 'ctx', for_write=True), b.parameter_roles)
        self.assertEqual(b.capability_links.gaps[0].reason, 'framework_parameter_conflicting_or_unknown')

    def test_normal_literal_incoming_blocks_promotion(self):
        u, f, _, _ = self.fixture(extra_actual=lambda u: u.literal('ordinary')); b = bindings(u)
        self.assertNotIn(b.resolver.cell(f.id, 'ctx', for_write=True), b.parameter_roles)

    def test_parameter_reassignment_blocks_promotion(self):
        u, f, _, _ = self.fixture(mutate=True); b = bindings(u)
        self.assertNotIn(b.resolver.cell(f.id, 'ctx', for_write=True), b.parameter_roles)

    def test_unused_similarly_named_parameter_not_framework(self):
        u = Unit('helper.py'); f = u.define('wrapped', ('ctx',)); b = bindings(u)
        self.assertNotIn(b.resolver.cell(f.id, 'ctx', for_write=True), b.parameter_roles)

    def test_multiple_hops_use_fixed_point(self):
        u, f, _, _ = self.fixture()
        leaf = u.define('leaf', ('data',))
        u.functions[0] = replace(f, body=(u.stmt('eval', (u.call(u.name('leaf'), u.name('ctx')),)),))
        b = bindings(u)
        self.assertEqual(b.parameter_roles[b.resolver.cell(leaf.id, 'data', for_write=True)][0], 'django.request')

    def test_cross_file_python_imported_wrapper(self):
        core = Unit('pkg/helpers.py'); f = core.define('wrapped', ('ctx',))
        app = Unit('pkg/views.py'); app.import_('django', 'django.http', namespace=True)
        app.import_('wrapped', 'helpers', 'wrapped', level=1)
        app.define('handler', ('request',), (app.stmt('eval', (app.call(app.name('wrapped'), app.name('request')),)),))
        b = bindings(core, app)
        self.assertEqual(b.parameter_roles[b.resolver.cell(f.id, 'ctx', for_write=True)][0], 'django.request')

    def test_two_distinct_framework_identities_conflict(self):
        u, f, _, _ = self.fixture(); u.import_('flask_request', 'flask', 'request')
        u.body.append(u.stmt('eval', (u.call(u.name('wrapped'), u.name('flask_request')),)))
        b = bindings(u)
        self.assertNotIn(b.resolver.cell(f.id, 'ctx', for_write=True), b.parameter_roles)

    def test_many_callers_do_not_truncate_into_proof(self):
        u, f, handler, _ = self.fixture()
        calls = tuple(u.stmt('eval', (u.call(u.name('wrapped'), u.name('request')),)) for _ in range(33))
        u.functions[1] = replace(handler, body=calls)
        b = bindings(u)
        self.assertNotIn(b.resolver.cell(f.id, 'ctx', for_write=True), b.parameter_roles)
        self.assertTrue(any(g.reason == 'framework_capability_proof_budget' for g in b.capability_links.gaps))

    def test_field_container_capability_transfers(self):
        u, f, h, _ = self.fixture()
        call = u.call(u.name('wrapped'), u.member(u.name('request'), 'GET'))
        u.functions[1] = replace(h, body=(u.stmt('eval', (call,)),))
        b = bindings(u)
        self.assertEqual(b.parameter_roles[b.resolver.cell(f.id, 'ctx', for_write=True)][0], 'django.request.GET')

    def test_transparent_return_parameter_uses_actual(self):
        u, f, h, call = self.fixture()
        u.functions[0] = replace(f, body=(u.stmt('return', (u.name('ctx'),)),))
        b = bindings(u)
        self.assertEqual(b.qualify(call, b.functions[h.id]), 'django.request')

    def test_transparent_return_field(self):
        u, f, h, call = self.fixture()
        u.functions[0] = replace(f, body=(u.stmt('return', (u.member(u.name('ctx'), 'GET'),)),))
        b = bindings(u)
        self.assertEqual(b.qualify(call, b.functions[h.id]), 'django.request.GET')

    def test_return_unrelated_constant_not_framework(self):
        u, f, h, call = self.fixture()
        u.functions[0] = replace(f, body=(u.stmt('return', (u.literal('ordinary'),)),))
        b = bindings(u)
        self.assertIsNone(b.qualify(call, b.functions[h.id]))

    def test_return_with_side_effect_not_transparent(self):
        u, f, h, call = self.fixture()
        u.functions[0] = replace(f, body=(u.stmt('eval', (u.call(u.name('side_effect')),)), u.stmt('return', (u.name('ctx'),))))
        b = bindings(u)
        self.assertIsNone(b.qualify(call, b.functions[h.id]))

    def test_return_dynamic_default_not_evaluated(self):
        u, f, h, call = self.fixture()
        u.functions[0] = replace(f, parameters=(replace(f.parameters[0], default=u.call(u.name('factory'))),), body=(u.stmt('return', (u.name('ctx'),)),))
        b = bindings(u)
        self.assertIsNone(b.qualify(call, b.functions[h.id]))

    def test_recursive_return_not_executed(self):
        u, f, h, call = self.fixture()
        u.functions[0] = replace(f, body=(u.stmt('return', (u.call(u.name('wrapped'), u.name('ctx')),)),))
        b = bindings(u)
        self.assertIsNone(b.qualify(call, b.functions[h.id]))

    def test_proof_conditions_retain_actual_call_identity(self):
        u, f, _, call = self.fixture(); b = bindings(u)
        conditions = b.capability_links.conditions(u.member(u.name('ctx'), 'GET'), b.functions[f.id])
        self.assertTrue(any(call.id in x and u.source.sha256 in x for x in conditions))

    def test_iteration_bound_is_unknown_not_last_round_success(self):
        u = Unit('deep.py'); u.import_('django', 'django.http', namespace=True)
        chain = [u.define('f'+str(i), ('ctx',)) for i in range(10)]
        for i in range(9):
            u.functions[i] = replace(chain[i], body=(u.stmt('eval', (u.call(u.name(chain[i+1].name), u.name('ctx')),)),))
        u.define('handler', ('request',), (u.stmt('eval', (u.call(u.name('f0'), u.name('request')),)),))
        b = bindings(u)
        self.assertNotIn(b.resolver.cell(chain[-1].id, 'ctx', for_write=True), b.parameter_roles)
        self.assertTrue(any(g.reason == 'framework_capability_iteration_limit' for g in b.capability_links.gaps))


class ActualSlotTests(unittest.TestCase):
    def setup_slots(self):
        u = Unit('arguments.py'); f = u.define('f', ('first', 'second'))
        return u, f

    def test_named_order_reversed(self):
        u, f = self.setup_slots(); a, b = u.name('a'), u.name('b')
        self.assertEqual(actual_slots(f, u.call(u.name('f'), b, a, labels=('second', 'first'))), (a, b))

    def test_duplicate_keyword_unknown(self):
        u, f = self.setup_slots()
        self.assertIsNone(actual_slots(f, u.call(u.name('f'), u.name('a'), u.name('b'), labels=('first', 'first'))))

    def test_positional_keyword_collision_unknown(self):
        u, f = self.setup_slots()
        self.assertIsNone(actual_slots(f, u.call(u.name('f'), u.name('a'), u.name('b'), labels=('', 'first'))))

    def test_star_expansion_unknown(self):
        u, f = self.setup_slots()
        self.assertIsNone(actual_slots(f, u.call(u.name('f'), u.name('a'), labels=('*',))))

    def test_positional_only_rejects_named(self):
        u, f = self.setup_slots(); f = replace(f, parameters=(replace(f.parameters[0], kind='positional_only'),))
        self.assertIsNone(actual_slots(f, u.call(u.name('f'), u.name('a'), labels=('first',))))

    def test_keyword_only_does_not_take_positional(self):
        u, f = self.setup_slots(); f = replace(f, parameters=(replace(f.parameters[0], kind='keyword_only'),))
        self.assertIsNone(actual_slots(f, u.call(u.name('f'), u.name('a'))))

    def test_missing_slot_not_framework_default(self):
        u, f = self.setup_slots(); actual = u.name('a')
        self.assertEqual(actual_slots(f, u.call(u.name('f'), actual)), (actual, None))
