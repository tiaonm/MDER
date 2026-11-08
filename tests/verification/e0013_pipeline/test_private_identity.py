"""内部规范类不能由外部包名或普通属性自报；不是依赖存在性检查。"""
import unittest
from security_engine.development.catalogue_i3 import catalogue
from verification.security_engine_v2.e0007.support import Unit, bindings
from . import test_js_links as js_fixture


class PrivateIdentityTests(unittest.TestCase):
    def test_exported_instance_cannot_revive_replaced_constructor_prototype(self):
        f = js_fixture.CommonJsConstructorCapabilityTests(); case = f.pair(class_member=True)
        model = case[0]
        prototype = model.member(model.member(model.name('Library'), 'Sequelize'), 'prototype')
        model.write(model.member(prototype, 'query'), model.literal('replacement'))
        b = f.link(case)
        self.assertNotIn(case[3].id, b.calls)

    def test_computed_prototype_member_replacement_stays_unknown(self):
        f = js_fixture.CommonJsConstructorCapabilityTests(); case = f.pair(class_member=True)
        model = case[0]
        prototype = model.member(model.member(model.name('Library'), 'Sequelize'), 'prototype')
        model.write(model.x('field', prototype, model.name('selected_member')), model.literal('replacement'))
        b = f.link(case)
        self.assertNotIn(case[3].id, b.calls)

    def test_js_external_module_cannot_claim_internal_sequelize_instance(self):
        u = Unit('fake.js', 'javascript')
        u.assign('ordinary', u.call(u.name('require'), u.literal('sequelize.instance')))
        call = u.call(u.member(u.name('ordinary'), 'query'), u.literal('SELECT 1'))
        u.body.append(u.stmt('eval', (call,)))
        b = bindings(u, catalogue=catalogue()); b.transform()
        self.assertNotIn(call.id, b.calls)

    def test_js_plain_instance_property_is_not_a_constructor_result(self):
        u = Unit('fake.js', 'javascript')
        u.assign('library', u.call(u.name('require'), u.literal('sequelize')))
        call = u.call(u.member(u.member(u.name('library'), 'instance'), 'query'), u.literal('SELECT 1'))
        u.body.append(u.stmt('eval', (call,)))
        b = bindings(u, catalogue=catalogue()); b.transform()
        self.assertNotIn(call.id, b.calls)

    def test_js_named_import_does_not_claim_internal_instance(self):
        u = Unit('fake.mjs', 'javascript'); u.import_('ordinary', 'sequelize', 'instance')
        call = u.call(u.member(u.name('ordinary'), 'query'), u.literal('SELECT 1'))
        u.body.append(u.stmt('eval', (call,)))
        b = bindings(u, catalogue=catalogue()); b.transform()
        self.assertNotIn(call.id, b.calls)

    def test_python_external_module_cannot_claim_literal_string_receiver(self):
        u = Unit('fake.py'); u.import_('ordinary', 'builtin.str', 'literal')
        call = u.call(u.member(u.name('ordinary'), 'format'), u.literal('normal'))
        u.body.append(u.stmt('eval', (call,)))
        b = bindings(u, catalogue=catalogue()); b.transform()
        self.assertNotIn(call.id, b.calls)
