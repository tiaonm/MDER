"""原创良性JS私有IR绑定例；不调用Tree-sitter/目标程序，不冒充原生语法验收。"""
from dataclasses import replace
import unittest

from security_engine.development.catalogue_i3 import catalogue
from verification.security_engine_v2.e0007.support import Unit, bindings


class CommonJsHandlerTests(unittest.TestCase):
    def pair(self, *, register=True, parameter='incoming', ordinary=False, shadow_exports=False):
        handlers = Unit('routes/handlers.js', 'javascript')
        handlers.assign('fs', handlers.call(handlers.name('require'), handlers.literal('node:fs')))
        incoming = handlers.member(handlers.member(handlers.name(parameter), 'query'), 'document')
        use = handlers.call(handlers.member(handlers.name('fs'), 'readFileSync'), incoming)
        function = handlers.define('handler_body', (parameter, 'outgoing'), (handlers.stmt('return', (use,)),))
        handlers.body.pop()  # 真实形态是exports成员中的function表达式，不是另一个函数声明。
        handlers.functions[-1] = replace(function, name='<anonymous>')
        exported = handlers.x('function', name=function.id)
        if shadow_exports:
            write = handlers.stmt('eval', (handlers.x('assign_expr', handlers.member(handlers.name('exports'), 'handler'), exported),))
            handlers.define('ordinary_factory', ('exports',), (write,))
        else:
            handlers.write(handlers.member(handlers.name('exports'), 'handler'), exported)
        app = Unit('app.js', 'javascript')
        app.assign('express', app.call(app.name('require'), app.literal('express')))
        app.assign('application', app.obj() if ordinary else app.call(app.name('express')))
        app.assign('callbacks', app.call(app.name('require'), app.literal('./routes/handlers')))
        callback = app.member(app.name('callbacks'), 'handler')
        if register:
            app.body.append(app.stmt('eval', (app.call(app.member(app.name('application'), 'get'),
                                                       app.literal('/readme'), callback),)))
        return handlers, app, function, use, callback

    def link(self, case):
        b = bindings(*case[:2], catalogue=catalogue())
        b.transform()
        return b

    def has_role(self, linked, function, name='incoming'):
        return linked.resolver.cell(function.id, name) in linked.parameter_roles

    def test_anonymous_named_export_becomes_source_only_through_actual_express_route(self):
        case = self.pair(); b = self.link(case)
        self.assertTrue(self.has_role(b, case[2]))
        self.assertTrue(any(s['function_id'] == case[2].id for s in b.sources.values()))
        self.assertEqual(b.calls[case[3].id]['model']['rule'], 'native.path')

    def test_parameter_spelling_does_not_supply_or_remove_route_identity(self):
        case = self.pair(parameter='context_value'); b = self.link(case)
        self.assertTrue(self.has_role(b, case[2], 'context_value'))
        self.assertTrue(b.sources)

    def test_unregistered_export_with_request_spelling_is_not_framework_input(self):
        case = self.pair(register=False, parameter='request'); b = self.link(case)
        self.assertFalse(self.has_role(b, case[2], 'request'))
        self.assertFalse(b.sources)

    def test_ordinary_call_does_not_act_as_route_registration(self):
        case = self.pair(register=False)
        case[1].body.append(case[1].stmt('eval', (case[1].call(case[4], case[1].obj(), case[1].obj()),)))
        b = self.link(case)
        self.assertFalse(self.has_role(b, case[2])); self.assertFalse(b.sources)

    def test_ordinary_object_get_method_is_not_express_route(self):
        case = self.pair(ordinary=True); b = self.link(case)
        self.assertFalse(self.has_role(b, case[2])); self.assertFalse(b.sources)

    def test_parameter_named_exports_cannot_create_a_commonjs_export(self):
        case = self.pair(shadow_exports=True); b = self.link(case)
        self.assertFalse(self.has_role(b, case[2])); self.assertFalse(b.sources)

    def test_rebound_required_module_does_not_restore_original_handler(self):
        case = self.pair(); case[1].assign('callbacks', case[1].obj()); b = self.link(case)
        self.assertFalse(self.has_role(b, case[2])); self.assertFalse(b.sources)

    def test_replaced_imported_handler_is_not_registered(self):
        case = self.pair(); case[1].write(case[4], case[1].literal('replacement')); b = self.link(case)
        self.assertFalse(self.has_role(b, case[2])); self.assertFalse(b.sources)

    def test_computed_module_member_write_invalidates_static_handler(self):
        case = self.pair()
        case[1].write(case[1].x('field', case[1].name('callbacks'), case[1].name('dynamic_key')), case[1].literal('replacement'))
        b = self.link(case)
        self.assertFalse(self.has_role(b, case[2])); self.assertFalse(b.sources)

    def test_route_function_parameter_reassignment_does_not_gain_source_identity(self):
        case = self.pair()
        case[0].functions[0] = replace(case[0].functions[0], body=(
            case[0].stmt('assign', (case[0].obj(),), (case[0].name('incoming'),)), *case[0].functions[0].body))
        b = self.link(case)
        self.assertFalse(self.has_role(b, case[2])); self.assertFalse(b.sources)


class CommonJsConstructorCapabilityTests(unittest.TestCase):
    def pair(self, *, ordinary=False, named=False, class_member=False):
        model = Unit('models/index.js', 'javascript')
        model.assign('Library', model.call(model.name('require'), model.literal('sequelize')))
        callee = model.member(model.name('Library'), 'Sequelize') if class_member else model.name('Library')
        value = model.obj() if ordinary else model.x('construct', callee, model.literal('development-db'))
        model.assign('connection', value)
        if named:
            model.write(model.member(model.name('exports'), 'connection'), model.name('connection'))
        else:
            model.write(model.member(model.name('module'), 'exports'), model.obj(connection=model.name('connection')))
        app = Unit('routes/app.js', 'javascript')
        app.assign('models', app.call(app.name('require'), app.literal('../models')))
        receiver = app.member(app.name('models'), 'connection')
        query = app.call(app.member(receiver, 'query'), app.literal('SELECT 1'), app.obj())
        app.body.append(app.stmt('eval', (query,)))
        return model, app, receiver, query

    def link(self, case):
        b = bindings(*case[:2], catalogue=catalogue()); b.transform(); return b

    def test_closed_export_object_carries_actual_registered_constructor_instance(self):
        case = self.pair(); b = self.link(case)
        self.assertEqual(b.qualify(case[2], b.functions[case[1].module]), 'sequelize.instance')
        self.assertEqual(b.calls[case[3].id]['target'], 'sequelize.instance.query')
        self.assertEqual(b.calls[case[3].id]['model']['argument'], 0)

    def test_constructor_class_member_identity_is_also_registered(self):
        case = self.pair(class_member=True); b = self.link(case)
        self.assertEqual(b.calls[case[3].id]['target'], 'sequelize.instance.query')

    def test_named_commonjs_export_carries_constructor_identity(self):
        case = self.pair(named=True); b = self.link(case)
        self.assertEqual(b.calls[case[3].id]['target'], 'sequelize.instance.query')

    def test_exported_ordinary_object_with_query_member_is_not_raw_sql_receiver(self):
        case = self.pair(ordinary=True); b = self.link(case)
        self.assertNotIn(case[3].id, b.calls)

    def test_structured_model_operations_are_not_sql_text_interfaces(self):
        case = self.pair()
        calls = [case[1].call(case[1].member(case[2], name), case[1].obj()) for name in ('findAll', 'findOne', 'update')]
        case[1].body.extend(case[1].stmt('eval', (call,)) for call in calls)
        b = self.link(case)
        self.assertTrue(all(call.id not in b.calls for call in calls))

    def test_import_rebinding_is_not_an_instance_alias(self):
        case = self.pair(); case[1].assign('models', case[1].obj()); b = self.link(case)
        self.assertNotIn(case[3].id, b.calls)

    def test_consumer_instance_replacement_does_not_revive_constructor_identity(self):
        case = self.pair(); case[1].write(case[2], case[1].obj()); b = self.link(case)
        self.assertNotIn(case[3].id, b.calls)

    def test_consumer_query_replacement_remains_unknown(self):
        case = self.pair(); case[1].write(case[1].member(case[2], 'query'), case[1].literal('replacement')); b = self.link(case)
        self.assertNotIn(case[3].id, b.calls)

    def test_constructor_instance_member_mutation_in_exporter_is_not_revived(self):
        case = self.pair(); case[0].write(case[0].member(case[0].name('connection'), 'query'), case[0].literal('replacement'))
        b = self.link(case); self.assertNotIn(case[3].id, b.calls)

    def test_dynamic_constructor_instance_mutation_in_exporter_is_not_revived(self):
        case = self.pair(); case[0].write(case[0].x('field', case[0].name('connection'), case[0].name('key')), case[0].literal('replacement'))
        b = self.link(case); self.assertNotIn(case[3].id, b.calls)

    def test_duplicate_exported_member_is_not_a_unique_instance(self):
        case = self.pair(named=True)
        case[0].write(case[0].member(case[0].name('exports'), 'connection'), case[0].obj())
        b = self.link(case); self.assertNotIn(case[3].id, b.calls)

    def test_closed_object_spread_cannot_supply_an_instance(self):
        case = self.pair()
        export_stmt = case[0].body.pop()
        spread = case[0].x('object', case[0].literal('connection'), case[0].name('connection'),
                          case[0].x('unknown', name='dynamic_field'), case[0].name('other'), labels=('pair', 'opaque'))
        assignment = export_stmt.expressions[0]
        case[0].body.append(replace(export_stmt, expressions=(replace(assignment, args=(assignment.args[0], spread)),)))
        b = self.link(case); self.assertNotIn(case[3].id, b.calls)

    def test_unknown_constructor_is_not_recognized_from_local_class_name(self):
        case = self.pair()
        case[0].assign('Library', case[0].obj())
        b = self.link(case); self.assertNotIn(case[3].id, b.calls)
