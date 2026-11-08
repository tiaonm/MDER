"""原创分支may族的方法实参分区；不让隐式receiver污染其他override或显式第2槽。"""
import unittest

from security_engine.rules.python_http import REQUEST
from verification.e0017_python_flow.test_namespace_dispatch import build_namespace
from verification.e0017_python_flow.test_real_shapes import bind_complex


class ReceiverPartitionAuthorChecks(unittest.TestCase):
    def test_shared_base_function_retains_both_distinct_receiver_subclasses(self):
        shape = build_namespace()
        helper = shape.bindings.python_http.dispatch
        fixture = shape.builders[0]
        method = fixture.methods[('PreviewBase', 'execute')]
        cell = shape.bindings.resolver.cell(method, 'current')
        self.assertEqual(set(helper.parameter_classes.get(cell, ())),
                         {fixture.class_ids[name] for name in ('LeafPreview', 'SummaryPreview')})

    def test_distinct_override_receivers_only_keep_classes_targeting_that_method(self):
        shape = bind_complex('branch')
        helper = shape.bindings.python_http.dispatch
        self.assertTrue(helper.converged)
        fixture = shape.fixtures['reviewkit/render.py']
        for name in ('CataloguePanel', 'PrintedPanel'):
            method = fixture.methods[(name, 'get_content')]
            cell = shape.bindings.resolver.cell(method, 'current')
            with self.subTest(name=name):
                self.assertEqual(helper.parameter_classes.get(cell), (fixture.class_ids[name],))

    def test_shared_inherited_method_keeps_all_subclasses_reaching_same_function(self):
        shape = bind_complex('branch')
        helper = shape.bindings.python_http.dispatch
        fixture = shape.fixtures['reviewkit/activities.py']
        method = fixture.methods[('CatalogueAction', 'execute')]
        cell = shape.bindings.resolver.cell(method, 'current')
        self.assertEqual(set(helper.parameter_classes.get(cell, ())),
                         {fixture.class_ids[name] for name in ('FileCatalogue', 'QueryCatalogue', 'FixedCatalogue')})

    def test_explicit_second_parameter_keeps_request_identity_not_receiver_family(self):
        shape = bind_complex('branch')
        bindings, helper = shape.bindings, shape.bindings.python_http.dispatch
        actions = shape.fixtures['reviewkit/activities.py']
        request = shape.fixtures['reviewkit/render.py'].class_ids['CatalogueRequest']
        for name, methodname in (('CatalogueAction', 'execute'), ('FileCatalogue', 'preview'),
                                 ('QueryCatalogue', 'preview'), ('FixedCatalogue', 'preview')):
            method = actions.methods[(name, methodname)]
            cell = bindings.resolver.cell(method, 'envelope')
            with self.subTest(name=name, method=methodname):
                self.assertEqual(bindings.parameter_roles[cell][0], REQUEST)
                self.assertNotIn(cell, helper.parameter_classes)
                self.assertEqual(helper.parameter_requests.get(cell), (request,))

    def test_non_field_or_unknown_receiver_cannot_supply_receiver_role(self):
        shape = bind_complex('branch')
        fixture = shape.fixtures['reviewkit/render.py']
        caller = shape.bindings.functions[fixture.methods[('CatalogueRequest', 'do_GET')]]
        helper = shape.bindings.python_http.dispatch
        method = fixture.methods[('CataloguePanel', 'get_content')]
        unit = fixture.unit
        self.assertIsNone(helper._receiver_role(unit.name('provide_panel'), caller, method))
        self.assertIsNone(helper._receiver_role(unit.member(unit.name('unknown_panel'), 'get_content'), caller, method))
