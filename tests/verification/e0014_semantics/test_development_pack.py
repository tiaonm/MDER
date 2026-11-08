"""另版模型身份与冻结边界；不执行资料源码或原生lower。"""
import unittest

from security_engine.development.catalogue_i3 import VERSION, catalogue, documents
from security_engine.semantics.limits import Bounds


class DevelopmentPackTests(unittest.TestCase):
    def test_explicit_new_pack_does_not_create_new_rule_family(self):
        rules, models = documents()
        self.assertEqual(VERSION, 'e-development-mechanisms/0.2.2-rc1')
        self.assertEqual((rules['version'], models['version']), ('0.2.2-rc1', '0.2.2-rc1'))
        self.assertEqual({row['id'] for row in rules['rules']},
                         {'native.sql', 'native.ssrf', 'native.command', 'native.path'})
        self.assertEqual(len(models['models']), 55)

    def test_router_constructor_and_only_original_route_verbs_are_exact(self):
        c = catalogue()
        constructor = c.resolve('javascript', 'express.Router', roles={'constructor'})
        self.assertEqual(constructor['returns_class'], 'express.router')
        for verb in ('get', 'post'):
            self.assertIsNotNone(c.resolve('javascript', 'express.router.' + verb, roles={'route'}))
        for verb in ('all', 'use', 'route', 'arbitrary'):
            self.assertIsNone(c.resolve('javascript', 'express.router.' + verb, roles={'route'}))
        self.assertIsNone(c.resolve('python', 'express.Router', roles={'constructor'}))

    def test_ordinary_members_do_not_obtain_router_model_by_name_prefix(self):
        c = catalogue()
        for target in ('Router', 'ordinary.Router', 'express.Router.extra', 'ordinary.get'):
            self.assertIsNone(c.resolve('javascript', target, roles={'constructor', 'route'}))

    def test_documents_are_independent_not_mutable_singleton(self):
        rules, models = documents()
        rules['rules'].clear()
        models['models'].clear()
        other_rules, other_models = documents()
        self.assertEqual(len(other_rules['rules']), 4)
        self.assertEqual(len(other_models['models']), 55)

    def test_original_resource_bounds_are_not_raised(self):
        bounds = Bounds()
        self.assertEqual((bounds.state_publications, bounds.recursive_started_rounds,
                          bounds.explanation_depth), (64, 8, 5))
        self.assertEqual(bounds.file_ms, 5000)
