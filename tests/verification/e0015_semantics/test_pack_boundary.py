"""假设模型显式另版；旧包没有标签时不可隐式启用新风险语义。"""
import json
from pathlib import Path
import unittest

from security_engine.development.catalogue_i3 import VERSION, catalogue, documents
from security_engine.rules.catalog import Catalogue
from security_engine.semantics.limits import Bounds


class PackBoundaryTests(unittest.TestCase):
    def test_only_new_version_has_explicit_hypothesis_sink(self):
        rules, models = documents()
        self.assertEqual(VERSION, 'e-development-mechanisms/0.2.3-rc1')
        self.assertEqual((rules['version'], models['version']), ('0.2.3-rc1', '0.2.3-rc1'))
        self.assertEqual({r['id'] for r in rules['rules']},
                         {'native.sql', 'native.command', 'native.path', 'native.ssrf'})
        self.assertEqual(len(models['models']), 56)
        item = catalogue().resolve('javascript', 'hypothesis.sequelize.instance.query', roles={'sink'})
        self.assertEqual((item['id'], item['rule'], item['argument'], item['condition']),
                         ('e-i3.possible-sequelize-query', 'native.sql', 0, 'query_text'))
        self.assertFalse(item['sanitizes'])

    def test_original_unique_query_model_is_not_replaced_or_aliased(self):
        c = catalogue()
        item = c.resolve('javascript', 'sequelize.instance.query', roles={'sink'})
        self.assertEqual(item['id'], 'e-i3.sequelize-raw-query')
        self.assertNotEqual(item['id'], c.resolve('javascript', 'hypothesis.sequelize.instance.query')['id'])
        self.assertIsNone(c.resolve('javascript', 'ordinary.query', roles={'sink'}))

    def test_frozen_old_model_data_does_not_gain_hypothesis_descriptor(self):
        root = Path(__file__).resolve().parents[3]
        for name in ('E0013_通用流水线修订', 'E0014_通用语义修订'):
            base = root / '交付文档/引擎窗口' / name
            rules = json.loads((base / 'rule_pack.json').read_text('utf-8'))
            models = json.loads((base / 'model_pack.json').read_text('utf-8'))
            old = Catalogue.parse(rules, models)
            self.assertIsNone(old.resolve('javascript', 'hypothesis.sequelize.instance.query'))

    def test_resource_bounds_are_unchanged(self):
        b = Bounds()
        self.assertEqual((b.state_publications, b.recursive_started_rounds, b.explanation_depth,
                          b.file_ms), (64, 8, 5, 5000))
