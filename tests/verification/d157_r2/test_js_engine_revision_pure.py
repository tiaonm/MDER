"""rc2绑定与保守门的纯对照，不派解析，不计源码效果或独立评价。"""
from copy import deepcopy
from hashlib import sha256
import json
import unittest
from unittest import mock

from product_console.security.ai import javascript_flow_engine_v3_r2 as e
from product_console.security.ai import javascript_flow_engine_v3 as old
from product_console.store import StoreError
from security_engine.experience_js import parser


class RevisionIdentityPure(unittest.TestCase):
    def test_01_rc2_identity_is_distinct_and_finite_semantics_are_explicitly_same(self):
        rule = e.recipe()
        self.assertEqual(e.RECIPE_ID, 'javascript-request-flow/0.3.0-rc2')
        self.assertEqual(rule['version'], '0.3.0-rc2')
        self.assertEqual(rule['limits']['wall_milliseconds'], 5000)
        new_model = json.loads((e.PACKAGE / 'function-models.json').read_bytes())
        old_model = json.loads((old.PACKAGE / 'function-models.json').read_bytes())
        self.assertEqual({k:v for k,v in new_model.items() if k not in {'version','origin'}},
                         {k:v for k,v in old_model.items() if k not in {'version','origin'}})

    def test_02_old_and_new_recipes_cannot_cross_accept_or_gain_execution_hooks(self):
        for producer, rule in ((e, old.recipe()), (old, e.recipe())):
            with self.assertRaises(StoreError):
                producer.validate_recipe(rule)
        rule = deepcopy(e.recipe()); rule['execute_hook'] = 'forbidden'
        with self.assertRaises(StoreError):
            e.validate_recipe(rule)

    def test_03_real_rejection_gate_keeps_zero_parser_and_new_failure_identity(self):
        with mock.patch.object(e, 'source_memory', return_value={'status':'below_minimum',
                'available_bytes':1, 'minimum_bytes':4294967296}), mock.patch.object(parser, 'parse_project') as parsed:
            report = e.analyze_project({'note.js': b'const title = "Printed";'}, e.recipe())
        parsed.assert_not_called()
        self.assertEqual(report['recipe_id'], e.RECIPE_ID)
        self.assertEqual(report['files'][0]['recipe_id'], e.RECIPE_ID)
        self.assertEqual(report['analysis_scope']['reason'], 'host_memory_below_4gib')

    def test_04_dependency_inventory_has_new_delta_and_old_real_implementation(self):
        paths = e.dependency_paths()
        self.assertIn('src/security_engine/experience_js_v3_r2/flow.py', paths)
        self.assertIn('src/security_engine/experience_js_v3/flow.py', paths)
        self.assertIn('src/security_engine/experience_js_v3/bridge.py', paths)
        self.assertEqual(len(paths), len(set(paths)))
        self.assertEqual(sha256((old.PACKAGE/'function-models.json').read_bytes()).hexdigest(),
            '87febcbcd144e6e813df341c40b9df372026b409a0f9b52b1b95eb2f2fdff69d')

    def test_05_availability_never_dispatches_parser_or_reports_runtime_acceptance(self):
        with mock.patch.object(parser.subprocess, 'Popen') as spawned:
            status = e.availability()
        spawned.assert_not_called()
        self.assertTrue(status['ready'], status)
        self.assertFalse(status['runtime_execution_verified'])
