"""D149配方目录工程契约；只解析良性源码字节，不连接服务或执行目标。"""
from copy import deepcopy
import hashlib
from pathlib import Path
import unittest
from unittest.mock import patch

from product_console.security import contracts as c
from product_console.security.ai import recipe_registry as registry
from product_console.security.ai import rule_engine as legacy
from product_console.store import StoreError


SOURCE = b'from flask import request\nimport pickle\ndef view():\n    return pickle.loads(request.cookies.get("state"))\n'


class RecipeRegistry(unittest.TestCase):
    """旧默认、封闭分派、数据身份及输出边界分别断言，不能用目录存在证明效果。"""
    def rejects(self, operation, code='RULE_RECIPE'):
        with self.assertRaises(StoreError) as error:
            operation()
        self.assertEqual(error.exception.code, 'SECURITY_' + code)

    def test_legacy_file_matches_existing_frozen_identity(self):
        self.assertEqual(hashlib.sha256(Path(legacy.__file__).read_bytes()).hexdigest(),
            '677958ddccc28a6804ae95fdf506b34a5dea5818ab6fe46eb1870ecdb9c8c0f4')

    def test_default_recipe_exactly_legacy(self):
        self.assertEqual(registry.recipe(), legacy.recipe())

    def test_default_identity_exactly_legacy_file_hash(self):
        self.assertEqual(registry.identity(), c.digest(Path(legacy.__file__).read_bytes()))

    def test_explicit_legacy_identity_still_matches(self):
        self.assertEqual(registry.identity(registry.recipe(registry.DEFAULT_ID)), registry.identity())

    def test_recipe_copies_do_not_mutate_default(self):
        value = registry.recipe(); value['limits']['file_bytes'] = 1
        self.assertNotEqual(value, registry.recipe())

    def test_unknown_id_does_not_fallback(self):
        self.rejects(lambda: registry.recipe('unregistered/1'))

    def test_nonstring_id_rejected(self):
        self.rejects(lambda: registry.recipe(['python']))

    def test_arbitrary_module_path_rejected(self):
        self.rejects(lambda: registry.module('os/system'))

    def test_missing_recipe_identity_rejected(self):
        self.rejects(lambda: registry.validate({}))

    def test_legacy_dsl_unknown_field_rejected(self):
        value = registry.recipe(); value['callback'] = 'run_me'
        self.rejects(lambda: registry.validate(value))

    def test_new_package_is_explicit_and_not_default(self):
        value = registry.recipe(registry.DESERIALIZATION_ID)
        self.assertEqual(registry.full_id(value), registry.DESERIALIZATION_ID)
        self.assertNotEqual(value, registry.recipe())

    def test_new_model_reference_matches_actual_frozen_bytes(self):
        value = registry.recipe(registry.DESERIALIZATION_ID)
        ref = value['function_models_ref']
        self.assertEqual(ref['sha256'], c.digest((registry.ROOT / ref['path']).read_bytes()))

    def test_new_recipe_rejects_cross_version_budget_change(self):
        value = registry.recipe(registry.DESERIALIZATION_ID)
        value['limits']['expr_depth'] += 1
        self.rejects(lambda: registry.validate(value))

    def test_new_algorithm_identity_is_not_legacy_identity(self):
        self.assertNotEqual(registry.identity(registry.recipe(registry.DESERIALIZATION_ID)), registry.identity())

    def test_new_algorithm_file_change_changes_identity(self):
        value = registry.recipe(registry.DESERIALIZATION_ID)
        before = registry.identity(value)
        target = Path(registry.module(registry.DESERIALIZATION_ID).__file__)
        read = Path.read_bytes
        with patch.object(Path, 'read_bytes', lambda path: read(path) + b'\n# changed\n' if path == target else read(path)):
            self.assertNotEqual(registry.identity(value), before)

    def test_shared_contract_change_changes_new_identity(self):
        value = registry.recipe(registry.DESERIALIZATION_ID)
        before = registry.identity(value)
        target = registry.ROOT / 'src/product_console/security/contracts.py'
        read = Path.read_bytes
        with patch.object(Path, 'read_bytes', lambda path: read(path) + b'\n# changed\n' if path == target else read(path)):
            self.assertNotEqual(registry.identity(value), before)

    def test_legacy_identity_does_not_depend_on_new_package(self):
        with patch.object(registry, 'internal_corpus', side_effect=AssertionError('new corpus must not be read')):
            self.assertEqual(registry.identity(), c.digest(Path(legacy.__file__).read_bytes()))

    def test_catalog_preserves_old_default_and_exposes_two_methods(self):
        rows = registry.catalog()
        self.assertEqual([row['id'] for row in rows], list(registry.IDS))
        self.assertTrue(all(row['ready'] for row in rows))
        self.assertEqual(rows[0]['recipe'], legacy.recipe())

    def test_internal_corpus_is_versioned_new_package(self):
        value = registry.recipe(registry.DESERIALIZATION_ID)
        row = registry.internal_corpus(value)
        self.assertTrue(row['path'].startswith(registry.PACKAGE + '/'))
        self.assertEqual(row['sha256'], c.digest((registry.ROOT / row['path']).read_bytes()))

    def test_actual_new_single_file_dispatch_is_readonly(self):
        result = registry.analyze(SOURCE, 'views.py', registry.recipe(registry.DESERIALIZATION_ID))
        self.assertTrue(result['candidates'])
        self.assertFalse(result['source_execution']); self.assertFalse(result['security_confirmation'])

    def test_actual_new_project_dispatch_is_not_legacy_recipe(self):
        result = registry.analyze_project({'views.py': SOURCE}, registry.recipe(registry.DESERIALIZATION_ID))
        self.assertEqual(result['recipe_id'], registry.DESERIALIZATION_ID)
        self.assertTrue(result['files'][0]['candidates'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
