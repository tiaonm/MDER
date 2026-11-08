"""原创同名身份资料的字节/定位与纯IR绑定验证；不运行资料或生产lower。"""
from hashlib import sha256
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.config_inputs import AuxiliaryConfig
from security_engine.semantics.ir import Program
from security_engine.semantics.limits import Budget
from verification.e0017_python_flow.test_real_shapes import ComplexOriginalFixture, evaluate_complex

BASE = Path(__file__).resolve().parent


def original_case(group):
    """只接受本轮作者组；真实模块/接收者判定仍调用准确候选核心。"""
    fixtures = [ComplexOriginalFixture(row['path'], row['content']) for row in group['files']]
    built = [fixture.build() for fixture in fixtures]
    units, facts = tuple(row[0] for row in built), {row[0].path: row[1] for row in built}
    configs = tuple(AuxiliaryConfig(row['logical_path'], row['content'].encode('utf-8'), row['sha256'])
                    for row in group['context_files'])
    p, budget, cat = Program(tuple(unit.finish() for unit in units)), Budget(), catalogue()
    bindings = ModelBindings(p, cat, budget, facts, auxiliary_configs=configs)
    return SimpleNamespace(units=units, budget=budget, catalogue=cat, bindings=bindings)


class OriginalCollisionMaterials(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.material = json.loads((BASE / 'native-materials.json').read_bytes())

    def test_original_identity_isolation_and_purpose_denominators(self):
        material = self.material
        self.assertEqual(material['schema'], 'e0016-native-materials/1')
        self.assertIs(material['native_executed'], False)
        self.assertIs(material['source_execution'], False)
        self.assertIs(material['not_independent_holdout'], True)
        self.assertEqual(len(material['groups']), 8)
        purposes, ids = {'positive': 0, 'normal': 0, 'unsupported_guard': 0}, set()
        for group in material['groups']:
            self.assertEqual(group['language'], 'python')
            self.assertIs(group['one_group_per_job'], True)
            files = {row['path'] for row in group['files']}
            contexts = {row['path'] for row in group['context_files']}
            self.assertEqual(len(files), 4)
            self.assertLessEqual(sum(row['bytes'] for row in group['files']), 1048576)
            for row in (*group['files'], *group['context_files']):
                raw = row['content'].encode('utf-8')
                self.assertEqual((row['bytes'], row['sha256']), (len(raw), sha256(raw).hexdigest()))
            for case in group['cases']:
                self.assertNotIn(case['id'], ids)
                ids.add(case['id'])
                purposes[case['purpose']] += 1
                self.assertEqual(set(case['case_files']), files)
                self.assertEqual(set(case['case_context_files']), contexts)
                self.assertIs(case['candidate_expected'], case['purpose'] == 'positive')
        self.assertEqual(purposes, {'positive': 3, 'normal': 1, 'unsupported_guard': 4})

    def test_positive_original_groups_bind_then_evaluate_real_named_sources(self):
        for group in self.material['groups']:
            if group['cases'][0]['purpose'] != 'positive':
                continue
            with self.subTest(group=group['name']):
                shape = original_case(group)
                self.assertTrue(shape.bindings.python_http.dispatch.registries)
                rows, engine = evaluate_complex(shape)
                self.assertEqual({row['rule_id'] for row in rows}, {'native.path'})
                self.assertTrue(all(row['classification'] == 'candidate_only' for row in rows))
                self.assertTrue(engine.sinks)

    def test_fixed_destination_is_normal_without_borrowing_unused_source(self):
        group = next(g for g in self.material['groups'] if g['cases'][0]['purpose'] == 'normal')
        shape = original_case(group)
        self.assertTrue(shape.bindings.python_http.dispatch.registries)
        self.assertFalse(evaluate_complex(shape)[0])

    def test_guard_groups_keep_registry_unpublished_and_no_named_candidate(self):
        for group in self.material['groups']:
            if group['cases'][0]['purpose'] != 'unsupported_guard':
                continue
            with self.subTest(group=group['name']):
                shape = original_case(group)
                self.assertFalse(shape.bindings.python_http.dispatch.registries)
                self.assertFalse(evaluate_complex(shape)[0])

    def test_catalogue_identity_and_population_unchanged(self):
        cat = catalogue()
        self.assertEqual((len(cat.rules), len(cat.models)), (4, 68))
        self.assertEqual(cat.rule_sha, 'ddf0cc68c96ff58c8359d4399a7644cac76882508b2cf8bfd31ff9a8bbd0a1ec')
        self.assertEqual(cat.model_sha, '939ac3361ea43d1ca1aff37f99c0ea1532d7ccc89135734e90354c341ef94190')


if __name__ == '__main__':
    unittest.main()
