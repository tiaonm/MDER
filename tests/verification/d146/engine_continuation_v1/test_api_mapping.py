"""E20合同参数化纯工程用例：正例是明确synthetic，真实E19回读仍是两SQL未报。"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[4]
sys.path[:0] = [str(ROOT), str(ROOT / 'src'), str(ROOT / 'tests')]
from verification.d146.engine_continuation_v1 import api_mapping as q
from verification.d146.r3 import api_mapping as old_mapping


class E20ApiMappingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.contract, cls.contract_ref = q.load_contract(ROOT)
        cls.requirements = json.loads(q.read_ref(ROOT, cls.contract['requirements_ref']))
        scope = json.loads((ROOT / 'runtime/d146/r2/targeted/evaluation-scope.json').read_bytes())
        cls.project = scope['projects'][0]
        directory = ROOT / 'runtime/d146/r2/run-native-targeted-d3f8579d0b/projects/dsvpwa'
        cls.original_normalized = json.loads((directory / 'normalized.json').read_bytes())
        cls.original_report = q.legacy(ROOT).compare_project(directory, cls.project, scope['workspace'])
        cls.candidate_id = 'candidate.41ec56fb968e7734a1fd27e41bdbcb90cbe55a9a15c034b957aace0715d6175a'

    def setUp(self):
        self.project, self.report, self.normalized, self.requirements = map(deepcopy,
            (type(self).project, type(self).original_report, type(self).original_normalized, type(self).requirements))
        # 仅在内存合成E19回放上下文，用旧完整证据测试相同判据；这不是实际E19/E20成绩。
        parent = self.contract['parent_composition_ref']['sha256']
        self.report['method']['engine_revision'] = self.contract['replay_revision']
        self.report['method']['composition_sha256'] = parent
        self.normalized['composition_sha256'] = parent
        self.normalized['project_analysis']['composition_sha256'] = parent

    def candidate(self):
        return next(row for row in self.normalized['observations'] if row['id'] == self.candidate_id)

    def call(self):
        sink = self.candidate()['sink_location']
        return next(row for row in self.normalized['project_analysis']['calls'] if row['path'] == sink['path'] and row['span'] == sink['span'])

    def rows(self, phase='targeted'):
        return q.target_observations(self.project, self.report, self.normalized, self.requirements,
            phase=phase, root=ROOT, contract_ref=self.contract_ref)

    def sql(self):
        return next(row for row in self.rows() if row['case_id'] == 'dsvpwa-sql-id-text')

    def test_exact_old_semantic_functions_are_private_not_rewritten(self):
        implementation = q._implementation(ROOT)
        self.assertIsNot(implementation, old_mapping)
        for name in ('_mapped_candidate', '_context', 'target_observations'):
            self.assertEqual(getattr(implementation, name).__code__.co_code, getattr(old_mapping, name).__code__.co_code)
        self.assertEqual(old_mapping.METHOD, 'sqlite-cursor-acceptance/0.1.0-rc1')
        self.assertEqual(implementation.METHOD, q.METHOD)
        self.assertEqual(hashlib.sha256((ROOT / q.SEMANTIC_IMPLEMENTATION_REF['path']).read_bytes()).hexdigest(), q.SEMANTIC_IMPLEMENTATION_REF['sha256'])

    def test_contract_exact_parent_and_no_invented_future_artifacts(self):
        self.assertEqual(self.contract['live_revision'], 'e0020-i3')
        self.assertEqual(self.contract['replay_revision'], 'e0019-i3')
        self.assertEqual(self.contract['parent_composition_ref']['sha256'], '14866e1b1197ce32626e40149b43da603274252bc8e7822dba34c1a82b1b7151')
        self.assertTrue(self.contract['live_profile_required'])
        self.assertFalse(self.contract['future_engine_artifact_digest_embedded'])
        self.assertEqual(self.contract['case_ids'], ['dsvpwa-sql-id-text', 'dsvpwa-sql-password-text'])

    def test_synthetic_positive_keeps_api_and_legacy_unknown_and_inputs(self):
        before = deepcopy((self.project, self.report, self.normalized, self.requirements))
        row = self.sql()
        self.assertTrue(row['observation_matches'])
        self.assertFalse(row['legacy_observation_matches'])
        self.assertEqual(row['accurate_candidate_ids'], [self.candidate_id])
        self.assertEqual(row['formal_outcome'], 'unknown')
        self.assertFalse(row['security_confirmation'])
        self.assertEqual(self.candidate()['sink_model']['target'], 'sqlite3.cursor.execute')
        self.assertEqual(before, (self.project, self.report, self.normalized, self.requirements))

    def test_synthetic_full_effect_reuses_exact_same_criterion(self):
        row = next(row for row in self.rows('full-effect') if row['case_id'] == 'dsvpwa-sql-id-text')
        self.assertTrue(row['observation_matches'])
        self.assertFalse(row['legacy_observation_matches'])
        self.assertEqual(row['api_mapping']['method'], q.METHOD)

    def test_wrong_API_or_model_cannot_be_accepted_even_if_public_agrees(self):
        for target in ('sqlite3.connection.execute', 'sqlite3.cursor.executemany', 'hypothesis.sqlite3.cursor.execute'):
            with self.subTest(target=target):
                self.setUp()
                self.candidate()['sink_model']['target'] = target
                self.call()['target_api'] = target
                row = self.sql()
                # connection.execute原本就在旧允许表，不能误把“不是新增API”解释成推翻旧grade。
                if target == 'sqlite3.connection.execute':
                    self.assertTrue(row['legacy_observation_matches'])
                    self.assertTrue(row['observation_matches'])
                    self.assertEqual(row['api_mapping']['newly_accepted_candidate_ids'], [])
                    self.assertEqual(self.candidate()['sink_model']['target'], target)
                else:
                    self.assertFalse(row['observation_matches'])
        self.setUp()
        self.candidate()['sink_model']['id'] = 'e-dev.other'
        self.call()['model_id'] = 'e-dev.other'
        self.assertFalse(self.sql()['observation_matches'])

    def test_same_span_bound_public_call_is_required(self):
        for variant in ('unknown', 'different_span', 'duplicate', 'missing'):
            with self.subTest(variant=variant):
                self.setUp()
                call = self.call()
                if variant == 'unknown':
                    call['resolution'] = 'unknown'
                elif variant == 'different_span':
                    call['span']['start_byte'] += 1
                elif variant == 'duplicate':
                    self.normalized['project_analysis']['calls'].append(deepcopy(call))
                else:
                    self.normalized['project_analysis']['calls'].remove(call)
                self.assertFalse(self.sql()['observation_matches'])

    def test_empty_token_or_source_route_is_not_evidence(self):
        self.candidate()['source_token'] = ''
        self.assertFalse(self.sql()['observation_matches'])
        self.setUp()
        self.candidate()['evidence']['paths'] = []
        self.assertFalse(self.sql()['observation_matches'])

    def test_source_model_reference_location_and_snapshot_are_not_optional(self):
        for variant in ('model', 'path_start', 'model_sha', 'position', 'snapshot'):
            with self.subTest(variant=variant):
                self.setUp()
                candidate = self.candidate()
                if variant == 'model':
                    candidate['source_model']['id'] = 'unregistered'
                elif variant == 'path_start':
                    candidate['evidence']['paths'][0][0]['operation'] = 'name'
                elif variant == 'model_sha':
                    candidate['evidence']['paths'][0][0]['model_refs'] = []
                elif variant == 'position':
                    candidate['input_location']['span']['start_column_byte'] += 1
                else:
                    candidate['input_location']['span']['snapshot_id'] = 'foreign'
                self.assertFalse(self.sql()['observation_matches'])

    def test_wrong_pack_job_parent_or_old_E18_revision_is_rejected(self):
        for variant in ('pack', 'job', 'parent', 'old_revision'):
            with self.subTest(variant=variant):
                self.setUp()
                if variant == 'pack':
                    self.normalized['model_pack_sha256'] = '0' * 64
                elif variant == 'job':
                    self.report['task_id'] = 'another'
                elif variant == 'parent':
                    self.report['method']['composition_sha256'] = '0' * 64
                    self.normalized['composition_sha256'] = '0' * 64
                    self.normalized['project_analysis']['composition_sha256'] = '0' * 64
                else:
                    self.report['method']['engine_revision'] = 'e0018-i3'
                with self.assertRaises(ValueError):
                    self.rows()

    def test_future_live_requires_real_registered_profile_not_dict_fallback(self):
        from product_console.security import native_candidate
        self.report['method']['engine_revision'] = 'e0020-i3'
        # 此mock仅是纯工程拒绝路径，不代表E20实际登记、运行或效果。
        with patch.object(native_candidate, 'load', side_effect=ValueError('PROFILE_NOT_REGISTERED')) as load:
            with self.assertRaisesRegex(ValueError, 'PROFILE_NOT_REGISTERED'):
                self.rows()
            load.assert_called_once_with(ROOT, 'e0020-i3')

    def test_other_phases_and_non_SQL_cases_remain_original(self):
        original = q.legacy(ROOT).target_observations(self.project, self.report, self.normalized, self.requirements)
        for phase in ('independent', 'compat13', 'compat14', 'compat15', 'new-models'):
            self.assertEqual(self.rows(phase), original)
        for before, after in zip(original, self.rows()):
            if before['case_id'] not in self.contract['case_ids']:
                self.assertEqual(before, after)

    def test_requirements_and_contract_ref_cannot_be_silently_expanded(self):
        self.requirements['cases'][0]['allowed_targets'].append('sqlite3.cursor.execute')
        with self.assertRaisesRegex(ValueError, 'ORIGINAL_REQUIREMENTS'):
            self.rows()
        self.setUp()
        with self.assertRaisesRegex(ValueError, 'CONTRACT_REFERENCE'):
            q.target_observations(self.project, self.report, self.normalized, self.requirements,
                phase='targeted', root=ROOT, contract_ref={**self.contract_ref, 'sha256': '0' * 64})

    def test_real_saved_E19_two_SQL_stay_missing_not_synthetic_positive(self):
        scope = json.loads((ROOT / 'runtime/d146/r3/targeted/evaluation-scope.json').read_bytes())
        project = scope['projects'][0]
        directory = ROOT / 'runtime/d146/r3/run-native-targeted-5c7f00951e/projects/dsvpwa'
        normalized = json.loads((directory / 'normalized.json').read_bytes())
        report = q.legacy(ROOT).compare_project(directory, project, scope['workspace'])
        rows = q.target_observations(project, report, normalized, self.requirements,
            phase='targeted', root=ROOT, contract_ref=self.contract_ref)
        sql = [row for row in rows if row['case_id'] in self.contract['case_ids']]
        self.assertEqual(len(sql), 2)
        self.assertTrue(all(not row['observation_matches'] and not row['legacy_observation_matches']
                            and row['api_mapping']['newly_accepted_candidate_ids'] == [] for row in sql))
        self.assertEqual(report['method']['engine_revision'], 'e0019-i3')

    def test_original_E18_mapping_and_test_sources_are_unchanged(self):
        originals = {
            'tests/verification/d146/r3/api_mapping.py': q.SEMANTIC_IMPLEMENTATION_REF['sha256'],
            'tests/verification/d146/r3/test_api_mapping.py': 'e04355ae53bea99657f59a9a0c64f1b5c6032fd12e45ca2af389731265c2f26a',
            'tests/verification/d146/r3/api-contract.json': '3efdaddd4beba285d531cc1f54d9e6e1eb9eeb29ff6d4eb04d4d3ddc666b273a',
        }
        for name, expected in originals.items():
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), expected)

    def test_parameterization_refuses_changed_parent_or_contract_bytes(self):
        for changed in (q.SEMANTIC_IMPLEMENTATION_REF['path'], q.CONTRACT_PATH):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory(prefix='d146-api-identity-') as directory:
                root = Path(directory)
                for name in (q.SEMANTIC_IMPLEMENTATION_REF['path'], q.CONTRACT_PATH):
                    path = root / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes((ROOT / name).read_bytes() + (b' ' if name == changed else b''))
                with self.assertRaisesRegex(ValueError, 'SEMANTICS_CHANGED|CONTRACT_CHANGED'):
                    q.contract_reference(root)


if __name__ == '__main__':
    unittest.main()
