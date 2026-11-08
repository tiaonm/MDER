"""E21具体API映射正负例；只回读真实E20与内存负例，不运行目标/原生。"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[4]
sys.path[:0] = [str(ROOT), str(ROOT / 'src'), str(ROOT / 'tests')]
from verification.d146.engine_continuation_v2 import api_mapping as q
from verification.d146.r3 import api_mapping as original


class MappingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.contract, cls.contract_ref = q.load_contract(ROOT)
        cls.requirements = json.loads(q.read_ref(ROOT, cls.contract['requirements_ref']))
        scope = json.loads((ROOT / 'runtime/d146/r3/engine-continuation-e0020/targeted/evaluation-scope.json').read_bytes())
        cls.project = scope['projects'][0]
        cls.directory = ROOT / 'runtime/d146/r3/run-native-targeted-cc74ba31a1/projects/dsvpwa'
        cls.normalized = json.loads((cls.directory / 'normalized.json').read_bytes())
        cls.report = q.legacy(ROOT).compare_project(cls.directory, cls.project, scope['workspace'])
        cls.identity = 'candidate.41ec56fb968e7734a1fd27e41bdbcb90cbe55a9a15c034b957aace0715d6175a'

    def setUp(self):
        self.project, self.report, self.normalized, self.requirements = map(deepcopy,
            (type(self).project, type(self).report, type(self).normalized, type(self).requirements))

    def rows(self, phase='targeted'):
        return q.target_observations(self.project, self.report, self.normalized, self.requirements,
            phase=phase, root=ROOT, contract_ref=self.contract_ref)

    def candidate(self):
        return next(c for c in self.normalized['observations'] if c['id'] == self.identity)

    def sql(self, phase='targeted'):
        return next(r for r in self.rows(phase) if r['case_id'] == 'dsvpwa-sql-id-text')

    def test_exact_e20_parent_and_original_seven_dependencies(self):
        self.assertEqual(self.contract['parent_composition_ref']['sha256'],
            '4db5e9e15d4d7667fa0c05ca7245855f11e374247525883981a91d7d9c292f61')
        self.assertEqual(self.contract['parent_composition_ref']['bytes'], 63239)
        self.assertEqual((self.contract['live_revision'], self.contract['replay_revision']), ('e0021-i3', 'e0020-i3'))
        self.assertFalse(self.contract['future_engine_artifact_digest_embedded'])
        self.assertEqual(len([v for v in self.contract.values() if type(v) is dict and set(v) == {'path', 'bytes', 'sha256'}]), 7)

    def test_semantic_code_is_frozen_private_not_reimplemented(self):
        module = q._implementation(ROOT)
        for name in ('_context', '_mapped_candidate', 'target_observations'):
            self.assertEqual(getattr(module, name).__code__.co_code, getattr(original, name).__code__.co_code)
        self.assertIsNot(module, original)
        self.assertEqual(original.METHOD, 'sqlite-cursor-acceptance/0.1.0-rc1')

    def test_real_e20_replay_preserves_four_of_six_and_unknown(self):
        before = deepcopy((self.project, self.report, self.normalized, self.requirements))
        rows = self.rows()
        positives = [r for r in rows if r['expected'] == 'positive']
        self.assertEqual((len(positives), sum(r['observation_matches'] for r in positives)), (6, 4))
        self.assertTrue(all(r['formal_outcome'] == 'unknown' and not r['security_confirmation'] for r in rows))
        self.assertEqual(before, (self.project, self.report, self.normalized, self.requirements))

    def test_sql_id_new_api_is_one_while_old_grade_stays_false(self):
        row = self.sql()
        self.assertTrue(row['observation_matches'])
        self.assertFalse(row['legacy_observation_matches'])
        self.assertEqual(row['api_mapping']['newly_accepted_candidate_ids'], [self.identity])
        self.assertEqual(self.candidate()['sink_model']['target'], 'sqlite3.cursor.execute')

    def test_password_cannot_be_manufactured_from_other_positive(self):
        row = next(r for r in self.rows() if r['case_id'] == 'dsvpwa-sql-password-text')
        self.assertFalse(row['observation_matches'])
        self.assertEqual(row['api_mapping']['newly_accepted_candidate_ids'], [])

    def test_full_effect_same_criterion_without_dispatch(self):
        self.assertEqual(self.sql()['accurate_candidate_ids'], self.sql('full-effect')['accurate_candidate_ids'])

    def test_unknown_public_call_cannot_confirm_model(self):
        sink = self.candidate()['sink_location']
        call = next(c for c in self.normalized['project_analysis']['calls'] if c.get('path') == sink['path'] and c.get('span') == sink['span'])
        call['resolution'] = 'unknown'
        self.assertFalse(self.sql()['observation_matches'])

    def test_source_token_origin_and_model_reference_are_required(self):
        for change in ('token', 'paths', 'model', 'span'):
            with self.subTest(change=change):
                self.setUp(); candidate = self.candidate()
                if change == 'token': candidate['source_token'] = ''
                elif change == 'paths': candidate['evidence']['paths'] = []
                elif change == 'model': candidate['evidence']['paths'][0][0]['model_refs'] = []
                else: candidate['input_location']['span']['snapshot_id'] = 'foreign'
                self.assertFalse(self.sql()['observation_matches'])

    def test_live_must_use_real_profile_not_replay_relabelling(self):
        from product_console.security import native_candidate
        self.report['method']['engine_revision'] = 'e0021-i3'
        with patch.object(native_candidate, 'load', side_effect=ValueError('NOT_REGISTERED')) as load:
            with self.assertRaisesRegex(ValueError, 'NOT_REGISTERED'): self.rows()
            load.assert_called_once_with(ROOT, 'e0021-i3')

    def test_older_revisions_and_wrong_parent_are_rejected(self):
        for change in ('revision', 'parent'):
            self.setUp()
            if change == 'revision': self.report['method']['engine_revision'] = 'e0019-i3'
            else:
                for mapping in (self.report['method'], self.normalized, self.normalized['project_analysis']):
                    mapping['composition_sha256'] = '0' * 64
            with self.assertRaises(ValueError): self.rows()

    def test_independent_and_compatibility_have_no_extra_api_mapping(self):
        old = q.legacy(ROOT).target_observations(self.project, self.report, self.normalized, self.requirements)
        for phase in ('independent', 'compat13', 'compat14', 'compat15', 'new-models'):
            self.assertEqual(self.rows(phase), old)

    def test_requirements_and_contract_digest_are_not_relaxed(self):
        self.requirements['cases'][0]['allowed_targets'].append('sqlite3.cursor.execute')
        with self.assertRaises(ValueError): self.rows()
        self.setUp()
        with self.assertRaises(ValueError):
            q.target_observations(self.project, self.report, self.normalized, self.requirements,
                phase='targeted', root=ROOT, contract_ref={**self.contract_ref, 'sha256': '0' * 64})

    def test_original_adapter_bytes_remain_exact(self):
        self.assertEqual(hashlib.sha256((ROOT / q.SOURCE[0]).read_bytes()).hexdigest(), q.SOURCE[1])


if __name__ == '__main__':
    unittest.main(verbosity=2)
