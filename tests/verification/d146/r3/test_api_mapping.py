"""实际R2已存SQL候选回放及负例；只消费原件，不执行分析或容器。"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[4]
sys.path[:0] = [str(ROOT), str(ROOT / 'src'), str(ROOT / 'tests')]
from verification.d146.r3 import api_mapping as q


class ApiMappingChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.contract, cls.contract_ref = q.load_contract(ROOT)
        scope = json.loads((ROOT / 'runtime/d146/r2/targeted/evaluation-scope.json').read_bytes())
        cls.project = scope['projects'][0]
        cls.directory = ROOT / 'runtime/d146/r2/run-native-targeted-d3f8579d0b/projects/dsvpwa'
        cls.normalized = json.loads((cls.directory / 'normalized.json').read_bytes())
        cls.requirements = json.loads(q.read_ref(ROOT, cls.contract['requirements_ref']))
        # 真实旧生产者完整回核已有request/raw/span/管理回执，不重建任何原生任务。
        cls.report = q.legacy(ROOT).compare_project(cls.directory, cls.project, scope['workspace'])
        cls.candidate_id = 'candidate.41ec56fb968e7734a1fd27e41bdbcb90cbe55a9a15c034b957aace0715d6175a'
        cls.original_refs = [cls.contract['requirements_ref'], cls.contract['legacy_comparator_ref'],
            {'path': (cls.directory / 'normalized.json').relative_to(ROOT).as_posix(), 'bytes': 927140,
             'sha256': '0390adcdd12629265f556519dd0edfd50e3947e22422134b2e4fe402a8743a4c'}]

    def setUp(self):
        self.project, self.report, self.normalized, self.requirements = map(deepcopy,
            (type(self).project, type(self).report, type(self).normalized, type(self).requirements))

    def candidate(self):
        return next(row for row in self.normalized['observations'] if row['id'] == self.candidate_id)

    def call(self):
        sink = self.candidate()['sink_location']
        return next(row for row in self.normalized['project_analysis']['calls'] if row['span'] == sink['span'])

    def rows(self, phase='targeted', **kwargs):
        return q.target_observations(self.project, self.report, self.normalized, self.requirements,
                                     phase=phase, root=ROOT, contract_ref=self.contract_ref, **kwargs)

    def sql_row(self):
        return next(row for row in self.rows() if row['case_id'] == 'dsvpwa-sql-id-text')

    def test_real_saved_candidate_old_false_new_mapping_true_not_new_execution(self):
        before = deepcopy((self.project, self.report, self.normalized, self.requirements))
        row = self.sql_row()
        self.assertFalse(row['legacy_observation_matches'])
        self.assertEqual(row['legacy_accurate_candidate_ids'], [])
        self.assertTrue(row['observation_matches'])
        self.assertEqual(row['accurate_candidate_ids'], [self.candidate_id])
        self.assertEqual(row['formal_outcome'], 'unknown')
        self.assertFalse(row['security_confirmation'])
        self.assertEqual(self.candidate()['sink_model']['target'], 'sqlite3.cursor.execute')
        self.assertEqual(before, (self.project, self.report, self.normalized, self.requirements))
        for ref in self.original_refs:
            q.read_ref(ROOT, ref)

    def test_full_effect_has_same_explicit_mapping_and_keeps_legacy_grade(self):
        row = next(row for row in self.rows('full-effect') if row['case_id'] == 'dsvpwa-sql-id-text')
        self.assertTrue(row['observation_matches']); self.assertFalse(row['legacy_observation_matches'])
        self.assertEqual(row['api_mapping']['phase'], 'full-effect')

    def test_wrong_api_or_hypothesis_never_maps_even_if_public_strings_agree(self):
        for target in ('sqlite3.cursor.executemany', 'hypothesis.sqlite3.cursor.execute'):
            with self.subTest(target=target):
                self.setUp(); self.candidate()['sink_model']['target'] = target; self.call()['target_api'] = target
                self.assertFalse(self.sql_row()['observation_matches'])

    def test_wrong_model_cannot_be_accepted_by_candidate_public_agreement(self):
        self.candidate()['sink_model']['id'] = 'e-dev.another-query'; self.call()['model_id'] = 'e-dev.another-query'
        self.assertFalse(self.sql_row()['observation_matches'])

    def test_public_call_must_be_exact_model_bound_not_unknown_or_absent(self):
        for state in ('unknown', 'static_unique', None):
            with self.subTest(state=state):
                self.setUp(); self.call()['resolution'] = state
                self.assertFalse(self.sql_row()['observation_matches'])
        self.setUp(); self.normalized['project_analysis']['calls'].remove(self.call())
        self.assertFalse(self.sql_row()['observation_matches'])

    def test_same_line_but_different_span_or_path_does_not_match(self):
        for field in ('span', 'path'):
            with self.subTest(field=field):
                self.setUp(); call = self.call()
                if field == 'span': call['span'] = {**call['span'], 'start_byte': call['span']['start_byte'] + 1}
                else: call['path'] = 'another.py'
                self.assertFalse(self.sql_row()['observation_matches'])

    def test_duplicate_same_span_call_is_not_unique_actual_binding(self):
        self.normalized['project_analysis']['calls'].append(deepcopy(self.call()))
        self.assertFalse(self.sql_row()['observation_matches'])

    def test_empty_source_token_or_empty_path_is_not_evidence(self):
        self.candidate()['source_token'] = ''; self.assertFalse(self.sql_row()['observation_matches'])
        self.setUp(); self.candidate()['evidence']['paths'] = []
        self.assertFalse(self.sql_row()['observation_matches'])

    def test_source_path_start_and_model_reference_must_be_actual(self):
        for field in ('operation', 'location', 'model_refs'):
            with self.subTest(field=field):
                self.setUp(); first = self.candidate()['evidence']['paths'][0][0]
                first[field] = {'operation': 'name', 'location': self.candidate()['sink_location'], 'model_refs': []}[field]
                self.assertFalse(self.sql_row()['observation_matches'])

    def test_wrong_source_model_or_foreign_snapshot_cannot_supply_support(self):
        self.candidate()['source_model']['id'] = 'e-dev.unproven-source'
        self.assertFalse(self.sql_row()['observation_matches'])
        self.setUp(); self.candidate()['input_location']['span']['snapshot_id'] = 'foreign-snapshot'
        self.assertFalse(self.sql_row()['observation_matches'])

    def test_changed_source_coordinates_do_not_pass_using_recomputed_label(self):
        self.candidate()['input_location']['span']['start_column_byte'] += 1
        self.assertFalse(self.sql_row()['observation_matches'])

    def test_wrong_model_pack_job_or_revision_is_rejected_not_mapped(self):
        self.normalized['model_pack_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'PACK_IDENTITY'): self.rows()
        self.setUp(); self.report['task_id'] = 'another-task'
        with self.assertRaisesRegex(ValueError, 'JOB_IDENTITY'): self.rows()
        self.setUp(); self.report['method']['engine_revision'] = 'e0020-i3'
        with self.assertRaisesRegex(ValueError, 'REVISION'): self.rows()

    def test_old_requirements_cannot_be_silently_expanded(self):
        self.requirements['cases'][0]['allowed_targets'].append('sqlite3.cursor.execute')
        with self.assertRaisesRegex(ValueError, 'ORIGINAL_REQUIREMENTS'): self.rows()
        q.read_ref(ROOT, self.contract['requirements_ref'])

    def test_independent_model_or_legacy_phase_returns_original_rows_exactly(self):
        old = q.legacy(ROOT).target_observations(self.project, self.report, self.normalized, self.requirements)
        for phase in ('independent', 'compat13', 'compat14', 'compat15', 'new-models'):
            with self.subTest(phase=phase): self.assertEqual(self.rows(phase), old)

    def test_other_cases_normal_and_non_sql_are_not_extended(self):
        old = q.legacy(ROOT).target_observations(self.project, self.report, self.normalized, self.requirements)
        new = self.rows()
        for before, after in zip(old, new):
            if before['case_id'] not in self.contract['case_ids']:
                self.assertEqual(before, after)
        self.candidate()['rule_id'] = 'native.command'
        self.assertFalse(self.sql_row()['observation_matches'])

    def test_candidate_assigned_to_other_sql_case_is_rejected_by_original_region(self):
        id_case = next(row for row in self.report['cases'] if row['case_id'] == 'dsvpwa-sql-id-text')
        pw_case = next(row for row in self.report['cases'] if row['case_id'] == 'dsvpwa-sql-password-text')
        id_case['candidate_ids'] = []; pw_case['candidate_ids'] = [self.candidate_id]
        result = next(row for row in self.rows() if row['case_id'] == pw_case['case_id'])
        self.assertFalse(result['observation_matches'])

    def test_contract_reference_and_accepted_source_files_are_not_replaceable(self):
        with self.assertRaisesRegex(ValueError, 'CONTRACT_REFERENCE'):
            q.target_observations(self.project, self.report, self.normalized, self.requirements,
                                  phase='targeted', root=ROOT, contract_ref={**self.contract_ref, 'sha256': '0' * 64})
        source = next(row for row in self.project['files'] if row['path'] == 'dsvpwa/attacks.py')
        source['source_ref'] = {**source['source_ref'], 'sha256': '0' * 64}
        self.assertFalse(self.sql_row()['observation_matches'])
        self.setUp(); self.candidate()['source']['path'] = 'another.py'
        self.assertFalse(self.sql_row()['observation_matches'])


if __name__ == '__main__':
    unittest.main()
