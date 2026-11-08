"""D118纯平台对照工程控制；良性源码和模拟原件不冒充外部真值或E运行成绩。"""
import base64
from copy import deepcopy
import unittest

from product_console.security import contracts as c
from product_console.security import engine_evaluation as e


class EngineEvaluation(unittest.TestCase):
    def setUp(self):
        # 资料仅有常量赋值，评价器不能也无需执行它；正负标签属于工程控制。
        raw = b'alpha = 1\nbeta = 2\ngamma = 3\ndelta = 4\nepsilon = 5\nzeta = 6\n'
        self.payload = {'schema': e.DATASET_SCHEMA, 'workspace': 'engineering', 'id': 'engineering-only',
            'name': 'Engineering control, not actual external truth',
            'files': [{'path': 'sample.py', 'language': 'python', 'bytes': len(raw), 'sha256': c.digest(raw),
                'content_base64': base64.b64encode(raw).decode('ascii'),
                'origin': {'url': 'https://example.invalid/repo/blob/' + 'a' * 40 + '/sample.py',
                    'revision': 'a' * 40, 'license': 'engineering-only'}}],
            'cases': [self.case('positive', 1), self.case('normal', 3), self.case('gap', 5)],
            'separation': {'purpose': 'holdout', 'used_for_development': False,
                'declaration': 'Engineering-only declaration; not proof of a real independent holdout.'}}
        self.data = e.validate_dataset_manifest(self.payload, workspace='engineering')
        self.binding = {'workspace': 'engineering', 'dataset_sha256': self.data['sha256'], 'task_id': 'engineering-task',
            'engine_version': 'engineering/1', 'composition_sha256': '1' * 64, 'rule_pack_sha256': '2' * 64,
            'model_pack_sha256': '3' * 64, 'result_sha256': '4' * 64, 'completed': True,
            'source_execution': False, 'artifacts_verified': True}

    @staticmethod
    def case(kind, line, **changes):
        return {'id': kind, 'path': 'sample.py', 'mechanism': 'sql', 'start_line': line, 'end_line': line,
            'expected': kind, 'oracle': {'kind': 'upstream_annotation', 'reference': 'engineering-only',
                'explanation': 'Engineering-only expected outcome, not a third-party assertion.'}, **changes}

    def observation(self, line=1, **changes):
        return {'id': 'observation-' + str(line), 'path': 'sample.py', 'file_sha256': self.payload['files'][0]['sha256'],
            'mechanism': 'sql', 'line': line, 'artifact_sha256': '4' * 64, 'pointer': '/observations/0', **changes}

    def coverage(self, start=1, end=6, status='complete', **changes):
        return {'path': 'sample.py', 'file_sha256': self.payload['files'][0]['sha256'], 'mechanism': 'sql',
            'start_line': start, 'end_line': end, 'status': status,
            'reason': '' if status == 'complete' else 'Engineering explicit processing gap.',
            'artifact_sha256': '4' * 64, 'pointer': '/coverage/0', **changes}

    def evaluate(self, observations=None, coverage=None, **changes):
        return e.evaluate_observations(self.data, [] if observations is None else observations,
            [] if coverage is None else coverage, workspace='engineering',
            run_binding=changes.pop('binding', self.binding), **changes)

    def valid(self, payload=None, **changes):
        return e.validate_dataset_manifest(self.payload if payload is None else payload,
            workspace=changes.pop('workspace', 'engineering'), **changes)

    def reject(self, callback):
        with self.assertRaises(c.StoreError):
            callback()

    def review(self, **changes):
        return e.ReviewContext(workspace='engineering', manifest_sha256=self.data['sha256'], state='approved',
            origin='operator_attestation_not_independent_platform_verdict', actor='engineering-control',
            source_verified=True, oracle_verified=True, separation_verified=True, **changes)

    def test_validated_manifest_is_not_independent_by_default(self):
        self.assertFalse(self.data['qualification']['independent_eligible'])
        self.assertIn('trusted_review_missing', self.data['qualification']['blockers'])

    def test_manifest_digest_is_order_stable(self):
        changed = deepcopy(self.payload); changed['cases'].reverse()
        self.assertEqual(self.valid(changed)['sha256'], self.data['sha256'])

    def test_manifest_does_not_mutate_caller(self):
        original = deepcopy(self.payload); self.valid()
        self.assertEqual(self.payload, original)

    def test_public_view_hides_source_and_case_oracles(self):
        public = e.dataset_public_view(self.data)
        rendered = c.encoded(public)
        self.assertNotIn(b'content_base64', rendered); self.assertNotIn(b'start_line', rendered)
        self.assertNotIn(b'engineering-only expected outcome', rendered)

    def test_review_context_rejects_json_flags(self):
        self.reject(lambda: self.valid(review_context={'independent_eligible': True}))

    def test_review_context_must_bind_exact_digest(self):
        context = self.review(); changed = deepcopy(self.payload); changed['name'] += '-changed'
        self.reject(lambda: self.valid(changed, review_context=context))

    def test_trusted_review_is_not_production_admission(self):
        approved = self.valid(review_context=self.review())
        self.assertTrue(approved['qualification']['independent_eligible'])
        self.assertFalse(approved['qualification']['formal_admission'])

    def test_development_use_blocks_independence(self):
        changed = deepcopy(self.payload); changed['separation']['used_for_development'] = True
        unreviewed = self.valid(changed)
        self.assertIn('not_unused_holdout', unreviewed['qualification']['blockers'])

    def test_operator_required_oracle_is_not_upstream_truth(self):
        changed = deepcopy(self.payload); changed['cases'][0]['oracle']['kind'] = 'operator_review_required'
        self.assertIn('oracle_review_required', self.valid(changed)['qualification']['blockers'])

    def test_failed_or_unverified_run_is_unknown(self):
        for field in ('completed', 'artifacts_verified'):
            binding = {**self.binding, field: False}
            result = self.evaluate([self.observation()], [self.coverage()], binding=binding)
            self.assertEqual(result['counts']['unknown'], 3)
            self.assertEqual(result['counts']['tp'], 0)

    def test_empty_output_is_unknown_not_clean(self):
        result = self.evaluate()
        self.assertEqual(result['counts']['unknown'], 3)
        self.assertIsNone(result['metrics']['precision'])

    def test_positive_needs_candidate_but_not_entire_file_success(self):
        result = self.evaluate([self.observation()], [self.coverage(status='partial')])
        self.assertEqual(result['counts']['tp'], 1)
        self.assertEqual(result['counts']['unknown'], 1)
        self.assertEqual(result['counts']['gap_matched'], 1)
        self.assertFalse(result['metrics']['eligible'])

    def test_complete_missing_positive_is_fn(self):
        self.assertEqual(self.evaluate(coverage=[self.coverage()])['counts']['fn'], 1)

    def test_partial_missing_positive_is_unknown(self):
        result = self.evaluate(coverage=[self.coverage(status='partial')])
        self.assertEqual(result['counts']['fn'], 0)
        self.assertEqual(result['counts']['unknown'], 2)

    def test_complete_normal_without_candidate_is_tn(self):
        self.assertEqual(self.evaluate(coverage=[self.coverage()])['counts']['tn'], 1)

    def test_normal_candidate_is_fp(self):
        self.assertEqual(self.evaluate([self.observation(3)])['counts']['fp'], 1)

    def test_gap_needs_explicit_partial_evidence(self):
        self.assertEqual(self.evaluate(coverage=[self.coverage(status='not_executed')])['counts']['gap_matched'], 0)

    def test_declared_gap_fully_processed_is_mismatch(self):
        self.assertEqual(self.evaluate(coverage=[self.coverage()])['counts']['gap_mismatch'], 1)

    def test_unlabelled_candidate_is_retained(self):
        result = self.evaluate([self.observation(2)], [self.coverage()])
        self.assertEqual(len(result['unlabelled_observations']), 1)
        self.assertFalse(result['metrics']['eligible'])

    def test_overlapping_partial_does_not_become_clean_by_complete_row(self):
        result = self.evaluate(coverage=[self.coverage(), self.coverage(3, 3, 'partial')])
        self.assertEqual(result['counts']['tn'], 0)

    def test_union_coverage_requires_no_holes(self):
        self.assertTrue(e._covers([(1, 2), (3, 6)], 1, 6))
        self.assertFalse(e._covers([(1, 2), (4, 6)], 1, 6))

    def test_known_coverage_is_mechanism_specific(self):
        self.reject(lambda: self.evaluate(coverage=[self.coverage(mechanism='unregistered')]))

    def test_observation_source_digest_must_match(self):
        self.reject(lambda: self.evaluate([self.observation(file_sha256='f' * 64)]))

    def test_observation_result_digest_must_match(self):
        self.reject(lambda: self.evaluate([self.observation(artifact_sha256='f' * 64)]))

    def test_coverage_result_digest_must_match(self):
        self.reject(lambda: self.evaluate(coverage=[self.coverage(artifact_sha256='f' * 64)]))

    def test_duplicate_observations_rejected(self):
        self.reject(lambda: self.evaluate([self.observation(), self.observation()]))

    def test_source_execution_is_not_allowed(self):
        self.reject(lambda: self.evaluate(binding={**self.binding, 'source_execution': True}))

    def test_wrong_workspace_rejected(self):
        self.reject(lambda: self.valid(workspace='other'))

    def test_run_wrong_workspace_rejected(self):
        self.reject(lambda: self.evaluate(binding={**self.binding, 'workspace': 'other'}))

    def test_run_wrong_dataset_rejected(self):
        self.reject(lambda: self.evaluate(binding={**self.binding, 'dataset_sha256': 'f' * 64}))

    def test_changed_inline_source_rejected(self):
        changed = deepcopy(self.payload); changed['files'][0]['content_base64'] = base64.b64encode(b'changed').decode()
        self.reject(lambda: self.valid(changed))

    def test_source_size_bool_rejected(self):
        changed = deepcopy(self.payload); changed['files'][0]['bytes'] = True
        self.reject(lambda: self.valid(changed))

    def test_source_path_escape_rejected(self):
        changed = deepcopy(self.payload); changed['files'][0]['path'] = '../sample.py'
        self.reject(lambda: self.valid(changed))

    def test_source_language_mismatch_rejected(self):
        changed = deepcopy(self.payload); changed['files'][0]['language'] = 'javascript'
        self.reject(lambda: self.valid(changed))

    def test_floating_source_url_rejected(self):
        changed = deepcopy(self.payload); changed['files'][0]['origin']['url'] = 'https://example.invalid/repo/blob/main/sample.py'
        self.reject(lambda: self.valid(changed))

    def test_source_url_credentials_rejected(self):
        changed = deepcopy(self.payload); changed['files'][0]['origin']['url'] = 'https://user:secret@example.invalid/' + 'a' * 40
        self.reject(lambda: self.valid(changed))

    def test_unknown_payload_flag_rejected(self):
        changed = deepcopy(self.payload); changed['independent_eligible'] = True
        self.reject(lambda: self.valid(changed))

    def test_overlapping_case_ranges_rejected(self):
        changed = deepcopy(self.payload); changed['cases'][1]['start_line'] = 1
        self.reject(lambda: self.valid(changed))

    def test_case_boolean_line_rejected(self):
        changed = deepcopy(self.payload); changed['cases'][0]['start_line'] = True
        self.reject(lambda: self.valid(changed))

    def test_javascript_is_supported_without_execution(self):
        changed = deepcopy(self.payload); changed['files'][0]['path'] = 'sample.js'; changed['files'][0]['language'] = 'javascript'
        for case in changed['cases']: case['path'] = 'sample.js'
        self.assertEqual(self.valid(changed)['summary']['languages'], ['javascript'])


if __name__ == '__main__':
    unittest.main()
