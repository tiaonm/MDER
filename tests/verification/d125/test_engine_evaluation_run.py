"""D125任务对照适配工程例；源码仅常量，不代表真实检测或独立泛化成绩。"""
import base64
from copy import deepcopy
import unittest

from product_console.security import contracts as c
from product_console.security.engine_evaluation_run import compare_run


class RunEvaluation(unittest.TestCase):
    def setUp(self):
        self.raw = b'alpha = 1\nbeta = 2\ngamma = 3\ndelta = 4\n'
        self.entry = {'path': 'sample.py', 'bytes': len(self.raw), 'sha256': c.digest(self.raw), 'language': 'python'}
        self.dataset = {'schema': 'security-engine-evaluation-dataset/1', 'workspace': 'engineering',
            'id': 'engineering-control', 'name': 'D125 benign engineering control',
            'files': [{**self.entry, 'content_base64': base64.b64encode(self.raw).decode('ascii'),
                'origin': {'url': 'https://example.invalid/repo/blob/' + 'a' * 40 + '/sample.py',
                           'revision': 'a' * 40, 'license': 'engineering-only'}}],
            'cases': [self.case('positive', 1), self.case('normal', 2)],
            'separation': {'purpose': 'regression', 'used_for_development': True,
                           'declaration': 'Engineering only; not a real upstream truth or independent holdout.'}}
        methods = {'composition_sha256': '1' * 64, 'rule_pack_sha256': '2' * 64, 'model_pack_sha256': '3' * 64}
        self.request = {'schema': 'security-native-task-request/v1', 'id': 'st-' + '1' * 32,
            'workspace': 'engineering', 'snapshot': {'id': 'ss-' + '2' * 32},
            'specification': {**methods, 'rule_pack': 'engineering/1', 'adapter_version': 'engineering-adapter/1',
                              'inputs': [deepcopy(self.entry)], 'selected_rules': ['native.sql']}}
        self.state = {'index_state': 'committed', 'status': 'completed', 'observed_status': 'completed',
            'exit_confirmed': True, 'cancel_requested': False, 'result': {'engineering': True},
            'artifacts': {'result.json': {'sha256': '4' * 64, 'bytes': 1}}}
        self.result = {'schema': 'security-native-result/v1', 'engine': 'native-sast', 'engine_version': 'engineering/1',
            'task_id': self.request['id'], 'snapshot_id': self.request['snapshot']['id'], **methods,
            'rule_pack': 'engineering/1', 'adapter_version': 'engineering-adapter/1', 'analysis_state': 'complete',
            'project_analysis': {'workspace': 'engineering', 'task_id': self.request['id'],
                'snapshot_id': self.request['snapshot']['id'], **methods, 'source_execution': False,
                'model_calls': 0, 'gaps': [], 'processing_state': 'complete'},
            'file_coverage': [{**self.entry, 'state': 'complete', 'reasons': []}],
            'tool_errors': [], 'observations': [self.observation()]}

    @staticmethod
    def case(expected, line, **changes):
        return {'id': expected + str(line), 'path': 'sample.py', 'mechanism': 'native.sql',
            'start_line': line, 'end_line': line, 'expected': expected,
            'oracle': {'kind': 'upstream_expected', 'reference': 'engineering-only',
                       'explanation': 'Benign test adapter control, not actual upstream evidence.'}, **changes}

    def observation(self, *, line=1, identity='candidate-one', **changes):
        return {'id': identity, 'rule_id': 'native.sql', 'source': deepcopy(self.entry),
            'start': {'line': line}, 'sink_location': {'path': self.entry['path'], 'start': {'line': line}},
            'evidence': {'state': 'model_supported_static', 'runtime_trace': False,
                         'security_confirmation': False, 'gaps': []}, **changes}

    def compare(self, **changes):
        return compare_run(changes.get('dataset', self.dataset), changes.get('request', self.request),
            changes.get('state', self.state), changes.get('result', self.result),
            workspace=changes.get('workspace', 'engineering'), source_reader=changes.get('source_reader', lambda _: self.raw))

    def reject(self, **changes):
        with self.assertRaises(c.StoreError):
            self.compare(**changes)

    def test_complete_candidate_and_normal_control(self):
        report = self.compare()
        self.assertEqual((report['counts']['tp'], report['counts']['tn']), (1, 1))
        self.assertTrue(report['all_cases_match'])
        self.assertEqual(report['coverage_summary']['case_denominator'], 2)

    def test_no_candidate_complete_positive_is_fn(self):
        self.result['observations'] = []
        self.assertEqual(self.compare()['counts']['fn'], 1)

    def test_candidate_in_complete_normal_is_fp(self):
        self.result['observations'].append(self.observation(line=2, identity='candidate-two'))
        self.assertEqual(self.compare()['counts']['fp'], 1)

    def test_partial_candidate_not_tp(self):
        self.result['file_coverage'][0].update(state='partial', reasons=['binding_unknown'])
        report = self.compare()
        self.assertEqual(report['counts']['unknown'], 2)
        self.assertEqual(report['counts']['tp'], 0)
        self.assertEqual(report['candidate_observed_count'], 1)
        self.assertEqual(report['cases'][1]['candidate_ids'], ['candidate-one'])

    def test_partial_static_candidate_not_tp_even_complete_files(self):
        self.result['observations'][0]['evidence']['state'] = 'partial_static'
        report = self.compare()
        self.assertEqual(report['counts']['unknown'], 1)
        self.assertEqual(report['counts']['tn'], 1)

    def test_candidate_gap_blocks_complete_tp(self):
        self.result['observations'][0]['evidence']['gaps'] = ['unresolved_summary']
        report = self.compare()
        self.assertEqual(report['counts']['tp'], 0)
        self.assertIn('candidate_evidence_partial', report['cases'][1]['reasons'])

    def test_unlabelled_candidate_is_not_discarded(self):
        self.result['observations'].append(self.observation(line=4, identity='candidate-unlabelled'))
        self.assertEqual(self.compare()['unlabelled_candidate_ids'], ['candidate-unlabelled'])

    def test_candidate_matching_uses_rule_path_and_line(self):
        self.dataset['cases'][0]['mechanism'] = 'native.ssrf'
        report = self.compare()
        self.assertEqual(report['counts']['tp'], 0)
        self.assertEqual(report['unlabelled_candidate_ids'], ['candidate-one'])

    def test_unknown_rule_not_normal(self):
        for case in self.dataset['cases']:
            case['mechanism'] = 'sql'
        report = self.compare()
        self.assertEqual(report['counts']['unknown'], 2)
        self.assertIn('not_selected_rule', report['cases'][0]['reasons'])

    def test_file_partial_cannot_localize_expected_gap(self):
        self.dataset['cases'] = [self.case('gap', 3)]
        self.result['file_coverage'][0]['state'] = 'partial'
        self.assertEqual(self.compare()['counts']['unknown'], 1)

    def test_gap_at_another_line_cannot_satisfy_case(self):
        self.dataset['cases'] = [self.case('gap', 4)]
        self.result['project_analysis']['gaps'] = [{'path': 'sample.py', 'span': {
            'path': 'sample.py', 'file_sha256': self.entry['sha256'], 'start_line': 1, 'end_line': 1}}]
        self.assertEqual(self.compare()['counts']['gap_matched'], 0)

    def test_exact_gap_span_has_original_pointer(self):
        self.dataset['cases'] = [self.case('gap', 4)]
        self.result['project_analysis']['gaps'] = [{'path': 'sample.py', 'span': {
            'path': 'sample.py', 'file_sha256': self.entry['sha256'], 'start_line': 4, 'end_line': 4}}]
        report = self.compare()
        self.assertEqual(report['counts']['gap_matched'], 1)
        self.assertTrue(any(r['pointer'] == '/project_analysis/gaps/0' for r in report['cases'][0]['evidence']))

    def test_method_identity_stays_in_downloadable_report(self):
        binding = self.compare()['run_binding']
        self.assertEqual(binding['model_pack_sha256'], self.request['specification']['model_pack_sha256'])
        self.assertEqual(binding['rule_pack'], self.request['specification']['rule_pack'])

    def test_expected_gap_complete_is_mismatch(self):
        self.dataset['cases'] = [self.case('gap', 3)]
        self.assertEqual(self.compare()['counts']['gap_mismatch'], 1)

    def test_failed_processing_is_unknown_not_gap_pass(self):
        self.dataset['cases'] = [self.case('gap', 3)]
        self.result['file_coverage'][0]['state'] = 'failed'
        self.assertEqual(self.compare()['counts']['unknown'], 1)

    def test_not_run_processing_is_unknown(self):
        self.result['file_coverage'][0]['state'] = 'not_run'
        self.assertEqual(self.compare()['counts']['unknown'], 2)

    def test_project_gap_keeps_cross_file_closure_unknown(self):
        self.result['project_analysis']['gaps'] = [{'path': 'sample.py', 'kind': 'unknown'}]
        self.assertEqual(self.compare()['counts']['unknown'], 2)

    def test_global_partial_keeps_unknown(self):
        self.result['analysis_state'] = 'partial'
        self.assertEqual(self.compare()['counts']['unknown'], 2)

    def test_complete_state_with_reasons_does_not_supply_normal(self):
        self.result['file_coverage'][0]['reasons'] = ['scope_unknown']
        self.assertEqual(self.compare()['counts']['unknown'], 2)

    def test_missing_coverage_rejected(self):
        self.result['file_coverage'] = []
        self.reject()

    def test_coverage_string_never_used(self):
        self.result['coverage'] = 'complete'
        del self.result['file_coverage']
        self.reject()

    def test_duplicate_coverage_rejected(self):
        self.result['file_coverage'] *= 2
        self.reject()

    def test_coverage_source_changed_rejected(self):
        self.result['file_coverage'][0]['sha256'] = '9' * 64
        self.reject()

    def test_dataset_wrong_workspace_rejected(self):
        self.reject(workspace='foreign')

    def test_request_wrong_workspace_rejected(self):
        self.request['workspace'] = 'foreign'
        self.reject()

    def test_wrong_result_snapshot_rejected(self):
        self.result['snapshot_id'] = 'foreign'
        self.reject()

    def test_wrong_result_task_rejected(self):
        self.result['task_id'] = 'foreign'
        self.reject()

    def test_wrong_analysis_workspace_rejected(self):
        self.result['project_analysis']['workspace'] = 'foreign'
        self.reject()

    def test_source_dataset_not_in_task_rejected(self):
        self.request['specification']['inputs'][0]['path'] = 'other.py'
        self.reject()

    def test_source_reader_modified_bytes_rejected(self):
        self.reject(source_reader=lambda _: self.raw.replace(b'1', b'9'))

    def test_source_reader_text_not_bytes_rejected(self):
        self.reject(source_reader=lambda _: self.raw.decode())

    def test_changed_method_identity_rejected(self):
        self.result['model_pack_sha256'] = '9' * 64
        self.reject()

    def test_incomplete_task_states_rejected(self):
        for key, value in [('index_state', 'pending'), ('status', 'failed'), ('observed_status', 'running'),
                           ('exit_confirmed', False), ('cancel_requested', True), ('result', None)]:
            with self.subTest(key=key):
                self.reject(state={**self.state, key: value})

    def test_exit_integer_not_true_rejected(self):
        self.reject(state={**self.state, 'exit_confirmed': 1})

    def test_duplicate_input_rejected(self):
        self.request['specification']['inputs'] *= 2
        self.reject()

    def test_duplicate_candidate_rejected(self):
        self.result['observations'] *= 2
        self.reject()

    def test_candidate_unselected_rule_rejected(self):
        self.result['observations'][0]['rule_id'] = 'native.unselected'
        self.reject()

    def test_candidate_wrong_sink_rejected(self):
        self.result['observations'][0]['sink_location']['start']['line'] = 4
        self.reject()

    def test_candidate_outside_lines_rejected(self):
        self.result['observations'][0].update(start={'line': 99}, sink_location={'path': 'sample.py', 'start': {'line': 99}})
        self.reject()

    def test_pending_oracle_never_supplies_tp_or_tn(self):
        for case in self.dataset['cases']:
            case['oracle']['kind'] = 'operator_review_required'
        report = self.compare()
        self.assertEqual(report['counts']['unknown'], 2)
        self.assertIn('oracle_review_required', report['cases'][0]['reasons'])

    def test_declared_holdout_not_independent(self):
        self.dataset['separation'].update(purpose='holdout', used_for_development=False)
        report = self.compare()
        self.assertFalse(report['qualification']['independent_eligible'])
        self.assertIn('trusted_review_missing', report['qualification']['blockers'])
        self.assertIsNone(report['metrics']['precision'])
        self.assertIsNone(report['metrics']['recall'])

    def test_evidence_refs_point_to_actual_result_positions(self):
        report = self.compare()
        refs = report['cases'][1]['evidence']
        self.assertEqual(refs, [{'artifact_sha256': '4' * 64, 'pointer': '/file_coverage/0'},
                                {'artifact_sha256': '4' * 64, 'pointer': '/observations/0'}])

    def test_review_queue_never_approves_experience(self):
        self.result['observations'] = []
        queue = self.compare()['review_queue']
        self.assertEqual(len(queue), 1)
        self.assertEqual(queue[0]['reason'], 'fn')
        self.assertFalse(queue[0]['automatic_experience_approval'])

    def test_no_input_mutation(self):
        before = deepcopy((self.dataset, self.request, self.state, self.result))
        self.compare()
        self.assertEqual(before, (self.dataset, self.request, self.state, self.result))

    def test_distinct_candidates_same_case_are_counted_not_one_case(self):
        self.result['observations'].append(self.observation(identity='candidate-second'))
        report = self.compare()
        self.assertEqual(report['candidate_observed_count'], 2)
        self.assertEqual(report['counts']['tp'], 1)

    def test_casefold_input_collision_rejected(self):
        self.request['specification']['inputs'].append({**self.entry, 'path': 'Sample.py'})
        self.reject()

    def test_artifacts_not_mapping_rejected(self):
        self.state['artifacts'] = []
        self.reject()

    def test_unhashable_candidate_rule_rejected_as_contract_error(self):
        self.result['observations'][0]['rule_id'] = ['native.sql']
        self.reject()

    def test_unhashable_candidate_path_rejected_as_contract_error(self):
        self.result['observations'][0]['source']['path'] = ['sample.py']
        self.reject()

    def test_model_call_false_not_integer_zero(self):
        self.result['project_analysis']['model_calls'] = False
        self.reject()

    def test_project_partial_blocks_normal_even_if_rule_stage_complete(self):
        self.result['project_analysis']['processing_state'] = 'partial'
        self.assertEqual(self.compare()['counts']['unknown'], 2)

    def test_tool_error_blocks_complete_counts(self):
        self.result['tool_errors'] = ['engineering uncertainty']
        self.assertEqual(self.compare()['counts']['unknown'], 2)

    def test_empty_dependency_does_not_reject_real_project(self):
        entry = {'path': '__init__.py', 'bytes': 0, 'sha256': c.digest(b''), 'language': 'python'}
        self.request['specification']['inputs'].append(entry)
        self.result['file_coverage'].append({**entry, 'state': 'complete', 'reasons': []})
        self.assertEqual(self.compare()['counts']['tp'], 1)

    def test_negative_dependency_size_rejected(self):
        self.request['specification']['inputs'][0]['bytes'] = -1
        self.reject()

    def test_global_partial_does_not_prove_unrelated_local_gap(self):
        self.dataset['cases'] = [self.case('gap', 3)]
        self.result['analysis_state'] = 'partial'
        report = self.compare()
        self.assertEqual(report['counts']['gap_matched'], 0)
        self.assertEqual(report['counts']['unknown'], 1)


if __name__ == '__main__':
    unittest.main()
