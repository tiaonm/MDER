"""纯元数据读器正负例；常量源码不是安全样例，不代表scanner检出成绩。"""
import base64
from collections import Counter
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests'):
    sys.path.insert(0, str(ROOT / part))

from product_console.security.engine_evaluation import validate_dataset_manifest
from verification.d140 import comparison


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False).encode('utf-8')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class Fixture:
    """全部原件在内存字典中；无文件写入、项目导入、引擎、Docker或网络调用。"""
    def __init__(self):
        self.artifacts = {}
        self.source = b'alpha = 1\nbeta = 2\ngamma = 3\n'
        self.entry = {'path': 'sample.py', 'bytes': len(self.source), 'sha256': sha(self.source), 'language': 'python'}
        self.workspace = 'comparison-engineering'
        self.project_id = 'engineering-project'
        self.dataset = {'schema': 'security-engine-evaluation-dataset/1', 'workspace': self.workspace,
            'id': 'benign-comparison-reader', 'name': 'Constant-assignment reader fixture only',
            'files': [{**self.entry, 'content_base64': base64.b64encode(self.source).decode('ascii'),
                       'origin': {'url': 'https://example.invalid/fixture/blob/' + 'a' * 40 + '/sample.py',
                                  'revision': 'a' * 40, 'license': 'engineering-only'}}],
            'cases': [self.case('positive', 1), self.case('normal', 2), self.case('gap', 3)],
            'separation': {'purpose': 'holdout', 'used_for_development': False,
                           'declaration': 'Synthetic protocol-reader fixture, never a real detection result.'}}
        self.dataset_ref = self.store('runtime/comparison/private-dataset.json', self.dataset)
        self.old = self.version('before', partial=True)
        self.new = self.version('after', partial=True, candidate_lines=(1,))

    @staticmethod
    def case(expected, line):
        return {'id': 'case-' + expected, 'path': 'sample.py', 'mechanism': 'native.sql',
                'start_line': line, 'end_line': line, 'expected': expected,
                'oracle': {'kind': 'upstream_expected', 'reference': 'synthetic-engineering-only',
                           'explanation': 'Handwritten constant-assignment protocol-reader input.'}}

    def store(self, path, value):
        raw = value if type(value) is bytes else encoded(value)
        self.artifacts[path] = raw
        return {'path': path, 'bytes': len(raw), 'sha256': sha(raw)}

    def read(self, reference):
        return self.artifacts[reference['path']]

    def point(self, line, snapshot):
        offset = sum(len(value) for value in self.source.splitlines(keepends=True)[:line - 1])
        span = {'schema': 'se.source_span/1', 'protocol_version': '1.0.0-rc1',
                'workspace_id': self.workspace, 'project_id': self.project_id,
                'snapshot_id': snapshot, 'path': self.entry['path'], 'file_sha256': self.entry['sha256'],
                'start_byte': offset, 'end_byte': offset + 4, 'start_line': line, 'end_line': line,
                'start_column_byte': 0, 'end_column_byte': 4}
        return {**{key: self.entry[key] for key in ('path', 'bytes', 'sha256')}, 'span': span,
                'start': {'line': line, 'col': 1, 'offset': offset},
                'end': {'line': line, 'col': 5, 'offset': offset + 4}}

    def candidate(self, line, snapshot, method):
        sink = self.point(line, snapshot)
        identity = {'rule': 'native.sql', 'path': self.entry['path'], 'source_sha256': self.entry['sha256'],
                    'start': sink['start'], 'end': sink['end'], 'source_token': None,
                    'rule_pack_sha256': method['rule_pack_sha256'], 'model_pack_sha256': method['model_pack_sha256']}
        fingerprint = sha(encoded(identity))
        return {'schema': 'se.rule_candidate/1', 'id': 'candidate.' + fingerprint, 'fingerprint': fingerprint,
                'rule_id': 'native.sql', 'source_token': None, 'classification': 'candidate_only', 'review_required': True,
                'workspace': self.workspace, 'snapshot_id': snapshot,
                'rule_pack_sha256': method['rule_pack_sha256'], 'model_pack_sha256': method['model_pack_sha256'],
                'source': {key: self.entry[key] for key in ('path', 'bytes', 'sha256')},
                'start': sink['start'], 'end': sink['end'], 'sink_location': sink, 'input_location': None,
                'evidence': {'format': 'native-static-path/v1', 'state': 'model_supported_static',
                             'paths': [], 'gaps': [], 'runtime_trace': False, 'security_confirmation': False}}

    def version(self, name, *, partial=True, candidate_lines=(), dataset=None):
        dataset = self.dataset if dataset is None else dataset
        reference = self.dataset_ref if dataset is self.dataset else self.store('runtime/comparison/' + name + '-dataset.json', dataset)
        validated = validate_dataset_manifest(dataset, workspace=self.workspace)
        method = {'engine_revision': 'fixture-' + name, 'composition_sha256': ('1' if name == 'before' else '4') * 64,
                  'rule_pack_sha256': '2' * 64, 'model_pack_sha256': ('3' if name == 'before' else '5') * 64}
        snapshot, task = 'snapshot-' + name, 'task-' + name
        state = 'partial' if partial else 'complete'
        coverage = [{**self.entry, 'state': state, 'reasons': ['synthetic_gap'] if partial else []}]
        gaps = [{'path': 'sample.py', 'kind': 'synthetic_gap', 'span': self.point(3, snapshot)['span']}] if partial else []
        analysis = {'project_id': self.project_id, 'workspace': self.workspace, 'task_id': task,
                    'snapshot_id': snapshot, 'processing_state': state, 'gaps': gaps,
                    **{key: method[key] for key in comparison._METHOD_FIELDS - {'engine_revision'}}}
        candidates = [self.candidate(line, snapshot, method) for line in candidate_lines]
        normalized = {'schema': 'security-native-result/v1', 'task_id': task, 'snapshot_id': snapshot,
            **{key: method[key] for key in comparison._METHOD_FIELDS - {'engine_revision'}},
            'analysis_state': state, 'file_coverage': coverage, 'selected_file_count': 1,
            'observations': candidates, 'observation_count': len(candidates), 'project_analysis': analysis,
            'tool_errors': [], 'gaps': ['synthetic_gap'] if partial else []}
        normalized_ref = self.store('runtime/comparison/' + name + '/normalized.json', normalized)
        report = {'schema': 'd134-native-reference-comparison/1', 'workspace': self.workspace,
            'task_id': task, 'source_identity': snapshot, 'dataset_ref': reference,
            'dataset_sha256': validated['sha256'], 'result_ref': normalized_ref, 'method': method,
            'evidence_verified': True, 'file_deadline_ms': 5000, 'model_calls': 0,
            'source_execution': False, 'platform_import': False, 'production_admission': False,
            'coverage_summary': {'input_files': 1, 'dataset_files': 1, 'case_denominator': len(dataset['cases']),
                                 'closure_complete': not partial},
            'qualification': validated['qualification'],
            'metrics': {'eligible': False, 'precision': None, 'recall': None}}
        self.rebuild_report(report, normalized, dataset)
        return {'report': report, 'normalized': normalized, 'dataset': dataset,
                'ref': self.store('runtime/comparison/' + name + '/report.json', report)}

    def rebuild_report(self, report, normalized, dataset):
        rows, assigned = [], set()
        partial = not report['coverage_summary']['closure_complete']
        for case in sorted(dataset['cases'], key=lambda value: value['id']):
            matches = [(i, candidate) for i, candidate in enumerate(normalized['observations'])
                       if case['start_line'] <= candidate['start']['line'] <= case['end_line']]
            assigned.update(candidate['id'] for _, candidate in matches)
            gap_indices = [i for i, gap in enumerate(normalized['project_analysis']['gaps'])
                           if case['start_line'] <= gap['span']['start_line'] <= case['end_line']]
            reasons = ['global_closure_incomplete', 'source_processing_incomplete'] if partial else []
            if case['oracle']['kind'] == 'operator_review_required':
                reasons.append('oracle_review_required')
            if any(candidate['evidence']['state'] != 'model_supported_static' or candidate['evidence']['gaps'] for _, candidate in matches):
                reasons.append('candidate_evidence_partial')
            if reasons:
                outcome = 'unknown'
            elif case['expected'] == 'positive':
                outcome = 'reported_expected' if matches else 'not_reported_expected'
            elif case['expected'] == 'normal':
                outcome = 'normal_with_candidate' if matches else 'normal_without_candidate'
            else:
                outcome = 'gap_observed' if gap_indices else 'expected_gap_not_observed'
            pointers = ['/file_coverage/0'] + ['/observations/' + str(i) for i, _ in matches]
            pointers += ['/project_analysis/gaps/' + str(i) for i in gap_indices]
            rows.append({'case_id': case['id'], 'path': case['path'], 'mechanism': case['mechanism'],
                'expected': case['expected'], 'oracle_kind': case['oracle']['kind'], 'outcome': outcome,
                'candidate_ids': [candidate['id'] for _, candidate in matches], 'candidate_observed': bool(matches),
                'gap_observed': bool(gap_indices), 'reasons': reasons,
                'evidence': [{**report['result_ref'], 'pointer': pointer} for pointer in pointers],
                'security_confirmation': False})
        report.update(cases=rows, counts=dict(Counter(row['outcome'] for row in rows)),
            candidate_observed_cases=sum(row['candidate_observed'] for row in rows),
            unlabelled_candidate_ids=[row['id'] for row in normalized['observations'] if row['id'] not in assigned],
            evaluation_complete=all(row['outcome'] != 'unknown' for row in rows))

    def save(self, version, *, rebuild=True):
        report = version['report']
        report['result_ref'] = self.store(report['result_ref']['path'], version['normalized'])
        if rebuild:
            self.rebuild_report(report, version['normalized'], version['dataset'])
        version['ref'] = self.store(version['ref']['path'], report)

    def compare(self):
        return comparison.compare_report_refs(self.old['ref'], self.new['ref'], read_artifact=self.read)


class ComparisonChecks(unittest.TestCase):
    def setUp(self):
        self.f = Fixture()

    def reject(self, code):
        with self.assertRaisesRegex(ValueError, code):
            self.f.compare()

    def test_partial_new_candidate_keeps_unknown(self):
        result = self.f.compare()
        self.assertEqual(result['summary']['before_unknown'], 3)
        self.assertEqual(result['summary']['after_unknown'], 3)
        self.assertEqual(result['summary']['after_candidate_observed_units'], 1)
        self.assertFalse(result['formal_verdict']['detection_effect_accepted'])

    def test_formal_metrics_never_granted(self):
        result = self.f.compare()
        self.assertEqual(result['metrics'], {'eligible': False, 'precision': None, 'recall': None})
        self.assertFalse(result['is_unused_holdout_evaluation'])
        self.assertEqual(result['purpose'], 'development_regression')

    def test_old_and_new_methods_preserved(self):
        result = self.f.compare()
        self.assertEqual(result['methods']['before'], self.f.old['report']['method'])
        self.assertEqual(result['methods']['after'], self.f.new['report']['method'])
        self.assertNotEqual(result['methods']['before'], result['methods']['after'])

    def test_references_and_coverage_are_preserved(self):
        result = self.f.compare()
        self.assertEqual(result['before_report_ref'], self.f.old['ref'])
        self.assertEqual(result['after_report_ref'], self.f.new['ref'])
        self.assertEqual(result['coverage'][0]['before']['reasons'], ['synthetic_gap'])

    def test_function_does_not_mutate_inputs(self):
        original = deepcopy(self.f.artifacts)
        self.f.compare()
        self.assertEqual(self.f.artifacts, original)

    def test_normal_candidate_is_engineering_mismatch_not_fp(self):
        self.f.new = self.f.version('after', partial=True, candidate_lines=(1, 2))
        row = next(row for row in self.f.compare()['cases'] if row['case_id'] == 'case-normal')
        self.assertFalse(row['engineering_observation']['expected_observation_after'])
        self.assertEqual(row['formal_verdict']['after'], 'unknown')
        self.assertNotIn('false_positive', encoded(row).decode())

    def test_complete_reference_outcomes_still_do_not_grant_accuracy(self):
        self.f.new = self.f.version('after', partial=False, candidate_lines=(1,))
        result = self.f.compare()
        self.assertEqual(result['summary']['after_unknown'], 0)
        self.assertFalse(result['formal_verdict']['detection_effect_accepted'])
        self.assertIsNone(result['metrics']['recall'])

    def test_review_required_stays_unknown(self):
        dataset = deepcopy(self.f.dataset)
        dataset['cases'][1]['oracle']['kind'] = 'operator_review_required'
        self.f.dataset, self.f.dataset_ref = dataset, self.f.store('runtime/comparison/private-dataset.json', dataset)
        self.f.old = self.f.version('before', partial=False)
        self.f.new = self.f.version('after', partial=False, candidate_lines=(1,))
        row = next(row for row in self.f.compare()['cases'] if row['case_id'] == 'case-normal')
        self.assertEqual(row['formal_verdict']['after'], 'unknown')

    def test_alias_uses_same_implementation(self):
        self.assertIs(comparison.compare_reports, comparison.compare_report_refs)

    def test_changed_report_bytes_rejected(self):
        self.f.artifacts[self.f.new['ref']['path']] += b' '
        self.reject('ARTIFACT_BYTES_CHANGED')

    def test_changed_normalized_bytes_rejected(self):
        self.f.artifacts[self.f.new['report']['result_ref']['path']] += b' '
        self.reject('ARTIFACT_BYTES_CHANGED')

    def test_absolute_reference_rejected_before_reader(self):
        self.f.new['ref']['path'] = 'C:/outside.json'
        self.reject('RELATIVE_REFERENCE')

    def test_parent_traversal_reference_rejected(self):
        self.f.new['ref']['path'] = '../report.json'
        self.reject('RELATIVE_REFERENCE')

    def test_backslash_reference_rejected(self):
        self.f.new['ref']['path'] = 'runtime\\report.json'
        self.reject('RELATIVE_REFERENCE')

    def test_boolean_size_rejected(self):
        self.f.new['ref']['bytes'] = True
        self.reject('REFERENCE_SIZE')

    def test_reference_extra_fields_rejected(self):
        self.f.new['ref']['verified'] = True
        self.reject('REFERENCE_FIELDS')

    def test_reader_must_return_bytes(self):
        with self.assertRaisesRegex(ValueError, 'ARTIFACT_BYTES_CHANGED'):
            comparison.compare_report_refs(self.f.old['ref'], self.f.new['ref'], read_artifact=lambda _: 'not bytes')

    def test_duplicate_json_keys_rejected(self):
        self.f.new['ref'] = self.f.store(self.f.new['ref']['path'], b'{"schema":1,"schema":2}')
        self.reject('DUPLICATE_JSON_KEY')

    def test_nan_json_rejected(self):
        self.f.new['ref'] = self.f.store(self.f.new['ref']['path'], b'{"schema":NaN}')
        self.reject('NONFINITE_JSON')

    def test_deadline_cannot_be_widened(self):
        self.f.new['report']['file_deadline_ms'] = 5001
        self.f.save(self.f.new)
        self.reject('REPORT_EVIDENCE_OR_DEADLINE')

    def test_model_calls_cannot_be_hidden(self):
        self.f.new['report']['model_calls'] = 1
        self.f.save(self.f.new)
        self.reject('REPORT_NOT_REFERENCE_ONLY')

    def test_boolean_model_call_count_rejected(self):
        self.f.new['report']['model_calls'] = False
        self.f.save(self.f.new)
        self.reject('REPORT_NOT_REFERENCE_ONLY')

    def test_boolean_selected_file_count_rejected(self):
        self.f.new['normalized']['selected_file_count'] = True
        self.f.save(self.f.new)
        self.reject('FILE_COVERAGE_SET')

    def test_boolean_coverage_denominator_rejected(self):
        self.f.new['report']['coverage_summary']['input_files'] = True
        self.f.save(self.f.new)
        self.reject('COVERAGE_SUMMARY')

    def test_integer_evaluation_complete_rejected(self):
        self.f.new['report']['evaluation_complete'] = 0
        self.f.save(self.f.new, rebuild=False)
        self.reject('REPORT_COUNTS')

    def test_method_digest_must_match_normalized(self):
        self.f.new['report']['method']['model_pack_sha256'] = 'f' * 64
        self.f.save(self.f.new)
        self.reject('NORMALIZED_METHOD')

    def test_workspace_cannot_change(self):
        self.f.new['report']['workspace'] = 'other'
        self.f.save(self.f.new)
        with self.assertRaises(ValueError):
            self.f.compare()

    def test_case_label_cannot_change(self):
        self.f.new['report']['cases'][0]['expected'] = 'positive'
        self.f.save(self.f.new, rebuild=False)
        self.reject('CASE_EXPECTATION_CHANGED')

    def test_changed_dataset_expectation_rejected(self):
        dataset = deepcopy(self.f.dataset)
        dataset['cases'][0]['expected'] = 'normal'
        self.f.new = self.f.version('after', dataset=dataset)
        self.reject('DATASET_OR_EXPECTATION_CHANGED')

    def test_empty_case_set_rejected(self):
        self.f.new['report']['cases'] = []
        self.f.save(self.f.new, rebuild=False)
        self.reject('CASE_SET')

    def test_duplicate_case_id_rejected(self):
        self.f.new['report']['cases'][1]['case_id'] = self.f.new['report']['cases'][0]['case_id']
        self.f.save(self.f.new, rebuild=False)
        self.reject('CASE_SET')

    def test_forged_candidate_presence_rejected(self):
        self.f.new['report']['cases'][0]['candidate_observed'] = True
        self.f.save(self.f.new, rebuild=False)
        self.reject('CASE_OBSERVATION_CHANGED')

    def test_cross_artifact_case_evidence_rejected(self):
        self.f.new['report']['cases'][0]['evidence'][0] = {**self.f.old['report']['result_ref'], 'pointer': '/file_coverage/0'}
        self.f.save(self.f.new, rebuild=False)
        self.reject('CASE_EVIDENCE_REFERENCE')

    def test_wrong_evidence_pointer_rejected(self):
        self.f.new['report']['cases'][0]['evidence'][0]['pointer'] = '/observations/999'
        self.f.save(self.f.new, rebuild=False)
        self.reject('CASE_EVIDENCE_REFERENCE')

    def test_cleared_partial_reasons_rejected(self):
        self.f.new['report']['cases'][0]['reasons'] = []
        self.f.save(self.f.new, rebuild=False)
        self.reject('CASE_VERDICT_CHANGED')

    def test_self_claimed_unselected_rule_cannot_hide_a_selected_case(self):
        self.f.new['report']['cases'][0]['reasons'].append('rule_not_selected')
        self.f.save(self.f.new, rebuild=False)
        self.reject('CASE_VERDICT_CHANGED')

    def test_duplicate_rule_selection_rejected(self):
        with self.assertRaisesRegex(ValueError, 'EXPLICIT_RULE_SELECTION'):
            comparison.compare_report_refs(self.f.old['ref'], self.f.new['ref'], read_artifact=self.f.read,
                                           selected_rules=['native.sql', 'native.sql'])

    def test_malformed_rule_selection_rejected(self):
        with self.assertRaisesRegex(ValueError, 'EXPLICIT_RULE_SELECTION'):
            comparison.compare_report_refs(self.f.old['ref'], self.f.new['ref'], read_artifact=self.f.read,
                                           selected_rules=[['native.sql']])

    def test_missing_diagnostics_not_interpreted_as_complete(self):
        del self.f.new['normalized']['tool_errors']
        self.f.save(self.f.new)
        self.reject('NORMALIZED_DIAGNOSTICS')

    def test_unselected_candidate_rejected(self):
        candidate = self.f.new['normalized']['observations'][0]
        candidate['rule_id'] = 'native.outside'
        identity = {'rule': candidate['rule_id'], 'path': candidate['source']['path'],
                    'source_sha256': candidate['source']['sha256'], 'start': candidate['start'], 'end': candidate['end'],
                    'source_token': None, 'rule_pack_sha256': candidate['rule_pack_sha256'],
                    'model_pack_sha256': candidate['model_pack_sha256']}
        candidate['fingerprint'] = sha(encoded(identity)); candidate['id'] = 'candidate.' + candidate['fingerprint']
        self.f.save(self.f.new)
        self.reject('CANDIDATE_ROLE')

    def test_partial_unknown_cannot_be_relabeled_as_expected(self):
        self.f.new['report']['cases'][0]['outcome'] = 'reported_expected'
        self.f.save(self.f.new, rebuild=False)
        self.reject('CASE_VERDICT_CHANGED')

    def test_forged_case_confirmation_rejected(self):
        self.f.new['report']['cases'][0]['security_confirmation'] = True
        self.f.save(self.f.new, rebuild=False)
        self.reject('CASE_FIELDS_OR_CONFIRMATION')

    def test_forged_coverage_closure_rejected(self):
        self.f.new['report']['coverage_summary']['closure_complete'] = True
        self.f.save(self.f.new)
        self.reject('COVERAGE_SUMMARY')

    def test_source_digest_change_in_coverage_rejected(self):
        self.f.new['normalized']['file_coverage'][0]['sha256'] = '0' * 64
        self.f.save(self.f.new)
        self.reject('FILE_COVERAGE_IDENTITY')

    def test_empty_coverage_rejected(self):
        self.f.new['normalized']['file_coverage'] = []
        self.f.save(self.f.new)
        self.reject('FILE_COVERAGE_SET')

    def test_candidate_fingerprint_change_rejected(self):
        self.f.new['normalized']['observations'][0]['fingerprint'] = '0' * 64
        self.f.save(self.f.new)
        self.reject('CANDIDATE_IDENTITY')

    def test_candidate_wrong_source_hash_rejected(self):
        self.f.new['normalized']['observations'][0]['sink_location']['sha256'] = 'f' * 64
        self.f.save(self.f.new)
        self.reject('POINT_SOURCE_IDENTITY')

    def test_candidate_wrong_span_coordinates_rejected(self):
        self.f.new['normalized']['observations'][0]['sink_location']['start']['col'] = 9
        self.f.save(self.f.new)
        self.reject('POINT_COORDINATES')

    def test_candidate_runtime_claim_rejected(self):
        self.f.new['normalized']['observations'][0]['evidence']['runtime_trace'] = True
        self.f.save(self.f.new)
        self.reject('CANDIDATE_EVIDENCE')

    def test_candidate_security_claim_rejected(self):
        self.f.new['normalized']['observations'][0]['evidence']['security_confirmation'] = True
        self.f.save(self.f.new)
        self.reject('CANDIDATE_EVIDENCE')

    def test_unlabelled_candidate_list_cannot_be_cleared(self):
        self.f.new = self.f.version('after', partial=True, candidate_lines=(3,))
        # 将该观察换为不同机制，保持合法指纹，但不应被三个SQL参考单元吞掉。
        candidate = self.f.new['normalized']['observations'][0]
        candidate['rule_id'] = 'native.path'
        identity = {'rule': candidate['rule_id'], 'path': candidate['source']['path'],
                    'source_sha256': candidate['source']['sha256'], 'start': candidate['start'], 'end': candidate['end'],
                    'source_token': None, 'rule_pack_sha256': candidate['rule_pack_sha256'],
                    'model_pack_sha256': candidate['model_pack_sha256']}
        candidate['fingerprint'] = sha(encoded(identity)); candidate['id'] = 'candidate.' + candidate['fingerprint']
        self.f.save(self.f.new)
        # Fixture构造器只按行匹配；为这一个机制差异手写原比较器应生成的行。
        row = next(row for row in self.f.new['report']['cases'] if row['case_id'] == 'case-gap')
        row['candidate_ids'] = []; row['candidate_observed'] = False
        row['evidence'] = [ref for ref in row['evidence'] if not ref['pointer'].startswith('/observations/')]
        self.f.new['report']['candidate_observed_cases'] = 0
        self.f.new['report']['unlabelled_candidate_ids'] = []
        self.f.save(self.f.new, rebuild=False)
        self.reject('UNLABELLED_CANDIDATES')

    def test_accuracy_claim_cannot_be_added(self):
        self.f.new['report']['metrics'] = {'eligible': True, 'precision': 1.0, 'recall': 1.0}
        self.f.save(self.f.new)
        self.reject('ACCURACY_NOT_GRANTED')

    def test_missing_review_blocker_cannot_be_cleared(self):
        self.f.new['report']['qualification']['blockers'] = []
        self.f.save(self.f.new)
        self.reject('ACCURACY_NOT_GRANTED')


if __name__ == '__main__':
    unittest.main()
