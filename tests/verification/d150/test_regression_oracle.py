"""D150开发回归工具的判定器正负例，不把标签或旧passed当当前检测结果。

只使用小良性文本和临时目录；不会导入/执行目标模块，不消耗未见来源。
"""
from copy import deepcopy
import base64
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest

from product_console.security import contracts as c

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location('d150_regression_tool', ROOT / 'tools/ai_chain/deserialization_regression.py')
tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tool)


def file_row(path='app/module.py', raw=b'def view():\n    return 1\n'):
    """来源URL是工程控制，不冒充真实上游或独立源码。"""
    return {'id': 'source', 'path': path, 'content_base64': base64.b64encode(raw).decode('ascii'),
        'sha256': c.digest(raw), 'origin': {'revision': 'b' * 40,
            'url': 'https://raw.githubusercontent.com/example/control/' + 'b' * 40 + '/app/module.py',
            'license': 'engineering fixture'}}


def payload(expected='candidate'):
    return {'name': 'engineering-only', 'recipe_sha256': 'a' * 64, 'files': [file_row()],
        'cases': [{'id': 'case-one', 'file_id': 'source', 'start_line': 1, 'end_line': 2,
            'expected': expected, 'oracle': {'kind': 'operator_review_required',
                'reference': 'fixed-control', 'note': '本测试验证判定器，不是独立外部真值。'}}]}


def point(role='deserialization_sink'):
    source = file_row()
    return {'role': role, 'path': source['path'], 'source_sha256': source['sha256'],
        'start_line': 1, 'end_line': 1, 'start_byte': 0, 'end_byte': 11}


def hit():
    position = point()
    return {**{key: value for key, value in position.items() if key != 'role'},
        'classification': 'candidate_only', 'review_required': True, 'evidence': [position],
        'destination': 'pickle.loads'}


def project(*, candidates=None, gaps=None, limitations=None):
    source = file_row()
    return {'files': [{'path': source['path'], 'source_sha256': source['sha256'],
        'source_execution': False, 'candidates': candidates or [], 'gaps': gaps or [],
        'coverage_limitations': limitations or [], 'binding_evidence': []}]}


class OriginalOracleGuards(unittest.TestCase):
    """换算法身份不换原材料/预期；改标签、源码或分母必须拒绝。"""
    def rejects(self, fn, reason):
        with self.assertRaises(ValueError) as caught:
            fn()
        self.assertEqual(str(caught.exception), reason)

    def test_01_name_and_recipe_revision_only_preserve_semantics(self):
        before = payload(); after = deepcopy(before)
        after.update(name='new development role', recipe_sha256='c' * 64)
        self.assertEqual(tool.unchanged_baseline(before, after),
            c.digest(c.encoded({'files': before['files'], 'cases': before['cases']})))

    def test_02_expected_label_change_is_rejected(self):
        before = payload(); after = deepcopy(before); after['cases'][0]['expected'] = 'gap'
        self.rejects(lambda: tool.unchanged_baseline(before, after), 'REGRESSION_BASELINE_CHANGED_cases')

    def test_03_line_range_change_is_rejected(self):
        before = payload(); after = deepcopy(before); after['cases'][0]['end_line'] = 1
        self.rejects(lambda: tool.unchanged_baseline(before, after), 'REGRESSION_BASELINE_CHANGED_cases')

    def test_04_oracle_source_change_is_rejected(self):
        before = payload(); after = deepcopy(before); after['cases'][0]['oracle']['kind'] = 'upstream_annotation'
        self.rejects(lambda: tool.unchanged_baseline(before, after), 'REGRESSION_BASELINE_CHANGED_cases')

    def test_05_source_rewrite_is_rejected(self):
        before = payload(); after = deepcopy(before); after['files'][0]['content_base64'] = base64.b64encode(b'pass\n').decode()
        self.rejects(lambda: tool.unchanged_baseline(before, after), 'REGRESSION_BASELINE_CHANGED_files')

    def test_06_omitting_failed_case_is_rejected(self):
        before = payload(); after = deepcopy(before); after['cases'] = []
        self.rejects(lambda: tool.unchanged_baseline(before, after), 'REGRESSION_BASELINE_CHANGED_cases')

    def test_07_truth_flag_cannot_promote_development_materials(self):
        before = payload(); after = deepcopy(before); after['independent_external'] = True
        self.rejects(lambda: tool.unchanged_baseline(before, after), 'REGRESSION_UNKNOWN_TRUTH_FIELD')

    def test_08_additional_dependency_is_not_a_new_case(self):
        before = payload(); after = deepcopy(before)
        after['dependency_files'] = [file_row('app/requirements.txt', b'PyYAML==3.13\n')]
        tool.unchanged_baseline(before, after)
        self.assertEqual(len(after['cases']), 1)

    def test_09_old_evaluation_must_match_exact_source_sha(self):
        before = payload(); old = {**deepcopy(before['cases'][0]), 'source_sha256': '0' * 64, 'passed': True}
        self.rejects(lambda: tool.old_cases_match([before], [{'results': [old]}]), 'REGRESSION_OLD_SOURCE_MISMATCH')

    def test_10_old_evaluation_cannot_lend_other_case(self):
        before = payload(); old = {**deepcopy(before['cases'][0]), 'id': 'unrelated',
            'source_sha256': before['files'][0]['sha256'], 'passed': True}
        self.rejects(lambda: tool.old_cases_match([before], [{'results': [old]}]), 'REGRESSION_OLD_CASE_MISSING')


class ActualOutputGuards(unittest.TestCase):
    """候选、正常、缺口按实际输出分别判断，不允许空跑通过正例。"""
    rejects = OriginalOracleGuards.rejects

    def test_11_empty_output_does_not_pass_candidate_label(self):
        output = project(); output['passed'] = True
        row = tool.evaluate_regions(payload(), output)['results'][0]
        self.assertFalse(row['passed']); self.assertEqual(row['candidates'], [])

    def test_12_normal_with_unknown_gap_is_not_passed(self):
        output = project(gaps=[{**point('gap'), 'reason': 'origin_unknown'}])
        row = tool.evaluate_regions(payload('no_candidate'), output)['results'][0]
        self.assertFalse(row['passed']); self.assertTrue(row['gaps'])

    def test_13_no_position_gap_cannot_be_filtered_away(self):
        source = file_row(); gap = {'path': source['path'], 'source_sha256': source['sha256'], 'reason': 'parse_unknown'}
        row = tool.evaluate_regions(payload('no_candidate'), project(gaps=[gap]))['results'][0]
        self.assertFalse(row['passed']); self.assertEqual(row['gaps'], [gap])

    def test_14_expected_gap_with_candidate_is_not_passed(self):
        row = tool.evaluate_regions(payload('gap'), project(candidates=[hit()], gaps=[point('gap')]))['results'][0]
        self.assertFalse(row['passed'])

    def test_15_no_gap_no_candidate_passes_normal_only(self):
        row = tool.evaluate_regions(payload('no_candidate'), project())['results'][0]
        self.assertTrue(row['passed'])

    def test_16_other_language_limitations_remain_visible(self):
        limit = {**point('coverage_limit'), 'reason': 'ordinary_nested_factory_not_analyzed'}
        row = tool.evaluate_regions(payload('no_candidate'), project(limitations=[limit]))['results'][0]
        self.assertTrue(row['passed']); self.assertEqual(row['coverage_limitations'], [limit])

    def test_17_output_source_digest_cannot_come_from_another_file(self):
        output = project(); output['files'][0]['source_sha256'] = '0' * 64
        self.rejects(lambda: tool.evaluate_regions(payload(), output), 'REGRESSION_ANALYSIS_SOURCE_DIGEST')

    def test_18_omitted_source_output_is_not_empty_success(self):
        self.rejects(lambda: tool.evaluate_regions(payload(), {'files': []}), 'REGRESSION_ANALYSIS_SOURCE_SET')

    def test_19_fake_candidate_without_evidence_rejected(self):
        fake = hit(); fake['evidence'] = []
        self.rejects(lambda: tool.evaluate_regions(payload(), project(candidates=[fake])), 'REGRESSION_CANDIDATE_EVIDENCE_INCOMPLETE')

    def test_20_evidence_wrong_source_digest_rejected(self):
        fake = hit(); fake['evidence'][0]['source_sha256'] = '0' * 64
        self.rejects(lambda: tool.evaluate_regions(payload(), project(candidates=[fake])), 'REGRESSION_POINT_SOURCE_MISMATCH')

    def test_21_evidence_out_of_original_byte_range_rejected(self):
        fake = hit(); fake['evidence'][0]['end_byte'] = 100000
        self.rejects(lambda: tool.evaluate_regions(payload(), project(candidates=[fake])), 'REGRESSION_POINT_RANGE')

    def test_22_byte_range_must_match_declared_line(self):
        fake = hit(); fake['evidence'][0].update(start_line=2, end_line=2)
        self.rejects(lambda: tool.evaluate_regions(payload(), project(candidates=[fake])), 'REGRESSION_POINT_LINE_BYTE_MISMATCH')

    def test_23_sink_evidence_must_close_candidate_position(self):
        fake = hit(); fake['evidence'][0]['role'] = 'request_input'
        self.rejects(lambda: tool.evaluate_regions(payload(), project(candidates=[fake])), 'REGRESSION_CANDIDATE_SINK_NOT_CLOSED')

    def test_24_current_source_execution_must_be_explicitly_false(self):
        output = project(); output['files'][0]['source_execution'] = True
        self.rejects(lambda: tool.evaluate_regions(payload(), output), 'REGRESSION_SOURCE_EXECUTION_NOT_FALSE')

    def test_25_unlabelled_candidates_are_separately_reported(self):
        value = payload('no_candidate'); value['cases'][0].update(start_line=2, end_line=2)
        result = tool.evaluate_regions(value, project(candidates=[hit()]))
        self.assertTrue(result['results'][0]['passed']); self.assertEqual(len(result['unlabelled_candidates']), 1)


class FrozenDependencyGuards(unittest.TestCase):
    """依赖URL由准确取件记录互认；推得URL不能替代不存在的原字节。"""
    rejects = OriginalOracleGuards.rejects

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name); self.raw = b'PyYAML==3.13\n'
        self.local = 'runtime/d149/independent/sources/skf-des-yaml/requirements.txt'
        path = self.root / self.local; path.parent.mkdir(parents=True); path.write_bytes(self.raw)
        self.input = payload(); self.input['files'][0]['path'] = 'skf-des-yaml/DES.py'
        self.input['files'][0]['origin']['url'] = 'https://raw.githubusercontent.com/example/control/' + 'b' * 40 + '/app/DES.py'
        self.record = {'project': 'skf-des-yaml', 'path': 'requirements.txt', 'local_path': self.local,
            'bytes': len(self.raw), 'sha256': c.digest(self.raw),
            'git_blob_sha1': hashlib.sha1(b'blob ' + str(len(self.raw)).encode() + b'\0' + self.raw).hexdigest(),
            'kind': 'dependency_metadata', 'url': 'https://raw.githubusercontent.com/example/control/' + 'b' * 40 + '/app/requirements.txt',
            'revision': 'b' * 40, 'license': 'engineering control'}

    def test_26_exact_dependency_acquisition_is_not_installed_evidence(self):
        row, ref = tool.dependency_original(self.root, 'skf-des-yaml', self.input, {'application_files': [self.record]})
        self.assertEqual(base64.b64decode(row['content_base64']), self.raw)
        self.assertEqual(ref['sha256'], c.digest(self.raw)); self.assertFalse(ref['installed'])

    def test_27_missing_acquisition_record_not_replaced_by_guessed_url(self):
        self.rejects(lambda: tool.dependency_original(self.root, 'skf-des-yaml', self.input,
            {'application_files': []}), 'REGRESSION_DEPENDENCY_ACQUISITION_MISSING')

    def test_28_corrupt_requirement_bytes_rejected(self):
        (self.root / self.local).write_bytes(b'PyYAML==6.0\n')
        self.rejects(lambda: tool.dependency_original(self.root, 'skf-des-yaml', self.input,
            {'application_files': [self.record]}), 'REGRESSION_REFERENCE_DIGEST')

    def test_29_git_blob_mismatch_rejected(self):
        self.record['git_blob_sha1'] = '0' * 40
        self.rejects(lambda: tool.dependency_original(self.root, 'skf-des-yaml', self.input,
            {'application_files': [self.record]}), 'REGRESSION_DEPENDENCY_GIT_BLOB_MISMATCH')

    def test_30_origin_revision_mismatch_rejected(self):
        self.record['revision'] = 'c' * 40
        self.rejects(lambda: tool.dependency_original(self.root, 'skf-des-yaml', self.input,
            {'application_files': [self.record]}), 'REGRESSION_DEPENDENCY_ORIGIN_MISMATCH')


if __name__ == '__main__':
    unittest.main(verbosity=2)
