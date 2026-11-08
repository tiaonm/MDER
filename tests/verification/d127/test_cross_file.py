"""跨文件读者的纯工程正负例与两份真实输出只读回放；不执行任何分析器或目标。"""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import unittest

from product_console.security import contracts as c
from verification.d126.native import grade_strict as original_grade_strict
from verification.d127.grading import grade_strict

ROOT = Path(__file__).resolve().parents[3]
RUN = ROOT / 'runtime/d126/run-20261105-211229-1befb5/native/strict'
ORACLES = ROOT / 'runtime/d126/grading-oracles.json'


def material(identity):
    directory = next(RUN.glob('*-' + identity))
    grade = json.loads((directory / 'grade.json').read_bytes())
    # 工程回放也先核原件，不能从标签或复制后的假材料补成“真实已派发”。
    for name in ('input-case.json', 'rule-result.json', 'project-analysis.json'):
        path = directory / name
        ref = next(row for row in grade['artifacts'] if row['path'] == path.relative_to(ROOT).as_posix())
        raw = path.read_bytes()
        if len(raw) != ref['bytes'] or c.digest(raw) != ref['sha256']:
            raise ValueError('READBACK_ORIGINAL_CHANGED')
    case = json.loads((directory / 'input-case.json').read_bytes())
    raw = json.loads((directory / 'rule-result.json').read_bytes())
    analysis = json.loads((directory / 'project-analysis.json').read_bytes())
    oracle = next(row for row in json.loads(ORACLES.read_bytes())['strict_cases'] if row['id'] == identity)
    if c.digest(c.encoded(case)) != oracle['case_sha256']:
        raise ValueError('READBACK_CASE_ORACLE_CHANGED')
    return case, raw, analysis, oracle


class CrossFile(unittest.TestCase):
    def setUp(self):
        self.case, self.raw, self.analysis, self.oracle = material('py-cross-file-path-wrapper')
        self.candidate = self.raw['observations'][0]
        self.call = next(row for row in self.analysis['calls'] if row['cross_file'])
        self.sink = next(row for row in self.analysis['calls'] if row.get('model_role') == 'sink')
        self.before = {p: sha256(p.read_bytes()).hexdigest() for p in (ORACLES,
            RUN / 'case-09-py-cross-file-path-wrapper/grade.json', RUN / 'case-17-js-commonjs-wrapper/grade.json')}

    def tearDown(self):
        self.assertTrue(all(sha256(path.read_bytes()).hexdigest() == digest for path, digest in self.before.items()))

    def rows(self):
        return grade_strict(self.case, self.raw, self.analysis, self.oracle)

    def okay(self):
        return next(row['ok'] for row in self.rows() if row['name'] == 'cross_file_source_and_witness')

    def test_real_python_forward_argument_chain_without_summary_is_valid(self):
        self.assertFalse(any(n['summary_refs'] for p in self.candidate['evidence']['paths'] for n in p))
        self.assertTrue(self.okay())

    def test_real_js_forward_argument_chain_without_summary_is_valid(self):
        self.case, self.raw, self.analysis, self.oracle = material('js-commonjs-wrapper')
        self.assertTrue(self.okay())

    def test_old_grader_remains_failed_on_original_python(self):
        old = original_grade_strict(self.case, self.raw, self.analysis, self.oracle)
        self.assertFalse(next(row['ok'] for row in old if row['name'] == 'cross_file_source_and_witness'))

    def test_other_original_gates_are_byte_equivalent(self):
        old = original_grade_strict(self.case, self.raw, self.analysis, self.oracle)
        self.assertEqual([r for r in old if r['name'] != 'cross_file_source_and_witness'],
                         [r for r in self.rows() if r['name'] != 'cross_file_source_and_witness'])

    def test_no_change_to_non_cross_file_cases(self):
        case, raw, analysis, oracle = material('py-open-keyword')
        self.assertEqual(grade_strict(case, raw, analysis, oracle), original_grade_strict(case, raw, analysis, oracle))

    def test_summary_string_cannot_replace_parameter_chain(self):
        self.candidate['evidence']['paths'] = [[{'operation': 'call', 'location': deepcopy(self.candidate['input_location']),
                                              'summary_refs': ['summary.forged']}]]
        self.assertFalse(self.okay())

    def test_registered_source_model_required(self):
        self.candidate['source_model'] = None
        self.assertFalse(self.okay())

    def test_source_proof_model_ref_must_match_pack(self):
        self.candidate['evidence']['paths'][0][0]['model_refs'] = ['0' * 64]
        self.assertFalse(self.okay())

    def test_candidate_model_pack_cannot_cross_version(self):
        self.candidate['model_pack_sha256'] = '0' * 64
        self.assertFalse(self.okay())

    def test_location_integer_cannot_be_boolean(self):
        self.candidate['evidence']['paths'][0][1]['location']['start']['line'] = True
        self.assertFalse(self.okay())

    def test_js_parameter_must_point_to_declaration_not_body(self):
        self.case, self.raw, self.analysis, self.oracle = material('js-commonjs-wrapper')
        path = self.raw['observations'][0]['evidence']['paths'][0]
        path[1]['location'] = deepcopy(path[2]['location'])
        self.assertFalse(self.okay())

    def test_wrong_callee_function_rejected(self):
        self.call['targets'] = [self.call['caller']]
        self.assertFalse(self.okay())

    def test_ambiguous_callee_rejected(self):
        self.call['targets'].append(self.call['caller'])
        self.assertFalse(self.okay())

    def test_unknown_resolution_rejected(self):
        self.call['resolution'] = 'unknown'
        self.assertFalse(self.okay())

    def test_cross_file_flag_is_not_optional(self):
        self.call['cross_file'] = False
        self.assertFalse(self.okay())

    def test_unrelated_call_location_cannot_contain_input(self):
        # 精确的flask getter位置不是外层helper.load调用，不能挪用为跨文件边。
        self.call['span'] = deepcopy(self.candidate['input_location']['span'])
        self.assertFalse(self.okay())

    def test_wrong_call_caller_rejected(self):
        self.call['caller'] = self.call['targets'][0]
        self.assertFalse(self.okay())

    def test_caller_scope_must_enclose_source_and_call(self):
        fn = next(f for f in self.analysis['functions'] if f['id'] == self.call['caller'])
        fn['span'] = deepcopy(self.candidate['input_location']['span'])
        self.assertFalse(self.okay())

    def test_missing_parameter_step_rejected(self):
        self.candidate['evidence']['paths'][0] = [n for n in self.candidate['evidence']['paths'][0] if n['operation'] != 'parameter']
        self.assertFalse(self.okay())

    def test_parameter_node_not_declaration_rejected(self):
        path = self.candidate['evidence']['paths'][0]
        path[1]['location'] = deepcopy(path[2]['location'])
        self.assertFalse(self.okay())

    def test_parameter_before_source_rejected(self):
        path = self.candidate['evidence']['paths'][0]
        path[0], path[1] = path[1], path[0]
        self.assertFalse(self.okay())

    def test_parameter_without_sink_argument_use_rejected(self):
        self.candidate['evidence']['paths'][0][-1]['operation'] = 'literal'
        self.assertFalse(self.okay())

    def test_use_must_be_after_parameter(self):
        path = self.candidate['evidence']['paths'][0]
        path[1], path[2] = path[2], path[1]
        self.assertFalse(self.okay())

    def test_source_step_must_match_candidate_input(self):
        self.candidate['evidence']['paths'][0][0]['location'] = deepcopy(self.candidate['sink_location'])
        self.assertFalse(self.okay())

    def test_sink_binding_cannot_be_missing(self):
        self.analysis['calls'].remove(self.sink)
        self.assertFalse(self.okay())

    def test_sink_model_binding_required(self):
        self.sink['resolution'] = 'unknown'
        self.assertFalse(self.okay())

    def test_sink_must_belong_to_same_callee(self):
        self.sink['caller'] = self.call['caller']
        self.assertFalse(self.okay())

    def test_sink_model_id_cannot_be_swapped(self):
        self.sink['model_id'] = 'other.model'
        self.assertFalse(self.okay())

    def test_sink_target_cannot_be_swapped(self):
        self.sink['target_api'] = 'requests.get'
        self.assertFalse(self.okay())

    def test_wrong_source_digest_rejected(self):
        self.candidate['input_location']['span']['file_sha256'] = '0' * 64
        self.assertFalse(self.okay())

    def test_wrong_parameter_source_digest_rejected(self):
        self.candidate['evidence']['paths'][0][1]['location']['sha256'] = '0' * 64
        self.assertFalse(self.okay())

    def test_source_text_changed_without_digest_rejected(self):
        self.case['files'][1]['text'] += '# changed\n'
        self.assertFalse(self.okay())

    def test_span_scope_cannot_cross_snapshot(self):
        self.candidate['input_location']['span']['snapshot_id'] = 'other-snapshot'
        self.assertFalse(self.okay())

    def test_span_line_must_match_bytes(self):
        self.call['span']['start_line'] += 1
        self.assertFalse(self.okay())

    def test_duplicate_call_not_unique_proof(self):
        self.analysis['calls'].append(deepcopy(self.call))
        self.assertFalse(self.okay())

    def test_duplicate_function_not_unique_proof(self):
        self.analysis['functions'].append(deepcopy(self.analysis['functions'][0]))
        self.assertFalse(self.okay())

    def test_no_candidate_cannot_succeed(self):
        self.raw['observations'] = []
        self.assertFalse(self.okay())


if __name__ == '__main__': unittest.main()
