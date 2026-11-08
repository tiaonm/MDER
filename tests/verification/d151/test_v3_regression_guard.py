"""D151既有材料准备与同批缓存守卫；不执行真实整组或目标源码。

实际准备只读取已封存的18+39区段，确认来源/预期没有变化；main接线用
小良性内存材料和明确的工程替身，不把这些成绩冒充规则效果或独立首评。
不继承/发现D150的30个旧方法，也不取新源码、启服务或调用模型。
"""
from contextlib import ExitStack, redirect_stdout
from copy import deepcopy
import base64
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT / 'src'), str(ROOT / 'tools/ai_chain')]
from product_console.security import contracts as c

SPEC = importlib.util.spec_from_file_location('d151_v3_regression_guard_tool',
    ROOT / 'tools/ai_chain/deserialization_v3_regression.py')
tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tool)

EXPECTED_TARGETS = {'tiwap-f01-r01', 'tiwap-f10-r04', 'logic-bench-f02-r02'}
BASELINE_SHA = '3d98809bb57139c66dc9fab0af551743ad1b123dbd46c42cd75f8024a49c09ea'
ORACLE_SHA = 'edead6c2cee4ba28c6250e0963aad11e96c126cbdd0f6ed3fbcbc413c972274e'


def read_json(path):
    """只读已有JSON；测试不改写冻结输入。"""
    return json.loads(Path(path).read_bytes())


def old_recipe():
    """准备方法与新算法效果分开；用已登记旧配方验证通用材料准备契约。"""
    return read_json(ROOT / 'rules/python-request-deserialization/0.2.0-rc1/recipe.json')


def fixed_names():
    """只引用原清单，不搜索/补取任何新资料。"""
    oracle = read_json(ROOT / tool.HOLDOUT_ORACLE)
    return list(tool.BASELINES) + oracle['dataset_inputs']


def semantic_digest(payload):
    return c.digest(c.encoded({key: payload.get(key)
        for key in ('files', 'cases', 'dependency_files')}))


def engineering_groups():
    """main的缓存接线材料：6个小良性文件/57区段，不是新的安全真值。

    静态输出由另一份显式工程表给出，不从cases.expected生成结果；可专门
    注入缺口/缺失证据/身份变化来证明既存passed标签不能把失败补成成功。
    """
    groups, outputs = [], {}
    # 这些形状仅用于调度接线，实际6组原件和分层另由下面prepare测试读取。
    for number, count in enumerate((14, 4, 19, 10, 2, 8), 1):
        raw = b''.join(('# engineering section ' + str(index + 1) + '\npass\n').encode('ascii')
            for index in range(count))
        path = 'engineering/group-' + str(number) + '.py'
        file = {'id': 'engineering-source', 'path': path,
            'sha256': c.digest(raw), 'content_base64': base64.b64encode(raw).decode('ascii'),
            'origin': {'revision': 'b' * 40, 'license': 'engineering fixture',
                'url': 'https://example.invalid/engineering/group-' + str(number) + '.py'}}
        cases = []
        for index in range(count):
            identity = 'engineering-g' + str(number) + '-c' + str(index + 1)
            if number == 3 and index < 2:
                identity = ('tiwap-f01-r01', 'tiwap-f10-r04')[index]
            if number == 6 and index == 0:
                identity = 'logic-bench-f02-r02'
            expectation = 'candidate' if (number == 1 and index < 3 or number == 6 and index == 0) else 'no_candidate'
            if number == 1 and index == 3:
                expectation = 'gap'
            cases.append({'id': identity, 'file_id': file['id'], 'start_line': 2 * index + 1,
                'end_line': 2 * index + 2, 'expected': expectation,
                'oracle': {'kind': 'operator_review_required', 'reference': 'engineering-only',
                    'note': '只验证调度与判定器，不能推断任何真实项目风险。'}})
        payload = {'name': 'engineering-' + str(number), 'recipe_sha256': 'a' * 64,
            'files': [file], 'cases': cases}
        groups.append({'id': str(number), 'layer': 'D149-real18' if number < 3 else 'D150-real39',
            'payload': payload, 'input_sha256': c.digest(c.encoded(payload))})
        result = {'path': path, 'source_sha256': file['sha256'], 'source_execution': False,
            'candidates': [], 'gaps': [], 'coverage_limitations': [], 'binding_evidence': []}
        # 独立工程输出表，不读上面的预期字段、旧passed或检测器源码。
        for index in ({1: (0, 1, 2), 6: (0,)}.get(number, ())):
            point = source_point(file, raw, index * 2 + 2)
            result['candidates'].append({**point, 'classification': 'candidate_only',
                'review_required': True, 'evidence': [{**point, 'role': 'deserialization_sink'}],
                'destination': 'engineering.not_executed'})
        if number == 1:
            result['gaps'].append({**source_point(file, raw, 8), 'reason': 'engineering_unknown'})
        outputs[path] = result
    return groups, outputs


def source_point(file, raw, line):
    """从实际良性字节计算行/字节位置；不靠标题或手写摘要补闭包。"""
    lines = raw.splitlines(keepends=True)
    start = sum(len(item) for item in lines[:line - 1])
    return {'path': file['path'], 'source_sha256': file['sha256'],
        'start_line': line, 'end_line': line, 'start_byte': start,
        'end_byte': start + len(lines[line - 1])}


class ExistingMaterialPreparation(unittest.TestCase):
    """真实材料只prepare，不调用分析器；损坏使用内存拦截，不碰原件。"""

    def prepare(self, out):
        with (patch.object(tool.recipes, 'analyze_project', side_effect=AssertionError('unexpected detector')),
                patch.object(tool.recipes, 'analyze', side_effect=AssertionError('unexpected detector'))):
            return tool.prepare_materials(out, old_recipe())

    def assert_changed_bytes_rejected(self, relative, change):
        """让读取返回损坏字节，原磁盘内容及所有旧预期始终不动。"""
        target = (ROOT / relative).resolve()
        original = target.read_bytes()
        original_read = Path.read_bytes
        revised = change(deepcopy(json.loads(original)))
        replacement = c.encoded(revised)

        def intercept(path):
            return replacement if path.resolve() == target else original_read(path)

        with tempfile.TemporaryDirectory() as temp, patch.object(Path, 'read_bytes', intercept):
            with self.assertRaisesRegex(ValueError, '^D151_BASELINE_BYTES_CHANGED:'):
                self.prepare(Path(temp))
        self.assertEqual(target.read_bytes(), original)

    def test_01_frozen_manifest_identities_are_original(self):
        self.assertEqual(tool.BASELINE_BINDING_SHA, BASELINE_SHA)
        self.assertEqual(tool.HOLDOUT_ORACLE_SHA, ORACLE_SHA)
        self.assertEqual(c.digest((ROOT / tool.BASELINE_BINDING).read_bytes()), BASELINE_SHA)
        self.assertEqual(c.digest((ROOT / tool.HOLDOUT_ORACLE).read_bytes()), ORACLE_SHA)

    def test_02_prepare_preserves_six_groups_and_18_39_layers(self):
        with tempfile.TemporaryDirectory() as temp:
            groups = self.prepare(Path(temp))
        self.assertEqual([len(row['payload']['cases']) for row in groups], [14, 4, 19, 10, 2, 8])
        self.assertEqual(sum(len(row['payload']['cases']) for row in groups if row['layer'] == 'D149-real18'), 18)
        self.assertEqual(sum(len(row['payload']['cases']) for row in groups if row['layer'] == 'D150-real39'), 39)
        self.assertEqual(len(groups), 6)

    def test_03_three_target_ids_are_exact_and_once_only(self):
        self.assertEqual(tool.TARGETS, EXPECTED_TARGETS)
        with tempfile.TemporaryDirectory() as temp:
            groups = self.prepare(Path(temp))
            binding = read_json(Path(temp) / 'material-binding.json')
        targeted = [case['id'] for row in groups for case in row['payload']['cases']
            if case['id'] in EXPECTED_TARGETS]
        self.assertCountEqual(targeted, EXPECTED_TARGETS)
        self.assertEqual(binding['target_case_ids'], sorted(EXPECTED_TARGETS))

    def test_04_source_cases_oracles_and_dependencies_remain_exact(self):
        names = fixed_names(); original = {name: (ROOT / name).read_bytes() for name in names}
        with tempfile.TemporaryDirectory() as temp:
            groups = self.prepare(Path(temp))
            for name, group in zip(names, groups, strict=True):
                before = json.loads(original[name]); after = group['payload']
                self.assertEqual(set(after), set(before))
                for field in ('files', 'cases', 'dependency_files'):
                    self.assertEqual(c.encoded(before.get(field)), c.encoded(after.get(field)))
                self.assertEqual(after['recipe_sha256'], c.digest(c.encoded(old_recipe())))
                self.assertEqual(group['input_sha256'], c.digest(c.encoded(after)))
                self.assertEqual(read_json(Path(temp) / ('group-' + group['id'] + '.json')), after)
        self.assertEqual({name: (ROOT / name).read_bytes() for name in names}, original)

    def test_05_binding_does_not_promote_development_to_independent(self):
        with tempfile.TemporaryDirectory() as temp:
            self.prepare(Path(temp)); binding = read_json(Path(temp) / 'material-binding.json')
        self.assertEqual(binding['role'], 'development_regression_not_unseen')
        self.assertEqual(binding['original_cases'], 57)
        self.assertIs(binding['expectations_modified'], False)
        self.assertEqual(binding['model_calls'], 0); self.assertEqual(binding['new_source_fetches'], 0)
        self.assertNotIn('passed', binding)

    def test_06_binding_proves_raw_and_semantic_identity_separately(self):
        with tempfile.TemporaryDirectory() as temp:
            self.prepare(Path(temp)); binding = read_json(Path(temp) / 'material-binding.json')
        self.assertEqual(len(binding['source_refs']), 6)
        for row, name in zip(binding['source_refs'], fixed_names(), strict=True):
            raw = (ROOT / name).read_bytes()
            self.assertEqual(row['path'], name); self.assertEqual(row['bytes'], len(raw))
            self.assertEqual(row['sha256'], c.digest(raw))
            self.assertEqual(row['original_source_case_oracle_sha256'], semantic_digest(json.loads(raw)))

    def test_07_preparation_is_exclusive_and_never_overwrites(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp); self.prepare(out)
            before = {path.name: path.read_bytes() for path in out.iterdir()}
            with self.assertRaises(FileExistsError):
                self.prepare(out)
            self.assertEqual(before, {path.name: path.read_bytes() for path in out.iterdir()})

    def test_08_changed_case_label_is_rejected_before_preparation(self):
        def change(value):
            value['cases'][0]['expected'] = ('no_candidate'
                if value['cases'][0]['expected'] != 'no_candidate' else 'candidate'); return value
        self.assert_changed_bytes_rejected(tool.BASELINES[0], change)

    def test_09_changed_case_oracle_is_not_reauthenticated(self):
        def change(value):
            value['cases'][0]['oracle']['note'] += ' altered'; return value
        self.assert_changed_bytes_rejected(tool.BASELINES[0], change)

    def test_10_changed_source_sha_is_rejected(self):
        def change(value):
            value['files'][0]['sha256'] = '0' * 64; return value
        self.assert_changed_bytes_rejected(tool.BASELINES[0], change)

    def test_11_dropped_case_cannot_shrink_denominator(self):
        def change(value):
            value['cases'].pop(); return value
        self.assert_changed_bytes_rejected(tool.BASELINES[1], change)

    def test_12_rewritten_oracle_manifest_is_rejected(self):
        def change(value):
            value['dataset_inputs'].pop(); return value
        self.assert_changed_bytes_rejected(tool.HOLDOUT_ORACLE, change)

    def test_13_rehashed_baseline_manifest_cannot_lend_authority(self):
        def change(value):
            value['payloads'][0]['sha256'] = '0' * 64; return value
        self.assert_changed_bytes_rejected(tool.BASELINE_BINDING, change)

    def test_14_dependency_material_changes_are_rejected(self):
        def change(value):
            value['dependency_files'][0]['origin']['revision'] = '0' * 40; return value
        self.assert_changed_bytes_rejected(fixed_names()[2], change)

    def test_15_frozen_checks_size_even_with_matching_digest(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); raw = b'{"engineering":true}'; (root / 'fixed.json').write_bytes(raw)
            with patch.object(tool, 'ROOT', root):
                with self.assertRaisesRegex(ValueError, '^D151_BASELINE_BYTES_CHANGED:fixed.json$'):
                    tool.frozen('fixed.json', c.digest(raw), len(raw) + 1)
                self.assertEqual(tool.frozen('fixed.json', c.digest(raw), len(raw)), (raw, json.loads(raw)))


class SameBatchCacheSeams(unittest.TestCase):
    """只运行main调度器的工程替身；不派发真实18/39或40样本检测。"""

    def run_main(self, *, mutate_after_evaluation=None, alter_output=None):
        groups, outputs = engineering_groups(); evaluated = []; identities = ['f' * 64]
        real_evaluate = tool.evaluate_regions
        original_corpus = (ROOT / 'rules/python-request-deserialization/0.2.0-rc1/corpus.json').read_bytes()
        calls = []

        def prepare(_out, _recipe):
            return groups

        def analyze_project(files, _recipe):
            self.assertEqual(len(files), 1)
            path = next(iter(files)); calls.append(path)
            value = {'files': [deepcopy(outputs[path])], 'passed': True}
            if alter_output:
                alter_output(path, value)
            return value

        def evaluate(payload, project):
            value = real_evaluate(payload, project); evaluated.append(value)
            if mutate_after_evaluation:
                mutate_after_evaluation(len(evaluated), groups, identities)
            return value

        # ROOT只在临时目录；真正recipe/identity/analyze函数全部替换为显式替身。
        with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
            root = Path(temp); corpus = root / 'rules/python-request-deserialization/0.2.0-rc1/corpus.json'
            corpus.parent.mkdir(parents=True); corpus.write_bytes(original_corpus)
            stack.enter_context(patch.object(tool, 'ROOT', root))
            stack.enter_context(patch.object(tool.sys, 'argv', ['engineering-test', '--execute']))
            stack.enter_context(patch.object(tool, 'prepare_materials', side_effect=prepare))
            stack.enter_context(patch.object(tool, 'evaluate_regions', side_effect=evaluate))
            stack.enter_context(patch.object(tool.recipes, 'DESERIALIZATION_V3_ID', 'engineering/1', create=True))
            stack.enter_context(patch.object(tool.recipes, 'recipe', return_value=old_recipe()))
            stack.enter_context(patch.object(tool.recipes, 'identity', side_effect=lambda _recipe: identities[0]))
            stack.enter_context(patch.object(tool.recipes, 'analyze_project', side_effect=analyze_project))
            old_analyze = stack.enter_context(patch.object(tool.recipes, 'analyze',
                return_value={'candidates': [], 'gaps': []}))
            with redirect_stdout(io.StringIO()) as stdout:
                code = tool.main()
            output_paths = list((root / 'runtime/d151/regression').glob('run-*'))
            self.assertEqual(len(output_paths), 1)
            saved = {path.name: read_json(path) for path in output_paths[0].iterdir() if path.suffix == '.json'}
            traceback = output_paths[0] / 'failure.traceback.txt'
            return {'code': code, 'saved': saved, 'calls': calls, 'groups': groups,
                'evaluated': evaluated, 'legacy_calls': old_analyze.call_count,
                'stdout': stdout.getvalue(), 'failure': traceback.read_text('utf8') if traceback.exists() else None}

    def test_16_exact_batch_reuses_target_project_facts_not_old_passed(self):
        outcome = self.run_main(); saved = outcome['saved']; result = saved['result.json']
        self.assertEqual(outcome['code'], 0); self.assertTrue(result['passed'])
        self.assertEqual(len(outcome['calls']), 6); self.assertEqual(len(set(outcome['calls'])), 6)
        events = saved['analysis-events.json']
        self.assertEqual(sum(row['kind'] == 'new_actual_static_analysis' for row in events), 6)
        reused = [row['group'] for row in events if row['kind'] == 'same_batch_verified_result_reuse']
        self.assertEqual(reused, ['3', '6'])
        self.assertEqual(result['layers']['D149-real18']['total'], 18)
        self.assertEqual(result['layers']['D150-real39']['total'], 39)
        self.assertEqual(result['targeted_passed'], 3)

    def test_17_changed_payload_is_rejected_before_cached_target_reuse(self):
        def change(count, groups, _identities):
            if count == 4:
                groups[2]['payload']['cases'][0]['oracle']['note'] += ' changed'
        outcome = self.run_main(mutate_after_evaluation=change)
        self.assertEqual(outcome['code'], 1); self.assertFalse(outcome['saved']['result.json']['passed'])
        self.assertIn('D151_MATERIAL_CHANGED_DURING_BATCH', outcome['saved']['result.json']['error'])
        self.assertEqual(len(outcome['calls']), 4)
        self.assertNotIn('unified-real-source-evaluations.json', outcome['saved'])

    def test_18_changed_implementation_is_rejected_before_cached_reuse(self):
        def change(count, _groups, identities):
            if count == 4:
                identities[0] = 'e' * 64
        outcome = self.run_main(mutate_after_evaluation=change)
        self.assertEqual(outcome['code'], 1)
        self.assertIn('D151_IMPLEMENTATION_CHANGED_DURING_BATCH', outcome['saved']['result.json']['error'])
        self.assertEqual(len(outcome['calls']), 4)

    def test_19_stored_passed_and_source_labels_cannot_fill_missing_candidate(self):
        def alter(path, value):
            if path.endswith('group-6.py'):
                value['files'][0]['candidates'] = []
                value.update(passed=True, results=[{'id': 'logic-bench-f02-r02', 'passed': True}])
        outcome = self.run_main(alter_output=alter)
        self.assertEqual(outcome['saved']['result.json']['status'], 'targeted_effect_failed')
        self.assertEqual(outcome['saved']['result.json']['targeted_passed'], 2)
        self.assertEqual(len(outcome['calls']), 2); self.assertEqual(outcome['legacy_calls'], 0)
        self.assertFalse(outcome['saved']['targeted.json']['passed'])

    def test_20_normal_unknown_gap_keeps_failed_target_and_original_identity(self):
        def alter(path, value):
            if path.endswith('group-3.py'):
                row = value['files'][0]
                row['gaps'] = [{'path': path, 'source_sha256': row['source_sha256'], 'reason': 'engineering_unknown'}]
        outcome = self.run_main(alter_output=alter)
        failed = [row for row in outcome['saved']['targeted.json']['results'] if not row['passed']]
        self.assertEqual({row['id'] for row in failed}, {'tiwap-f01-r01', 'tiwap-f10-r04'})
        self.assertTrue(all(row['gaps'] and row['expected'] == 'no_candidate' for row in failed))
        self.assertEqual(outcome['saved']['result.json']['status'], 'targeted_effect_failed')

    def test_21_unknown_candidate_output_is_not_defaulted_to_zero(self):
        def alter(path, value):
            if path.endswith('group-3.py'):
                value['files'][0]['candidates'] = None
        outcome = self.run_main(alter_output=alter)
        self.assertEqual(outcome['saved']['result.json']['status'], 'failed')
        self.assertFalse(outcome['saved']['result.json']['passed']); self.assertTrue(outcome['failure'])
        self.assertEqual(outcome['legacy_calls'], 0)
        self.assertNotIn('targeted.json', outcome['saved'])

    def test_22_candidate_without_source_coordinate_never_passes_target(self):
        def alter(path, value):
            if path.endswith('group-6.py'):
                value['files'][0]['candidates'][0].pop('start_byte')
        outcome = self.run_main(alter_output=alter)
        self.assertEqual(outcome['saved']['result.json']['status'], 'failed')
        self.assertIn('REGRESSION_POINT_RANGE', outcome['saved']['result.json']['error'])
        self.assertNotIn('unified-real-source-evaluations.json', outcome['saved'])

    def test_23_failure_raw_and_completed_project_evidence_remain(self):
        def change(count, _groups, identities):
            if count == 4:
                identities[0] = 'e' * 64
        outcome = self.run_main(mutate_after_evaluation=change)
        self.assertTrue(outcome['failure']); self.assertIn('RuntimeError', outcome['failure'])
        self.assertEqual(set(name for name in outcome['saved'] if name.startswith('project-')),
            {'project-1.json', 'project-2.json', 'project-3.json', 'project-6.json'})
        self.assertEqual(len(outcome['saved']['analysis-events.json']), 4)

    def test_24_legacy_conflicts_remain_false_without_relabeling(self):
        outcome = self.run_main(); comparison = outcome['saved']['unchanged-legacy40-comparison.json']
        original = read_json(ROOT / 'rules/python-request-deserialization/0.2.0-rc1/corpus.json')
        self.assertEqual(outcome['legacy_calls'], 40)
        self.assertEqual([(row['id'], row['expected']) for row in comparison['cases']],
            [(row['id'], row['expected']) for row in original['cases']])
        self.assertIs(comparison['expectations_modified'], False)
        self.assertFalse(comparison['passed'])
        self.assertTrue(all(not row['passed'] for row in comparison['cases'] if row['expected'] != 'no_candidate'))
        self.assertTrue(outcome['saved']['result.json']['passed'])

    def test_25_engineering_seam_does_not_claim_unseen_or_start_workloads(self):
        result = self.run_main()['saved']['result.json']
        self.assertIs(result['new_unseen_test_executed'], False)
        self.assertIs(result['target_started'], False)
        self.assertEqual(result['model_calls'], 0); self.assertEqual(result['docker_calls'], 0)


class MultiSourceEvidenceSeams(unittest.TestCase):
    """补多文件证据边界，不重复继承D150的单文件30项套件。"""

    def setUp(self):
        groups, _outputs = engineering_groups()
        self.payload = deepcopy(groups[5]['payload'])
        second = deepcopy(self.payload['files'][0]); second.update(id='second', path='engineering/helper.py')
        self.payload['files'].append(second)
        file = self.payload['files'][0]; raw = base64.b64decode(file['content_base64'])
        point = source_point(file, raw, 2)
        self.candidate = {**point, 'classification': 'candidate_only', 'review_required': True,
            'evidence': [{**point, 'role': 'deserialization_sink'}], 'destination': 'engineering.not_executed'}
        self.project = {'files': [{'path': row['path'], 'source_sha256': row['sha256'],
            'source_execution': False, 'candidates': [], 'gaps': [], 'coverage_limitations': []}
            for row in self.payload['files']]}
        self.project['files'][0]['candidates'].append(self.candidate)

    def test_26_cross_file_original_source_point_is_accepted_only_as_evidence(self):
        helper = self.payload['files'][1]; raw = base64.b64decode(helper['content_base64'])
        self.candidate['evidence'].append({**source_point(helper, raw, 2), 'role': 'function_return'})
        result = tool.evaluate_regions(self.payload, self.project)
        self.assertTrue(result['results'][0]['passed'])
        self.assertEqual(len(result['results'][0]['candidates'][0]['evidence']), 2)

    def test_27_same_bytes_of_another_file_do_not_close_sink_identity(self):
        self.candidate['evidence'][0]['path'] = self.payload['files'][1]['path']
        with self.assertRaisesRegex(ValueError, '^REGRESSION_CANDIDATE_SINK_NOT_CLOSED$'):
            tool.evaluate_regions(self.payload, self.project)

    def test_28_cross_file_evidence_requires_present_source_and_exact_sha(self):
        point = deepcopy(self.candidate['evidence'][0]); point.update(role='function_return',
            path=self.payload['files'][1]['path'], source_sha256='0' * 64)
        self.candidate['evidence'].append(point)
        with self.assertRaisesRegex(ValueError, '^REGRESSION_POINT_SOURCE_MISMATCH$'):
            tool.evaluate_regions(self.payload, self.project)

    def test_29_partial_source_outputs_cannot_borrow_passed_record(self):
        self.project['files'].pop(); self.project['passed'] = True
        with self.assertRaisesRegex(ValueError, '^REGRESSION_ANALYSIS_SOURCE_SET$'):
            tool.evaluate_regions(self.payload, self.project)

    def test_30_unknown_evidence_coordinates_cannot_be_filled_from_candidate(self):
        self.candidate['evidence'][0].pop('end_byte')
        with self.assertRaisesRegex(ValueError, '^REGRESSION_POINT_RANGE$'):
            tool.evaluate_regions(self.payload, self.project)


if __name__ == '__main__':
    unittest.main(verbosity=2)
