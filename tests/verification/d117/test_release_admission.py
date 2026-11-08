"""D117发布准入工程回归：内存仓库及良性AST材料，不是外部真值或正式发布批准。"""
from copy import deepcopy
import base64
import unittest
from unittest.mock import patch

# 模块别名避免unittest再次发现D116旧TestCase；只借其已有fixture helper。
from verification.d116 import test_rule_lifecycle as baseline
from product_console.security import contracts as c
from product_console.security.ai import rule_datasets as datasets
from product_console.security.ai import rule_lifecycle as lifecycle


class ReleaseAdmission(unittest.TestCase):
    """仅替换持久层，不替换分析函数、评估结果、准入预期或发布判定。"""
    key = baseline.Lifecycle.key
    create = baseline.Lifecycle.create
    evaluate = baseline.Lifecycle.evaluate
    ready = baseline.Lifecycle.ready
    publish = baseline.Lifecycle.publish
    edit_rule = baseline.Lifecycle.edit_rule
    rejects = baseline.Lifecycle.rejects

    def setUp(self):
        baseline.Lifecycle.setUp(self)
        self.dataset_repo = baseline.ScopedRepo(self.store)
        # 只读写本测试的内存控制记录；不连接数据库、不冒充真实外部来源证明。
        adapter = patch.object(datasets, 'DatasetRepository', return_value=self.dataset_repo)
        adapter.start(); self.addCleanup(adapter.stop)
        self.datasets = datasets.Datasets(self.broker)

    def external_body(self, draft, *, oracle='upstream_annotation', negative_only=False):
        """完整良性原文件来自固定工程资料；预期先固定，再调用真实AST。"""
        files, cases = [], []
        selected = self.corpus['cases'][1:] if negative_only else self.corpus['cases']
        for item in selected:
            raw = item['source'].encode('utf-8')
            files.append({'id': item['id'], 'path': item['path'], 'sha256': c.digest(raw),
                'content_base64': base64.b64encode(raw).decode('ascii'),
                'origin': {'url': 'https://raw.githubusercontent.com/example/engineering-control/' + 'b'*40 + '/' + item['path'],
                    'revision': 'b'*40, 'license': 'MIT (engineering declaration; not independently verified)'}})
            cases.append({'id': item['id'], 'file_id': item['id'], 'start_line': 1,
                'end_line': len(raw.splitlines()), 'expected': item['expected'],
                'oracle': {'kind': oracle, 'reference': 'engineering-control/' + item['id'],
                    'note': '本项仅为准入算法的工程控制；不是外部作者注释或真实独立人工结论。'}})
        return {'name': 'D117 in-memory admission engineering control',
            'recipe_sha256': draft['recipe_sha256'], 'files': files, 'cases': cases}

    def review(self, row, status='approved'):
        return self.datasets.review(row['dataset_id'], {'expected_previous_id': row['id'], 'status': status,
            'note': '工程控制记录仅验证审批状态机和摘要闭包；不宣称本材料具有真实外部独立性。',
            'confirm_origin': True, 'confirm_oracle': True, 'confirm_separation': True}, self.key('review'))

    def external(self, draft=None, **options):
        draft = draft or self.create()
        pending = self.datasets.register(self.external_body(draft, **options), self.key('register'))
        approved = self.review(pending)
        result = self.service.evaluate(draft['id'], {'expected_draft_sha256': draft['sha256'],
            'dataset_version': approved['id']}, self.key('external'))
        return draft, approved, result

    def production(self):
        draft, dataset, result = self.external()
        self.assertTrue(result['passed']); self.assertTrue(result['promotion_eligible'])
        release = self.publish(draft, result, channel='production', expected_channel_id=None)
        return draft, dataset, result, release

    def change(self, channel, release_id):
        pointer = self.service.pointer(channel)
        return self.service.change(channel, {'release_id': release_id,
            'expected_channel_id': pointer['id'] if pointer else None,
            'confirm_change': True}, self.key('change'))

    def run_release(self, release, *, expected=None, channel=None):
        channel = channel or release['channel']; pointer = self.service.pointer(channel)
        return self.service.run(release['id'], {'snapshot_id': 'engineering-snapshot', 'channel': channel,
            'expected_channel_id': expected if expected is not None else pointer['id'] if pointer else None},
            self.key('published-run'), published=True)

    def rewrite_dataset(self, identity, **changes):
        # 故障注入重算行摘要，确保检查的是语义绑定而不是仅摘要不符的浅层拒绝。
        row = next(r['value'] for r in self.dataset_repo.rows if r['value']['id'] == identity)
        row.update(deepcopy(changes)); row['sha256'] = c.digest(c.encoded({k:v for k,v in row.items() if k != 'sha256'}))

    def assert_corrupt_release_blocked(self, field):
        draft, evaluation = self.ready(); release = self.publish(draft, evaluation)
        self.edit_rule('release', release['id'], {field: '0'*64}, rehash=True)
        before = deepcopy(self.rules.rows)
        with patch.object(lifecycle, 'SecurityProjects', side_effect=AssertionError('invalid release must not read source')) as source:
            self.rejects(lambda: self.change('experimental', release['id']), 'RULE_RELEASE_BINDING')
            self.rejects(lambda: self.run_release(release), 'RULE_RELEASE_BINDING')
            source.assert_not_called()
        self.assertEqual(before, self.rules.rows)

    def test_release_evaluation_sha_tamper_blocks_rollback_and_run(self):
        self.assert_corrupt_release_blocked('evaluation_sha256')

    def test_release_recipe_sha_tamper_blocks_rollback_and_run(self):
        self.assert_corrupt_release_blocked('recipe_sha256')

    def test_release_engine_sha_tamper_blocks_rollback_and_run(self):
        self.assert_corrupt_release_blocked('engine_sha256')

    def test_published_run_locks_same_channel_before_reading_real_ast_input(self):
        draft, evaluation = self.ready(); release = self.publish(draft, evaluation)
        raw = b'def normal():\n    return "fixed data"\n'; locks = []
        def project_factory(*_):
            self.assertIn('channel:experimental', locks)
            snapshot = {'id':'engineering-snapshot','project_id':'engineering-project','upload_id':'memory-upload',
                'source_sha256':'a'*64,'selection_sha256':'b'*64,
                'files':[{'path':'normal.py','bytes':len(raw)}]}
            return type('ReadOnlyProject', (), {
                'detail': lambda _, *args, **kwargs: {'snapshot':snapshot},
                'sources': type('Sources', (), {'read': lambda _, *args: raw})()})()
        with patch.object(self.rules, 'lock', side_effect=lambda _, name: locks.append(name)), \
                patch.object(lifecycle, 'SecurityProjects', side_effect=project_factory):
            result = self.run_release(release)
        self.assertEqual(result['state'], 'completed'); self.assertEqual(result['model_calls'], 0)
        self.assertFalse(result['source_execution']); self.assertFalse(result['trial_only'])
        self.assertEqual(locks[:2], ['run', 'channel:experimental'])

    def test_published_run_requires_exact_current_pointer(self):
        draft, evaluation = self.ready(); release = self.publish(draft, evaluation)
        with patch.object(lifecycle, 'SecurityProjects', side_effect=AssertionError('stale pointer must not read source')) as source:
            self.rejects(lambda: self.run_release(release, expected='old-pointer'), 'RULE_CHANNEL_CONFLICT')
            source.assert_not_called()

    def test_disabled_release_run_rejected_before_source_read(self):
        draft, evaluation = self.ready(); release = self.publish(draft, evaluation)
        self.change('experimental', None)
        with patch.object(lifecycle, 'SecurityProjects', side_effect=AssertionError('disabled release must not read source')) as source:
            self.rejects(lambda: self.run_release(release), 'RULE_CHANNEL_INACTIVE')
            source.assert_not_called()

    def test_cross_channel_release_cannot_run_or_activate(self):
        draft, evaluation = self.ready(); release = self.publish(draft, evaluation)
        with patch.object(lifecycle, 'SecurityProjects', side_effect=AssertionError('wrong channel must not read source')) as source:
            self.rejects(lambda: self.run_release(release, channel='production'), 'RULE_RELEASE_SCOPE')
            self.rejects(lambda: self.change('production', release['id']), 'RULE_RELEASE_SCOPE')
            source.assert_not_called()

    def test_withdrawn_external_dataset_blocks_production_activation(self):
        _, dataset, _, release = self.production(); self.change('production', None); self.review(dataset, 'withdrawn')
        before = deepcopy(self.rules.rows)
        self.rejects(lambda: self.change('production', release['id']), 'RULE_DATASET_INACTIVE')
        self.assertEqual(before, self.rules.rows)

    def test_withdrawn_external_dataset_blocks_production_run_before_source_read(self):
        _, dataset, _, release = self.production(); self.review(dataset, 'withdrawn')
        with patch.object(lifecycle, 'SecurityProjects', side_effect=AssertionError('withdrawn dataset must not read source')) as source:
            self.rejects(lambda: self.run_release(release), 'RULE_DATASET_INACTIVE')
            source.assert_not_called()

    def test_withdrawn_external_dataset_blocks_rollback_to_retained_production(self):
        draft, dataset, evaluation, first = self.production()
        pointer = self.service.pointer('production')
        self.publish(draft, evaluation, channel='production', expected_channel_id=pointer['id'])
        self.review(dataset, 'withdrawn'); before = deepcopy(self.rules.rows)
        self.rejects(lambda: self.change('production', first['id']), 'RULE_DATASET_INACTIVE')
        self.assertEqual(before, self.rules.rows)

    def test_external_evaluate_binds_exact_dataset_and_actual_ast_sources(self):
        draft, dataset, result = self.external()
        self.assertEqual(result['dataset_version'], dataset['id']); self.assertEqual(result['dataset_sha256'], dataset['sha256'])
        self.assertEqual(result['draft_sha256'], draft['sha256']); self.assertEqual(result['admission_policy'], lifecycle.EXTERNAL_POLICY)
        self.assertEqual(result['counts'], {'total':2,'passed':2,'candidate':1,'normal':1,'gap':0})
        self.assertTrue(result['results'][0]['candidates']); self.assertEqual(result['results'][1]['candidates'], [])
        originals = {f['id']:f['sha256'] for f in dataset['files']}
        for row in result['results']:self.assertEqual(row['source_sha256'], originals[row['file_id']])

    def test_other_dataset_version_cannot_reuse_previous_evaluation(self):
        draft, _, result = self.external(); _, other, _ = self.external(draft)
        self.edit_rule('evaluation', result['id'], {'dataset_version':other['id']}, rehash=True)
        self.rejects(lambda: self.publish(draft, result, channel='production', expected_channel_id=None), 'RULE_DATASET_CHANGED')

    def test_dataset_recipe_mismatch_rejected_before_external_analysis(self):
        draft = self.create(); body = self.external_body(draft); body['recipe_sha256'] = '0'*64
        dataset = self.review(self.datasets.register(body, self.key('register')))
        with patch.object(lifecycle.engine, 'analyze', side_effect=AssertionError('wrong method must not analyze')) as analyze:
            self.rejects(lambda: self.service.evaluate(draft['id'], {'expected_draft_sha256':draft['sha256'],
                'dataset_version':dataset['id']}, self.key('external')), 'RULE_DATASET_METHOD')
            analyze.assert_not_called()

    def test_changed_dataset_recipe_invalidates_exact_old_evaluation(self):
        draft, dataset, result = self.external(); self.rewrite_dataset(dataset['id'], recipe_sha256='0'*64)
        self.rejects(lambda: self.publish(draft, result, channel='production', expected_channel_id=None), 'RULE_DATASET_CHANGED')

    def test_wrong_admission_policy_cannot_reuse_evaluation(self):
        draft, _, result = self.external()
        self.edit_rule('evaluation', result['id'], {'admission_policy':'invented-admission/0'}, rehash=True)
        self.rejects(lambda: self.publish(draft, result, channel='production', expected_channel_id=None), 'RULE_DATASET_CHANGED')

    def test_operator_review_required_oracles_never_promote(self):
        draft, _, result = self.external(oracle='operator_review_required')
        self.assertTrue(result['passed']); self.assertFalse(result['promotion_eligible'])
        self.rejects(lambda: self.publish(draft, result, channel='production', expected_channel_id=None), 'RULE_EXTERNAL_REQUIRED')

    def test_missing_positive_denominator_never_promotes(self):
        draft, _, result = self.external(negative_only=True)
        self.assertTrue(result['passed']); self.assertEqual(result['counts']['candidate'], 0)
        self.assertFalse(result['promotion_eligible'])
        self.rejects(lambda: self.publish(draft, result, channel='production', expected_channel_id=None), 'RULE_EXTERNAL_REQUIRED')

    def test_client_independent_external_flag_rejected_on_evaluate(self):
        draft = self.create(); before = deepcopy(self.rules.rows)
        self.rejects(lambda: self.service.evaluate(draft['id'], {'expected_draft_sha256':draft['sha256'],
            'independent_external':True}, self.key('forged')), 'FIELDS')
        self.assertEqual(before, self.rules.rows)

    def test_client_independent_external_flag_rejected_on_dataset(self):
        draft = self.create(); body = self.external_body(draft); body['independent_external'] = True
        self.rejects(lambda: self.datasets.register(body, self.key('forged')), 'FIELDS')
        self.assertEqual(self.dataset_repo.rows, [])

    def test_client_cannot_inject_promotion_flag_during_publish(self):
        draft, result = self.ready()
        self.rejects(lambda: self.publish(draft, result, promotion_eligible=True, independent_external=True), 'FIELDS')
        self.assertEqual(self.rules.list('release'), [])


if __name__ == '__main__':
    unittest.main()
