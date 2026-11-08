"""D149新增配方的生命周期接线契约；内存仓储，不重跑D148真实业务链。"""
from copy import deepcopy
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from verification.d116 import test_rule_lifecycle as baseline
from product_console.security import contracts as c
from product_console.security.ai import recipe_registry as registry
from product_console.security.ai import rule_lifecycle as lifecycle
from product_console.security.ai.experience import Experiences


class RecipeLifecycle(unittest.TestCase):
    """只借旧内存fixture辅助函数，不继承TestCase以免重复发现整组旧方法。"""
    key = baseline.Lifecycle.key
    rejects = baseline.Lifecycle.rejects
    edit_rule = baseline.Lifecycle.edit_rule

    def setUp(self):
        baseline.Lifecycle.setUp(self)
        self.fixture_root = self.root
        self.root = registry.ROOT
        self.broker.root = self.root
        self.service.root = self.root
        # 本工程批准记录明确允许两个机制，不把历史无范围的经验当作跨配方授权。
        self.source['rule_recipe_ids'] = list(registry.IDS)
        self.exp.rows.clear(); self.exp.insert(None, 'experience', self.source['experience_id'], deepcopy(self.source))

    def pending_experience(self):
        """构造内存待审核源记录；不调用供应商，也不写真实经验历史。"""
        row = {**deepcopy(self.source), 'id': 'exp:1', 'revision': 1, 'status': 'pending', 'expires_at': None,
            'title': '工程条件性反序列化意见', 'explanation': '仅核审核接线，不声称实际漏洞。',
            'model': 'engineering-only', 'provider': 'codex_pro', 'origin': 'platform_evidence_proposal'}
        row.pop('rule_recipe_ids', None)
        row['scope'].update(model_pack_sha256='m'*64, composition_sha256='c'*64)
        self.exp.rows.clear(); self.exp.insert(None, 'experience', 'exp', row)
        return row

    def approve(self, recipe_ids=None, include_ids=True):
        pending = self.pending_experience()
        refinement = {'kind': 'risk_pattern', 'conditions': ['工程已核条件'], 'exceptions': ['仍需部署证据']}
        if include_ids:
            refinement['recipe_ids'] = recipe_ids
        return Experiences(self.broker).revise('exp', {'expected_previous_id': pending['id'], 'status': 'approved',
            'origin': 'delegated_source_review', 'note': '明确受托源码复核的工程控制，不冒充独立人工结论。',
            'days': 30, 'refinement': refinement}, self.key('review'))

    def create(self, recipe_id=registry.DESERIALIZATION_ID, **extra):
        value = registry.recipe(recipe_id)
        return self.service.create({'experience_version': self.source['id'],
            'recipe_id': recipe_id, 'expected_recipe_sha256': c.digest(c.encoded(value)), **extra}, self.key('draft'))

    def evaluate(self, draft):
        return self.service.evaluate(draft['id'], {'expected_draft_sha256': draft['sha256']}, self.key('evaluate'))

    def test_omitted_recipe_preserves_legacy_create_contract(self):
        draft = self.service.create({'experience_version': self.source['id'],
            'expected_recipe_sha256': c.digest(c.encoded(registry.recipe()))}, self.key('legacy'))
        self.assertEqual(draft['recipe'], registry.recipe())
        self.assertEqual(draft['engine_sha256'], registry.identity())

    def test_explicit_new_draft_binds_new_recipe_and_identity(self):
        draft = self.create()
        self.assertEqual(registry.full_id(draft['recipe']), registry.DESERIALIZATION_ID)
        self.assertEqual(draft['engine_sha256'], registry.identity(draft['recipe']))

    def test_new_recipe_cannot_use_legacy_recipe_hash(self):
        self.rejects(lambda: self.create(expected_recipe_sha256=c.digest(c.encoded(registry.recipe()))), 'RULE_RECIPE_CHANGED')

    def test_legacy_recipe_cannot_use_new_recipe_hash(self):
        new_sha = c.digest(c.encoded(registry.recipe(registry.DESERIALIZATION_ID)))
        self.rejects(lambda: self.create(registry.DEFAULT_ID, expected_recipe_sha256=new_sha), 'RULE_RECIPE_CHANGED')

    def test_unregistered_recipe_id_rejected_before_append(self):
        self.rejects(lambda: self.service.create({'experience_version': self.source['id'],
            'recipe_id': 'arbitrary/1', 'expected_recipe_sha256': '0'*64}, self.key('unknown')), 'RULE_RECIPE')
        self.assertEqual(self.rules.rows, [])

    def test_new_internal_evaluation_uses_actual_new_corpus_denominator(self):
        draft = self.create(); result = self.evaluate(draft)
        corpus_info = registry.internal_corpus(draft['recipe'])
        corpus = json.loads((registry.ROOT / corpus_info['path']).read_bytes())
        self.assertEqual(result['counts']['total'], len(corpus['cases']))
        self.assertEqual(result['dataset_id'], corpus['id'])
        self.assertEqual(result['dataset_sha256'], corpus_info['sha256'])
        self.assertTrue(result['passed'], result['results'])
        self.assertFalse(result['independent_external']); self.assertFalse(result['promotion_eligible'])

    def test_legacy_internal_corpus_keeps_legacy_override_contract(self):
        self.service.root = self.fixture_root
        draft = self.create(registry.DEFAULT_ID); result = self.evaluate(draft)
        self.assertEqual(result['counts']['total'], len(self.corpus['cases']))
        self.assertEqual(result['dataset_sha256'], c.digest(self.dataset.read_bytes()))

    def test_new_evaluation_cannot_be_used_by_another_recipe_draft(self):
        draft = self.create(); result = self.evaluate(draft); other = self.create(registry.DEFAULT_ID)
        self.rejects(lambda: self.service._evaluation(other, result['id'], None), 'RULE_EVALUATION')

    def test_new_corpus_digest_mismatch_rejected(self):
        draft = self.create(); info = registry.internal_corpus(draft['recipe'])
        with patch.object(registry, 'internal_corpus', return_value={**info, 'sha256': '0'*64}):
            self.rejects(lambda: self.evaluate(draft), 'RULE_CORPUS_CHANGED')

    def test_new_algorithm_identity_mismatch_rejected(self):
        draft = self.create()
        with patch.object(lifecycle, 'engine_identity', return_value='0'*64):
            self.rejects(lambda: self.evaluate(draft), 'RULE_ENGINE_CHANGED')

    def test_view_adds_catalog_without_replacing_legacy_default(self):
        with patch.object(lifecycle.Datasets, 'history', return_value={'items': [], 'history': []}):
            view = self.service.view()
        self.assertEqual(view['recipe'], registry.recipe())
        self.assertEqual(view['recipe_sha256'], c.digest(c.encoded(registry.recipe())))
        self.assertEqual([row['id'] for row in view['recipes']], list(registry.IDS))

    def test_external_method_mismatch_rejected_before_analyzing(self):
        draft = self.create()
        foreign = {'recipe_sha256': c.digest(c.encoded(registry.recipe()))}
        with patch.object(lifecycle.Datasets, 'approved', return_value=foreign):
            self.rejects(lambda: self.service.evaluate(draft['id'], {'expected_draft_sha256': draft['sha256'],
                'dataset_version': 'external:2'}, self.key('foreign')), 'RULE_DATASET_METHOD')

    def test_trial_dispatches_new_method_on_registered_source_bytes(self):
        draft = self.create()
        raw = b'from flask import request\nimport pickle\ndef view():\n    return pickle.loads(request.cookies.get("state"))\n'
        entry = {'path': 'views.py', 'bytes': len(raw), 'sha256': c.digest(raw)}
        snapshot = {'id': 'ss-control', 'project_id': 'project-control', 'upload_id': 'upload-control',
            'source_sha256': 'a'*64, 'selection_sha256': 'b'*64, 'files': [entry]}
        projects = SimpleNamespace(detail=lambda *args, **kwargs: {'snapshot': snapshot},
            sources=SimpleNamespace(read=lambda *args: raw))
        with patch.object(lifecycle, 'SecurityProjects', return_value=projects):
            result = self.service.run(draft['id'], {'snapshot_id': snapshot['id'],
                'expected_draft_sha256': draft['sha256']}, self.key('trial'))
        self.assertTrue(result['candidates'])
        self.assertEqual(result['recipe_sha256'], draft['recipe_sha256'])
        self.assertEqual(result['recipe_id'], registry.DESERIALIZATION_ID)
        self.assertIn('反序列化配方', result['summary'])
        self.assertFalse(result['source_execution']); self.assertEqual(result['model_calls'], 0)

    def test_new_internal_evaluation_does_not_publish_production(self):
        draft = self.create(); evaluation = self.evaluate(draft)
        self.rejects(lambda: self.service.publish(draft['id'], {'evaluation_id': evaluation['id'],
            'expected_draft_sha256': draft['sha256'], 'channel': 'production',
            'expected_channel_id': None, 'confirm_publication': True}, self.key('production')), 'RULE_EXTERNAL_REQUIRED')
        self.assertIsNone(self.service.pointer('production'))

    def test_legacy_approval_without_scope_cannot_authorize_new_recipe(self):
        self.source.pop('rule_recipe_ids')
        self.exp.rows.clear(); self.exp.insert(None, 'experience', 'exp', deepcopy(self.source))
        self.rejects(self.create, 'RULE_RECIPE_SCOPE')

    def test_legacy_approval_without_scope_keeps_old_recipe(self):
        self.source.pop('rule_recipe_ids')
        self.exp.rows.clear(); self.exp.insert(None, 'experience', 'exp', deepcopy(self.source))
        self.assertEqual(registry.full_id(self.create(registry.DEFAULT_ID)['recipe']), registry.DEFAULT_ID)

    def test_explicit_new_only_approval_allows_new_recipe(self):
        row = self.approve([registry.DESERIALIZATION_ID])
        self.assertEqual(row['rule_recipe_ids'], [registry.DESERIALIZATION_ID])
        self.assertEqual(row['review_origin'], 'delegated_source_review')
        self.source = row
        self.assertEqual(registry.full_id(self.create()['recipe']), registry.DESERIALIZATION_ID)

    def test_explicit_new_only_approval_cannot_authorize_legacy_recipe(self):
        self.source = self.approve([registry.DESERIALIZATION_ID])
        self.rejects(lambda: self.create(registry.DEFAULT_ID), 'RULE_RECIPE_SCOPE')

    def test_invalid_recipe_id_in_review_rejected(self):
        self.rejects(lambda: self.approve(['unknown/1']), 'RULE_RECIPE_SCOPE')

    def test_empty_recipe_scope_in_review_rejected(self):
        self.rejects(lambda: self.approve([]), 'RULE_RECIPE_SCOPE')

    def test_duplicate_recipe_scope_in_review_rejected(self):
        self.rejects(lambda: self.approve([registry.DEFAULT_ID, registry.DEFAULT_ID]), 'RULE_RECIPE_SCOPE')

    def test_string_instead_of_recipe_list_rejected(self):
        self.rejects(lambda: self.approve(registry.DESERIALIZATION_ID), 'RULE_RECIPE_SCOPE')

    def test_old_review_payload_does_not_add_scope_to_history(self):
        row = self.approve(include_ids=False)
        self.assertNotIn('rule_recipe_ids', row)
        self.assertNotIn('rule_recipe_ids', self.exp.list('experience')[0])
        self.assertEqual(registry.experience_scope(row), [registry.DEFAULT_ID])

    def test_draft_rechecks_experience_mechanism_scope(self):
        draft = self.create()
        self.exp.rows[0]['value']['rule_recipe_ids'] = [registry.DEFAULT_ID]
        self.rejects(lambda: self.service._draft(draft['id']), 'RULE_RECIPE_SCOPE')

    def test_view_separates_experiences_by_recipe(self):
        row = self.approve([registry.DESERIALIZATION_ID])
        with patch.object(lifecycle.Datasets, 'history', return_value={'items': [], 'history': []}):
            view = self.service.view()
        by_id = {item['id']: item for item in view['recipes']}
        self.assertEqual(by_id[registry.DESERIALIZATION_ID]['experience_versions'], [row['id']])
        self.assertEqual(by_id[registry.DEFAULT_ID]['experience_versions'], [])

    def test_retrieval_includes_explicit_scope_only_when_record_has_it(self):
        row = self.approve([registry.DESERIALIZATION_ID])
        context = {'languages': ['python'], 'basis': {**row['basis'],
            'model_pack_sha256': 'm'*64, 'composition_sha256': 'c'*64}}
        retrieved = Experiences(self.broker).retrieve(context)
        self.assertEqual(retrieved[0]['rule_recipe_ids'], [registry.DESERIALIZATION_ID])

    def test_legacy_retrieval_does_not_rewrite_old_context_shape(self):
        row = self.approve(include_ids=False)
        context = {'languages': ['python'], 'basis': {**row['basis'],
            'model_pack_sha256': 'm'*64, 'composition_sha256': 'c'*64}}
        self.assertNotIn('rule_recipe_ids', Experiences(self.broker).retrieve(context)[0])


if __name__ == '__main__':
    unittest.main(verbosity=2)
