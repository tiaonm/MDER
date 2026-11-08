# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Review provenance checks; local fixtures, not model calls or risk truth."""
from copy import deepcopy
import sys
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT))
from verification.d113 import test_ai_review as base
context=base.context
from product_console.security.ai.experience import Experiences
from product_console.store import StoreError


class Reviews(unittest.TestCase):
    setUp=base.BrokerControls.setUp
    submit=base.BrokerControls.submit
    provider=base.BrokerControls.provider
    completed=base.BrokerControls.completed

    def proposal(self):
        self.identity=self.completed()
        self.service=Experiences(self.broker)
        finding=self.broker.detail(self.identity)['result']['findings'][0]
        self.original=self.service.propose(self.identity,finding['id'],'propose')
        return self.original

    def body(self,**changes):
        return {'expected_previous_id':self.original['id'],'status':'approved',
            'note':'受托源码复核的条件提示，不是独立人工结论或确认漏洞。','days':90,**changes}

    def apply(self,body=None,key='review'):
        return self.service.revise(self.original['experience_id'],self.body()if body is None else body,key)

    def test_old_request_keeps_operator_origin(self):
        self.proposal();row=self.apply()
        self.assertEqual(row['review_origin'],'operator')
        self.assertEqual(row['review_statement'],'operator_opinion_not_independent_verdict')

    def test_actor_taken_from_authenticated_store(self):
        self.proposal();row=self.apply(self.body(origin='delegated_source_review'))
        self.assertEqual(row['review_actor'],self.broker.store.actor)

    def test_delegated_review_not_labeled_independent_human(self):
        self.proposal();row=self.apply(self.body(origin='delegated_source_review'))
        self.assertEqual(row['review_statement'],'delegated_source_opinion_not_independent_human_verdict')
        self.assertFalse(row['confirmed_vulnerability']);self.assertFalse(row['rule_publication'])

    def test_retrieval_preserves_origin_actor_and_statement(self):
        self.proposal();row=self.apply(self.body(origin='delegated_source_review'))
        found=self.service.retrieve(context())[0]
        for field in ('review_actor','review_origin','review_statement','review_note'):
            self.assertEqual(found[field],row[field])

    def test_delegated_refinement_reaches_context(self):
        self.proposal()
        self.apply(self.body(origin='delegated_source_review',refinement={'kind':'risk_pattern',
            'conditions':['限定数据流与文件角色'],'exceptions':['普通数据文件不套此模式']}))
        found=self.service.retrieve(context())[0]
        self.assertEqual(found['conditions'],['限定数据流与文件角色'])
        self.assertEqual(found['exceptions'],['普通数据文件不套此模式'])
        self.assertEqual(found['content_origin'],'delegated_source_review_refinement')

    def test_original_proposal_retained_byte_semantics(self):
        self.proposal();before=deepcopy(self.original);self.apply(self.body(origin='delegated_source_review'))
        self.assertEqual(self.repo.get('experience',self.original['id']),before)
        self.assertEqual(len(self.service.history()['history']),2)

    def test_rejected_proposal_is_not_false_positive_verdict(self):
        self.proposal();row=self.apply(self.body(origin='delegated_source_review',status='rejected'))
        self.assertEqual(self.service.retrieve(context()),[])
        self.assertEqual(row['kind'],self.original['kind'])
        self.assertFalse(row['confirmed_vulnerability'])

    def test_invalid_origin_has_no_append(self):
        self.proposal();before=deepcopy(self.repo.rows)
        for origin in ('model_auto_approval','independent_human',None,True,[]):
            with self.assertRaises(StoreError)as exc:self.apply(self.body(origin=origin))
            self.assertEqual(exc.exception.code,'SECURITY_AI_EXPERIENCE_REVIEW_ORIGIN')
        self.assertEqual(self.repo.rows,before)

    def test_cannot_supply_fake_actor(self):
        self.proposal()
        with self.assertRaises(StoreError):self.apply(self.body(origin='delegated_source_review',review_actor='someone_else'))
        self.assertEqual(len(self.service.history()['history']),1)

    def test_stale_revision_cannot_overwrite_review(self):
        self.proposal();self.apply(self.body(origin='delegated_source_review'))
        with self.assertRaises(StoreError)as exc:self.apply(self.body(status='rejected'),key='stale')
        self.assertEqual(exc.exception.code,'SECURITY_AI_EXPERIENCE_CONFLICT')
        self.assertEqual(len(self.service.history()['history']),2)

    def test_replay_only_returns_same_review_revision(self):
        self.proposal();body=self.body(origin='delegated_source_review')
        row=self.apply(body);self.assertEqual(self.apply(body),row)
        self.assertEqual(len(self.service.history()['history']),2)

    def test_source_change_still_blocks_admission(self):
        self.proposal();(self.broker.directory(self.identity)/'result.json').write_text('{}',encoding='utf-8')
        with self.assertRaises(StoreError):self.apply(self.body(origin='delegated_source_review'))
        self.assertEqual(len(self.service.history()['history']),1)

    def test_withdrawn_delegate_not_reused(self):
        self.proposal();row=self.apply(self.body(origin='delegated_source_review'))
        self.apply(self.body(expected_previous_id=row['id'],status='withdrawn',origin='operator'),key='withdraw')
        self.assertEqual(self.service.retrieve(context()),[])
        self.assertEqual(self.service.history()['items'][0]['review_origin'],'operator')

    def test_other_composition_not_reused(self):
        self.proposal();self.apply(self.body(origin='delegated_source_review'))
        target=context();target['basis']['composition_sha256']='0'*64
        self.assertEqual(self.service.retrieve(target),[])

    def test_other_workspace_not_reused(self):
        self.proposal();self.apply(self.body(origin='delegated_source_review'))
        target=context();target['basis']['workspace']='workspace-B'
        self.assertEqual(self.service.retrieve(target),[])

    def test_same_source_job_not_changed_by_review(self):
        self.proposal();before=self.broker.detail(self.identity)
        self.apply(self.body(origin='delegated_source_review'))
        self.assertEqual(self.broker.detail(self.identity),before)


if __name__=='__main__':unittest.main(verbosity=2)
