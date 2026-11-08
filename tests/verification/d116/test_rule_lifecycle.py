# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""规则生命周期工程契约；内存记录与良性源码，不是漏洞效果或生产准入证明。"""
from copy import deepcopy
from datetime import datetime,timedelta,timezone
from pathlib import Path
import sys,tempfile,unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT))
from verification.d113 import test_ai_review as controls
from product_console.security import contracts as c
from product_console.security.ai import rule_lifecycle as lifecycle
from product_console.security.ai import rule_engine as engine
from product_console.store import StoreError


class ScopedRepo(controls.MemoryRepo):
    """仅模拟仓库的工作区边界；真实PostgreSQL隔离另由平台验收负责。"""
    def __init__(self,store,rows=None):
        super().__init__();self.store=store
        if rows is not None:self.rows=rows
    def get(self,kind,identity,db=None):
        value=super().get(kind,identity,db)
        if value.get('workspace')!=self.store.workspace:c.fail('RULE_SCOPE','工程资料工作区不符',404)
        return value
    def list(self,kind,subject=None,db=None):
        return [x for x in super().list(kind,subject,db)if x.get('workspace')==self.store.workspace]
    def insert(self,db,kind,subject,value):
        if value.get('workspace')!=self.store.workspace:c.fail('RULE_SCOPE','工程资料工作区不符',409)
        return super().insert(db,kind,subject,value)


class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.store=controls.MemoryStore();self.exp=ScopedRepo(self.store)
        self.source_sha='a'*64
        self.source={'id':'exp:2','experience_id':'exp','revision':2,'workspace':self.store.workspace,
            'status':'approved','expires_at':(datetime.now(timezone.utc)+timedelta(days=2)).isoformat(),
            'kind':'risk_pattern','scope':{'languages':['python']},'source_job':'source-job',
            'source_result_sha256':self.source_sha,'conditions':['仅条件性源码审查'],
            'exceptions':['不证明实际执行'],'basis':{'workspace':self.store.workspace,'snapshot_id':'ss-source'}}
        self.exp.insert(None,'experience','exp',deepcopy(self.source))
        detail=lambda identity:{'state':{'manifest':{'artifacts':{'result.json':{'sha256':self.source_sha}}}}}
        self.broker=type('Broker',(),{'root':self.root,'store':self.store,'repo':self.exp,'detail':staticmethod(detail)})()
        self.service=lifecycle.RuleLifecycle(self.broker);self.rules=ScopedRepo(self.store);self.service.repo=self.rules
        self.ordinal=0
        # 预期在调用实际AST实现前固定；只替换资料位置/摘要，不替换分析函数或返回结果。
        self.corpus={'id':'lifecycle-engineering-corpus/1','origin':'engineering_control_not_external_holdout',
            'independent_external':False,'cases':[
                {'id':'conditional','path':'handler.py','source':'from flask import request\ndef handler():\n    with open("handler.py", "w") as stream:\n        stream.write(request.form.get("body"))\n','expected':'candidate'},
                {'id':'normal','path':'normal.py','source':'def save():\n    with open("notes.txt", "w") as stream:\n        stream.write("fixed data")\n','expected':'no_candidate'}]}
        self.dataset=self.root/'fixed/corpus.json';self.dataset.parent.mkdir(parents=True);self.dataset.write_bytes(c.encoded(self.corpus))
        self.patches=[patch.object(lifecycle,'DATASET','fixed/corpus.json'),patch.object(lifecycle,'DATASET_SHA',c.digest(self.dataset.read_bytes()))]
        for item in self.patches:item.start();self.addCleanup(item.stop)

    def key(self,prefix):
        self.ordinal+=1;return prefix+str(self.ordinal)
    def create(self,**extra):
        body={'experience_version':self.source['id'],'expected_recipe_sha256':c.digest(c.encoded(engine.recipe())),**extra}
        return self.service.create(body,self.key('create'))
    def evaluate(self,draft):
        return self.service.evaluate(draft['id'],{'expected_draft_sha256':draft['sha256']},self.key('eval'))
    def ready(self):
        draft=self.create();evaluation=self.evaluate(draft)
        self.assertTrue(evaluation['passed'],evaluation['results']);return draft,evaluation
    def publish(self,draft,evaluation,**extra):
        pointer=self.service.pointer('experimental')
        body={'evaluation_id':evaluation['id'],'expected_draft_sha256':draft['sha256'],'channel':'experimental',
            'expected_channel_id':pointer['id']if pointer else None,'confirm_publication':True,**extra}
        return self.service.publish(draft['id'],body,self.key('publish'))
    def change_source(self,**fields):
        row={**deepcopy(self.source),'id':'exp:3','revision':3,**fields}
        self.exp.insert(None,'experience','exp',row);return row
    def edit_rule(self,kind,identity,changes,*,rehash=False):
        row=next(x['value']for x in self.rules.rows if x['kind']==kind and x['value']['id']==identity)
        row.update(changes)
        if rehash:row['sha256']=c.digest(c.encoded({k:v for k,v in row.items()if k!='sha256'}))
    def rejects(self,fn,code):
        with self.assertRaises(StoreError)as exc:fn()
        self.assertEqual(exc.exception.code,'SECURITY_'+code)

    def test_exact_approved_experience_creates_bound_draft(self):
        row=self.create();self.assertEqual(row['experience_version'],self.source['id'])
        self.assertEqual(row['experience_sha256'],c.digest(c.encoded(self.source)))
        self.assertFalse(row['formal_publication']);lifecycle.verified(row)

    def test_unapproved_source_cannot_create_draft(self):
        latest=self.change_source(status='pending')
        self.rejects(lambda:self.create(experience_version=latest['id']),'RULE_EXPERIENCE_INACTIVE')
        self.assertEqual(self.rules.rows,[])

    def test_withdrawn_source_blocks_existing_draft(self):
        draft=self.create();self.change_source(status='withdrawn')
        self.rejects(lambda:self.evaluate(draft),'RULE_EXPERIENCE_INACTIVE')

    def test_old_approved_revision_cannot_be_reused(self):
        self.change_source()
        self.rejects(self.create,'RULE_EXPERIENCE_INACTIVE')

    def test_expired_source_cannot_create_draft(self):
        latest=self.change_source(expires_at=(datetime.now(timezone.utc)-timedelta(seconds=1)).isoformat())
        self.rejects(lambda:self.create(experience_version=latest['id']),'RULE_EXPERIENCE_INACTIVE')

    def test_model_gap_not_mapped_to_risk_recipe(self):
        latest=self.change_source(kind='model_gap')
        self.rejects(lambda:self.create(experience_version=latest['id']),'RULE_RECIPE_SCOPE')

    def test_changed_recipe_hash_blocks_before_save(self):
        self.rejects(lambda:self.create(expected_recipe_sha256='0'*64),'RULE_RECIPE_CHANGED')
        self.assertEqual(self.rules.rows,[])

    def test_source_result_change_blocks_draft(self):
        self.source_sha='b'*64
        self.rejects(self.create,'RULE_EXPERIENCE_SOURCE')

    def test_draft_tamper_rejected(self):
        draft=self.create();self.edit_rule('draft',draft['id'],{'conditions':['changed']})
        self.rejects(lambda:self.evaluate(draft),'RULE_RECORD_DIGEST')

    def test_wrong_expected_draft_hash_rejected(self):
        draft=self.create()
        self.rejects(lambda:self.service.evaluate(draft['id'],{'expected_draft_sha256':'0'*64},self.key('wrong')),'RULE_DRAFT_CHANGED')

    def test_algorithm_change_cannot_inherit_assessment(self):
        draft=self.create()
        with patch.object(lifecycle,'engine_identity',return_value='0'*64):
            self.rejects(lambda:self.evaluate(draft),'RULE_ENGINE_CHANGED')

    def test_real_engine_used_and_results_not_external_claim(self):
        draft,evaluation=self.ready()
        self.assertEqual(evaluation['counts'],{'total':2,'passed':2,'candidate':1,'normal':1,'gap':0})
        self.assertTrue(evaluation['results'][0]['result']['candidates'])
        self.assertFalse(evaluation['independent_external']);self.assertFalse(evaluation['promotion_eligible'])

    def test_corpus_byte_change_rejected(self):
        draft=self.create();self.dataset.write_bytes(self.dataset.read_bytes()+b' ')
        self.rejects(lambda:self.evaluate(draft),'RULE_CORPUS_CHANGED')

    def test_dataset_revision_cannot_reuse_previous_evaluation(self):
        # 配方不变但评估分母变了，旧通过不能自动继承给新的准入判断。
        draft,evaluation=self.ready()
        with patch.object(lifecycle,'DATASET_SHA','0'*64):
            with self.assertRaises(StoreError):self.publish(draft,evaluation)

    def test_empty_corpus_cannot_pass(self):
        draft=self.create();value={**self.corpus,'cases':[]};self.dataset.write_bytes(c.encoded(value))
        with patch.object(lifecycle,'DATASET_SHA',c.digest(self.dataset.read_bytes())):evaluation=self.evaluate(draft)
        self.assertFalse(evaluation['passed']);self.assertEqual(evaluation['counts']['total'],0)
        self.rejects(lambda:self.publish(draft,evaluation),'RULE_EVALUATION')

    def test_failed_oracle_has_no_published_success(self):
        draft=self.create();value=deepcopy(self.corpus);value['cases'][0]['expected']='no_candidate';self.dataset.write_bytes(c.encoded(value))
        with patch.object(lifecycle,'DATASET_SHA',c.digest(self.dataset.read_bytes())):evaluation=self.evaluate(draft)
        self.assertFalse(evaluation['passed'])
        self.rejects(lambda:self.publish(draft,evaluation),'RULE_EVALUATION')

    def test_other_draft_evaluation_rejected(self):
        draft,evaluation=self.ready();other=self.create()
        self.rejects(lambda:self.publish(other,evaluation),'RULE_EVALUATION')

    def test_publish_needs_explicit_confirmation(self):
        draft,evaluation=self.ready()
        self.rejects(lambda:self.publish(draft,evaluation,confirm_publication=False),'RULE_CONFIRM')
        self.assertEqual(self.rules.list('release'),[])

    def test_internal_evaluation_cannot_publish_production(self):
        draft,evaluation=self.ready()
        self.rejects(lambda:self.publish(draft,evaluation,channel='production'),'RULE_EXTERNAL_REQUIRED')
        self.assertIsNone(self.service.pointer('production'))

    def test_experimental_publish_is_append_only(self):
        draft,evaluation=self.ready();before=deepcopy(self.rules.rows);release=self.publish(draft,evaluation)
        self.assertEqual(self.rules.rows[:len(before)],before)
        self.assertEqual(self.service.pointer('experimental')['release_id'],release['id'])
        self.assertEqual(release['channel'],'experimental')

    def test_channel_compare_and_swap_rejects_stale_publish(self):
        draft,evaluation=self.ready();self.publish(draft,evaluation)
        self.rejects(lambda:self.publish(draft,evaluation,expected_channel_id=None),'RULE_CHANNEL_CONFLICT')
        self.assertEqual(len(self.rules.list('release')),1)

    def test_disable_preserves_release_and_previous_channel(self):
        draft,evaluation=self.ready();release=self.publish(draft,evaluation);prior=self.service.pointer('experimental')
        row=self.service.change('experimental',{'release_id':None,'expected_channel_id':prior['id'],'confirm_change':True},self.key('disable'))
        self.assertIsNone(row['release_id']);self.assertEqual(row['previous_id'],prior['id'])
        self.assertEqual(len(self.rules.list('release')),1);self.assertEqual(len(self.rules.list('channel')),2)
        with patch.object(lifecycle,'SecurityProjects',side_effect=AssertionError('disabled release must not read source')):
            self.rejects(lambda:self.service.run(release['id'],{'snapshot_id':'not-read','channel':'experimental','expected_channel_id':row['id']},self.key('run'),published=True),'RULE_CHANNEL_INACTIVE')

    def test_rollback_to_retained_release_preserves_all_versions(self):
        draft,evaluation=self.ready();first=self.publish(draft,evaluation);second=self.publish(draft,evaluation)
        prior=self.service.pointer('experimental');old=deepcopy(self.rules.rows)
        row=self.service.change('experimental',{'release_id':first['id'],'expected_channel_id':prior['id'],'confirm_change':True},self.key('rollback'))
        self.assertEqual(row['release_id'],first['id']);self.assertEqual(row['reason'],'rollback')
        self.assertEqual(self.rules.rows[:len(old)],old);self.assertEqual(len(self.rules.list('release')),2)
        self.assertNotEqual(first['id'],second['id'])

    def test_channel_change_needs_explicit_confirmation(self):
        self.rejects(lambda:self.service.change('experimental',{'release_id':None,'expected_channel_id':None,'confirm_change':False},self.key('change')),'RULE_CONFIRM')

    def test_cross_workspace_draft_unavailable(self):
        draft=self.create();other_store=controls.MemoryStore();other_store.workspace='workspace-B'
        other_broker=type('Broker',(),{'root':self.root,'store':other_store,'repo':ScopedRepo(other_store,self.exp.rows),'detail':self.broker.detail})()
        other=lifecycle.RuleLifecycle(other_broker);other.repo=ScopedRepo(other_store,self.rules.rows)
        self.rejects(lambda:other._draft(draft['id']),'RULE_SCOPE')

    def test_cross_workspace_experience_unavailable(self):
        self.exp.store=type('StoreScope',(),{'workspace':'workspace-B'})()
        self.rejects(self.create,'RULE_SCOPE')


if __name__=='__main__':unittest.main(verbosity=2)
