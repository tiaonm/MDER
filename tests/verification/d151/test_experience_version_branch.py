"""D151同机制新版本经验复核分支；纯内存契约不调用供应商/服务/目标。

配方目录以封闭工程元数据替身隔离正在作者阶段的新包，验证的是复核/谱系
授权边界，不冒充新分析器效果、真实数据库事务或真实模型调用验收。
"""
from copy import deepcopy
from datetime import datetime,timedelta,timezone
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from verification.d113.test_ai_review import MemoryStore,MemoryRepo
from product_console.security import contracts as c
from product_console.security.ai import experience as module,recipe_registry as registry,routes
from product_console.store import StoreError

V1='python-request-deserialization/0.1.0-rc1'
V2='python-request-deserialization/0.2.0-rc1'
V3='python-request-deserialization/0.3.0-rc1'
V4='python-request-deserialization/0.4.0-rc1'
OTHER='python-request-code-write/0.1.0-rc1'
JS='javascript-request-deserialization/0.3.0-rc1'


class VersionReview(unittest.TestCase):
    """每项只检查新API；不继承旧TestCase而重复运行旧AI完整链。"""
    def setUp(self):
        self.store=MemoryStore();self.repo=MemoryRepo();self.counter=0
        self.source={'schema':'security-ai-experience/1','id':'source:2','experience_id':'source','revision':2,
            'previous_id':'source:1','workspace':self.store.workspace,'actor':self.store.actor,'status':'approved',
            'kind':'risk_pattern','title':'工程条件性来源','explanation':'只作为新版本复核边界的良性工程资料。',
            'created_at':'2026-01-01T00:00:00+00:00','expires_at':(datetime.now(timezone.utc)+timedelta(days=2)).isoformat(),
            'conditions':['需按实际原件核对'],'exceptions':['未验证部署'],'references':[],
            'basis':{'workspace':self.store.workspace,'snapshot_id':'ss-control','project_id':'project-control'},
            'source_job':'job-control','source_result_sha256':'a'*64,'finding_id':'finding-control',
            'model':'engineering-control','provider':'codex_pro','scope':{'languages':['python'],
                'model_pack_sha256':'m'*64,'composition_sha256':'c'*64},'rule_recipe_ids':[V2],
            'origin':'platform_evidence_proposal','review_origin':'delegated_source_review','review_note':'工程原件',
            'review_actor':self.store.actor,'rule_publication':False,'confirmed_vulnerability':False}
        self.detail={'result':{'findings':[{'id':'finding-control'}]},'job':{'id':'job-control'},
            'state':{'state':'completed','manifest':{'artifacts':{'result.json':{'sha256':'a'*64}}}}}
        self.reads=[]
        def detail(identity):
            self.reads.append(identity);return deepcopy(self.detail)
        self.broker=SimpleNamespace(store=self.store,repo=self.repo,detail=detail)
        self.service=module.Experiences(self.broker)
        self.catalog={identity:{'id':identity.rsplit('/',1)[0],'version':identity.rsplit('/',1)[1],
            'language':'javascript'if identity==JS else'python'}for identity in [V1,V2,V3,V4,OTHER,JS]}
        def recipe(identity=None):
            identity=OTHER if identity is None else identity
            if type(identity)is not str or identity not in self.catalog:c.fail('RULE_RECIPE','工程未知配方',409)
            return deepcopy(self.catalog[identity])
        self.patches=[patch.object(registry,'recipe',side_effect=recipe),patch.object(registry,'IDS',tuple(self.catalog)),
            patch.object(registry,'catalog',side_effect=lambda:[{'id':key,'recipe':deepcopy(value),
                'recipe_sha256':c.digest(c.encoded(value)),'ready':True}for key,value in self.catalog.items()])]
        for p in self.patches:p.start();self.addCleanup(p.stop)
        self.repo.insert(None,'experience','source',self.source)

    def key(self):
        self.counter+=1;return 'd151-version-control-'+str(self.counter)

    def payload(self,**changes):
        return {'expected_previous_id':self.source['id'],'recipe_id':V3,
            'expected_recipe_sha256':c.digest(c.encoded(self.catalog[V3])),'confirm_derivation':True,**changes}

    def derive(self,**changes):
        return self.service.derive_scope('source',self.payload(**changes),self.key())

    def approve(self,row,**changes):
        payload={'expected_previous_id':row['id'],'status':'approved','note':'受托复核工程资料，不构成独立人工或新模型结论。',
            'days':30,'origin':'delegated_source_review','refinement':{'kind':'risk_pattern',
                'conditions':['独立核对新版本条件'],'exceptions':['依然保留未知'],'recipe_ids':[V3]},**changes}
        return self.service.revise(row['experience_id'],payload,self.key())

    def rejects(self,fn,code=None):
        with self.assertRaises(StoreError)as error:fn()
        if code:self.assertEqual(error.exception.code,'SECURITY_'+code)

    def replace_source(self,**changes):
        value=self.repo.rows[0]['value'];value.update(changes)

    def test_01_same_family_new_version_starts_pending(self):
        row=self.derive();self.assertEqual(row['status'],'pending');self.assertIsNone(row['expires_at'])

    def test_02_old_source_and_old_family_unchanged(self):
        before=deepcopy(self.repo.rows);row=self.derive();self.assertEqual(self.repo.rows[:1],before)
        self.assertNotEqual(row['experience_id'],'source');self.assertEqual(row['revision'],1);self.assertIsNone(row['previous_id'])

    def test_03_derived_scope_never_inherits_old_approval(self):
        row=self.derive();self.assertNotIn('rule_recipe_ids',row);self.assertIsNone(row['review_origin']);self.assertIsNone(row['review_actor'])

    def test_04_exact_parent_and_target_digests_retained(self):
        row=self.derive();self.assertEqual(row['derived_from_experience_version'],self.source['id'])
        self.assertEqual(row['derived_from_experience_sha256'],c.digest(c.encoded(self.source)))
        self.assertEqual(row['requested_recipe_sha256'],self.payload()['expected_recipe_sha256'])

    def test_05_no_model_inference_or_auto_publication(self):
        row=self.derive();self.assertFalse(row['new_model_inference']);self.assertFalse(row['rule_publication'])
        self.assertFalse(row['confirmed_vulnerability']);self.assertEqual(self.reads,['job-control'])

    def test_06_explicit_confirmation_required(self):
        for value in [False,None,1,'true']:self.rejects(lambda:self.derive(confirm_derivation=value),'AI_EXPERIENCE_CONFIRM')

    def test_07_unknown_truth_field_rejected(self):
        self.rejects(lambda:self.derive(approved=True),'FIELDS')

    def test_08_wrong_target_digest_rejected(self):
        self.rejects(lambda:self.derive(expected_recipe_sha256='0'*64),'AI_EXPERIENCE_RECIPE_CHANGED')

    def test_09_unknown_target_cannot_fallback(self):
        self.rejects(lambda:self.derive(recipe_id='unknown/0.3.0-rc1'))

    def test_10_target_none_cannot_fallback_default(self):
        self.rejects(lambda:self.derive(recipe_id=None),'AI_EXPERIENCE_VERSION')

    def test_11_same_exact_version_not_new_review(self):
        self.rejects(lambda:self.derive(recipe_id=V2,expected_recipe_sha256=c.digest(c.encoded(self.catalog[V2]))),'AI_EXPERIENCE_VERSION')

    def test_12_downgrade_is_not_new_version(self):
        self.rejects(lambda:self.derive(recipe_id=V1,expected_recipe_sha256=c.digest(c.encoded(self.catalog[V1]))),'AI_EXPERIENCE_FAMILY')

    def test_13_cross_family_even_same_language_rejected(self):
        self.rejects(lambda:self.derive(recipe_id=OTHER,expected_recipe_sha256=c.digest(c.encoded(self.catalog[OTHER]))),'AI_EXPERIENCE_FAMILY')

    def test_14_cross_language_rejected(self):
        self.rejects(lambda:self.derive(recipe_id=JS,expected_recipe_sha256=c.digest(c.encoded(self.catalog[JS]))),'AI_EXPERIENCE_FAMILY')

    def test_15_pending_source_cannot_derive(self):
        self.replace_source(status='pending');self.rejects(self.derive,'AI_EXPERIENCE_SOURCE_INACTIVE')

    def test_16_withdrawn_source_cannot_derive(self):
        self.replace_source(status='withdrawn');self.rejects(self.derive,'AI_EXPERIENCE_SOURCE_INACTIVE')

    def test_17_expired_source_cannot_derive(self):
        self.replace_source(expires_at='2020-01-01T00:00:00+00:00');self.rejects(self.derive,'AI_EXPERIENCE_SOURCE_INACTIVE')

    def test_18_naive_expiry_not_valid_authority(self):
        self.replace_source(expires_at='2099-01-01T00:00:00');self.rejects(self.derive,'AI_EXPERIENCE_SOURCE_INACTIVE')

    def test_19_foreign_workspace_source_rejected(self):
        self.replace_source(workspace='other');self.rejects(self.derive,'AI_EXPERIENCE_NOT_FOUND')

    def test_20_stale_source_version_rejected(self):
        latest={**deepcopy(self.source),'id':'source:3','revision':3};self.repo.insert(None,'experience','source',latest)
        self.rejects(self.derive,'AI_EXPERIENCE_SOURCE_INACTIVE')

    def test_21_wrong_family_url_source_binding_rejected(self):
        self.rejects(lambda:self.service.derive_scope('another',self.payload(),self.key()),'AI_EXPERIENCE_CONFLICT')

    def test_22_source_result_changed_rejected(self):
        self.detail['state']['manifest']['artifacts']['result.json']['sha256']='0'*64
        self.rejects(self.derive,'AI_EXPERIENCE_SOURCE_CHANGED')

    def test_23_failed_source_cannot_derive(self):
        self.detail['state']['state']='failed';self.rejects(self.derive,'AI_EXPERIENCE_SOURCE_CHANGED')

    def test_24_empty_source_result_cannot_derive(self):
        self.detail['result']=None;self.rejects(self.derive,'AI_EXPERIENCE_SOURCE_CHANGED')

    def test_25_non_pattern_source_not_cross_mechanism(self):
        self.replace_source(kind='false_positive');self.rejects(self.derive,'AI_EXPERIENCE_FAMILY')

    def test_26_same_command_replay_reads_same_pending(self):
        key=self.key();one=self.service.derive_scope('source',self.payload(),key)
        two=self.service.derive_scope('source',self.payload(),key);self.assertEqual(one,two);self.assertEqual(len(self.repo.rows),2)

    def test_27_other_key_cannot_duplicate_same_source_target(self):
        self.derive();self.rejects(self.derive,'AI_EXPERIENCE_DERIVATION_EXISTS');self.assertEqual(len(self.repo.rows),2)

    def test_28_approval_requires_requested_target_explicit_scope(self):
        row=self.derive();self.rejects(lambda:self.approve(row,refinement=None),'AI_EXPERIENCE_RECIPE_SCOPE')

    def test_29_approval_cannot_add_other_recipe(self):
        row=self.derive();self.rejects(lambda:self.approve(row,refinement={'kind':'risk_pattern','conditions':[],
            'exceptions':[],'recipe_ids':[V2,V3]}),'AI_EXPERIENCE_RECIPE_SCOPE')

    def test_30_review_creates_new_version_with_accurate_scope(self):
        row=self.derive();approved=self.approve(row);self.assertEqual(approved['rule_recipe_ids'],[V3])
        self.assertEqual(approved['status'],'approved');self.assertEqual(approved['revision'],2)
        self.assertEqual(self.repo.get('experience','source:2'),self.source)

    def test_31_parent_withdrawal_blocks_pending_review(self):
        row=self.derive();self.replace_source(status='withdrawn');self.rejects(lambda:self.approve(row),'AI_EXPERIENCE_SOURCE_INACTIVE')

    def test_32_parent_change_blocks_already_approved_lineage(self):
        row=self.approve(self.derive());self.replace_source(conditions=['changed'])
        self.rejects(lambda:self.service.verify_version_lineage(row),'AI_EXPERIENCE_SOURCE_CHANGED')

    def test_33_parent_withdrawal_blocks_retrieval(self):
        approved=self.approve(self.derive());self.replace_source(status='withdrawn')
        context={'languages':['python'],'basis':{'workspace':self.store.workspace,'snapshot_id':'ss-control',
            'model_pack_sha256':'m'*64,'composition_sha256':'c'*64}}
        self.assertEqual(self.service.retrieve(context),[])
        self.assertEqual(self.service.history()['items'][-1]['effective_status'],'source_inactive')

    def test_34_history_targets_only_newer_same_family(self):
        item=self.service.history()['items'][0]
        self.assertEqual([r['id']for r in item['version_derivation_targets']],[V3,V4])

    def test_35_target_mutation_blocks_review(self):
        row=self.derive();self.catalog[V3]['version']='0.3.0-rc2'
        self.rejects(lambda:self.approve(row),'AI_EXPERIENCE_RECIPE_CHANGED')

    def test_36_missing_target_digest_does_not_skip_lineage(self):
        row=self.derive();row['requested_recipe_sha256']=None
        self.rejects(lambda:self.service.verify_version_lineage(row))

    def test_37_legacy_row_without_lineage_not_rewritten(self):
        self.assertIs(self.service.verify_version_lineage(self.source),self.source)

    def test_38_route_post_delegates_without_provider(self):
        sent=[];handler=SimpleNamespace(server=SimpleNamespace(),command='POST',
            read_body=lambda **kwargs:self.payload(),send_json=lambda status,value:sent.append((status,value)))
        with patch.object(routes,'manager_for',return_value=self.broker):
            self.assertTrue(routes.routes(handler,['experiences','source','derive-recipe-scope'],self.key()))
        self.assertEqual(sent[0][0],200);self.assertEqual(sent[0][1]['status'],'pending')

    def test_39_route_get_cannot_create_branch(self):
        handler=SimpleNamespace(server=SimpleNamespace(),command='GET')
        with patch.object(routes,'manager_for',return_value=self.broker):
            self.rejects(lambda:routes.routes(handler,['experiences','source','derive-recipe-scope'],self.key()),'AI_ROUTE')
        self.assertEqual(len(self.repo.rows),1)

    def test_40_source_missing_manifest_is_controlled_rejection(self):
        self.detail['state'].pop('manifest');self.rejects(self.derive,'AI_EXPERIENCE_SOURCE_CHANGED')

    def test_41_inactive_derived_source_offers_no_further_targets(self):
        row=self.approve(self.derive());self.replace_source(status='withdrawn')
        self.assertEqual(self.service._version_targets(row),[])

    def test_42_approved_branch_can_start_a_later_explicit_branch(self):
        approved=self.approve(self.derive());body={'expected_previous_id':approved['id'],'recipe_id':V4,
            'expected_recipe_sha256':c.digest(c.encoded(self.catalog[V4])),'confirm_derivation':True}
        row=self.service.derive_scope(approved['experience_id'],body,self.key())
        self.assertEqual(row['status'],'pending');self.assertEqual(row['derived_from_experience_version'],approved['id'])
        self.assertNotIn('rule_recipe_ids',row);self.assertEqual(row['requested_recipe_id'],V4)

    def test_43_bad_parent_target_digest_in_lineage_rejected(self):
        row=self.approve(self.derive());row['requested_recipe_sha256']='0'*64
        self.rejects(lambda:self.service.verify_version_lineage(row),'AI_EXPERIENCE_RECIPE_CHANGED')

    def test_44_new_actor_is_not_inherited_from_parent_author(self):
        self.replace_source(actor='older-author');row=self.derive()
        self.assertEqual(row['actor'],self.store.actor)
        self.assertEqual(self.repo.get('experience','source:2')['actor'],'older-author')


if __name__=='__main__':unittest.main(verbosity=2)
