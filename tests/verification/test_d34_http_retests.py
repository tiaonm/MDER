# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Recorded old side + explicitly synthetic new side for component negatives."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from product_console.local_projects import save_new
from product_console.security import contracts as c,capture_revisions as rv,http_store as hs
from product_console.security.http_retests import compare_facts,Records,HTTPRetests
from product_console.store import StoreError

ROOT=Path(__file__).resolve().parents[2]

def sides():
    base=json.loads((working_path(ROOT, 'verification/fixtures/d34-http-base.json')).read_bytes());target=deepcopy(base)
    _,_,expected,_=rv.frozen(ROOT);revision={'id':rv.ID,'image_id':'sha256:'+'b'*64,'base_image_id':base['collection']['target_image_id'],
        'manifest_sha256':expected['revision_manifest_sha256'],'server_sha256':'c'*64,'version_label':'synthetic target, not execution','receipt_sha256':'d'*64}
    target['state']['id']='ht-'+'e'*32;target['source']['id']='hs-'+'e'*32
    target['source']['target_revision']=deepcopy(revision);target['collection']['target_revision']=deepcopy(revision)
    target['collection']['target_image_id']=revision['image_id']
    target['har']['log']['entries'][0]['response']['headers'].append({'name':'content-security-policy','value':'[redacted-present]'})
    target['result']['observations']=[]
    return base,target,expected,revision

class DeltaCases(unittest.TestCase):
    def assert_inconclusive(self,change):
        b,t,e,r=sides();change(b,t,e,r);value=compare_facts(b,t,e,r)
        self.assertEqual(value['verdict'],'evidence_inconclusive');self.assertFalse(value['configuration_presence_observed']);self.assertFalse(value['fixed_confirmed'])
    def test_expected_fact_not_whole_site_confirmation(self):
        b,t,e,r=sides();v=compare_facts(b,t,e,r)
        self.assertEqual(v['verdict'],'selected_response_configuration_observed');self.assertTrue(v['old_candidate_retained'])
        self.assertFalse(v['fixed_confirmed']);self.assertFalse(v['whole_site_negative']);self.assertFalse(v['general_accuracy_known'])
    def test_zero_alerts_without_header_cannot_prove_change(self):
        self.assert_inconclusive(lambda b,t,e,r:t['har']['log']['entries'][0]['response']['headers'].pop())
    def test_empty_csp_does_not_prove_presence(self):
        self.assert_inconclusive(lambda b,t,e,r:t['har']['log']['entries'][0]['response']['headers'][-1].update(value=''))
    def test_rule_version_change_incomparable(self):
        self.assert_inconclusive(lambda b,t,e,r:t['plan']['methods'][1].update(rule_package='other'))
    def test_first_party_identity_change_incomparable(self):
        self.assert_inconclusive(lambda b,t,e,r:t['plan']['header_verifier'].update(implementation_sha256='other'))
    def test_wrong_revision_cannot_prove_change(self):
        self.assert_inconclusive(lambda b,t,e,r:t['source']['target_revision'].update(id='other'))
    def test_wrong_target_image_cannot_prove_change(self):
        self.assert_inconclusive(lambda b,t,e,r:t['collection'].update(target_image_id='sha256:'+'f'*64))
    def test_same_analysis_cannot_be_a_retest(self):
        self.assert_inconclusive(lambda b,t,e,r:t['state'].update(id=b['state']['id']))
    def test_same_source_cannot_be_a_retest(self):
        self.assert_inconclusive(lambda b,t,e,r:t['source'].update(id=b['source']['id']))
    def test_other_path_cannot_be_a_retest(self):
        self.assert_inconclusive(lambda b,t,e,r:t['har']['log']['entries'][0]['request'].update(url='http://127.0.0.1:13080/elsewhere'))
    def test_wrong_namespace_cannot_be_a_retest(self):
        self.assert_inconclusive(lambda b,t,e,r:t['collection'].update(network_namespace='host'))
    def test_incomplete_response_cannot_be_a_retest(self):
        self.assert_inconclusive(lambda b,t,e,r:t['collection'].update(response_completed=False))
    def test_import_declaration_not_platform_capture(self):
        self.assert_inconclusive(lambda b,t,e,r:t['source'].update(source_kind='operator_import'))
    def test_unknown_header_completeness_not_success(self):
        self.assert_inconclusive(lambda b,t,e,r:t['source'].update(headers_complete=False))
    def test_wrong_status_cannot_hide_no_alerts(self):
        self.assert_inconclusive(lambda b,t,e,r:t['har']['log']['entries'][0]['response'].update(status=404))
    def test_wrong_mime_cannot_hide_not_applicable(self):
        self.assert_inconclusive(lambda b,t,e,r:t['har']['log']['entries'][0]['response']['content'].update(mimeType='application/json'))
    def test_changed_body_retains_gap(self):
        self.assert_inconclusive(lambda b,t,e,r:t['collection'].update(body_sha256='0'*64))
    def test_changed_xcto_not_silently_ignored(self):
        self.assert_inconclusive(lambda b,t,e,r:t['har']['log']['entries'][0]['response']['headers'][0].update(value='[redacted-present]'))
    def test_cookie_scope_change_not_silently_ignored(self):
        self.assert_inconclusive(lambda b,t,e,r:t['har']['log']['entries'][0]['response']['headers'].append({'name':'set-cookie','value':'cookie_0=redacted'}))
    def test_persisting_candidate_not_fixed(self):
        self.assert_inconclusive(lambda b,t,e,r:t['result'].update(observations=deepcopy(b['result']['observations'])))
    def test_old_gaps_and_coverage_retained(self):
        b,t,e,r=sides();v=compare_facts(b,t,e,r)
        self.assertEqual(v['base_coverage'],b['result']['coverage']);self.assertEqual(v['target_coverage'],t['result']['coverage'])
        self.assertEqual(v['upstream_gaps']['base'],b['result']['upstream_gaps']);self.assertIn(b['result']['limitations'][0],v['limitations'])

class RecordsCases(unittest.TestCase):
    def record(self,store):
        identifier=hs.stable_id(store.workspace,'hr','d34-fixed-record-key')
        return {'schema':'security-http-repair/v1','id':identifier,'workspace':store.workspace,'old_results_modified':False}
    def test_append_and_same_payload_replay(self):
        with TemporaryDirectory() as f:
            s=Records(f,'one');r=self.record(s);v=s.put('repairs','unused',{'a':1},r)
            self.assertEqual(s.replay('repairs',r['id'],{'a':1}),v)
            with self.assertRaises(StoreError):s.replay('repairs',r['id'],{'a':2})
    def test_cross_workspace_record_not_visible(self):
        with TemporaryDirectory() as f:
            s=Records(f,'one');r=self.record(s);s.put('repairs','unused',{},r)
            with self.assertRaises(StoreError):Records(f,'two').get('repairs',r['id'])
    def test_tampered_record_rejected(self):
        with TemporaryDirectory() as f:
            s=Records(f,'one');r=self.record(s);s.put('repairs','unused',{},r)
            p=s.path('repairs',r['id']);v=json.loads(p.read_bytes());v['record']['old_results_modified']=True;p.write_bytes(c.encoded(v))
            with self.assertRaises(StoreError):s.get('repairs',r['id'])
    def test_unknown_record_schema_rejected_even_if_rehashed(self):
        with TemporaryDirectory() as f:
            s=Records(f,'one');r=self.record(s);r['schema']='unknown/v0';s.put('repairs','unused',{},r)
            with self.assertRaises(StoreError):s.get('repairs',r['id'])
    def test_runtime_configuration_digest_is_not_a_declaration(self):
        revision={'server_sha256':'a'*64,'manifest_sha256':'b'*64}
        self.assertEqual(rv.verify_proof(deepcopy(revision),revision),revision)
        with self.assertRaises(StoreError):rv.verify_proof({'server_sha256':'c'*64,'manifest_sha256':'b'*64},revision)
    def test_cancelled_or_running_analysis_cannot_prove_retest(self):
        for status in ('running','cancelled','failed','execution_unknown'):
            manager=HTTPRetests(SimpleNamespace(root=ROOT,store=SimpleNamespace(workspace='one')))
            fake=SimpleNamespace(detail=lambda i:{'observed_status':status})
            with patch('product_console.security.http_tasks.manager_for',return_value=fake):
                with self.assertRaises(StoreError):manager.side('ht-'+'1'*32)
    def test_get_history_does_not_start_docker(self):
        with TemporaryDirectory() as f,patch('product_console.security.capture_revisions.DockerCommands') as cli:
            self.assertEqual(Records(f,'one').items('repairs'),[]);cli.assert_not_called()

if __name__=='__main__':unittest.main()
