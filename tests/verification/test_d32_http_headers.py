"""Header fact producer and orchestration regression; no target/app execution."""
from copy import deepcopy
import hashlib
import io
from pathlib import Path
import unittest
import zipfile
from product_console.security import contracts as c, http_contracts as hc, http_header_checks as hh
from product_console.security.adapters.http_materials import HTTPMaterialsAdapter,require_current_plan
from product_console.security.http_versions import MATERIAL_PROFILE
from product_console.store import StoreError
from verification.test_d31_http import payload,material
import verification.test_d31_http as previous
from tools.d32_rule_origin import inspect_class


class HeaderFacts(unittest.TestCase):
    def source(self,har=None,complete=True):
        p=payload(har);p['headers_complete']=complete
        source,raw,parsed=hc.intake(p);source['id']='hs-'+'8'*32
        return source,raw,parsed
    def fact(self,har=None,complete=True):
        source,raw,_=self.source(har,complete);return hh.evaluate(source,raw)
    def test_missing_header_produces_first_party_fact(self):
        result=self.fact();self.assertEqual(result['results'][0]['state'],'candidate_header_missing')
        self.assertEqual(result['producer']['rule_id'],'HTTP-HEADER-XCTO-001')
        self.assertEqual(result['producer']['engine']['id'],'platform-http-headers')
        self.assertFalse(result['body_used']);self.assertEqual(result['target_requests'],0)
    def test_normal_header_no_candidate_or_global_negative(self):
        row=self.fact(material(True))['results'][0]
        self.assertEqual(row['state'],'required_value_observed');self.assertFalse(row['negative_confirmation'])
    def test_unknown_completeness_not_an_absence(self):
        self.assertEqual(self.fact(complete=False)['results'][0]['state'],'indeterminate')
    def test_redacted_non_nosniff_remains_candidate_not_original_value(self):
        har=material();har['log']['entries'][0]['response']['headers'].append({'name':'x-content-type-options','value':'[redacted-present]'})
        self.assertEqual(self.fact(har)['results'][0]['state'],'candidate_nosniff_not_established')
    def test_non_200_not_silently_extended(self):
        for status in (204,302,404,500):
            har=material();har['log']['entries'][0]['response']['status']=status
            self.assertEqual(self.fact(har)['results'][0]['state'],'not_applicable')
    def test_body_rejected_not_synthesized(self):
        har=material();har['log']['entries'][0]['response']['content']['text']='ordinary text not allowed in this profile'
        with self.assertRaises(StoreError):self.fact(har)
    def test_duplicate_header_rejected(self):
        har=material(True);row=next(x for x in har['log']['entries'][0]['response']['headers'] if x['name']=='x-content-type-options')
        har['log']['entries'][0]['response']['headers'].append(row)
        with self.assertRaises(StoreError):self.fact(har)
    def test_source_digest_mismatch_rejected(self):
        source,raw,_=self.source();source['har_sha256']='0'*64
        with self.assertRaises(StoreError):hh.evaluate(source,raw)
    def test_inventory_mismatch_rejected(self):
        source,raw,_=self.source();source['inventory'][0]['status']=500
        with self.assertRaises(StoreError):hh.evaluate(source,raw)
    def test_first_party_rule_only_on_supported_plan_entries(self):
        source,_,_=self.source();plan=hc.plan(source)
        self.assertEqual(plan['schema'],'security-http-plan/v2');self.assertEqual(plan['method'],MATERIAL_PROFILE)
        row=plan['methods'][0];self.assertEqual(row['engine'],'platform-http-headers')
        self.assertEqual(row['rule_id'],hh.RULE_ID);self.assertEqual(plan['header_verifier'],hh.identity())
    def test_non_200_removed_from_header_fact_denominator(self):
        har=material();har['log']['entries'][0]['response']['status']=404
        source,_,_=self.source(har);self.assertEqual(hc.plan(source)['methods'][0]['applicable_entry_count'],0)


class CompositeCases(unittest.TestCase):
    def artifacts(self):
        context,zap=previous.AdapterCases().artifacts()
        zap['alerts']=[x for x in zap['alerts'] if x['alertRef']!='10021']
        context['stdout']=c.encoded(zap);context['input_raw']=c.encoded(context['har'])
        context['header_checks']=hh.evaluate(context['source'],context['input_raw'])
        return context,zap
    def test_three_fixed_facts_two_producers(self):
        context,_=self.artifacts();result=HTTPMaterialsAdapter().parse(context)
        self.assertEqual({x['alert_ref'] for x in result['observations']},{'10010','10021','10038-1'})
        own=next(x for x in result['observations'] if x['alert_ref']=='10021')
        self.assertEqual(own['engine'],'platform-http-headers');self.assertIsNone(own['message_id'])
        self.assertEqual(own['raw_artifact'],'header-verifier.json');self.assertEqual(own['raw_pointer'],'/results/0')
        self.assertEqual(own['rule_id'],hh.RULE_ID);self.assertIsNone(own['plugin_id'])
        self.assertEqual(result['upstream_gaps'][0]['observation_count'],0)
        self.assertNotIn('10021',{x['alert_ref'] for x in result['component_results']['zap']['observations']})
    def test_each_zap_result_keeps_its_producer(self):
        context,_=self.artifacts();rows=HTTPMaterialsAdapter().parse(context)['observations']
        self.assertTrue(all(x['raw_artifact']=='stdout.json' and x['engine']=='zap-http-passive'
                            for x in rows if x['alert_ref']!='10021'))
    def test_modified_producer_proof_rejected(self):
        for field in ('engine','rule_id','policy_sha256','implementation_sha256'):
            context,_=self.artifacts();context['header_checks']['producer'][field]='unknown'
            with self.assertRaises(StoreError):HTTPMaterialsAdapter().parse(context)
    def test_modified_fact_rejected(self):
        context,_=self.artifacts();context['header_checks']['results'][0]['state']='required_value_observed'
        with self.assertRaises(StoreError):HTTPMaterialsAdapter().parse(context)
    def test_unexpected_zap_10021_is_not_platform_proof(self):
        context,raw=self.artifacts();raw['alerts'].append({'pluginId':'10021','alertRef':'10021','messageId':'1'})
        context['stdout']=c.encoded(raw)
        with self.assertRaises(StoreError):HTTPMaterialsAdapter().parse(context)
    def test_old_plan_not_silently_upgraded(self):
        context,_=self.artifacts();old=deepcopy(context['plan']);old['schema']='security-http-plan/v1'
        with self.assertRaises(StoreError):require_current_plan(context['source'],old)
    def test_changed_rule_plan_rejected_even_if_hash_recomputed(self):
        context,_=self.artifacts();plan=context['plan'];plan['methods'][0]['engine']='zap-http-passive'
        plan['sha256']=c.digest(c.encoded({k:v for k,v in plan.items() if k!='sha256'}))
        with self.assertRaises(StoreError):HTTPMaterialsAdapter().parse(context)
    def test_request_profile_must_match_plan(self):
        context,_=self.artifacts()
        request={'profile':'http-header-passive/v1','source_sha256':context['source']['har_sha256'],
                 'plan_sha256':context['plan']['sha256']}
        with self.assertRaises(StoreError):HTTPMaterialsAdapter().prepare(request,context)


class FrozenGuard(unittest.TestCase):
    def test_actual_version_77_class_skips_empty_body(self):
        raw=Path(r'D:\SecuritySamples\Stage8-20261030\downloads\pscanrules-release-77.zap').read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),'d10b7efa8dd11c94d695cf61fc8658ba71c15d2c660d27e12063d53bd5f81352')
        data=zipfile.ZipFile(io.BytesIO(raw)).read('org/zaproxy/zap/extension/pscanrules/XContentTypeOptionsScanRule.class')
        result=inspect_class(data);self.assertTrue(result['body_zero_skips_rule_checks'])
        self.assertEqual(result['body_guard']['conditional_opcode'],'ifle (length <= 0)')


if __name__=='__main__':unittest.main()
