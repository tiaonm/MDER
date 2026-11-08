# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Offline export fixtures only; no sockets, SSH or target processes."""
from __future__ import annotations
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
import base64
from datetime import datetime,timezone
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT/'tools/d8_lab'))
if os.environ.get('D8_OFFLINE_KIT'):sys.path.insert(0,os.environ['D8_OFFLINE_KIT'])
import artifact_contract as c
import common
import delivery
import export_core as e
import lab_server
import audit_package

def load_fixture_class():
    spec=importlib.util.spec_from_file_location('d8_old_fixture',working_path(ROOT, 'verification/d8_lab/Test-Evaluate.py'))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module.EvaluateContract

def write(path,value):
    path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(c.encoded(value))

class ExportGates(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base_holder=tempfile.TemporaryDirectory(prefix='d8-export-base-')
        fixture=load_fixture_class()('test_complete_offline_evidence_fixture_confirms_without_running_http')
        values=[];perform=lab_server.Runtime.perform
        def capture(runtime,*args,**kwargs):
            answer=perform(runtime,*args,**kwargs)
            if answer[2]:values.append(answer[2])
            return answer
        with patch.object(lab_server.Runtime,'perform',capture):fixture.setUp()
        cls.secrets=[fixture.password,fixture.bad_password,*values]
        cls.base=Path(cls.base_holder.name)/'case';shutil.copytree(fixture.case,cls.base)
        fixture.tearDown()
        scope=json.loads((cls.base/'original/scope.json').read_text())
        profile={'schema':'d8-delivery-profile/v1','profile_id':'d8-offline-fixture-v1','evidence_origin':'offline_fixture','execution_domain':'offline_fixture',
                 'method_id':c.METHOD,'stage':'v-only','ttl_seconds':1800,'formal_requests_planned':20}
        write(cls.base/'original/inputs/profile.json',profile)
        scope['sample_id']='V';scope['retest_of']=None
        scope['profile_sha256']=e.sha((cls.base/'original/inputs/profile.json').read_bytes());write(cls.base/'original/scope.json',scope)
        processes=[{'role':role,'resource_ref':ch*64,'pid':pid,'start_token':'fixture-start-'+role,'executable_sha256':'c'*64}
                   for role,ch,pid in [('target','a',123),('collector','b',124)]]
        identity={'schema':'d8-runtime-identities/v1','analysis_id':scope['analysis_id'],'instance_nonce':scope['instance_nonce'],
                  'evidence_origin':'offline_fixture','profile_id':profile['profile_id'],'execution_domain':'offline_fixture','processes':processes}
        write(cls.base/'original/management/identities.json',identity)
        cls.seal(cls.base)
        now=datetime.now(timezone.utc).isoformat()
        closure={'schema':'d8-final-closure/v1','analysis_id':scope['analysis_id'],'instance_nonce':scope['instance_nonce'],
                 'evidence_origin':'offline_fixture','profile_id':profile['profile_id'],
                 'processes':[{k:p[k] for k in ('role','resource_ref','pid','start_token')}|{'exited':True,'exit_code':0,'original_process_gone':True,'endpoint_absent':True,'domain_released':True,'resource_removed':True} for p in processes],
                 'target_database_closed':True,'pending_transaction':False,'temporary_files_absent':True,'private_material_domain_released':True,'network_removed':True,
                 'attempts':[{'role':p['role'],'action':'remove','resource_ref':p['resource_ref'],'at':now,'outcome':'confirmed'} for p in processes],
                 'confirmed':True,'finished_at':now}
        write(cls.base/'closure.json',closure)

    @classmethod
    def tearDownClass(cls):
        cls.secrets.clear();cls.base_holder.cleanup()

    @classmethod
    def seal(cls,case):
        rows={p.relative_to(case).as_posix():p.read_bytes() for p in sorted((case/'original').rglob('*')) if p.is_file()}
        scope=json.loads(rows['original/scope.json'])
        write(case/'capture-index.json',{'schema':'d8-sealed-index/v1','analysis_id':scope['analysis_id'],'instance_nonce':scope['instance_nonce'],
                                        'files':[e.descriptor(n,r) for n,r in sorted(rows.items())]})
        rows['capture-index.json']=(case/'capture-index.json').read_bytes()
        receipt=common.scan_records([{'path':n,'base64':base64.b64encode(r).decode()} for n,r in sorted(rows.items())],cls.secrets)
        write(case/'literal-scan.json',receipt)

    def setUp(self):
        self.holder=tempfile.TemporaryDirectory(prefix='d8-export-test-');self.work=Path(self.holder.name)
        self.case=self.work/'case';shutil.copytree(self.base,self.case)
        self.out=self.work/'runtime/d8/delivery';self.meta={'workspace_root':str(self.work)}

    def tearDown(self):self.holder.cleanup()

    def change(self,name,mutate):
        path=self.case/name;value=json.loads(path.read_text());mutate(value);write(path,value)

    def refused(self):
        with self.assertRaises(delivery.DeliveryBlocked):delivery.deliver_case(self.case,self.out,self.meta)
        self.assertFalse(self.out.exists());self.assertFalse(self.out.with_suffix('.zip').exists())

    def reseal(self):
        self.seal(self.case)
        self.change('closure.json',lambda x:x.update(finished_at=datetime.now(timezone.utc).isoformat(),attempts=[{**a,'at':datetime.now(timezone.utc).isoformat()} for a in x['attempts']]))

    def test_complete_fixture_exports_with_three_layers_and_zero_real_runs(self):
        receipt=delivery.deliver_case(self.case,self.out,self.meta)
        result=json.loads((self.out/'contents/result.json').read_text())
        self.assertEqual(receipt['real_sample_executions'],0);self.assertEqual(result['evidence_origin'],'offline_fixture')
        self.assertEqual(result['normalized_code'],'finding')
        self.assertIn('非真实HTTP',(self.out/'contents/report.md').read_text())
        self.assertFalse(result['secret_verification']['whole_package_literal_scanned'])
        audit=json.loads((self.out/'export_audit.json').read_text())
        self.assertEqual(audit['unexplained_hits'],0);self.assertEqual(audit['members_scanned'],result['secret_verification']['package_members_shape_scanned'])

    def test_missing_literal_receipt_refuses(self):
        (self.case/'literal-scan.json').unlink();self.refused()

    def test_forged_cid_or_pid_cannot_replace_sealed_identity(self):
        self.change('closure.json',lambda x:x['processes'][0].update(resource_ref='d'*64));self.refused()

    def test_unknown_nested_closure_field_refuses(self):
        self.change('closure.json',lambda x:x['processes'][0].update(debug='extra'));self.refused()

    def test_edited_sealed_bytes_or_collection_set_refuses(self):
        with (self.case/'original/scope.json').open('ab') as handle:handle.write(b' ')
        self.refused()

    def test_unclassified_member_refuses_even_with_unchanged_old_index(self):
        (self.case/'extra.txt').write_bytes(b'not classified');self.refused()

    def test_caller_flags_cannot_unlock_or_override_report(self):
        self.meta['cleanup_confirmed']=True;self.refused()

    def test_scan_then_append_is_detected_before_publication(self):
        review=e.shape_review
        def changed(*args):
            result=review(*args)
            with (self.case/'capture-index.json').open('ab') as handle:handle.write(b' ')
            return result
        with patch.object(e,'shape_review',changed):self.refused()

    def test_report_cannot_lie_about_full_package_literal_scan(self):
        with patch.object(e,'report',return_value='全包已做秘密逐值扫描'.encode()):self.refused()

    def test_unexplained_base64_in_source_is_not_whitelisted(self):
        collection=json.loads((self.case/'original/http/collection.json').read_text());rid=collection['requests'][0]['request_id']
        body=self.case/'original/http'/rid/'body.bin';value=json.loads(body.read_text());value['unexpected']=secrets.token_urlsafe(48)
        body.write_bytes(c.encoded(value))
        self.change('original/http/'+rid+'/observation.json',lambda x:x['response'].update(body_sha256=e.sha(body.read_bytes()),body_bytes=body.stat().st_size))
        self.seal(self.case)
        self.change('closure.json',lambda x:x.update(finished_at=datetime.now(timezone.utc).isoformat(),attempts=[{**a,'at':datetime.now(timezone.utc).isoformat()} for a in x['attempts']]))
        self.refused()

    def test_frozen_contract_tamper_is_not_a_schema_extension(self):
        with patch.object(c,'provenance_contract',return_value={'result':{}}):self.refused()

    def test_fixture_cannot_be_promoted_by_origin_label(self):
        self.change('closure.json',lambda x:x.update(evidence_origin='controlled_run'));self.refused()

    def test_missing_server_audit_exports_fixture_candidate_without_confirmation(self):
        self.change('original/inputs/profile.json',lambda x:x.update(stage='four-case'))
        self.change('original/scope.json',lambda x:x.update(sample_id='I',audit_delivery='withheld',profile_sha256=e.sha((self.case/'original/inputs/profile.json').read_bytes())))
        (self.case/'original/session/audit.jsonl').unlink();self.reseal()
        receipt=delivery.deliver_case(self.case,self.out,self.meta)
        result=json.loads((self.out/'contents/result.json').read_text())
        self.assertEqual(result['normalized_code'],'inconclusive');self.assertTrue(result['candidate']);self.assertEqual(receipt['real_sample_executions'],0)

    def test_import_refuses_fixture_by_default_and_recomputes_when_explicit(self):
        receipt=delivery.deliver_case(self.case,self.out,self.meta)
        with self.assertRaises(delivery.DeliveryBlocked):audit_package.inspect_package(receipt['zip'],receipt['archive_sha256'])
        result=audit_package.inspect_package(receipt['zip'],receipt['archive_sha256'],True)
        self.assertTrue(result['raw_originals_recomputed']);self.assertEqual(result['result']['real_sample_executions'],0)

    def test_saved_result_with_new_manifest_cannot_replace_original_evidence(self):
        receipt=delivery.deliver_case(self.case,self.out,self.meta)
        import zipfile
        with zipfile.ZipFile(receipt['zip']) as archive:members={n:archive.read(n) for n in archive.namelist()}
        value=json.loads(members['result.json']);value['normalized_code']='no_finding';value['verdict']='本方法未发现';value['raw_code']='not_detected';value['raw_verdict']='本方法未检出'
        members['result.json']=c.encoded(value)
        manifest=json.loads(members['manifest.json']);manifest['files']=[e.descriptor(n,r) for n,r in sorted(members.items()) if n!='manifest.json'];members['manifest.json']=c.encoded(manifest)
        forged=self.work/'forged.zip';e.write_zip(members,forged)
        with self.assertRaises(delivery.DeliveryBlocked):audit_package.inspect_package(forged,e.sha(forged.read_bytes()),True)

    def test_f_case_without_embedded_confirmed_baseline_refuses(self):
        self.change('original/inputs/profile.json',lambda x:x.update(stage='four-case'))
        self.change('original/scope.json',lambda x:x.update(sample_id='F',retest_of='missing-v',profile_sha256=e.sha((self.case/'original/inputs/profile.json').read_bytes())))
        self.reseal();self.refused()

if __name__=='__main__':unittest.main()
