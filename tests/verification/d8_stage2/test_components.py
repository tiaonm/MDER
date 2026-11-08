# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Offline component/decision tests. No HTTP/SSH, no real four-case execution."""
from pathlib import Path
import copy
import hashlib
import importlib.util
import json
import base64
import secrets
import shutil
import sqlite3
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[3];KIT=ROOT/'tools/d8_local_stage2'
sys.path.insert(0,str(KIT))
import artifact_contract as c
import stage2_contract as x
import evaluate
import export_core as e
import local_runner as runner
import resolve_closed_export as resolver

SOURCE=ROOT/'runtime/d8/local-windows/d8-local-v-20261025T132520Z-9490c784/case'

def fixture(sample='I'):
    scope={'analysis_id':'component','instance_nonce':'ab'*16,'profile_id':'d8-local-windows-v2','sample_id':sample,'audit_delivery':'withheld' if sample=='I' else 'enabled'}
    data={'original/scope.json':c.encoded(scope),'original/inputs/source-lineage.json':c.encoded(x.lineage())}
    rows=[]
    if sample!='I':
        data['original/session/audit.jsonl']=b'not-a-decision-fixture\n';rows=[e.descriptor('original/session/audit.jsonl',data['original/session/audit.jsonl'])]
    source={'V':'v.py','N':'n.py','F':'f.py','I':'v.py'}[sample]
    control={'schema':'d8-external-delivery-control/v1','analysis_id':'component','instance_nonce':'ab'*16,'profile_id':'d8-local-windows-v2','scope_sha256':x.digest(data['original/scope.json']),'source_snapshot':source,'target_source_sha256':x.lineage()['sources'][source],'audit_delivery':scope['audit_delivery'],'private_audit_present':True,'public_session_members':rows,'operator':'trusted-external-controller','at':'2026-10-25T00:00:00+00:00'}
    data['original/management/delivery-control.json']=c.encoded(control)
    return scope,data,control

def altered(control,data,key,value):
    control[key]=value;data['original/management/delivery-control.json']=c.encoded(control)

class Contracts(unittest.TestCase):
    def test_exact_repair_diff_changes_only_logout(self):x.verify_sources()
    def test_external_withheld_control_requires_actual_empty_public_set(self):
        s,d,v=fixture();x.validate(None,d,s);d['original/session/audit.jsonl']=b'unexpected'
        with self.assertRaises(ValueError):x.validate(None,d,s)
    def test_caller_declared_audit_cannot_replace_actual_file(self):
        s,d,v=fixture('V');del d['original/session/audit.jsonl']
        with self.assertRaises(ValueError):x.validate(None,d,s)
    def test_missing_external_control_is_not_a_boolean_pass(self):
        s,d,v=fixture();del d['original/management/delivery-control.json']
        with self.assertRaises(KeyError):x.validate(None,d,s)
    def test_unknown_external_fields_refuse(self):
        s,d,v=fixture();altered(v,d,'debug','unknown')
        with self.assertRaises(ValueError):x.validate(None,d,s)
    def test_unknown_nested_member_fields_refuse(self):
        s,d,v=fixture('V');v['public_session_members'][0]['debug']='unknown';d['original/management/delivery-control.json']=c.encoded(v)
        with self.assertRaises(ValueError):x.validate(None,d,s)
    def test_scope_change_after_delivery_decision_refuses(self):
        s,d,v=fixture();d['original/scope.json']+=b' '
        with self.assertRaises(ValueError):x.validate(None,d,s)
    def test_wrong_target_source_refuses(self):
        s,d,v=fixture();altered(v,d,'target_source_sha256','00'*32)
        with self.assertRaises(ValueError):x.validate(None,d,s)
    def test_private_output_missing_is_not_claimed_withheld(self):
        s,d,v=fixture();altered(v,d,'private_audit_present',False)
        with self.assertRaises(ValueError):x.validate(None,d,s)
    def test_missing_or_changed_lineage_refuses(self):
        s,d,v=fixture();d['original/inputs/source-lineage.json']=b'{}'
        with self.assertRaises(ValueError):x.validate(None,d,s)
    def test_public_set_digest_mismatch_refuses(self):
        s,d,v=fixture('V');d['original/session/audit.jsonl']+=b'x'
        with self.assertRaises(ValueError):x.validate(None,d,s)
    def test_delivery_control_cannot_replace_missing_server_evidence(self):
        with tempfile.TemporaryDirectory(dir=ROOT/'runtime/d8',prefix='component-only-') as t:
            case=Path(t)/'case';shutil.copytree(SOURCE,case)
            s=json.loads((case/'original/scope.json').read_bytes());s['profile_id']='d8-local-windows-v2';s['sample_id']='V';s['audit_delivery']='enabled'
            (case/'original/scope.json').write_bytes(c.encoded(s));(case/'original/session/audit.jsonl').unlink()
            result=evaluate.evaluate_case(case)
            self.assertEqual(result['normalized_code'],'inconclusive');self.assertTrue(result['candidate'])
    def test_sample_label_does_not_change_evidence_verdict(self):
        with tempfile.TemporaryDirectory(dir=ROOT/'runtime/d8',prefix='component-only-') as t:
            case=Path(t)/'case';shutil.copytree(SOURCE,case)
            s=json.loads((case/'original/scope.json').read_bytes());s['profile_id']='d8-local-windows-v2';s['sample_id']='N';(case/'original/scope.json').write_bytes(c.encoded(s))
            self.assertEqual(evaluate.evaluate_case(case)['normalized_code'],'finding')
    def test_result_unknown_fields_recursively_refuse(self):
        spec=c.schemas()['retest'] if 'retest' in c.schemas() else c.schemas()['result']['properties']['retest']
        item={'status':'not_bound','baseline_analysis_id':None,'baseline_scope_sha256':None,'baseline_collection_sha256':None,'baseline_audit_sha256':None,'debug':True}
        with self.assertRaises(ValueError):c.validate(item,spec)
    def test_frozen_contracts_include_external_schema_and_field_sources(self):
        self.assertIn('delivery_control',c.schema_contract()['definitions']);self.assertIn('external_delivery_control',c.provenance_contract())
    def test_no_credential_can_be_encoded_in_control_unknown_field(self):
        s,d,v=fixture();altered(v,d,'password','component-canary')
        with self.assertRaises(ValueError):x.validate(None,d,s)
    def test_source_name_cannot_select_arbitrary_file(self):
        s,d,v=fixture();altered(v,d,'source_snapshot','../outside.py')
        with self.assertRaises(ValueError):x.validate(None,d,s)
    def test_caller_cannot_set_audit_mode_without_pre_start_scope(self):
        s,d,v=fixture();altered(v,d,'audit_delivery','enabled')
        with self.assertRaises(ValueError):x.validate(None,d,s)
    def target_sqlite_roundtrip(self,name,expected):
        with tempfile.TemporaryDirectory(dir=ROOT/'runtime/d8',prefix='component-only-') as t:
            root=Path(t);password=secrets.token_hex(32);seed=runner.seed_bytes(root,password,secrets.token_hex(16))
            spec=importlib.util.spec_from_file_location('component_target',KIT/'targets'/name);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
            runtime=module.Runtime({'schema':'d8-server-bootstrap/v1','analysis_id':'component','instance_nonce':'ab'*16,'fp_salt_hex':'cd'*32,'account':{'seed_b64':base64.b64encode(seed).decode()},'state_dir':str(root/'state'),'public_dir':str(root/'audit'),'runfacts_dir':str(root/'facts'),'audit_delivery':'enabled'})
            try:
                status,body,token,clear=runtime.perform('login','r1',credentials=('u-alice',password));self.assertEqual(status,200)
                self.assertEqual(runtime.perform('me','r2',token=token)[0],200)
                self.assertEqual(runtime.perform('logout','r3',token=token)[0],200)
                self.assertEqual(runtime.perform('me','r4',token=token)[0],expected)
                self.assertEqual(runtime._readback(token),'active' if expected==200 else 'revoked')
                self.assertEqual(runtime.perform('login','r5',credentials=('u-alice',password))[0],200)
            finally:runtime.close()
            self.assertNotIn(password.encode(),b''.join(p.read_bytes() for p in root.rglob('*') if p.is_file()))
    def test_v_sqlite_retains_actual_session_without_HTTP(self):self.target_sqlite_roundtrip('v.py',200)
    def test_normal_sqlite_revocation_commits_and_relogin_works_without_HTTP(self):self.target_sqlite_roundtrip('n.py',401)
    def test_fixed_sqlite_revocation_commits_and_relogin_works_without_HTTP(self):self.target_sqlite_roundtrip('f.py',401)
    def test_repair_source_bytes_cannot_be_substituted(self):
        s,d,v=fixture('F')
        for name,source in [('before.py','targets/v.py'),('after.py','targets/f.py'),('change.diff','repair.diff')]:d['original/repair/'+name]=(KIT/source).read_bytes()
        x.validate(None,d,s);d['original/repair/after.py']+=b'\n# unknown change\n'
        with self.assertRaises(ValueError):x.validate(None,d,s)
    def report_result(self):
        path=ROOT/'runtime/d8/local-windows-stage2/batch-20261025T134602Z-5b0ba31e/d8-v-d5feb515f4ee/case'
        data=e.file_set(path);scope=json.loads(data['original/scope.json']);profile=json.loads(data['original/inputs/profile.json']);sealed={n:r for n,r in data.items() if n.startswith('original/') or n=='capture-index.json'}
        retest={'status':'not_bound','baseline_analysis_id':None,'baseline_scope_sha256':None,'baseline_collection_sha256':None,'baseline_audit_sha256':None}
        return e.project_result(data,sealed,scope,profile,evaluate.evaluate_case(path),retest,'2026-10-25T14:00:00+00:00')
    def test_real_producer_result_can_render_through_closed_report_view(self):
        result=self.report_result();raw=e.report(result)
        self.assertIn('统一判定：发现'.encode(),raw)
    def test_inconclusive_report_keeps_reason_and_never_upgrades_candidate(self):
        result=self.report_result();result.update(normalized_code='inconclusive',verdict='无法判定',raw_code='inconclusive',raw_verdict='证据不足',reasons=['server_session_evidence_missing'])
        raw=e.report(result)
        self.assertIn(b'server_session_evidence_missing',raw);self.assertIn('统一判定：无法判定'.encode(),raw)
    def test_resolution_refuses_changed_original_bytes(self):
        with tempfile.TemporaryDirectory(dir=ROOT/'runtime/d8',prefix='component-only-') as t:
            root=Path(t);name=resolver.REL+'/source.json';path=root/name;path.parent.mkdir(parents=True);path.write_bytes(b'original')
            record={'files':{name:x.digest(b'original')}};resolver.verify_original_files(root,record);path.write_bytes(b'changed')
            with self.assertRaises(RuntimeError):resolver.verify_original_files(root,record)
    def test_resolution_refuses_path_outside_named_batch(self):
        with tempfile.TemporaryDirectory(dir=ROOT/'runtime/d8',prefix='component-only-') as t:
            with self.assertRaises(RuntimeError):resolver.verify_original_files(Path(t),{'files':{resolver.REL+'/../outside.json':'00'*32}})

if __name__=='__main__':unittest.main(verbosity=2)
