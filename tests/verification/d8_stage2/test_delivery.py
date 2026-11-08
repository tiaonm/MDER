# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Offline delivery honesty/negative checks; no target access."""
from pathlib import Path
import copy
import hashlib
import json
import sys
import tempfile
import unittest
import zipfile

ROOT=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT/'tools/security_delivery_v3'));import merge
sys.path.insert(0,str(ROOT/'releases/d8-local-0.2.0rc2'));import audit_package,export_core
BATCH=ROOT/'runtime/d8/local-windows-stage2/batch-20261025T141828Z-36fff4a5'
OUT=json.loads((BATCH/'outcome.json').read_bytes())
ITEMS=[json.loads((Path(x['run_root'])/'delivery/contents/result.json').read_bytes()) for x in OUT['cases']]
MAPPING=json.loads((ROOT/'tools/security_delivery_v3/mapping.v2.json').read_bytes())
META={'workspace_root':str(ROOT),'producer_release':str(ROOT/'releases/d8-local-0.2.0rc2'),'producer_baseline':str(ROOT/'runtime/d8/baselines/d8-local-0.2.0rc2.json')}

class Delivery(unittest.TestCase):
    def test_mapping_preserves_eight_legacy_and_four_D8_edges(self):merge.validate_mapping(MAPPING)
    def test_unknown_mapping_field_refuses(self):
        value=copy.deepcopy(MAPPING);value['debug']=True
        with self.assertRaises(ValueError):merge.validate_mapping(value)
    def test_changed_legacy_mapping_refuses(self):
        value=copy.deepcopy(MAPPING);value['d6']['未命中']='finding'
        with self.assertRaises(ValueError):merge.validate_mapping(value)
    def test_four_real_samples_are_not_augmented_by_embedded_V(self):
        group=merge.summarize_d8(ITEMS,MAPPING);self.assertEqual(group['denominator'],4);self.assertEqual(group['counts'],{'finding':1,'no_finding':2,'inconclusive':1,'not_run':0})
    def test_fixture_cannot_enter_real_denominator(self):
        values=copy.deepcopy(ITEMS);values[0]['evidence_origin']='offline_fixture';values[0]['real_sample_executions']=0
        with self.assertRaises(ValueError):merge.summarize_d8(values,MAPPING)
    def test_duplicate_sample_refuses(self):
        with self.assertRaises(ValueError):merge.summarize_d8(ITEMS+[ITEMS[0]],MAPPING)
    def test_repair_from_unrelated_V_refuses(self):
        values=copy.deepcopy(ITEMS);values[2]['retest']['baseline_analysis_id']='unrelated'
        with self.assertRaises(ValueError):merge.summarize_d8(values,MAPPING)
    def test_changed_normalized_value_cannot_override_raw_verdict(self):
        values=copy.deepcopy(ITEMS);values[3]['normalized_code']='finding';values[3]['verdict']='发现'
        with self.assertRaises(ValueError):merge.summarize_d8(values,MAPPING)
    def test_absolute_evidence_link_refuses(self):
        with self.assertRaises(ValueError):merge.verify_links({'report.md':b'[x](C:/private/evidence.json)'})
    def test_relative_escape_refuses(self):
        with self.assertRaises(ValueError):merge.verify_links({'report.md':b'[x](../outside.json)'})
    def test_broken_relative_link_refuses(self):
        with self.assertRaises(ValueError):merge.verify_links({'report.md':b'[x](./missing.json)'})
    def test_bound_relative_link_passes(self):self.assertEqual(merge.verify_links({'report.md':b'[x](./result.json)','result.json':b'{}'}),1)
    def forged(self,mutation):
        source=Path(OUT['cases'][-1]['delivery']['zip'])
        with zipfile.ZipFile(source) as z:members={n:z.read(n) for n in z.namelist()}
        result=json.loads(members['result.json']);mutation(result);members['result.json']=export_core.contract.encoded(result)
        manifest=json.loads(members['manifest.json']);manifest['files']=[export_core.descriptor(n,r) for n,r in sorted(members.items()) if n!='manifest.json'];members['manifest.json']=export_core.contract.encoded(manifest)
        with tempfile.TemporaryDirectory(dir=ROOT/'runtime/d8',prefix='component-only-') as t:
            p=Path(t)/'forged.zip';export_core.write_zip(members,p)
            with self.assertRaises(export_core.DeliveryBlocked):audit_package.inspect_package(p,hashlib.sha256(p.read_bytes()).hexdigest(),producer_metadata=META)
    def test_saved_finding_cannot_replace_I_missing_audit(self):
        def change(r):r.update(normalized_code='finding',verdict='发现',raw_code='confirmed_in_lab',raw_verdict='实验确认',reasons=['fabricated'])
        self.forged(change)
    def test_report_cannot_claim_entire_package_literal_scan(self):
        def change(r):r['secret_verification']['whole_package_literal_scanned']=True
        self.forged(change)

if __name__=='__main__':unittest.main(verbosity=2)
