# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Sixteen source-map guards; they cannot authorize alternate code or oracles."""
import copy
from pathlib import Path
import unittest
from . import source_revision as S
from . import receipts as R


class SourceRevisionTests(unittest.TestCase):
    def setUp(self):
        self.root=Path(__file__).resolve().parents[3]
        self.value=S.load(self.root)
        self.refs=[x for m in self.value['mappings'] for x in (m['baseline_ref'],m['source_ref'])]

    def denied(self, value):
        with self.assertRaises(R.ContractError):S.validate(value)

    def test_m01_exact_revision(self):
        self.assertEqual(S.validate(self.value)['artifact_version'],'e1-runtimeperf/0.1.0-rc10')

    def test_m02_extra_mapping_rejected(self):
        x=copy.deepcopy(self.value);x['mappings']*=2;self.denied(x)

    def test_m03_different_target_rejected(self):
        x=copy.deepcopy(self.value);x['mappings'][0]['target_path']='engine_protocol/sources.py';self.denied(x)

    def test_m04_changed_baseline_rejected(self):
        x=copy.deepcopy(self.value);x['mappings'][0]['baseline_ref']['sha256']='0'*64;self.denied(x)

    def test_m05_source_path_traversal_rejected(self):
        x=copy.deepcopy(self.value);x['mappings'][0]['source_ref']['path']='../source.py';self.denied(x)

    def test_m06_backup_path_traversal_rejected(self):
        x=copy.deepcopy(self.value);x['mappings'][0]['baseline_context_path']='../source.py';self.denied(x)

    def test_m07_changed_original_inventory_rejected(self):
        x=copy.deepcopy(self.value);x['original_inventory_ref']['sha256']='0'*64;self.denied(x)

    def test_m08_actual_source_byte_mismatch_rejected(self):
        x=copy.deepcopy(self.value);x['mappings'][0]['source_ref']['sha256']='0'*64
        with self.assertRaises(R.ContractError):S.verify_selected(self.root,x,projected=True)

    def test_m09_explicit_projection_binds_new_target(self):
        m=self.value['mappings'][0];jobs=S.copy_jobs(self.refs,self.value)
        self.assertIn((m['source_ref'],S.effective_ref(self.value)),jobs)

    def test_m10_unmapped_input_not_rewritten(self):
        m=self.value['mappings'][0];ordinary={'path':'engine_protocol/__init__.py','bytes':1,'sha256':'1'*64}
        jobs=S.copy_jobs(self.refs+[ordinary],self.value)
        self.assertIn((ordinary,ordinary),jobs)

    def test_m11_conflicting_originals_rejected(self):
        m=self.value['mappings'][0];bad={**m['baseline_ref'],'sha256':'0'*64}
        with self.assertRaises(R.ContractError):S.copy_jobs(self.refs+[bad],self.value)

    def test_m12_actual_original_and_new_bytes_both_verified(self):
        S.verify_selected(self.root,self.value,projected=True)

    def test_m13_source_size_bool_rejected(self):
        x=copy.deepcopy(self.value);x['mappings'][0]['source_ref']['bytes']=True;self.denied(x)

    def test_m14_missing_revision_field_rejected(self):
        x=copy.deepcopy(self.value);del x['artifact_version'];self.denied(x)

    def test_m15_base_API_not_silently_upgraded(self):
        x=copy.deepcopy(self.value);x['base_engine_API_version']='0.1.1-rc1';self.denied(x)

    def test_m16_unknown_mapping_fields_rejected(self):
        x=copy.deepcopy(self.value);x['mappings'][0]['fallback']=True;self.denied(x)
