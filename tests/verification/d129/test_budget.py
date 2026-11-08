"""预算具名追加的纯文件工程例；不运行CLI、服务、引擎或模型。"""
from copy import deepcopy
from pathlib import Path
import sys
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests', 'tests/verification'): sys.path.insert(0, str(ROOT / part))
from verification.d129 import budget as b
from product_console.security import contracts as c
from product_console.security.adapters.osv import strict_json


class BudgetAmendment(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # 直接以已保留D128资料作文件投影；不伪造或回写原D126基线。
        cls.original_scope = strict_json((ROOT / 'runtime/d128/frozen-inputs.json').read_bytes())
        cls.original_oracles = strict_json((ROOT / 'runtime/d128/grading-oracles.json').read_bytes())

    def setUp(self):
        self.out = ROOT / 'runtime/d129/unit-inputs' / ('budget-' + uuid.uuid4().hex)
        self.out.mkdir(parents=True)
        self.scope = deepcopy(self.original_scope); self.oracles = deepcopy(self.original_oracles)
        self.scope['budget']['docker_commands_maximum'] = 1600
        self.approval = deepcopy(b.AMENDMENT)
        self.scope_path = self.out / 'approved-scope.json'; self.oracle_path = self.out / 'approved-oracles.json'

    def prepare(self):
        path = self.out / 'budget-amendment.json'; path.write_bytes(c.encoded(self.approval))
        self.scope['budget_amendment_ref'] = {'path': path.relative_to(ROOT).as_posix(),
            'bytes': path.stat().st_size, 'sha256': c.digest(path.read_bytes())}
        self.scope_path.write_bytes(c.encoded(self.scope))
        self.oracles['original_scope_sha256'] = c.digest(self.scope_path.read_bytes())
        self.oracle_path.write_bytes(c.encoded(self.oracles))

    def validate(self):
        self.prepare(); return b.validate_revision_scope(self.scope_path, self.oracle_path)

    def reject(self):
        with self.assertRaises((ValueError, KeyError, OSError)): self.validate()

    def test_exact_new_budget_preserves_old_budget_and_consumed(self):
        before = (ROOT / 'runtime/d126/frozen-inputs.json').read_bytes()
        scope = self.validate()
        self.assertEqual(scope['budget']['docker_commands_maximum'], 1600)
        self.assertEqual(scope['budget']['cleanup_reserve'], 40)
        self.assertEqual(self.approval['already_consumed'], 1068); self.assertIs(self.approval['reset_consumed'], False)
        self.assertEqual((ROOT / 'runtime/d126/frozen-inputs.json').read_bytes(), before)

    def test_missing_approval_reference_rejected(self):
        self.prepare(); del self.scope['budget_amendment_ref']; self.scope_path.write_bytes(c.encoded(self.scope))
        with self.assertRaises((ValueError, KeyError)): b.validate_revision_scope(self.scope_path, self.oracle_path)

    def test_changed_approval_original_bytes_rejected(self):
        self.prepare(); (self.out / 'budget-amendment.json').write_bytes(b'{}')
        with self.assertRaises(ValueError): b.validate_revision_scope(self.scope_path, self.oracle_path)

    def test_user_confirmation_required(self): self.approval['user_confirmed'] = False; self.reject()
    def test_reset_consumed_rejected(self): self.approval['reset_consumed'] = True; self.reject()
    def test_consumed_cannot_reset_to_zero(self): self.approval['already_consumed'] = 0; self.reject()
    def test_other_consumed_count_rejected(self): self.approval['already_consumed'] = 1067; self.reject()
    def test_other_approval_source_rejected(self): self.approval['approval_source'] = 'assistant_assumption'; self.reject()
    def test_wrong_approval_schema_rejected(self): self.approval['schema'] = 'other/1'; self.reject()
    def test_wrong_previous_maximum_rejected(self): self.approval['previous_maximum'] = 1068; self.reject()
    def test_wrong_approved_new_maximum_rejected(self): self.approval['new_maximum'] = 1601; self.reject()
    def test_unapproved_extra_approval_field_rejected(self): self.approval['reset_counter_file'] = True; self.reject()
    def test_budget_1200_not_new_1600(self): self.scope['budget']['docker_commands_maximum'] = 1200; self.reject()
    def test_budget_1601_rejected(self): self.scope['budget']['docker_commands_maximum'] = 1601; self.reject()
    def test_float_budget_not_integer_budget(self): self.scope['budget']['docker_commands_maximum'] = 1600.0; self.reject()
    def test_cleanup_reserve_cannot_shrink(self): self.scope['budget']['cleanup_reserve'] = 20; self.reject()
    def test_time_budget_cannot_expand(self): self.scope['budget']['wall_seconds_maximum'] = 30000; self.reject()
    def test_five_second_deadline_unchanged(self): self.scope['budget']['file_deadline_ms'] = 10000; self.reject()
    def test_four_GiB_memory_unchanged(self): self.scope['budget']['host_minimum_bytes'] = 2 * 1024 ** 3; self.reject()
    def test_linux_memory_unchanged(self): self.scope['budget']['linux_minimum_bytes'] = 0; self.reject()
    def test_disk_reserve_unchanged(self): self.scope['budget']['disk_reserve_bytes'] = 0; self.reject()
    def test_zero_build_budget_unchanged(self): self.scope['budget']['image_builds'] = 1; self.reject()
    def test_revision_batches_unchanged(self): self.scope['budget']['same_scope_revision_batches_maximum'] = 5; self.reject()
    def test_unknown_budget_field_rejected(self): self.scope['budget']['other'] = 1; self.reject()
    def test_boolean_not_integer_zero(self): self.scope['budget']['image_builds'] = False; self.reject()
    def test_real_source_scope_cannot_expand(self): self.scope['real_sources'].append(deepcopy(self.scope['real_sources'][0])); self.reject()
    def test_source_input_identity_cannot_change(self): self.scope['real_sources'][0]['inputs'][0]['sha256'] = 'e' * 64; self.reject()
    def test_workspace_cannot_expand(self): self.scope['groups'][0]['candidate']['engineering_workspaces'].append('f' * 64); self.reject()
    def test_image_cannot_change(self): self.scope['groups'][0]['candidate']['image_id'] = 'sha256:' + 'e' * 64; self.reject()
    def test_rule_pack_cannot_change(self): self.scope['groups'][0]['candidate']['rule_pack'] = 'other/1'; self.reject()
    def test_rule_sha_cannot_change(self): self.scope['groups'][0]['candidate']['rule_pack_sha256'] = 'e' * 64; self.reject()
    def test_model_sha_cannot_change(self): self.scope['groups'][0]['candidate']['model_pack_sha256'] = 'e' * 64; self.reject()
    def test_missing_stratum_rejected(self): self.scope['groups'].pop(); self.reject()
    def test_added_stratum_rejected(self): self.scope['groups'].append(deepcopy(self.scope['groups'][0])); self.reject()
    def test_duplicate_stratum_rejected(self): self.scope['groups'][1]['stratum'] = self.scope['groups'][0]['stratum']; self.reject()
    def test_original_rule_expectation_cannot_change(self): self.scope['groups'][0]['cases'][0]['expected_rules'] = []; self.reject()
    def test_original_case_bytes_cannot_change(self): self.scope['groups'][0]['cases'][0]['case_sha256'] = 'e' * 64; self.reject()
    def test_original_case_basis_cannot_change(self): self.scope['groups'][0]['cases'][0]['expected_basis'] = '改成新预期'; self.reject()
    def test_material_identity_cannot_change(self): self.scope['groups'][0]['material']['sha256'] = 'e' * 64; self.reject()
    def test_zero_target_execution_unchanged(self): self.scope['source_execution'] = True; self.reject()
    def test_zero_AI_calls_unchanged(self): self.scope['model_calls'] = 1; self.reject()
    def test_production_admission_cannot_expand(self): self.scope['production_admission'] = True; self.reject()
    def test_independent_holdout_label_unchanged(self): self.scope['independent_holdout'] = True; self.reject()
    def test_unknown_scope_field_rejected(self): self.scope['new_execution_permission'] = True; self.reject()

    def test_original_oracle_expectations_cannot_change(self):
        self.oracles['strict_cases'][0]['sink'] = None; self.reject()

    def test_oracles_must_bind_actual_new_scope_bytes(self):
        self.prepare(); self.oracles['original_scope_sha256'] = 'e' * 64
        self.oracle_path.write_bytes(c.encoded(self.oracles))
        with self.assertRaises(ValueError): b.validate_revision_scope(self.scope_path, self.oracle_path)


if __name__ == '__main__': unittest.main(verbosity=2)
