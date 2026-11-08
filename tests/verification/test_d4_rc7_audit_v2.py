# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Readiness approval inheritance remains historical; RC7 has its own approval."""
from contextlib import ExitStack
from pathlib import Path
import unittest
from unittest.mock import patch

from verification import audit_d4_rc7_final_v2 as audit
from verification import test_d4_rc7_final_audit as previous


class OriginalFinalGuards(previous.FinalToolsTests):
    def setUp(self):
        change=patch.object(previous,"audit",audit);change.start();self.addCleanup(change.stop)
        super().setUp()

    def test_source_and_three_yaml_real_bytes_are_checked_without_project_import(self):
        # This inherited case tests actual source/YAML bytes and mutations.
        # Its synthetic baseline is supplied separately from the real approved
        # history exercised below, so it does not invent a new user approval.
        with patch.object(audit,"approved_inputs",side_effect=lambda:audit.decode(audit.read(audit.INPUT_BASELINE,expected=audit.INPUT_BASELINE_SHA))):
            super().test_source_and_three_yaml_real_bytes_are_checked_without_project_import()


class ActualApprovalInheritance(unittest.TestCase):
    def test_actual_rc6_readiness_approval_and_confirmed_rc7_carry_forward_are_both_required(self):
        root=Path(__file__).resolve().parents[2]
        bindings={"ROOT":root,"INPUT_BASELINE":root/'runtime/d4/input-baselines/readiness15-v1.json',
                  "APPROVAL":root/'runtime/d4/approvals/readiness-v2/confirmation.json',
                  "SCHEMA_APPROVAL":root/'runtime/d4/approvals/schema-document4mib-v1/confirmation.json',
                  "SCHEMA_SPEC":root/'runtime/d4/approvals/schema-document4mib-v1/specification-proposed.md'}
        with ExitStack() as stack:
            for key,value in bindings.items():stack.enter_context(patch.object(audit,key,value))
            baseline=audit.approved_inputs()
            self.assertEqual(baseline['schema'],'d4-approved-input-revision/v1')
            # An old section-8 approval cannot impersonate the new section-9
            # carry-forward, even if its own valid raw hash is supplied here.
            with patch.object(audit,'SCHEMA_APPROVAL',bindings['APPROVAL']),patch.object(audit,'SCHEMA_APPROVAL_SHA',audit.APPROVAL_SHA):
                with self.assertRaisesRegex(audit.AuditError,'SCHEMA_LIMIT_APPROVAL_CHAIN'):
                    audit.approved_inputs()
            with patch.object(audit,'SCHEMA_SPEC',bindings['APPROVAL']):
                with self.assertRaises(audit.AuditError):audit.approved_inputs()


if __name__=='__main__':unittest.main(verbosity=2)
