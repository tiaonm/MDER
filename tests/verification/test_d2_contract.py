# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Closed D2 edge and field checks; factual guards remain repository-owned."""
from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "platform/src"))
from quality_platform.d2_common import D2Error
from quality_platform.d2_contract import OBJECTS, assert_transition, core, uid, validate


def subject(kind, *, execution="queued", cleanup="not_required"):
    owner = "supervisor" if kind == "ExecutionOperation" else "orchestrator"
    values = {}
    for field in OBJECTS[kind]["fields"]:
        name = field["name"]
        if name in {"workspace_id", "scope_id"}:
            continue
        if name == "execution_state":
            values[name] = execution
        elif name == "cleanup_state":
            values[name] = cleanup
        elif name == "operation_id":
            values[name] = uid()
        elif (field["required"] and field.get("default", {}).get("kind") == "none"):
            values[name] = uid() if field["postgresql_type"] == "uuid" else 1 if field["postgresql_type"] == "bigint" else "fixed"
    return core(kind, owner, uid(), uid(), **values)


class ContractBoundaryTests(unittest.TestCase):
    def test_d2_normal_edges_and_cleanup_are_separate(self):
        body = subject("Attempt")
        for edge, changes in [
                ("EXQ_preparing", {"execution_state": "preparing", "active_grant_id": uid(), "job_lease_ref": uid()}),
                ("CL_need", {"cleanup_state": "pending"}),
                ("EXP_running", {"execution_state": "running", "started_at": "2026-10-22T11:00:00+00:00"}),
                ("EXR_collect", {"execution_state": "collecting"}),
                ("CL_done", {"cleanup_state": "cleaned"}),
                ("EXC_complete", {"execution_state": "completed", "ended_at": "2026-10-22T11:00:03+00:00", "completion_manifest_ref": uid()})]:
            assert_transition("Attempt", body, edge, changes)
            body.update(changes)
            body["row_version"] += 1
        self.assertEqual((body["execution_state"], body["cleanup_state"]), ("completed", "cleaned"))

    def test_wrong_prestate_closed_edges_and_mixed_dimensions_reject(self):
        before = subject("Attempt")
        for edge, changes in [
                ("EXC_complete", {"execution_state": "completed"}),
                ("EXF_error", {"execution_state": "error"}),
                ("EXQ_preparing", {"execution_state": "preparing", "cleanup_state": "pending"}),
                ("CL_done", {"cleanup_state": "cleaned"})]:
            with self.assertRaises(D2Error):
                assert_transition("Attempt", before, edge, changes)

    def test_immutable_parent_and_caller_version_cannot_change(self):
        before = subject("Attempt")
        for changes in [
                {"execution_state": "preparing", "task_id": uid()},
                {"execution_state": "preparing", "row_version": 99},
                {"execution_state": "preparing", "deadline_at": "2026-10-22T12:00:00+00:00"}]:
            with self.assertRaises(D2Error):
                assert_transition("Attempt", before, "EXQ_preparing", changes)

    def test_terminal_cannot_reopen_but_cleanup_can_finish(self):
        body = subject("Attempt", execution="completed", cleanup="pending")
        with self.assertRaisesRegex(D2Error, "D2_TERMINAL_REOPEN_DENIED"):
            assert_transition("Attempt", body, "EXQ_preparing", {"execution_state": "preparing"})
        assert_transition("Attempt", body, "CL_done", {"cleanup_state": "cleaned"})
        self.assertEqual(body["execution_state"], "completed")

    def test_enum_values_and_positive_versions_are_enforced(self):
        for field, value in [("execution_state", "deadline_exceeded"), ("cleanup_state", "success"), ("row_version", 0)]:
            body = subject("Attempt")
            body[field] = value
            with self.assertRaises(D2Error):
                validate("Attempt", body, "orchestrator")
        body = subject("Attempt")
        with self.assertRaisesRegex(D2Error, "OBJECT_WRITER_DENIED"):
            validate("Attempt", body, "supervisor")

    def test_core_unknown_fields_do_not_silently_disappear(self):
        with self.assertRaisesRegex(D2Error, "CORE_FIELDS_INVALID"):
            core("Attempt", "orchestrator", uid(), uid(), task_id=uid(), operation_id=uid(), attempt_no=1,
                caller_authorized=True)

    def test_scope_primary_key_does_not_conflict_with_context_arguments(self):
        workspace, scope = uid(), uid()
        body = core("Scope", "scope_service", workspace, scope, scope_id=scope,
            scope_kind="project", project_id=uid(), policy_revision_ref=uid())
        self.assertEqual(body["scope_id"], scope)
        with self.assertRaisesRegex(D2Error, "CORE_SCOPE_CONTEXT_MISMATCH"):
            core("Scope", "scope_service", workspace, scope, scope_id=uid(),
                scope_kind="project", project_id=uid(), policy_revision_ref=uid())

    def test_operation_is_only_restricted_mirror_and_handle_is_set_once(self):
        body = subject("ExecutionOperation", execution="preparing")
        changes = {"execution_state": "collecting", "run_handle": "123:100.5",
            "start_acknowledged_at": "2026-10-22T11:00:00+00:00", "confirmed_ended_at": "2026-10-22T11:00:03+00:00",
            "provider_state_raw": {"status": "finished"}}
        assert_transition("ExecutionOperation", body, "supervisor_receipt", changes)
        body.update(changes)
        body["row_version"] += 1
        assert_transition("ExecutionOperation", body, "supervisor_receipt", {"execution_state": "completed"})
        with self.assertRaisesRegex(D2Error, "CORE_SET_ONCE_FIELD"):
            assert_transition("ExecutionOperation", body, "supervisor_receipt", {"execution_state": "completed", "run_handle": "999:300"})
        with self.assertRaises(D2Error):
            assert_transition("ExecutionOperation", body, "EXC_complete", {"execution_state": "completed"})

    def test_run_aggregation_edges_and_subject_boundary_use_frozen_contract(self):
        body = subject("Run", execution="preparing")
        assert_transition("Run", body, "EXRUN_running", {"execution_state": "running"})
        with self.assertRaises(D2Error):
            assert_transition("Task", subject("Task", execution="preparing"), "EXRUN_running", {"execution_state": "running"})
        with self.assertRaises(D2Error):
            assert_transition("Run", body, "EXP_running", {"execution_state": "running"})


if __name__ == "__main__":
    unittest.main()
