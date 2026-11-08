# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D3 state/write boundary regressions; no DB, target, service or network."""
from __future__ import annotations

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "platform/src"))
from quality_platform.d2_common import D2Error
from quality_platform.d2_contract import core, OBJECTS, uid
from quality_platform.d3_contract import assert_transition, D3_EDGES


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
        elif field["required"] and field.get("default", {}).get("kind") == "none":
            values[name] = uid() if field["postgresql_type"] == "uuid" else 1 if field["postgresql_type"] == "bigint" else "fixed"
    return core(kind, owner, uid(), uid(), **values)


def advance(kind, body, edge, changes):
    assert_transition(kind, body, edge, changes)
    body.update(changes)
    body["row_version"] += 1


class D3ContractTests(unittest.TestCase):
    def test_normal_d2_execution_and_closeout_remain_available(self):
        body = subject("Attempt")
        for edge, changes in [
            ("EXQ_preparing", {"execution_state": "preparing", "active_grant_id": uid(), "job_lease_ref": uid()}),
            ("CL_need", {"cleanup_state": "pending"}),
            ("EXP_running", {"execution_state": "running", "started_at": "2026-10-22T12:00:00Z"}),
            ("EXR_collect", {"execution_state": "collecting"}),
            ("CL_done", {"cleanup_state": "cleaned"}),
            ("EXC_complete", {"execution_state": "completed", "ended_at": "2026-10-22T12:00:01Z", "completion_manifest_ref": uid()}),
        ]:
            advance("Attempt", body, edge, changes)
        self.assertEqual((body["execution_state"], body["cleanup_state"]), ("completed", "cleaned"))

    def test_deadline_marker_is_set_once_and_independent_of_execution(self):
        for kind in ("Run", "Task", "Attempt"):
            with self.subTest(kind=kind):
                body = subject(kind, execution="running")
                advance(kind, body, "DL_mark", {"deadline_exceeded_at": "2026-10-22T12:00:01Z"})
                self.assertEqual(body["execution_state"], "running")
                with self.assertRaisesRegex(D2Error, "D3_DEADLINE_MARK_INVALID"):
                    assert_transition(kind, body, "DL_mark", {"deadline_exceeded_at": "2026-10-22T12:00:02Z"})

    def test_deadline_cannot_mix_state_or_rewrite_fixed_deadline(self):
        body = subject("Attempt", execution="running")
        for changes in (
            {"deadline_exceeded_at": None},
            {"deadline_exceeded_at": "2026-10-22T12:00:01Z", "execution_state": "cancelled"},
            {"execution_state": "deadline_exceeded"},
            {"deadline_at": "2026-10-22T12:00:01Z", "deadline_exceeded_at": "2026-10-22T12:00:01Z"},
            {"deadline_exceeded_at": "2026-10-22T12:00:01"},
        ):
            with self.subTest(changes=changes), self.assertRaises(D2Error):
                assert_transition("Attempt", body, "DL_mark", changes)

    def test_cancel_chain_preserves_separate_cleanup_and_closeout(self):
        body = subject("Attempt", execution="running", cleanup="pending")
        advance("Attempt", body, "EX_cancel_request", {"execution_state": "cancel_requested"})
        advance("Attempt", body, "EX_cancel_sent", {"execution_state": "cancel_pending"})
        self.assertEqual(body["cleanup_state"], "pending")
        advance("Attempt", body, "EX_cancel_stopped", {
            "execution_state": "cancelled", "ended_at": "2026-10-22T12:00:02Z", "completion_manifest_ref": uid()})
        advance("Attempt", body, "CL_done", {"cleanup_state": "cleaned"})
        self.assertEqual(body["execution_state"], "cancelled")

    def test_stop_ack_cannot_jump_directly_from_running_to_cancelled(self):
        body = subject("Attempt", execution="running")
        for edge, changes in (
            ("EX_cancel_sent", {"execution_state": "cancel_pending"}),
            ("EX_cancel_stopped", {"execution_state": "cancelled"}),
            ("EX_cancel_request", {"execution_state": "cancelled"}),
        ):
            with self.subTest(edge=edge), self.assertRaises(D2Error):
                assert_transition("Attempt", body, edge, changes)

    def test_completion_race_returns_to_collecting_before_completed(self):
        body = subject("Attempt", execution="cancel_pending")
        with self.assertRaises(D2Error):
            assert_transition("Attempt", body, "EXC_complete", {"execution_state": "completed"})
        advance("Attempt", body, "EX_cancel_completed", {"execution_state": "collecting"})
        assert_transition("Attempt", body, "EXC_complete", {"execution_state": "completed"})

    def test_established_cancellation_cannot_be_reopened_by_late_completion(self):
        body = subject("Attempt", execution="cancelled")
        for edge, state in (("EX_cancel_completed", "collecting"), ("EXC_complete", "completed"), ("EXP_running", "running")):
            with self.subTest(edge=edge), self.assertRaisesRegex(D2Error, "D3_TERMINAL_REOPEN_DENIED"):
                assert_transition("Attempt", body, edge, {"execution_state": state})

    def test_known_failure_requires_the_matching_execution_stage(self):
        for state, edge in (("preparing", "EXP_error"), ("running", "EXR_error")):
            body = subject("Attempt", execution=state)
            assert_transition("Attempt", body, edge, {"execution_state": "error", "ended_at": "2026-10-22T12:00:02Z", "completion_manifest_ref": uid()})
        with self.assertRaises(D2Error):
            assert_transition("Attempt", subject("Attempt", execution="running"), "EXP_error", {"execution_state": "error"})

    def test_unknown_can_only_resolve_through_explicit_existing_edges(self):
        body = subject("Attempt", execution="cancel_pending")
        advance("Attempt", body, "EX_unknown", {"execution_state": "execution_unknown"})
        for edge, state in (("EXU_collect", "collecting"), ("EXU_cancelled", "cancelled"), ("EXU_error", "error")):
            with self.subTest(edge=edge):
                assert_transition("Attempt", body, edge, {"execution_state": state})
        with self.assertRaises(D2Error):
            assert_transition("Attempt", body, "EXR_error", {"execution_state": "error"})

    def test_failed_cleanup_retains_execution_and_can_later_finish(self):
        body = subject("Attempt", execution="execution_unknown", cleanup="pending")
        advance("Attempt", body, "CL_fail", {"cleanup_state": "cleanup_failed"})
        self.assertEqual(body["execution_state"], "execution_unknown")
        advance("Attempt", body, "CL_done", {"cleanup_state": "cleaned"})
        self.assertEqual(body["execution_state"], "execution_unknown")

    def test_run_aggregation_edges_cannot_write_task_or_attempt(self):
        for edge, state in (("EXRUN_cancel_requested", "cancel_requested"), ("EXRUN_cancel_pending", "cancel_pending"), ("EXRUN_execution_unknown", "execution_unknown")):
            with self.subTest(edge=edge):
                assert_transition("Run", subject("Run", execution="running"), edge, {"execution_state": state})
                for kind in ("Task", "Attempt"):
                    with self.assertRaises(D2Error):
                        assert_transition(kind, subject(kind, execution="running"), edge, {"execution_state": state})

    def test_parent_caller_version_and_completion_binding_are_immutable(self):
        body = subject("Attempt", execution="running")
        for changes in ({"execution_state": "cancel_requested", "task_id": uid()}, {"execution_state": "cancel_requested", "row_version": 9}):
            with self.subTest(changes=changes), self.assertRaises(D2Error):
                assert_transition("Attempt", body, "EX_cancel_request", changes)
        body["completion_manifest_ref"] = uid()
        with self.assertRaisesRegex(D2Error, "CORE_SET_ONCE_FIELD"):
            assert_transition("Attempt", body, "EXR_error", {"execution_state": "error", "completion_manifest_ref": uid()})

    def test_operation_mirrors_only_legal_attempt_paths(self):
        body = subject("ExecutionOperation", execution="preparing")
        for state in ("running", "cancel_requested", "cancel_pending", "execution_unknown", "cancelled"):
            advance("ExecutionOperation", body, "supervisor_receipt", {"execution_state": state})
        with self.assertRaisesRegex(D2Error, "D3_TERMINAL_REOPEN_DENIED"):
            assert_transition("ExecutionOperation", body, "supervisor_receipt", {"execution_state": "completed"})
        with self.assertRaisesRegex(D2Error, "D3_TERMINAL_METADATA_MUTATION_DENIED"):
            assert_transition("ExecutionOperation", body, "supervisor_receipt", {"provider_state_raw": {"status": "changed"}})

    def test_operation_cannot_skip_to_completed_or_write_core_execution_edges(self):
        body = subject("ExecutionOperation", execution="running")
        for edge, changes in (("supervisor_receipt", {"execution_state": "completed"}), ("EX_cancel_request", {"execution_state": "cancel_requested"})):
            with self.subTest(edge=edge), self.assertRaises(D2Error):
                assert_transition("ExecutionOperation", body, edge, changes)

    def test_normal_timestamp_and_operation_handle_cannot_be_rewritten(self):
        body = subject("ExecutionOperation", execution="running")
        body["run_handle"] = "123:456.0"
        body["confirmed_ended_at"] = "2026-10-22T12:00:02Z"
        for changes in ({"run_handle": "999:555.0"}, {"confirmed_ended_at": "2026-10-22T12:00:03Z"}):
            with self.subTest(changes=changes), self.assertRaises(D2Error):
                assert_transition("ExecutionOperation", body, "supervisor_receipt", changes)

    def test_retry_correction_and_caller_fact_fields_remain_closed(self):
        self.assertNotIn("EXT_retry", D3_EDGES)
        for edge, changes in (("EXT_retry", {"execution_state": "queued"}), ("EXCOR_completed_error", {"execution_state": "error"}), ("EX_cancel_request", {"execution_state": "cancel_requested", "stop_proof_valid": True})):
            with self.subTest(edge=edge), self.assertRaises(D2Error):
                assert_transition("Attempt", subject("Attempt", execution="running"), edge, changes)


if __name__ == "__main__":
    unittest.main()
