"""Cleanup history regressions; no process or network activity."""
from __future__ import annotations

import subprocess
import unittest
from unittest.mock import Mock

import run_d1_checks as verifier
from normalize_d1_reports import normalized_report


class CleanupHistoryTests(unittest.TestCase):
    def test_empty_or_unknown_attempt_is_not_cleanup_proof(self):
        self.assertFalse(verifier.cleanup_summary([])["confirmed"])
        self.assertFalse(verifier.cleanup_summary([{"resource": "target", "confirmed": "true"}])["confirmed"])

    def test_recovery_retains_failures_and_requires_each_resource(self):
        attempts = [{"resource": "target", "confirmed": False},
            {"resource": "foreign_fixture", "confirmed": False},
            {"resource": "target", "confirmed": True}]
        self.assertFalse(verifier.cleanup_summary(attempts)["confirmed"])
        attempts.append({"resource": "foreign_fixture", "confirmed": True})
        result = verifier.cleanup_summary(attempts)
        self.assertTrue(result["confirmed"])
        self.assertEqual(result["attempts"], attempts)
        attempts.append({"resource": "target", "confirmed": False})
        self.assertFalse(verifier.cleanup_summary(attempts)["confirmed"])

    def test_failed_legacy_claim_needs_followup_and_stays_failed_acceptance(self):
        original = {"passed": False, "finished_at": "first", "cleanup_confirmed": True}
        first = normalized_report(original, {"path": "result.json"})
        self.assertFalse(first["cleanup"]["confirmed"])
        self.assertNotIn("cleanup_confirmed", first)
        followup = ({"path": "cleanup_followup.json"}, {"stopped_at": "later", "stop_observation": {
            "original_process_absent": True, "original_listener_absent": True, "all_port_listeners_absent": True}})
        result = normalized_report(original, {"path": "result.json"}, followup)
        self.assertEqual([item["confirmed"] for item in result["cleanup"]["attempts"]], [False, True])
        self.assertTrue(result["cleanup"]["confirmed"])
        self.assertFalse(result["passed"])
        self.assertEqual(original, {"passed": False, "finished_at": "first", "cleanup_confirmed": True})
        recovered_structured = normalized_report(first, {"path": "result.normalized.json"}, followup)
        self.assertEqual([item["confirmed"] for item in recovered_structured["cleanup"]["attempts"]], [False, True])
        self.assertTrue(recovered_structured["cleanup"]["confirmed"])

    def test_success_uses_actual_absence_observation(self):
        original = {"passed": True, "finished_at": "observed", "cleanup_confirmed": True,
            "cleanup_observation": {"confirmed": True, "original_alive_after_cleanup": False,
                "original_listeners_after_cleanup": []}}
        result = normalized_report(original, {"path": "result.json"})
        self.assertTrue(result["passed"])
        self.assertTrue(result["cleanup"]["confirmed"])
        self.assertEqual(result["cleanup"]["attempts"][0]["at"], "observed")
        repeated = normalized_report(result, {"path": "result.normalized.json"})
        self.assertEqual(repeated["cleanup"], result["cleanup"])
        self.assertTrue(repeated["passed"])
        original["cleanup_observation"].pop("original_listeners_after_cleanup")
        self.assertFalse(normalized_report(original, {})["cleanup"]["confirmed"])

    def test_fixture_failed_stop_and_later_wait_are_both_recorded(self):
        report = {"cleanup": {"attempts": [], "confirmed": False}}
        process = Mock(pid=12345, returncode=None)
        process.poll.return_value = None
        process.wait.side_effect = subprocess.TimeoutExpired("controlled-fixture", 5)
        with self.assertRaises(subprocess.TimeoutExpired):
            verifier.stop_foreign_fixture(process, report, "first_finally")
        self.assertFalse(report["cleanup"]["confirmed"])
        process.poll.return_value = 0
        process.returncode = 0
        process.wait.side_effect = None
        verifier.stop_foreign_fixture(process, report, "retry_finally")
        self.assertTrue(report["cleanup"]["confirmed"])
        self.assertEqual([item["confirmed"] for item in report["cleanup"]["attempts"]], [False, True])


if __name__ == "__main__":
    unittest.main()
