"""D118经验交接工程控制；全部使用显式替身，不是模型或漏洞效果验收。"""
from copy import deepcopy
from datetime import datetime, timezone
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from product_console.security import contracts as c
from product_console.security.engine_experience import (
    BASIS, EngineExperienceView, build_handoff,
)


NOW = datetime(2026, 11, 5, tzinfo=timezone.utc)


def context():
    """固定工程身份；不是客户材料或供应商实际回执。"""
    return {"basis": {"workspace": "workspace-engineering", "project_id": "project-a",
        "snapshot_id": "ss-" + "1" * 32, "input_sha256": "2" * 64,
        "composition_sha256": "3" * 64, "rule_pack_sha256": "4" * 64,
        "model_pack_sha256": "5" * 64}, "languages": ["python"],
        "analysis_task_id": "st-" + "6" * 32}


def experience(**changes):
    target = context()["basis"]
    return {"schema": "security-ai-experience/1", "id": "aix-test:2",
        "experience_id": "aix-test", "revision": 2, "workspace": target["workspace"],
        "status": "approved", "kind": "risk_pattern", "title": "条件提示",
        "explanation": "仅工程资料中的源码意见，不是独立事实。",
        "conditions": ["框架身份与输入类型仍须核实"], "exceptions": ["普通数据输出不套用"],
        "references": [{"path": "example.py", "source_sha256": "a" * 64,
                        "quote": "a bounded source quotation"}],
        "scope": {"languages": ["python"], "composition_sha256": target["composition_sha256"],
            "model_pack_sha256": target["model_pack_sha256"],
            "frameworks": "not_independently_generalized", "runtime_versions": "not_verified"},
        "basis": target, "source_job": "aij-source", "finding_id": "ai-finding",
        "source_result_sha256": "7" * 64, "expires_at": "2099-11-05T00:00:00+00:00",
        "review_origin": "delegated_source_review", "review_actor": "fixture-reviewer",
        "review_statement": "delegated_source_opinion_not_independent_human_verdict",
        "review_note": "明确受托复核来源", "origin": "platform_evidence_proposal",
        "confirmed_vulnerability": False, "rule_publication": False, **changes}


def source(row):
    return {"job": {"id": row["source_job"], "basis": deepcopy(row["basis"])},
        "state": {"manifest": {"artifacts": {"result.json": {
            "sha256": row["source_result_sha256"]}}}},
        "result": {"findings": [{"id": row["finding_id"],
            "references": deepcopy(row["references"])}]}}


def signed(kind, identity, **values):
    row = {"schema": "experience-rule-" + kind + "/1", "id": identity,
           "workspace": context()["basis"]["workspace"], **values}
    row["sha256"] = c.digest(c.encoded(row))
    return row


class Handoff(unittest.TestCase):
    def setUp(self):
        self.row = experience()
        self.original = source(self.row)
        self.reader = Mock(return_value=self.original)

    def run_view(self, rows=None, target=None, **options):
        return build_handoff(rows if rows is not None else [self.row],
            target or context(), self.reader, now=NOW, **options)

    def test_approved_current_source_included(self):
        value = self.run_view()
        self.assertEqual(value["eligible_count"], 1)
        self.reader.assert_called_once_with(self.row["source_job"])

    def test_no_model_execution_or_publication(self):
        value = self.run_view()
        self.assertEqual(value["model_calls"], 0)
        for key in ("execution_enabled", "dispatch_allowed", "rule_publication"):
            self.assertIs(value[key], False)
        self.assertEqual(value["confirmed_vulnerabilities"], 0)

    def test_provenance_and_conditions_preserved(self):
        item = self.run_view()["items"][0]
        for key in ("conditions", "exceptions", "scope", "review_origin", "review_actor",
                    "review_statement", "references", "basis"):
            self.assertEqual(item[key], self.row[key])
        self.assertEqual(item["use"], "review_hint_only_not_a_rule_or_verdict")

    def test_operator_not_relabelled_as_delegated(self):
        self.row.update(review_origin="operator", review_statement="operator_opinion_not_independent_verdict")
        self.assertEqual(self.run_view()["items"][0]["review_origin"], "operator")

    def test_exact_payload_and_view_digest(self):
        value = self.run_view()
        self.assertEqual(value["items"][0]["payload_sha256"], c.digest(c.encoded(self.row)))
        self.assertEqual(value["handoff_sha256"], c.digest(c.encoded({k: v for k, v in value.items()
                                                                   if k != "handoff_sha256"})))

    def test_input_and_source_not_mutated(self):
        before, original = deepcopy(self.row), deepcopy(self.original)
        value = self.run_view()
        value["items"][0]["conditions"].append("caller mutation")
        self.assertEqual(self.row, before)
        self.assertEqual(self.original, original)

    def test_latest_withdrawal_blocks_old_approval(self):
        newer = {**deepcopy(self.row), "revision": 3, "id": "aix-test:3", "status": "withdrawn"}
        value = self.run_view([newer, self.row])
        self.assertEqual(value["items"], [])
        self.assertEqual(value["excluded"][0]["reason"], "status_withdrawn")
        self.reader.assert_not_called()

    def test_all_nonapproved_statuses_excluded(self):
        for status in ("pending", "rejected", "withdrawn", "expired"):
            with self.subTest(status=status):
                self.assertEqual(self.run_view([{**self.row, "status": status}])["items"], [])
        self.reader.assert_not_called()

    def test_expiry_equal_boundary_excluded(self):
        self.row["expires_at"] = NOW.isoformat()
        self.assertEqual(self.run_view()["excluded"][0]["reason"], "expired")
        self.reader.assert_not_called()

    def test_naive_expiry_never_guessed(self):
        self.row["expires_at"] = "2099-11-05T00:00:00"
        self.assertEqual(self.run_view()["items"], [])

    def test_invalid_expiry_is_excluded(self):
        self.row["expires_at"] = "not-a-date"
        self.assertEqual(self.run_view()["items"], [])

    def test_language_mismatch_never_reads_source(self):
        target = context(); target["languages"] = ["javascript"]
        self.assertEqual(self.run_view(target=target)["excluded"][0]["reason"], "scope_mismatch")
        self.reader.assert_not_called()

    def test_model_and_composition_match_are_exact(self):
        for field in ("model_pack_sha256", "composition_sha256"):
            target = context(); target["basis"][field] = "f" * 64
            self.assertEqual(self.run_view(target=target)["items"], [])

    def test_cross_workspace_is_not_exported(self):
        self.row["workspace"] = "another-workspace"
        with self.assertRaises(c.StoreError): self.run_view()
        self.reader.assert_not_called()

    def test_same_revision_conflict_rejected(self):
        duplicate = {**deepcopy(self.row), "conditions": ["different"]}
        with self.assertRaises(c.StoreError): self.run_view([self.row, duplicate])

    def test_same_revision_identical_is_not_duplicated(self):
        self.assertEqual(self.run_view([self.row, deepcopy(self.row)])["eligible_count"], 1)

    def test_malformed_latest_does_not_resurrect_old(self):
        newer = {**deepcopy(self.row), "revision": 3, "id": "wrong-version", "status": "withdrawn"}
        with self.assertRaises(c.StoreError): self.run_view([newer, self.row])

    def test_missing_review_actor_is_not_approved_handoff(self):
        del self.row["review_actor"]
        self.assertEqual(self.run_view()["items"], [])

    def test_fake_review_statement_not_exported(self):
        self.row["review_statement"] = "independent_verified_truth"
        self.assertEqual(self.run_view()["items"], [])

    def test_claimed_confirmed_vulnerability_rejected(self):
        self.row["confirmed_vulnerability"] = True
        with self.assertRaises(c.StoreError): self.run_view()

    def test_missing_source_or_failed_result_excluded(self):
        self.original["result"] = None
        self.assertEqual(self.run_view()["items"], [])

    def test_changed_source_result_digest_excluded(self):
        self.original["state"]["manifest"]["artifacts"]["result.json"]["sha256"] = "0" * 64
        self.assertEqual(self.run_view()["items"], [])

    def test_changed_source_basis_excluded(self):
        self.original["job"]["basis"]["snapshot_id"] = "ss-" + "0" * 32
        self.assertEqual(self.run_view()["items"], [])

    def test_missing_exact_finding_excluded(self):
        self.original["result"]["findings"][0]["id"] = "different"
        self.assertEqual(self.run_view()["items"], [])

    def test_changed_reference_not_exported(self):
        self.original["result"]["findings"][0]["references"][0]["quote"] = "other"
        self.assertEqual(self.run_view()["items"], [])

    def test_broker_failure_is_visible_not_empty_success(self):
        self.reader.side_effect = c.StoreError("SOURCE_BLOCKED", "fixture", 409)
        value = self.run_view()
        self.assertEqual(value["items"], [])
        self.assertEqual(value["excluded"][0]["reason"], "SOURCE_BLOCKED")

    def test_unknown_source_error_never_leaks_path(self):
        self.reader.side_effect = OSError("C:/private/secret.txt")
        value = self.run_view()
        self.assertNotIn("secret", str(value))
        self.assertEqual(value["excluded"][0]["reason"], "source_unavailable")

    def test_history_limit_rejected_not_truncated(self):
        with self.assertRaises(c.StoreError): self.run_view([self.row] * 5001)

    def test_approved_source_read_budget_is_bounded_not_truncated(self):
        rows = [{**deepcopy(self.row), "id": f"aix-item-{i}:2", "experience_id": f"aix-item-{i}"}
                for i in range(101)]
        with self.assertRaises(c.StoreError): self.run_view(rows)
        self.assertEqual(self.reader.call_count, 100)

    def test_unknown_kind_rejected(self):
        self.row["kind"] = "executable_plugin"
        with self.assertRaises(c.StoreError): self.run_view()

    def test_no_target_method_identity_rejected(self):
        target = context(); del target["basis"]["model_pack_sha256"]
        with self.assertRaises(c.StoreError): self.run_view(target=target)

    def test_exact_source_can_be_reused_across_snapshot_only_as_hint(self):
        target = context(); target["basis"]["snapshot_id"] = "ss-" + "8" * 32
        value = self.run_view(target=target)
        self.assertEqual(value["eligible_count"], 1)
        self.assertNotEqual(value["items"][0]["basis"]["snapshot_id"], value["snapshot_id"])
        self.assertFalse(value["items"][0]["confirmed_vulnerability"])

    def test_rule_history_is_not_active_publication(self):
        draft = signed("draft", "draft-one", experience_version=self.row["id"],
            experience_sha256=c.digest(c.encoded(self.row)), engine_sha256="a" * 64,
            recipe_sha256="b" * 64)
        evaluation = signed("evaluation", "eval-one", draft_id=draft["id"],
            draft_sha256=draft["sha256"], passed=True, promotion_eligible=False,
            independent_external=False)
        release = signed("release", "release-one", draft_id=draft["id"],
            draft_sha256=draft["sha256"], evaluation_id=evaluation["id"],
            evaluation_sha256=evaluation["sha256"], channel="experimental")
        value = self.run_view(rule_rows={"draft": [draft], "evaluation": [evaluation], "release": [release]})
        links = value["items"][0]["lifecycle"]
        self.assertEqual(len(links["releases"]), 1)
        self.assertTrue(links["historical_only"])
        self.assertEqual(links["activation_state"], "not_evaluated_by_handoff")

    def test_rule_draft_wrong_experience_digest_excluded(self):
        draft = signed("draft", "draft-one", experience_version=self.row["id"],
                       experience_sha256="0" * 64)
        self.assertEqual(self.run_view(rule_rows={"draft": [draft]})["items"], [])

    def test_rule_record_changed_digest_excluded(self):
        draft = signed("draft", "draft-one", experience_version=self.row["id"],
                       experience_sha256=c.digest(c.encoded(self.row)))
        draft["sha256"] = "0" * 64
        self.assertEqual(self.run_view(rule_rows={"draft": [draft]})["items"], [])

    def test_repair_pair_requires_both_original_jobs(self):
        self.row.update(kind="repair_pair", finding_id=None, comparison_id="comparison-one")
        self.original = source(self.row)
        old = source(self.row); old["job"]["id"] = "old-source"
        comparison = {"id": "comparison-one", "workspace": self.row["workspace"],
            "old_job": old["job"], "new_job": self.original["job"]}
        self.row["comparison_sha256"] = c.digest(c.encoded(comparison))
        self.reader.side_effect = lambda identity: self.original if identity == self.row["source_job"] else old
        result = self.run_view(comparison_reader=lambda identity: comparison)
        self.assertEqual(result["eligible_count"], 1)
        old["result"] = None
        self.assertEqual(self.run_view(comparison_reader=lambda identity: comparison)["items"], [])


class Service(unittest.TestCase):
    def setUp(self):
        target = context()
        self.analysis = {**target["basis"], "task_id": target["analysis_task_id"],
                         "files": [{"path": "example.py", "language": "python"}]}
        self.projects = Mock()
        self.builder = SimpleNamespace(projects=self.projects, manager=Mock(),
            analysis=Mock(return_value=(self.analysis, {}, {})))
        self.repo = Mock()
        self.repo.ready.return_value = True
        self.repo.list.return_value = []
        self.broker = SimpleNamespace(builder=lambda: self.builder, repo=self.repo,
            store=SimpleNamespace(workspace=target["basis"]["workspace"]), detail=Mock())
        self.service = EngineExperienceView(self.broker)
        self.rules = Mock(); self.rules.ready.return_value = False
        self.patcher = patch("product_console.security.ai.rule_repository.RuleRepository", return_value=self.rules)
        self.patcher.start(); self.addCleanup(self.patcher.stop)

    def test_schema_missing_is_explicit_pending(self):
        self.repo.ready.return_value = False
        value = self.service.view(context()["basis"]["snapshot_id"])
        self.assertEqual(value["state"], "pending_schema")
        self.builder.analysis.assert_not_called()
        self.repo.list.assert_not_called()

    def test_exact_task_used_without_selecting_other_run(self):
        target = context()
        value = self.service.view(target["basis"]["snapshot_id"], target["analysis_task_id"])
        self.builder.analysis.assert_called_once_with(target["basis"]["snapshot_id"], target["analysis_task_id"])
        self.assertEqual(value["task_id"], target["analysis_task_id"])
        self.assertFalse(value["lifecycle_schema_ready"])

    def test_wrong_analysis_snapshot_is_rejected(self):
        self.analysis["snapshot_id"] = "ss-" + "0" * 32
        with self.assertRaises(c.StoreError):
            self.service.view(context()["basis"]["snapshot_id"], context()["analysis_task_id"])

    def test_wrong_analysis_task_is_rejected(self):
        self.analysis["task_id"] = "st-" + "0" * 32
        with self.assertRaises(c.StoreError):
            self.service.view(context()["basis"]["snapshot_id"], context()["analysis_task_id"])

    def test_snapshot_ownership_checked_even_if_schema_missing(self):
        self.repo.ready.return_value = False
        self.projects.detail.side_effect = c.StoreError("NOT_OWNED", "fixture", 404)
        with self.assertRaises(c.StoreError): self.service.view("not-owned")

    def test_no_available_analysis_returns_pending(self):
        with patch("product_console.security.project_analysis.ProjectAnalysisViews") as views:
            views.return_value.overview.return_value = {"available": False}
            value = self.service.view(context()["basis"]["snapshot_id"])
        self.assertEqual(value["state"], "pending_analysis")
        self.builder.analysis.assert_not_called()

    def test_default_selects_only_validated_overview_task(self):
        with patch("product_console.security.project_analysis.ProjectAnalysisViews") as views:
            views.return_value.overview.return_value = {"available": True, "task_id": context()["analysis_task_id"]}
            value = self.service.view(context()["basis"]["snapshot_id"])
        self.assertEqual(value["task_id"], context()["analysis_task_id"])

    def test_ready_empty_lifecycle_table_still_ready(self):
        self.rules.ready.return_value = True
        self.rules.list.return_value = []
        value = self.service.view(context()["basis"]["snapshot_id"], context()["analysis_task_id"])
        self.assertTrue(value["lifecycle_schema_ready"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
