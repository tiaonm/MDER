# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Offline projection/delivery fixtures; no live API, target or platform Run."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools/d6_advisory/src"))
from d6_advisory import reporting
from d6_advisory.matching import evaluate_advisory


def raw(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def sha(value):
    return hashlib.sha256(value).hexdigest()


class ReportingChecks(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.serial = 0
    def tearDown(self):
        self.temp.cleanup()
    def fixture(self):
        self.serial += 1
        folder = self.root / ("analysis-" + str(self.serial))
        folder.mkdir()
        def put(path, value):
            target = folder / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(value)
            return value
        source = put("input/requirements.txt", b"demo==1.2.3\n")
        for name in ("startup.yaml", "business_rules.yaml", "identity_data.yaml"):
            put("input/" + name, b"fixture: true\n")
        put("input/source_binding.json", raw({"fixture": True}))
        put("approval.json", raw({"fixture": True, "not_real_authorization": True}))
        record = {"id": "PYSEC-FIXTURE", "modified": "2026-10-24T15:00:00Z", "affected": [
            {"package": {"ecosystem": "PyPI", "name": "demo"}, "ranges": [
                {"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"fixed": "2.0"}]}]}]}
        response = put("queries/c1/query-page-01/response.raw", raw({"vulns": [record]}))
        put("queries/c1/query-page-01/request.json", raw({"fixture": True, "host": "api.osv.dev"}))
        put("queries/c1/query-page-01/response.json", raw({"fixture": True, "sha256": sha(response), "helper": {"exit_confirmed": True}}))
        source_refs = [{"path": "queries/c1/query-page-01/response.raw", "pointer": "/vulns/0",
                        "sha256": sha(response), "queried_at": "2026-10-24T15:00:00Z", "response_finished_at": "2026-10-24T15:00:01Z"}]
        record_ref = "advisories/fixture-record.json"
        put(record_ref, raw({"schema": "d6-extracted-advisory/v1", "extracted_not_original_response": True,
                             "advisory": record, "source_refs": source_refs}))
        component = {"component_id": "c1", "name": "demo", "original_name": "Demo", "version": "1.2.3",
                     "conclusion": "命中", "reasons": ["FIXTURE_MATCH"],
                     "source_refs": [{"path": "input/requirements.txt", "line": 1, "sha256": sha(source)}],
                     "advisories": [{"id": record["id"], "record_ref": record_ref, "source_refs": source_refs,
                                     "evaluation": evaluate_advisory("demo", "1.2.3", record)}]}
        result = {"schema": "d6-advisory-analysis/v1", "kind": "analysis", "analysis_id": folder.name,
                  "tool_version": "0.1.0-fixture", "project_ref": "fixture-project", "snapshot_ref": "fixture-snapshot",
                  "started_at": "2026-10-24T15:00:00Z", "finished_at": "2026-10-24T15:00:01Z", "elapsed_seconds": 1,
                  "batch_state": "completed", "components": [component], "coverage": {
                      "inventory_components": 2, "N": 2, "selected_components": 1, "executed_components": 1,
                      "unselected_components": 1, "conclusion_counts": {"命中": 1, "未命中": 0, "无法判定": 0, "未执行": 0}},
                  "limits": {"fixture_only": True}, "source_failures": [], "network_exchanges": [{
                      "component_id": "c1", "label": "query-page-01", "body_ref": "response.raw", "helper": {"exit_confirmed": True}}],
                  "native_platform_run": False, "independently_reviewed": False, "target_access_count": 0,
                  "responsibility_retained": False}
        return folder, result, raw({"schema": "fixture-baseline/v1", "version": "0.1.0-fixture", "files": {}})

    def test_self_contained_zip_preserves_original_bytes_and_readable_evidence(self):
        folder, result, baseline = self.fixture()
        originals = {p.relative_to(folder).as_posix(): p.read_bytes() for p in folder.rglob("*") if p.is_file()}
        output = reporting.finalize_bundle(folder, result, baseline)
        self.assertTrue(output["delivery_complete"])
        with zipfile.ZipFile(folder.parent / output["path"]) as archive:
            for path, value in originals.items():
                self.assertEqual(archive.read(path), value)
                self.assertEqual((folder / path).read_bytes(), value)
            self.assertEqual(archive.read("tool-baseline.json"), baseline)
            text = archive.read("report.md").decode("utf-8")
            self.assertIn("命中 1 / 未命中 0 / 无法判定 0 / 未执行 0", text)
            self.assertIn("提取的公告字段（派生件，非原始响应）", text)
            self.assertIn("公告源原始响应", text)
            self.assertIn("非原生平台 Run", text)
            self.assertIn("未经独立复核", text)
            self.assertNotIn("观察一致", text)
            self.assertIn("[输入原件](./input/requirements.txt)", text)
            self.assertIn("行 1", text)
        self.assertEqual(output["sha256"], sha((folder.parent / output["path"]).read_bytes()))

    def test_unknown_inventory_is_not_inferred_from_the_one_selected_component(self):
        folder, result, baseline = self.fixture()
        result["coverage"].update(N=None, inventory_components=None, unselected_components=None)
        reporting.finalize_bundle(folder, result, baseline)
        text = (folder / "report.md").read_text(encoding="utf-8")
        self.assertIn("本次清单组件总数 N：未知", text)
        self.assertIn("项目完整依赖图总数未知", text)
        self.assertIn("本批选定 1 / 已执行 1", text)

    def test_source_digest_mismatch_rejects_delivery_without_changing_original(self):
        folder, result, baseline = self.fixture()
        original = (folder / "input/requirements.txt").read_bytes()
        result["components"][0]["source_refs"][0]["sha256"] = "0" * 64
        with self.assertRaisesRegex(reporting.ReportingError, "SOURCE_DIGEST_MISMATCH"):
            reporting.finalize_bundle(folder, result, baseline)
        self.assertEqual((folder / "input/requirements.txt").read_bytes(), original)
        self.assertFalse(folder.with_suffix(".zip").exists())

    def test_absolute_escape_encoded_and_windows_alias_references_are_rejected(self):
        for path in ("../outside", "/absolute", "C:/outside", "input/../outside", "input/%2e%2e/outside", "input/.. /outside", "input\\outside"):
            with self.subTest(path=path):
                folder, result, baseline = self.fixture()
                result["components"][0]["source_refs"][0]["path"] = path
                with self.assertRaises(reporting.ReportingError):
                    reporting.finalize_bundle(folder, result, baseline)
                self.assertFalse((folder / "result.json").exists())

    def test_untrusted_markdown_and_html_do_not_create_active_links_or_markup(self):
        folder, result, baseline = self.fixture()
        result["components"][0]["original_name"] = 'Demo|<script>alert(1)</script>[click](https://example.invalid)'
        result["components"][0]["reasons"] = ['<img src=x onerror=alert(1)>\n[evil](file:///secret)']
        reporting.finalize_bundle(folder, result, baseline)
        text = (folder / "report.md").read_text(encoding="utf-8")
        self.assertNotIn("<script>", text)
        self.assertNotIn("<img", text)
        self.assertNotIn("](https://", text)
        self.assertNotIn("](file:", text)
        self.assertIn("&lt;script&gt;", text)
        self.assertIn("Demo\\|", text)

    def test_match_without_a_source_backed_advisory_is_rejected(self):
        folder, result, baseline = self.fixture()
        result["components"][0]["advisories"] = []
        with self.assertRaisesRegex(reporting.ReportingError, "MATCH_SOURCE_EVIDENCE_REQUIRED"):
            reporting.finalize_bundle(folder, result, baseline)

    def test_wrong_four_value_counts_are_not_rendered(self):
        folder, result, baseline = self.fixture()
        result["coverage"]["conclusion_counts"]["未命中"] = 5
        with self.assertRaisesRegex(reporting.ReportingError, "CONCLUSION_COUNTS_MISMATCH"):
            reporting.finalize_bundle(folder, result, baseline)

    def test_boolean_is_not_a_security_count(self):
        folder, result, baseline = self.fixture()
        result["coverage"]["conclusion_counts"]["命中"] = True
        with self.assertRaisesRegex(reporting.ReportingError, "CONCLUSION_COUNTS_MISMATCH"):
            reporting.finalize_bundle(folder, result, baseline)

    def test_quality_observation_label_cannot_enter_the_security_four_values(self):
        folder, result, baseline = self.fixture()
        result["components"][0]["conclusion"] = "观察一致"
        with self.assertRaisesRegex(reporting.ReportingError, "SECURITY_CONCLUSION_INVALID"):
            reporting.finalize_bundle(folder, result, baseline)

    def test_no_hit_without_complete_query_fact_is_rejected(self):
        folder, result, baseline = self.fixture()
        result["components"][0].update(conclusion="未命中", advisories=[], query_complete=False)
        result["coverage"]["conclusion_counts"] = {"命中": 0, "未命中": 1, "无法判定": 0, "未执行": 0}
        with self.assertRaisesRegex(reporting.ReportingError, "NO_HIT_REQUIRES_COMPLETE_QUERY_FACT"):
            reporting.finalize_bundle(folder, result, baseline)

    def test_source_failure_cannot_be_reported_as_a_completed_batch(self):
        folder, result, baseline = self.fixture()
        result["source_failures"] = [{"code": "SOURCE_TIMEOUT"}]
        with self.assertRaisesRegex(reporting.ReportingError, "SOURCE_FAILURE_CANNOT_COMPLETE_BATCH"):
            reporting.finalize_bundle(folder, result, baseline)

    def test_source_failure_can_be_delivered_without_becoming_completed_or_no_hit(self):
        folder, result, baseline = self.fixture()
        result.update(batch_state="blocked", source_failures=[{"code": "HTTP_STATUS_429"}])
        result["components"][0].update(conclusion="无法判定", advisories=[], reasons=["HTTP_STATUS_429"])
        result["coverage"]["conclusion_counts"] = {"命中": 0, "未命中": 0, "无法判定": 1, "未执行": 0}
        output = reporting.finalize_bundle(folder, result, baseline)
        self.assertTrue(output["delivery_complete"])
        self.assertEqual(output["batch_state"], "blocked")
        saved = json.loads((folder / "result.json").read_bytes())
        self.assertEqual(saved["components"][0]["conclusion"], "无法判定")

    def test_unconfirmed_helper_never_reads_live_tree_or_creates_zip(self):
        folder, result, baseline = self.fixture()
        result["network_exchanges"][0].update(body_ref="response-unconfirmed-snapshot.raw", helper={"exit_confirmed": False})
        original = deepcopy(result)
        with mock.patch.object(reporting, "_files", side_effect=AssertionError("live tree must not be enumerated")), mock.patch.object(reporting, "_check_refs", side_effect=AssertionError("live sources must not be read")), mock.patch.object(reporting, "_check_extractions", side_effect=AssertionError("live JSON must not be read")):
            output = reporting.finalize_bundle(folder, result, baseline)
        self.assertEqual(result, original)
        self.assertTrue(output["responsibility_retained"])
        self.assertFalse(output["delivery_complete"])
        self.assertIsNone(output["path"])
        self.assertEqual(json.loads((folder / "result.json").read_bytes())["batch_state"], "blocked")
        self.assertTrue((folder / "bundling-blocked.json").exists())
        self.assertFalse((folder.parent / (folder.name + ".zip")).exists())

    def test_repeated_finalize_cannot_overwrite_old_artifacts(self):
        folder, result, baseline = self.fixture()
        output = reporting.finalize_bundle(folder, result, baseline)
        originals = {p: p.read_bytes() for p in (folder / "result.json", folder / "report.md", folder.parent / output["path"])}
        with self.assertRaisesRegex(reporting.ReportingError, "OUTPUT_ALREADY_EXISTS"):
            reporting.finalize_bundle(folder, result, baseline)
        self.assertTrue(all(p.read_bytes() == value for p, value in originals.items()))

    def test_forged_extracted_record_cannot_replace_the_original_response(self):
        folder, result, baseline = self.fixture()
        path = folder / result["components"][0]["advisories"][0]["record_ref"]
        value = json.loads(path.read_bytes())
        value["advisory"]["modified"] = "2030-01-01T00:00:00Z"
        path.write_bytes(raw(value))
        with self.assertRaisesRegex(reporting.ReportingError, "EXTRACTION_DIFFERS_FROM_ORIGINAL"):
            reporting.finalize_bundle(folder, result, baseline)

    def test_bad_source_pointer_is_not_silently_linked(self):
        folder, result, baseline = self.fixture()
        entry = result["components"][0]["advisories"][0]
        entry["source_refs"][0]["pointer"] = "/vulns/99"
        path = folder / entry["record_ref"]
        value = json.loads(path.read_bytes()); value["source_refs"] = entry["source_refs"]; path.write_bytes(raw(value))
        with self.assertRaisesRegex(reporting.ReportingError, "ADVISORY_SOURCE_POINTER_INVALID"):
            reporting.finalize_bundle(folder, result, baseline)

    def test_retest_links_original_baseline_without_claiming_all_announcements_fixed(self):
        folder, result, baseline = self.fixture()
        previous = raw({"fixture_previous_analysis": True})
        (folder / "input/baseline-result.json").write_bytes(previous)
        result.update(kind="boundary", retest={"baseline_analysis_id": "previous-fixture", "baseline_result_ref": "input/baseline-result.json",
                      "baseline_result_sha256": sha(previous), "advisory_id": "ANOTHER-FIXTURE-ID", "baseline_version": "1.0", "current_version": "1.2.3",
                      "original_source_unchanged": True, "baseline_status": "match", "current_status": "excluded", "expected_exclusion_established": True})
        reporting.finalize_bundle(folder, result, baseline)
        text = (folder / "report.md").read_text(encoding="utf-8")
        self.assertIn("[原基线分析结果](./input/baseline-result.json)", text)
        self.assertIn("命中 1", text)
        self.assertIn("指定公告边界复测", text)

    def test_actual_hardlink_is_rejected_in_the_artifact_tree(self):
        folder, result, baseline = self.fixture()
        os.link(folder / "input/requirements.txt", folder / "input/alias.txt")
        with self.assertRaisesRegex(reporting.ReportingError, "ORDINARY_FILE_REQUIRED"):
            reporting.finalize_bundle(folder, result, baseline)

    def test_zip_readback_detects_source_mutation_after_manifest_snapshot(self):
        folder, result, baseline = self.fixture()
        original_write = zipfile.ZipFile.write
        def changed_write(archive, filename, arcname=None, *args, **kwargs):
            if arcname == "input/requirements.txt":
                Path(filename).write_bytes(b"tampered fixture\n")
            return original_write(archive, filename, arcname, *args, **kwargs)
        with mock.patch.object(zipfile.ZipFile, "write", new=changed_write):
            with self.assertRaisesRegex(reporting.ReportingError, "ZIP_MEMBER_CHANGED"):
                reporting.finalize_bundle(folder, result, baseline)
        self.assertTrue((folder / "result.json").exists())

    def test_reason_codes_are_readable_while_original_codes_remain_in_result(self):
        for code, expected in (("ACTIVE_ADVISORY_MATCH", "精确版本命中公告范围"),
                               ("NO_ACTIVE_ADVISORY_MATCH_IN_COMPLETE_QUERY", "完整查询未命中有效公告"),
                               ("VERSION_FORMAT_UNSUPPORTED", "原版本格式超出本轮支持"),
                               ("SOURCE_UNAVAILABLE_OR_INCOMPLETE", "来源不完整"),
                               ("UNKNOWN_REASON", "事实不足，详见结构化原因")):
            with self.subTest(code=code):
                self.assertEqual(reporting._reason_text([code]), expected)
        self.assertEqual(reporting._reason_text([{"reason": ["unexpected"]}]), "事实不足，详见结构化原因")
        folder, result, baseline = self.fixture()
        result["components"][0]["reasons"] = ["ACTIVE_ADVISORY_MATCH"]
        reporting.finalize_bundle(folder, result, baseline)
        self.assertIn("精确版本命中公告范围", (folder / "report.md").read_text(encoding="utf-8"))
        self.assertEqual(json.loads((folder / "result.json").read_bytes())["components"][0]["reasons"], ["ACTIVE_ADVISORY_MATCH"])

    def test_range_summary_uses_only_matching_intervals_and_members_but_keeps_all_raw_versions(self):
        folder, result, baseline = self.fixture()
        entry = result["components"][0]["advisories"][0]
        wrapper_path = folder / entry["record_ref"]
        wrapper = json.loads(wrapper_path.read_bytes())
        record = wrapper["advisory"]
        record["affected"][0]["versions"] = ["1.0." + str(n) for n in range(50)] + ["1.2.3"]
        response = raw({"vulns": [record]})
        (folder / "queries/c1/query-page-01/response.raw").write_bytes(response)
        (folder / "queries/c1/query-page-01/response.json").write_bytes(raw({"fixture": True, "sha256": sha(response), "helper": {"exit_confirmed": True}}))
        entry["source_refs"][0]["sha256"] = sha(response)
        entry["evaluation"] = evaluate_advisory("demo", "1.2.3", record)
        wrapper["source_refs"] = entry["source_refs"]
        wrapper_path.write_bytes(raw(wrapper))
        summary = reporting._range_summary(entry["evaluation"])
        # The matcher stores normalized PEP 440 release tuples; raw 1.0/2.0
        # remain unchanged in the original response and extracted record.
        self.assertIn("[1, 2)", summary)
        self.assertIn("明确受影响版本：1.2.3", summary)
        self.assertNotIn("1.0.49", summary)
        output = reporting.finalize_bundle(folder, result, baseline)
        with zipfile.ZipFile(folder.parent / output["path"]) as archive:
            self.assertEqual(archive.read("queries/c1/query-page-01/response.raw"), response)
            self.assertEqual(json.loads(archive.read(entry["record_ref"]))["advisory"], record)
            text = archive.read("report.md").decode("utf-8")
            self.assertIn("受影响依据摘要", text)
            self.assertNotIn("range_evaluations", text)
            self.assertNotIn("1.0.49", text)

    def test_unsupported_endpoint_is_described_as_uninterpretable_without_invented_interval(self):
        record = {"id": "FIXTURE-UNSUPPORTED", "affected": [{"package": {"ecosystem": "PyPI", "name": "demo"},
                   "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0a1"}, {"fixed": "2.0"}]}]}]}
        evaluation = evaluate_advisory("demo", "1.2.3", record)
        self.assertEqual(evaluation["status"], "undetermined")
        summary = reporting._range_summary(evaluation)
        self.assertIn("无法解释", summary)
        self.assertNotIn("已记录的匹配区间", summary)

    def test_limits_are_compact_and_full_definition_stays_in_structured_result(self):
        folder, result, baseline = self.fixture()
        result["limits"] = {"component_limit": 10, "total_seconds": 900, "basis": "FULL_LIMIT_SOURCE_STAYS_IN_RESULT"}
        reporting.finalize_bundle(folder, result, baseline)
        text = (folder / "report.md").read_text(encoding="utf-8")
        self.assertIn("组件上限 10；总时限 900 秒", text)
        self.assertNotIn("FULL_LIMIT_SOURCE_STAYS_IN_RESULT", text)
        self.assertEqual(json.loads((folder / "result.json").read_bytes())["limits"], result["limits"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
