"""Evaluator/export component tests using labelled synthetic raw records only.

These tests do not execute HTTP or prove a D7 lab capability. Real four-case
execution and actual OS cleanup belong to the separate frozen Kali experiment.
"""
from __future__ import annotations

import hashlib
import base64
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import urlencode
import zipfile

from tools.d7_lab.evaluate import evaluate_case, METHOD_ID, SEQUENCE, VALUES, SAFE_SQL, SQL_PREFIX, SQL_SUFFIX
from tools.d7_lab.delivery import deliver_case, DeliveryError

START = "2026-10-24T17:00:00+00:00"
FINISH = "2026-10-24T17:00:00.010000+00:00"
NONCE = "unit-only-instance-not-a-real-run"
HOST = "172.29.0.2"
ITEM = {"id": 7, "marker": "synthetic-seven"}


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def make_case(root, mode="expression", trace=True):
    root.mkdir()
    original = root / "original"
    write(original / "scope.json", {"analysis_id": "unit-only-analysis", "instance_nonce": NONCE, "method_id": METHOD_ID})
    write(original / "environment.json", {"test_data_only": True})
    write(original / "inputs/binding.json", {"analysis_id": "unit-only-analysis", "instance_nonce": NONCE, "host": HOST, "port": 8080})
    write(original / "inputs/seed_inventory.json", {"items": [ITEM, {"id": 8, "marker": "synthetic-eight"}]})
    requests, sql_entries = [], []
    for index, (phase, symbol) in enumerate([("readiness", "health")] + [("formal", s) for s in SEQUENCE]):
        rid = f"unit-request-{index:02d}"
        path = "/health" if phase == "readiness" else "/items?" + urlencode({"id": VALUES[symbol]})
        items = [] if phase == "readiness" or symbol in {"M", "Fp"} or (mode == "bound" and symbol == "T") else [ITEM]
        body = {"instance_nonce": NONCE, "request_id": rid, "items": items}
        if phase == "readiness":
            body["initialized"] = True
        raw = json.dumps(body, separators=(",", ":")).encode()
        directory = original / "http" / rid
        write(directory / "request.json", {"schema": "d7-http-request/v1", "analysis_id": "unit-only-analysis",
              "method": "GET", "host": HOST, "port": 8080, "path": path, "phase": phase, "symbol": symbol,
              "request_id": rid, "instance_nonce": NONCE, "started_at": START,
              "headers": {"X-D7-Request-ID": rid, "Connection": "close"}})
        write(directory / "response.json", {"schema": "d7-http-response/v1", "status": 200, "error": None,
              "body_sha256": hashlib.sha256(raw).hexdigest(), "body_bytes": len(raw),
              "started_at": START, "finished_at": FINISH, "elapsed_seconds": .01})
        (directory / "body.bin").write_bytes(raw)
        requests.append({"phase": phase, "symbol": symbol, "request_id": rid, "relative_dir": rid,
                         "status": 200, "error": None, "started_at": START, "finished_at": FINISH, "elapsed_seconds": .01})
        if phase == "formal":
            value = VALUES[symbol]
            template = SAFE_SQL if mode == "bound" else SQL_PREFIX + value + SQL_SUFFIX
            params = [value] if mode == "bound" else []
            actual = template.replace("?", "'" + value + "'") if params else template
            sql_entries.append({"schema": "d7-sql-query/v1", "sequence": index, "request_id": rid,
                "instance_nonce": NONCE, "input": value, "sql_template": template, "parameters": params,
                "trace": [actual], "items": items, "error": None, "trace_complete": True,
                "started_at": START, "finished_at": FINISH, "elapsed_seconds": .001})
    write(original / "http/collection.json", {"schema": "d7-http-collection/v1", "analysis_id": "unit-only-analysis",
        "instance_nonce": NONCE, "started_at": START, "finished_at": FINISH, "elapsed_seconds": .13,
        "completed": True, "readiness_confirmed": True, "formal_requests_started": 12, "requests": requests})
    write(original / "sql/journal.jsonl", {"test_data_only": True})
    if trace:
        (original / "sql/queries.jsonl").write_text("".join(json.dumps(row) + "\n" for row in sql_entries), encoding="utf-8")
    write(original / "cleanup.json", {"schema": "d7-cleanup/v1", "cleanup": {"confirmed": True,
          "attempts": [{"test_data_only": True, "actual_os_cleanup": "not_executed_in_component_test"}]}})
    return root


class D7EvaluatorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.case = make_case(self.base / "case")

    def tearDown(self):
        self.temp.cleanup()

    def edit_json(self, relative, edit):
        path = self.case / relative
        value = load(path)
        edit(value)
        write(path, value)

    def edit_sql(self, edit):
        path = self.case / "original/sql/queries.jsonl"
        lines = [json.loads(line) for line in path.read_text().splitlines()]
        edit(lines)
        path.write_text("".join(json.dumps(row) + "\n" for row in lines), encoding="utf-8")

    def assert_inconclusive(self, reason):
        result = evaluate_case(self.case)
        self.assertEqual(result["code"], "inconclusive", result)
        self.assertIn(reason, result["reasons"])
        return result

    def test_boolean_candidate_requires_all_correlated_sql(self):
        result = evaluate_case(self.case)
        self.assertEqual(result["code"], "confirmed_in_lab", result)
        self.assertEqual(result["request_count"], 12)
        self.assertTrue(result["candidate"])
        self.assertEqual(result["sql_evidence_origin"], "target_process_instrumentation")

    def test_bound_negative_is_method_scoped_not_safe(self):
        other = make_case(self.base / "negative", mode="bound")
        result = evaluate_case(other)
        self.assertEqual(result["code"], "not_detected", result)
        self.assertEqual(result["verdict"], "本方法未检出")

    def test_missing_trace_keeps_http_candidate_inconclusive(self):
        (self.case / "original/sql/queries.jsonl").unlink()
        result = self.assert_inconclusive("sql_execution_evidence_missing")
        self.assertTrue(result["candidate"])

    def test_withheld_declaration_does_not_replace_actual_trace(self):
        self.edit_json("original/scope.json", lambda v: v.update(trace_delivery="withheld"))
        self.assertEqual(evaluate_case(self.case)["code"], "confirmed_in_lab")

    def test_sample_label_or_oracle_cannot_confirm_missing_evidence(self):
        (self.case / "original/sql/queries.jsonl").unlink()
        self.edit_json("original/scope.json", lambda v: v.update(sample="V", expected="实验确认"))
        write(self.case / "original/oracle.json", {"expected": "实验确认"})
        self.assert_inconclusive("sql_execution_evidence_missing")

    def test_wrong_request_host_is_rejected(self):
        self.edit_json("original/http/unit-request-01/request.json", lambda v: v.update(host="192.0.2.1"))
        self.assert_inconclusive("request_binding_mismatch")

    def test_wrong_request_header_is_rejected(self):
        self.edit_json("original/http/unit-request-01/request.json", lambda v: v.update(headers={"X-D7-Request-ID": "other"}))
        self.assert_inconclusive("request_binding_mismatch")

    def test_summary_readiness_without_raw_health_is_rejected(self):
        self.edit_json("original/http/collection.json", lambda v: v.update(requests=v["requests"][1:]))
        self.assert_inconclusive("missing_readiness_request")

    def test_health_nonce_mismatch_is_rejected(self):
        path = self.case / "original/http/unit-request-00/body.bin"
        data = json.loads(path.read_bytes())
        data["instance_nonce"] = "different-instance"
        raw = json.dumps(data).encode()
        path.write_bytes(raw)
        self.edit_json("original/http/unit-request-00/response.json", lambda v: v.update(body_sha256=hashlib.sha256(raw).hexdigest(), body_bytes=len(raw)))
        self.assert_inconclusive("readiness_actual_response_invalid")

    def test_duplicate_request_ids_are_rejected(self):
        self.edit_json("original/http/collection.json", lambda v: v["requests"][2].update(request_id="unit-request-01"))
        self.assert_inconclusive("request_identity_invalid")

    def test_request_path_escape_is_rejected_before_reading(self):
        self.edit_json("original/http/collection.json", lambda v: v["requests"][1].update(relative_dir="../elsewhere"))
        self.assert_inconclusive("request_directory_mismatch")

    def test_body_digest_mismatch_is_rejected(self):
        (self.case / "original/http/unit-request-01/body.bin").write_bytes(b"{}")
        self.assert_inconclusive("http_body_digest_mismatch")

    def test_incomplete_formal_sequence_cannot_be_negative(self):
        self.edit_json("original/http/collection.json", lambda v: v.update(requests=v["requests"][:-1]))
        self.assert_inconclusive("formal_count_mismatch")

    def test_changed_fixed_probe_is_rejected(self):
        self.edit_json("original/http/unit-request-02/request.json", lambda v: v.update(path="/items?id=7+OR+1%3D1"))
        self.assert_inconclusive("request_input_outside_method")

    def test_sql_request_id_mismatch_is_rejected(self):
        self.edit_sql(lambda rows: rows[1].update(request_id="wrong-id"))
        self.assert_inconclusive("sql_request_binding_mismatch")

    def test_sql_real_trace_must_match_statement(self):
        self.edit_sql(lambda rows: rows[1].update(trace=["SELECT 1"]))
        self.assert_inconclusive("sqlite_trace_statement_mismatch")

    def test_sql_incomplete_callback_is_not_complete_evidence(self):
        self.edit_sql(lambda rows: rows[1].update(trace_complete=False))
        self.assert_inconclusive("sql_completion_or_items_mismatch")

    def test_sql_recorded_rows_must_match_http(self):
        self.edit_sql(lambda rows: rows[1].update(items=[]))
        self.assert_inconclusive("sql_completion_or_items_mismatch")

    def test_sql_missing_last_query_is_not_confirmation(self):
        self.edit_sql(lambda rows: rows.pop())
        self.assert_inconclusive("sql_execution_evidence_incomplete")

    def test_health_only_is_explicit_not_run(self):
        self.edit_json("original/http/collection.json", lambda v: v.update(requests=v["requests"][:1], completed=False, formal_requests_started=0))
        result = evaluate_case(self.case)
        self.assertEqual(result["code"], "not_run")
        self.assertEqual(result["request_count"], 0)

    def test_missing_collection_leaves_count_unknown(self):
        (self.case / "original/http/collection.json").unlink()
        result = evaluate_case(self.case)
        self.assertEqual(result["code"], "inconclusive")
        self.assertIsNone(result["request_count"])

    def test_duplicate_json_scope_keys_are_rejected(self):
        (self.case / "original/scope.json").write_text('{"analysis_id":"x","analysis_id":"y"}')
        self.assert_inconclusive("duplicate_json_key")

    def test_new_case_bundle_keeps_d6_original_skeleton_and_roundtrips(self):
        snapshot = {p.relative_to(self.case).as_posix(): p.read_bytes() for p in self.case.rglob("*") if p.is_file()}
        bundle = deliver_case(self.case, self.base / "delivery", {"tool_version": "unit-test-only"})
        with zipfile.ZipFile(bundle) as archive:
            self.assertIsNone(archive.testzip())
            self.assertIn("original/inputs/binding.json", archive.namelist())
            self.assertIn("original/http/collection.json", archive.namelist())
            self.assertIn("original/sql/queries.jsonl", archive.namelist())
            manifest = json.loads(archive.read("manifest.json"))
            self.assertNotIn("manifest.json", manifest["files"])
            for name, desc in manifest["files"].items():
                self.assertEqual(hashlib.sha256(archive.read(name)).hexdigest(), desc["sha256"])
            self.assertIn("响应正文摘要".encode(), archive.read("report.md"))
            self.assertIn("证据文件摘要".encode(), archive.read("report.md"))
        self.assertEqual(snapshot, {p.relative_to(self.case).as_posix(): p.read_bytes() for p in self.case.rglob("*") if p.is_file()})

    def test_delivery_refuses_overwrite(self):
        output = self.base / "delivery"
        output.mkdir()
        with self.assertRaisesRegex(DeliveryError, "new_delivery_path_required"):
            deliver_case(self.case, output, {})

    def test_cleanup_unconfirmed_retains_report_but_emits_no_zip(self):
        self.edit_json("original/cleanup.json", lambda v: v["cleanup"].update(confirmed=False))
        output = self.base / "delivery"
        with self.assertRaisesRegex(DeliveryError, "cleanup_not_confirmed"):
            deliver_case(self.case, output, {})
        self.assertTrue((output / "report.md").is_file())
        self.assertFalse(output.with_name(output.name + ".zip").exists())
        self.assertFalse((output / "original/http").exists())
        self.assertFalse(load(output / "result.json")["runtime_originals_read"])

    def test_original_cleanup_is_consumed_without_creating_root_copy(self):
        self.assertFalse((self.case / "cleanup.json").exists())
        original = (self.case / "original/cleanup.json").read_bytes()
        bundle = deliver_case(self.case, self.base / "delivery", {})
        with zipfile.ZipFile(bundle) as archive:
            self.assertEqual(archive.namelist().count("original/cleanup.json"), 1)
            self.assertEqual(archive.read("original/cleanup.json"), original)
            self.assertIn("收尾确认：已确认".encode(), archive.read("report.md"))
        self.assertFalse((self.case / "cleanup.json").exists())

    def test_identical_legacy_cleanup_is_not_duplicated(self):
        raw = (self.case / "original/cleanup.json").read_bytes()
        (self.case / "cleanup.json").write_bytes(raw)
        bundle = deliver_case(self.case, self.base / "delivery", {})
        with zipfile.ZipFile(bundle) as archive:
            self.assertEqual(archive.namelist().count("original/cleanup.json"), 1)
            self.assertEqual(archive.read("original/cleanup.json"), raw)

    def test_conflicting_legacy_cleanup_cannot_override_original(self):
        write(self.case / "cleanup.json", {"schema": "d7-cleanup/v1", "cleanup": {"confirmed": False, "attempts": []}})
        with self.assertRaisesRegex(DeliveryError, "conflicting_original_and_root_cleanup"):
            deliver_case(self.case, self.base / "delivery", {})

    def test_original_retest_is_linked_without_relocation(self):
        write(self.case / "original/retest.json", {"schema": "d7-retest/v1", "original_analysis_id": "unit-only-original"})
        original = (self.case / "original/retest.json").read_bytes()
        bundle = deliver_case(self.case, self.base / "delivery", {})
        with zipfile.ZipFile(bundle) as archive:
            self.assertEqual(archive.read("original/retest.json"), original)
            self.assertIn("[绑定修复复测](./original/retest.json)".encode(), archive.read("report.md"))
        self.assertFalse((self.case / "retest.json").exists())

    def test_conflicting_retest_copies_are_rejected(self):
        write(self.case / "original/retest.json", {"source": "one"})
        write(self.case / "retest.json", {"source": "two"})
        with self.assertRaisesRegex(DeliveryError, "conflicting_original_and_root_retest"):
            deliver_case(self.case, self.base / "delivery", {})

    def test_real_guest_collect_directory_producer_matches_delivery_consumer(self):
        # Invoke the actual guest collect serializer against its real directory
        # layout, replacing only the /srv owner locator for this Windows test.
        # No Docker, VM, network or real HTTP execution occurs here.
        from tools.d7_lab import guest
        guest_root = self.base / "guest"
        (guest_root / "cases").mkdir(parents=True)
        producer_case = make_case(guest_root / "cases/V")
        write(producer_case / "original/retest.json", {"schema": "d7-retest/v1", "test_data_only": True})
        with patch.object(guest, "checked_root", return_value=guest_root):
            wire = guest.collect({"case_id": "V"})
        received = self.base / "received"
        received.mkdir()
        for name, record in wire["files"].items():
            raw = base64.b64decode(record["base64"], validate=True)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), record["sha256"])
            path = received / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        self.assertFalse((received / "cleanup.json").exists())
        result = evaluate_case(received)
        self.assertEqual(result["code"], "confirmed_in_lab", result)
        write(received / "result.json", result)
        bundle = deliver_case(received, self.base / "delivery", {})
        with zipfile.ZipFile(bundle) as archive:
            for name, record in wire["files"].items():
                self.assertEqual(hashlib.sha256(archive.read(name)).hexdigest(), record["sha256"])

    def test_delivery_rejects_casefold_colliding_original_names(self):
        write(self.case / "original/INPUTS/other.json", {"test": True})
        # These names do not collide yet; force two paths with only case changes.
        write(self.case / "original/inputs/other.json", {"test": False})
        # On case-insensitive Windows both writes address one file; a real
        # collision cannot be constructed there and must not be misreported.
        files = [p.relative_to(self.case).as_posix() for p in self.case.rglob("*") if p.is_file()]
        if len(files) == len({name.casefold() for name in files}):
            self.skipTest("filesystem cannot represent casefold collision")
        with self.assertRaisesRegex(DeliveryError, "duplicate_original_reference"):
            deliver_case(self.case, self.base / "delivery", {})

    def test_private_key_material_is_never_exported(self):
        write(self.case / "original/inputs/secret.json", {"private_key": "unit-not-real-secret"})
        with self.assertRaisesRegex(DeliveryError, "concrete_secret_denied"):
            deliver_case(self.case, self.base / "delivery", {})

    def test_saved_result_cannot_change_original_fact_conclusion(self):
        result = evaluate_case(self.case)
        result.update(code="not_detected", verdict="本方法未检出")
        write(self.case / "result.json", result)
        with self.assertRaisesRegex(DeliveryError, "saved_result_does_not_match"):
            deliver_case(self.case, self.base / "delivery", {})


if __name__ == "__main__":
    unittest.main()
