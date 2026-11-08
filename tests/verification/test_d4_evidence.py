# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D4 local evidence integrity checks; no DB, target, or network operations."""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "platform/src"))
from quality_platform import d4_evidence
from quality_platform.d4_evidence import D4EvidenceStore, EvidenceError


def subject():
    return {**{key: str(uuid4()) for key in d4_evidence.UUID_FIELDS},
            "driver_revision": "frozen-d4-driver", "received_at": "2026-10-22T14:00:00Z",
            "execution_platform_version": "0.4.0rc1"}


def payloads(binding, kind="pytest", *, xml=True):
    task = binding["task_id"]
    result = {task + "/observation.json": b'{"observation":"error"}\n'}
    if kind == "pytest":
        result.update({task + "/pytest/stdout.log": b"original stdout\n",
                       task + "/pytest/stderr.log": b"original stderr\n",
                       task + "/pytest/execution.json": b'{"exit_code":0}\n'})
        if xml:
            result[task + "/pytest/junit.xml"] = b'<testsuites><testsuite><testcase name="one"/></testsuite></testsuites>'
    else:
        for name in ("request.json", "response.json", "meta.json"):
            result[task + "/first/" + name] = b"{}\n"
        result[task + "/first/body.sha256"] = hashlib.sha256(b"actual response").hexdigest().encode() + b"\n"
        if kind == "openapi":
            result[task + "/contract/source.yaml"] = b"openapi: 3.0.3\n"
    return result


def reference(staged):
    return {key: staged[key] for key in ("manifest_ref", "manifest_sha256")}


class D4EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="d4-evidence-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.store = D4EvidenceStore(self.base / "store")
        self.binding = subject()

    def assert_rejected(self, call, code):
        with self.assertRaises(EvidenceError) as caught:
            call()
        self.assertEqual(caught.exception.code, code)

    def test_roundtrip_preserves_actual_bytes_and_only_relative_reference(self):
        files = payloads(self.binding)
        staged = self.store.stage("pytest", self.binding, files)
        self.assertEqual(set(staged), {"stage_id", "manifest_ref", "manifest_sha256"})
        self.assertFalse(self.store.verify(staged)["available"])
        self.assertFalse(self.store.verify(reference(staged))["available"])
        finished = self.store.finish(staged)
        self.assertEqual(set(finished), {"manifest_ref", "manifest_sha256"})
        self.assertNotIn(str(self.base), json.dumps(finished))
        verified = self.store.verify(finished, expected_subject=self.binding)
        self.assertTrue(verified["available"])
        self.assertEqual(verified["placement"], "placed")
        self.assertNotIn("committed", verified)
        self.assertFalse((self.store.staging / staged["stage_id"]).exists())
        for entry in verified["files"]:
            self.assertEqual((self.store.final / self.binding["run_id"] / entry["path"]).read_bytes(), files[entry["path"]])
            self.assertEqual(entry["sha256"], hashlib.sha256(files[entry["path"]]).hexdigest())

    def test_missing_or_damaged_xml_and_non_utf8_logs_retain_failure_evidence(self):
        files = payloads(self.binding, xml=False)
        files[self.binding["task_id"] + "/pytest/stderr.log"] = b"\xff\x00original error"
        ref = self.store.finish(self.store.stage("pytest", self.binding, files))
        self.assertTrue(self.store.verify(ref)["available"])
        self.assertFalse(any(item["path"].endswith("junit.xml") for item in self.store.verify(ref)["files"]))
        second = subject()
        corrupt = payloads(second)
        corrupt[second["task_id"] + "/pytest/junit.xml"] = b"<broken XML"
        second_ref = self.store.finish(self.store.stage("pytest", second, corrupt))
        self.assertTrue(self.store.verify(second_ref)["available"])

    def test_openapi_and_flow_keep_complete_http_groups_without_health_assumptions(self):
        for kind in ("openapi", "flow"):
            with self.subTest(kind=kind):
                binding = subject()
                ref = self.store.finish(self.store.stage(kind, binding, payloads(binding, kind)))
                result = self.store.verify(ref)
                self.assertTrue(result["available"])
                self.assertEqual(result["manifest"]["kind"], kind)

    def test_no_request_fact_does_not_cause_fake_http_or_xml_files(self):
        files = {self.binding["task_id"] + "/observation.json": b'{"reason":"not_started"}'}
        ref = self.store.finish(self.store.stage("flow", self.binding, files))
        verified = self.store.verify(ref)
        self.assertEqual(len(verified["files"]), 1)
        self.assertTrue(verified["available"])

    def test_subject_fields_are_exact_canonical_and_timezone_aware(self):
        for update, code in (({"extra": True}, "D4_EVIDENCE_SUBJECT_FIELDS_INVALID"),
                             ({"run_id": "not-a-uuid"}, "D4_EVIDENCE_SUBJECT_INVALID"),
                             ({"received_at": "2026-10-22T14:00:00"}, "D4_EVIDENCE_RECEIVED_AT_INVALID"),
                             ({"received_at": "2026-02-30T14:00:00Z"}, "D4_EVIDENCE_RECEIVED_AT_INVALID"),
                             ({"driver_revision": "bad\nvalue"}, "D4_EVIDENCE_DRIVER_REVISION_INVALID"),
                             ({"execution_platform_version": "latest"}, "D4_EVIDENCE_EXECUTION_VERSION_INVALID")):
            with self.subTest(update=update):
                binding = {**self.binding, **update}
                self.assert_rejected(lambda: self.store.stage("pytest", binding, payloads(binding)), code)
        incomplete = dict(self.binding)
        incomplete.pop("scope_id")
        self.assert_rejected(lambda: self.store.stage("pytest", incomplete, payloads(self.binding)), "D4_EVIDENCE_SUBJECT_FIELDS_INVALID")

    def test_absolute_escape_windows_drive_and_hidden_payloads_are_rejected(self):
        for path in ("/tmp/escape", "../escape", "C:/outside.txt", self.binding["task_id"] + "/../escape",
                     self.binding["task_id"] + "/.secret", self.binding["task_id"] + "\\pytest\\stdout.log",
                     self.binding["task_id"] + "//pytest/stdout.log"):
            with self.subTest(path=path):
                files = payloads(self.binding)
                files[path] = b"no"
                with self.assertRaises(EvidenceError):
                    self.store.stage("pytest", self.binding, files)
        self.assertEqual(list(self.store.staging.iterdir()), [])

    def test_case_collisions_missing_group_and_cross_task_are_rejected(self):
        files = payloads(self.binding, "flow")
        for path, raw in list(files.items()):
            if "/first/" in path:
                files[path.replace("/first/", "/First/")] = raw
        self.assert_rejected(lambda: self.store.stage("flow", self.binding, files), "D4_EVIDENCE_CASE_COLLISION")
        files = payloads(self.binding, "flow")
        files.pop(self.binding["task_id"] + "/first/meta.json")
        self.assert_rejected(lambda: self.store.stage("flow", self.binding, files), "D4_EVIDENCE_HTTP_FILE_SET_INVALID")
        files = payloads(self.binding)
        files[str(uuid4()) + "/pytest/stdout.log"] = b"cross task"
        self.assert_rejected(lambda: self.store.stage("pytest", self.binding, files), "D4_EVIDENCE_TASK_PATH_MISMATCH")

    def test_reserved_windows_step_ids_and_wrong_kind_files_are_rejected(self):
        files = {path.replace("/first/", "/CON/"): raw for path, raw in payloads(self.binding, "flow").items()}
        self.assert_rejected(lambda: self.store.stage("flow", self.binding, files), "D4_EVIDENCE_STEP_ID_INVALID")
        self.assert_rejected(lambda: self.store.stage("flow", self.binding, payloads(self.binding)), "D4_EVIDENCE_FILE_SHAPE_INVALID")
        self.assert_rejected(lambda: self.store.stage("arbitrary", self.binding, payloads(self.binding)), "D4_EVIDENCE_KIND_INVALID")

    def test_observation_and_pytest_logs_exit_facts_are_mandatory(self):
        files = payloads(self.binding)
        files.pop(self.binding["task_id"] + "/observation.json")
        self.assert_rejected(lambda: self.store.stage("pytest", self.binding, files), "D4_EVIDENCE_OBSERVATION_REQUIRED")
        files = payloads(self.binding)
        files.pop(self.binding["task_id"] + "/pytest/execution.json")
        self.assert_rejected(lambda: self.store.stage("pytest", self.binding, files), "D4_EVIDENCE_PYTEST_FILES_REQUIRED")

    def test_contract_original_format_is_retained_but_two_sources_are_not_ambiguous(self):
        files = payloads(self.binding, "openapi")
        files[self.binding["task_id"] + "/contract/source.json"] = b'{"openapi":"3.0.3"}'
        self.assert_rejected(lambda: self.store.stage("openapi", self.binding, files), "D4_EVIDENCE_CONTRACT_SOURCE_COLLISION")

    def test_non_bytes_per_file_and_total_limits_are_checked_before_writing(self):
        files = payloads(self.binding)
        files[self.binding["task_id"] + "/pytest/stdout.log"] = "text"
        self.assert_rejected(lambda: self.store.stage("pytest", self.binding, files), "D4_EVIDENCE_FILE_BYTES_REQUIRED")
        files[self.binding["task_id"] + "/pytest/stdout.log"] = b"x" * (2 * 1024 * 1024 + 1)
        self.assert_rejected(lambda: self.store.stage("pytest", self.binding, files), "D4_EVIDENCE_FILE_BYTES_LIMIT")
        files = payloads(self.binding)
        for name in ("junit.xml", "stdout.log", "stderr.log", "execution.json"):
            files[self.binding["task_id"] + "/pytest/" + name] = b"x" * (2 * 1024 * 1024)
        self.assert_rejected(lambda: self.store.stage("pytest", self.binding, files), "D4_EVIDENCE_TOTAL_BYTES_LIMIT")
        self.assertEqual(list(self.store.staging.iterdir()), [])

    def test_file_count_limit_includes_manifest(self):
        task = self.binding["task_id"]
        files = {task + "/observation.json": b"{}"}
        for index in range(32):
            for name in ("request.json", "response.json", "body.sha256", "meta.json"):
                files[f"{task}/step{index}/{name}"] = b""
        self.assert_rejected(lambda: self.store.stage("flow", self.binding, files), "D4_EVIDENCE_FILE_COUNT_LIMIT")

    def test_exact_single_file_byte_limit_is_retained_and_verified(self):
        files = payloads(self.binding)
        path = self.binding["task_id"] + "/pytest/stdout.log"
        files[path] = b"x" * (2 * 1024 * 1024)
        ref = self.store.finish(self.store.stage("pytest", self.binding, files))
        verified = self.store.verify(ref)
        self.assertTrue(verified["available"])
        entry = next(entry for entry in verified["files"] if entry["path"] == path)
        self.assertEqual(entry["size_bytes"], 2 * 1024 * 1024)
        self.assertEqual(entry["sha256"], hashlib.sha256(files[path]).hexdigest())

    def test_duplicate_manifest_keys_are_rejected_even_with_matching_new_digest(self):
        ref = self.store.finish(self.store.stage("pytest", self.binding, payloads(self.binding)))
        path = self.store.final / self.binding["run_id"] / "manifest.json"
        raw = path.read_bytes().replace(b'{\n', b'{\n  "schema": "d4-evidence-manifest/v1",\n', 1)
        path.write_bytes(raw)
        forged = {**ref, "manifest_sha256": hashlib.sha256(raw).hexdigest()}
        self.assertEqual(self.store.verify(forged)["reason"], "D4_EVIDENCE_MANIFEST_INVALID")

    def test_staged_file_tampering_prevents_placement(self):
        staged = self.store.stage("pytest", self.binding, payloads(self.binding))
        folder = self.store.staging / staged["stage_id"]
        (folder / self.binding["task_id"] / "pytest/stdout.log").write_bytes(b"changed")
        self.assert_rejected(lambda: self.store.finish(staged), "EVIDENCE_FILE_DIGEST_MISMATCH")
        self.assertFalse((self.store.final / self.binding["run_id"]).exists())

    def test_final_file_or_manifest_tampering_is_unavailable(self):
        ref = self.store.finish(self.store.stage("pytest", self.binding, payloads(self.binding)))
        folder = self.store.final / self.binding["run_id"]
        output = folder / self.binding["task_id"] / "pytest/stdout.log"
        output.write_bytes(b"tampered")
        self.assertEqual(self.store.verify(ref)["reason"], "EVIDENCE_FILE_DIGEST_MISMATCH")
        manifest = folder / "manifest.json"
        manifest.write_bytes(manifest.read_bytes() + b" ")
        self.assertEqual(self.store.verify(ref)["reason"], "EVIDENCE_MANIFEST_DIGEST_MISMATCH")

    def test_hidden_file_or_extra_directory_is_not_silently_ignored(self):
        ref = self.store.finish(self.store.stage("pytest", self.binding, payloads(self.binding)))
        folder = self.store.final / self.binding["run_id"]
        hidden = folder / ".hidden"
        hidden.write_bytes(b"unexpected")
        self.assertEqual(self.store.verify(ref)["reason"], "EVIDENCE_FILE_SET_INVALID")
        hidden.unlink()
        (folder / "extra").mkdir()
        self.assertEqual(self.store.verify(ref)["reason"], "EVIDENCE_FILE_SET_INVALID")

    def test_replay_collision_never_changes_original_bytes(self):
        original = self.store.stage("pytest", self.binding, payloads(self.binding))
        collision = self.store.stage("pytest", self.binding, payloads(self.binding))
        ref = self.store.finish(original)
        folder = self.store.final / self.binding["run_id"]
        before = {path.relative_to(folder).as_posix(): path.read_bytes() for path in folder.rglob("*") if path.is_file()}
        self.assert_rejected(lambda: self.store.finish(collision), "EVIDENCE_OVERWRITE_DENIED")
        self.assert_rejected(lambda: self.store.finish(original), "EVIDENCE_OVERWRITE_DENIED")
        self.assert_rejected(lambda: self.store.stage("pytest", self.binding, payloads(self.binding)), "EVIDENCE_OVERWRITE_DENIED")
        after = {path.relative_to(folder).as_posix(): path.read_bytes() for path in folder.rglob("*") if path.is_file()}
        self.assertEqual(before, after)
        self.assertTrue(self.store.verify(ref)["available"])

    def test_destination_created_at_atomic_move_cannot_be_replaced(self):
        staged = self.store.stage("pytest", self.binding, payloads(self.binding))
        atomic = d4_evidence._atomic_move_noreplace

        def arrive_after_precheck(source, destination):
            destination.mkdir()  # An empty directory is also owned prior state.
            atomic(source, destination)

        with patch.object(d4_evidence, "_atomic_move_noreplace", side_effect=arrive_after_precheck):
            self.assert_rejected(lambda: self.store.finish(staged), "EVIDENCE_OVERWRITE_DENIED")
        self.assertEqual(list((self.store.final / self.binding["run_id"]).iterdir()), [])
        self.assertTrue((self.store.staging / staged["stage_id"]).exists())

    def test_expected_scope_binding_is_checked_and_reference_cannot_be_host_path(self):
        ref = self.store.finish(self.store.stage("pytest", self.binding, payloads(self.binding)))
        other = {**self.binding, "scope_id": str(uuid4())}
        self.assertEqual(self.store.verify(ref, expected_subject=other)["reason"], "D4_EVIDENCE_SUBJECT_MISMATCH")
        for bad in ({**ref, "manifest_ref": str(self.store.final / self.binding["run_id"] / "manifest.json")},
                    {**ref, "manifest_ref": "staging/" + self.binding["run_id"] + "/manifest.json"},
                    {**ref, "manifest_ref": "evidence/../manifest.json"}, {**ref, "committed": True}):
            self.assertFalse(self.store.verify(bad)["available"])

    def test_manifest_subject_cannot_be_rebound_to_other_run(self):
        ref = self.store.finish(self.store.stage("pytest", self.binding, payloads(self.binding)))
        path = self.store.final / self.binding["run_id"] / "manifest.json"
        manifest = json.loads(path.read_bytes())
        manifest["subject"]["run_id"] = str(uuid4())
        raw = json.dumps(manifest).encode()
        path.write_bytes(raw)
        forged = {**ref, "manifest_sha256": hashlib.sha256(raw).hexdigest()}
        self.assertEqual(self.store.verify(forged)["reason"], "D4_EVIDENCE_SUBJECT_MISMATCH")

    def test_actual_symlink_is_rejected_when_supported(self):
        external = self.base / "outside"
        external.mkdir()
        link = self.base / "linked-store"
        try:
            link.symlink_to(external, target_is_directory=True)
        except OSError as exc:
            self.skipTest("OS did not grant symlink creation: " + str(exc))
        self.assert_rejected(lambda: D4EvidenceStore(link), "EVIDENCE_LINK_DENIED")

    def test_actual_payload_symlink_is_rejected_when_supported(self):
        staged = self.store.stage("pytest", self.binding, payloads(self.binding))
        folder = self.store.staging / staged["stage_id"]
        output = folder / self.binding["task_id"] / "pytest/stdout.log"
        external = self.base / "external.log"
        external.write_bytes(output.read_bytes())
        output.unlink()
        try:
            output.symlink_to(external)
        except OSError as exc:
            self.skipTest("OS did not grant symlink creation: " + str(exc))
        self.assert_rejected(lambda: self.store.finish(staged), "EVIDENCE_LINK_DENIED")

    def test_actual_hardlink_does_not_become_mutable_alias_for_placed_bytes(self):
        ref = self.store.finish(self.store.stage("pytest", self.binding, payloads(self.binding)))
        output = self.store.final / self.binding["run_id"] / self.binding["task_id"] / "pytest/stdout.log"
        alias = self.base / "alias.log"
        try:
            os.link(output, alias)
        except OSError as exc:
            self.skipTest("OS did not permit hardlink creation: " + str(exc))
        self.assertFalse(self.store.verify(ref)["available"])

    def test_store_cannot_contain_or_be_within_platform_release(self):
        release = Path(d4_evidence.__file__).resolve().parents[2]
        self.assert_rejected(lambda: D4EvidenceStore(release / "not-created"), "EVIDENCE_ROOT_MUST_BE_OUTSIDE_RELEASE")
        self.assert_rejected(lambda: D4EvidenceStore(release.parent), "EVIDENCE_ROOT_MUST_BE_OUTSIDE_RELEASE")


if __name__ == "__main__":
    unittest.main(verbosity=2)
