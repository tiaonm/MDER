# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Offline customer-export regressions using only copies of the sealed D13 run.

These tests never launch a target, Docker, helper, or advisory request. Deliberate
negative examples live in temporary derivative folders and leave history intact.
"""
from __future__ import annotations

from io import BytesIO
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from verification import d13_customer_checks as checks
from tools.d13_customer_delivery.export import build

SOURCE = ROOT / checks.DEFAULT_SOURCE


def files(folder):
    return {path.relative_to(folder).as_posix(): path.read_bytes()
            for path in folder.rglob("*") if path.is_file()}


def fingerprint(folder):
    return {name: checks.digest(raw) for name, raw in files(folder).items()}


def write_json(folder, name, value):
    path = folder / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(checks.encoded(value))


def read_json(folder, name):
    return json.loads((folder / name).read_bytes())


def reseal(folder, repair_provenance=True):
    """Repair all public hashes so negative checks exercise evidence semantics."""
    if repair_provenance and (folder / "provenance.json").is_file():
        provenance = read_json(folder, "provenance.json")
        for row in provenance["transformations"]:
            path = folder / row["path"]
            if path.is_file():
                row["output_sha256"] = checks.digest(path.read_bytes())
        write_json(folder, "provenance.json", provenance)
    payload = files(folder)
    payload.pop("manifest.json", None)
    entries = [{"path": name, "sha256": checks.digest(raw), "bytes": len(raw)}
               for name, raw in sorted(payload.items())]
    write_json(folder, "manifest.json", {"schema": "project-check-manifest/v1", "files": entries,
               "file_count": len(entries), "payload_bytes": sum(row["bytes"] for row in entries)})
    with zipfile.ZipFile(Path(str(folder) + ".zip"), "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, raw in sorted(files(folder).items()):
            archive.writestr(name, raw)


class CustomerExportChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.before = fingerprint(SOURCE)
        cls.before_zip = checks.digest(Path(str(SOURCE) + ".zip").read_bytes())
        cls.scratch_parent = ROOT / "runtime/d13/customer-export-checks"
        cls.scratch_parent.mkdir(parents=True, exist_ok=True)
        cls.temp = tempfile.TemporaryDirectory(prefix="offline-", dir=cls.scratch_parent)
        cls.scratch = Path(cls.temp.name).resolve()
        if not cls.scratch.is_relative_to(ROOT.resolve()):
            raise AssertionError("DERIVATIVE_FIXTURE_OUTSIDE_WORKSPACE")
        cls.clean = cls.scratch / "customer"
        # External execution is outside this export/checker's contract. Catch an
        # accidental dependency on it before it can produce a side effect.
        with patch("subprocess.Popen", side_effect=AssertionError("OFFLINE_EXPORT_LAUNCHED_PROCESS")):
            build(ROOT, SOURCE, cls.clean)
        cls.clean_payload = files(cls.clean)

    @classmethod
    def tearDownClass(cls):
        unchanged = fingerprint(SOURCE) == cls.before and checks.digest(Path(str(SOURCE) + ".zip").read_bytes()) == cls.before_zip
        cls.temp.cleanup()
        if not unchanged:
            raise AssertionError("INTERNAL_HISTORY_CHANGED")

    def setUp(self):
        self.destination = self.scratch / self._testMethodName
        shutil.copytree(self.clean, self.destination)
        shutil.copyfile(Path(str(self.clean) + ".zip"), Path(str(self.destination) + ".zip"))

    def verify(self, source=SOURCE):
        return checks.check(ROOT, self.destination, source_folder=source)

    def rejects(self, code=None, source=SOURCE):
        with self.assertRaises((ValueError, KeyError, TypeError, zipfile.BadZipFile)) as caught:
            self.verify(source)
        if code is not None:
            self.assertIn(code, str(caught.exception))

    def change(self, name, mutate):
        value = read_json(self.destination, name)
        mutate(value)
        write_json(self.destination, name, value)
        reseal(self.destination)

    def test_clean_export_binds_actual_scan_and_full_internal_recheck(self):
        result = self.verify()
        self.assertTrue(result["passed"])
        self.assertTrue(result["internal_source"]["recomputed_package_check"])
        self.assertFalse(result["internal_source"]["full_calibration_originals_present_in_customer_package"])
        self.assertEqual(result["internal_source"]["calibration_originals"], 109)
        self.assertEqual(result["quality"]["counts"]["passed"], 24)
        self.assertEqual(result["security"]["roles"], {"runtime": 7, "test": 5, "tooling": 1})
        self.assertEqual(result["security"]["project_exchanges"], 13)
        self.assertEqual(result["security"]["internal_exchanges"], 15)
        self.assertEqual(result["portability"]["archive_sha256"], result["zip"]["archive_sha256"])

    def test_project_source_raw_junit_requests_workers_and_logs_keep_bytes(self):
        source = files(SOURCE)
        protected = [name for name in source if name.startswith("original/source/")
                     or name.endswith((".raw", ".log", "/worker-result.json", "/request.json", "/helper.stdout", "/helper.stderr"))]
        protected = [name for name in protected if not checks.excluded(name)]
        self.assertGreater(len(protected), 50)
        for name in protected + ["original/tests/junit.xml"]:
            self.assertEqual((self.destination / name).read_bytes(), source[name], name)

    def test_missing_raw_response_with_repaired_manifest_rejected(self):
        name = next(name for name in self.clean_payload if name.startswith("original/security/queries/") and name.endswith("/response.raw"))
        (self.destination / name).unlink()
        reseal(self.destination)
        self.rejects("EXACT_PROJECTED_FILE_SET")

    def test_changed_raw_response_with_repaired_all_public_hashes_rejected(self):
        name = next(name for name in self.clean_payload if name.startswith("original/security/queries/") and name.endswith("/response.raw"))
        (self.destination / name).write_bytes(b'{"vulns":[]}\n')
        reseal(self.destination)
        self.rejects("RAW_BYTES_CHANGED")

    def test_changed_request_with_repaired_manifest_rejected(self):
        name = next(name for name in self.clean_payload if name.startswith("original/security/queries/") and name.endswith("/request.json"))
        self.change(name, lambda value: value.update(retry=True))
        self.rejects("RAW_BYTES_CHANGED")

    def test_changed_worker_with_repaired_manifest_rejected(self):
        name = next(name for name in self.clean_payload if name.startswith("original/security/queries/") and name.endswith("/worker-result.json"))
        self.change(name, lambda value: value.update(status=204))
        self.rejects("RAW_BYTES_CHANGED")

    def test_changed_junit_with_repaired_manifest_rejected(self):
        name = "original/tests/junit.xml"
        (self.destination / name).write_bytes((self.destination / name).read_bytes() + b"\n")
        reseal(self.destination)
        self.rejects("RAW_BYTES_CHANGED")

    def test_changed_source_with_repaired_manifest_rejected(self):
        name = "original/source/flaskr/__init__.py"
        (self.destination / name).write_bytes((self.destination / name).read_bytes() + b"\n# derivative\n")
        reseal(self.destination)
        self.rejects("RAW_BYTES_CHANGED")

    def test_summary_cannot_claim_project_credit(self):
        self.change(checks.SUMMARY, lambda value: value.update(applies_to_target=True, target_credit=1))
        self.rejects("JSON_PROJECTION_MISMATCH")

    def test_summary_cannot_replace_calibration_commitment(self):
        self.change(checks.SUMMARY, lambda value: value.update(calibration_evidence_sha256="0" * 64))
        self.rejects("JSON_PROJECTION_MISMATCH")

    def test_summary_json_boolean_cannot_replace_integer_target_credit(self):
        self.change(checks.SUMMARY, lambda value: value.update(target_credit=False))
        self.rejects("JSON_PROJECTION_MISMATCH")

    def test_summary_cannot_point_to_different_internal_archive(self):
        self.change(checks.SUMMARY, lambda value: value.update(internal_archive_sha256="0" * 64))
        self.rejects("JSON_PROJECTION_MISMATCH")

    def test_summary_rejects_reintroduced_oracle(self):
        self.change(checks.SUMMARY, lambda value: value.update(oracle={"fixture_only": True}))
        self.rejects("JSON_PROJECTION_MISMATCH")

    def test_calibration_directory_reintroduced_even_with_hashes_repaired(self):
        name = "original/security/positive/fixture.json"
        write_json(self.destination, name, {"fixture_only": True})
        reseal(self.destination)
        self.rejects("INTERNAL_MATERIAL_PRESENT")

    def test_calibration_filename_reintroduced_outside_original_directory(self):
        write_json(self.destination, "extra/gate-django-fixture.json", {"fixture_only": True})
        reseal(self.destination)
        self.rejects("INTERNAL_MATERIAL_PRESENT")

    def test_removed_host_management_original_cannot_return(self):
        name = "original/tests/container-exited.json"
        (self.destination / name).write_bytes((SOURCE / name).read_bytes())
        reseal(self.destination)
        self.rejects()

    def test_old_execution_backup_cannot_return(self):
        write_json(self.destination, "original/execution/delivery.json", {"fixture_only": True})
        reseal(self.destination)
        self.rejects("INTERNAL_MATERIAL_PRESENT")

    def test_nested_zip_cannot_hide_originals(self):
        body = BytesIO()
        with zipfile.ZipFile(body, "w") as archive:
            archive.writestr("fixture.txt", b"offline fixture")
        (self.destination / "extra.zip").write_bytes(body.getvalue())
        reseal(self.destination)
        self.rejects("HOST_PATH_OR_SHAPE")

    def test_component_and_requests_cannot_be_recounted(self):
        self.change("delivery.json", lambda value: value["security"].update(source_requests=15))
        self.rejects("JSON_PROJECTION_MISMATCH")

    def test_response_helper_state_cannot_be_dropped_with_argv(self):
        name = next(name for name in self.clean_payload if name.startswith("original/security/queries/") and name.endswith("/response.json"))
        self.change(name, lambda value: value["helper"].pop("exit_confirmed"))
        self.rejects("JSON_PROJECTION_MISMATCH")

    def test_process_receipt_cannot_omit_a_project_exchange(self):
        self.change(checks.PROCESSES, lambda value: value["exchanges"].pop())
        self.rejects("JSON_PROJECTION_MISMATCH")

    def test_nested_host_path_is_scanned_in_json_value(self):
        self.change(checks.SUMMARY, lambda value: value.update(unexpected={"deep": [{"path": "C:/Users/offline-fixture/file"}]}))
        self.rejects("HOST_PATH_OR_SHAPE")

    def test_host_path_is_scanned_inside_json_encoded_string(self):
        self.change(checks.SUMMARY, lambda value: value.update(unexpected=json.dumps({"path": "/home/offline-fixture/file"})))
        self.rejects("HOST_PATH_OR_SHAPE")

    def test_host_path_is_scanned_in_json_key(self):
        self.change(checks.SUMMARY, lambda value: value.update({"/Users/offline-fixture/file": "fixture"}))
        self.rejects("HOST_PATH_OR_SHAPE")

    def test_container_summary_cannot_self_assert_different_observation(self):
        self.change(checks.CONTAINER, lambda value: value["isolation"].update(memory_bytes=1024))
        self.rejects("JSON_PROJECTION_MISMATCH")

    def test_source_binding_cannot_drop_other_status_fields(self):
        self.change(checks.BINDING, lambda value: value.pop("image_id"))
        self.rejects("JSON_PROJECTION_MISMATCH")

    def test_excluded_group_digest_is_recomputed_from_internal_originals(self):
        self.change("provenance.json", lambda value: value["excluded_members"][0].update(manifest_sha256="0" * 64))
        self.rejects("EXCLUDED_SOURCE_DIGEST")

    def test_copy_provenance_cannot_point_to_another_original(self):
        def mutate(value):
            row = next(row for row in value["transformations"] if row["kind"] == "copy")
            row["source_sha256"] = "0" * 64
        self.change("provenance.json", mutate)
        self.rejects("TRANSFORMATION_SOURCE")

    def test_provenance_unknown_fields_cannot_carry_internal_material(self):
        self.change("provenance.json", lambda value: value.update(unexpected={"fixture_only": True}))
        self.rejects("PROVENANCE_FIELDS_INVALID")

    def test_report_missing_relative_target_is_rejected(self):
        with (self.destination / "report.md").open("ab") as output:
            output.write(b"\n[offline fixture](missing-evidence.json)\n")
        reseal(self.destination)
        self.rejects("FILE_LINK_MISSING")

    def test_report_test_count_cannot_change_with_public_hashes_repaired(self):
        path = self.destination / "report.md"
        path.write_text(path.read_text(encoding="utf-8").replace("24通过", "25通过", 1), encoding="utf-8")
        reseal(self.destination)
        self.rejects("REPORT_TEST_COUNTS_MISMATCH")

    def test_report_component_conclusion_cannot_change_with_public_hashes_repaired(self):
        path = self.destination / "report.md"
        path.write_text(path.read_text(encoding="utf-8").replace("| pip | 25.0.1 | tooling | 命中 |", "| pip | 25.0.1 | tooling | 未命中 |", 1), encoding="utf-8")
        reseal(self.destination)
        self.rejects("REPORT_COMPONENT_CONCLUSION_MISMATCH")

    def test_report_escape_relative_link_is_rejected(self):
        with (self.destination / "report.md").open("ab") as output:
            output.write(b"\n[offline fixture](../outside-fixture.json)\n")
        reseal(self.destination)
        self.rejects("FILE_LINK_OUTSIDE_PACKAGE")

    def test_actual_zip_cannot_disagree_with_folder(self):
        with zipfile.ZipFile(Path(str(self.destination) + ".zip"), "a") as archive:
            archive.writestr("fixture.json", b"{}")
        self.rejects("ZIP_FOLDER_FILE_SET_MISMATCH")

    def test_summary_and_existing_pass_receipt_do_not_replace_internal_recheck(self):
        with patch.object(checks.internal, "check", side_effect=ValueError("FULL_INTERNAL_RECHECK_REQUIRED")) as verify:
            self.rejects("FULL_INTERNAL_RECHECK_REQUIRED")
            verify.assert_called_once()

    def test_missing_internal_calibration_cannot_be_covered_by_public_summary(self):
        derivative = self.scratch / "internal-missing-calibration"
        shutil.copytree(SOURCE, derivative)
        name = next(name for name in self.before if name.startswith("original/security/positive/") and name.endswith("/response.raw"))
        (derivative / name).unlink()
        reseal(derivative, repair_provenance=False)
        self.rejects(source=derivative)

    def test_internal_calibration_raw_change_cannot_be_covered_by_repaired_manifest(self):
        derivative = self.scratch / "internal-changed-calibration"
        shutil.copytree(SOURCE, derivative)
        name = next(name for name in self.before if name.startswith("original/security/positive/") and name.endswith("/response.raw"))
        (derivative / name).write_bytes(b"{}")
        reseal(derivative, repair_provenance=False)
        self.rejects(source=derivative)

    def test_duplicate_delivery_json_key_cannot_disappear_during_parse(self):
        path = self.destination / "delivery.json"
        raw = path.read_text(encoding="utf-8")
        path.write_text(raw.replace('{', '{"fixture_duplicate":1,"fixture_duplicate":2,', 1), encoding="utf-8")
        reseal(self.destination)
        self.rejects("HOST_PATH_OR_SHAPE")


if __name__ == "__main__":
    unittest.main(verbosity=2)
