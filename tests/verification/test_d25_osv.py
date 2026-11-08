"""User-run engineering cases. No engine, network, database or service launch."""
import json
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from product_console.store import StoreError
from product_console.security import contracts as c
from product_console.security.adapters.osv import (COMPATIBILITY_POLICY, OSVAdapter, OSVExecutionError,
                                                  prepare_engine_input, select_inputs, strict_json)
from product_console.security import task_records as records
from product_console.security.osv_tool import inspect as tool_status


def source(path, raw):
    return {"path": path, "bytes": len(raw), "sha256": c.digest(raw)}


class OSVContractTests(unittest.TestCase):
    def artifact(self, *, vulnerabilities=False, code=None):
        work = Path(tempfile.gettempdir()) / "d25-contract-input"
        entry = source("requirements.txt", b"Django==4.1.7\n")
        package = {"package": {"name": "Django", "version": "4.1.7", "ecosystem": "PyPI"}}
        if vulnerabilities:
            package["vulnerabilities"] = [{"id": "TEST-ADVISORY-1", "summary": "fixture only", "aliases": ["TEST-ALIAS"]}]
        data = {"results": [{"source": {"path": str(work / "requirements.txt"), "type": "lockfile"}, "packages": [package]}]}
        return {"stdout": json.dumps(data).encode(), "work": work, "inputs": [entry],
                "exit_code": (1 if vulnerabilities else 0) if code is None else code, "gaps": []}

    def test_pinned_requirements_are_admitted(self):
        raw = b"Django==4.1.7\n"
        entries, gaps = select_inputs({"files": [source("requirements.txt", raw)]}, lambda _: raw)
        self.assertEqual(len(entries), 1)
        self.assertEqual(gaps, [])

    def test_bare_requirement_retains_gap_without_install(self):
        raw = b"Django==4.1.7\ncrispy_bootstrap4\n"
        entries, gaps = select_inputs({"files": [source("requirements.txt", raw)]}, lambda _: raw)
        self.assertEqual(len(entries), 1)
        self.assertTrue(any(":2" in gap for gap in gaps))

    def test_only_unpinned_requirements_cannot_produce_zero_results(self):
        raw = b"Django\n"
        with self.assertRaises(StoreError): select_inputs({"files": [source("requirements.txt", raw)]}, lambda _: raw)

    def test_remote_or_include_requirement_is_not_followed(self):
        for raw in (b"-r other.txt\n", b"name @ https://example.invalid/x\n", b"Django>=4\n"):
            with self.subTest(raw=raw), self.assertRaises(StoreError):
                select_inputs({"files": [source("requirements.txt", raw)]}, lambda _: raw)

    def test_unknown_lockfile_version_is_not_guessed(self):
        raw = b'{"lockfileVersion":99}'
        with self.assertRaises(StoreError): select_inputs({"files": [source("package-lock.json", raw)]}, lambda _: raw)

    def test_boolean_lockfile_version_is_rejected(self):
        raw = b'{"lockfileVersion":true}'
        with self.assertRaises(StoreError): select_inputs({"files": [source("package-lock.json", raw)]}, lambda _: raw)

    def test_duplicate_json_keys_are_rejected(self):
        with self.assertRaises(ValueError): strict_json(b'{"results":[],"results":[]}')

    def test_no_match_preserves_package_denominator(self):
        result = OSVAdapter().parse(self.artifact())
        self.assertEqual(result["package_count"], 1)
        self.assertEqual(result["observation_count"], 0)
        self.assertIn("不等于", result["conclusion"])

    def test_exit_one_with_advisory_is_not_execution_error(self):
        result = OSVAdapter().parse(self.artifact(vulnerabilities=True))
        self.assertEqual(result["observation_count"], 1)
        self.assertIn("候选", result["observations"][0]["classification"])

    def test_error_exit_cannot_be_parsed_as_success(self):
        with self.assertRaises(ValueError): OSVAdapter().parse(self.artifact(code=128))

    def test_exit_one_without_advisory_is_inconsistent(self):
        with self.assertRaises(ValueError): OSVAdapter().parse(self.artifact(code=1))

    def test_empty_results_are_not_zero_vulnerability_success(self):
        item = self.artifact(); item["stdout"] = b'{"results":[]}'
        with self.assertRaises(ValueError): OSVAdapter().parse(item)

    def test_foreign_source_cannot_join_result(self):
        item = self.artifact(); value = json.loads(item["stdout"])
        value["results"][0]["source"]["path"] = str(item["work"] / "another.txt")
        item["stdout"] = json.dumps(value).encode()
        with self.assertRaises(ValueError): OSVAdapter().parse(item)

    def test_partial_input_is_not_complete_coverage(self):
        item = self.artifact(); item["gaps"] = ["unlocked declaration"]
        self.assertEqual(OSVAdapter().parse(item)["analysis_state"], "selected_inputs_partial")

    def test_platform_arguments_do_not_enable_fix_or_call_analysis(self):
        args = OSVAdapter().arguments(Path("C:/task"), [source("requirements.txt", b"x")])
        self.assertEqual(args[:2], ["scan", "source"])
        self.assertIn("--no-resolve", args)
        self.assertIn("--no-call-analysis=rust", args)
        self.assertTrue(any(arg.startswith("--lockfile=:") for arg in args))
        self.assertNotIn("fix", args)

    def test_stop_request_alone_retains_responsibility(self):
        with tempfile.TemporaryDirectory() as root:
            folder = records.folder(root, "st-" + "a" * 32)
            folder.mkdir(parents=True)
            records.append(folder, {"id": folder.name, "status": "running", "cancel_requested": True, "cleanup_state": "pending"})
            self.assertTrue(records.has_retained_responsibility(root))

    def test_terminal_state_requires_cleanup_fact(self):
        with tempfile.TemporaryDirectory() as root:
            folder = records.folder(root, "st-" + "a" * 32); folder.mkdir(parents=True)
            state = records.append(folder, {"id": folder.name, "status": "failed", "cleanup_state": "unknown"})
            self.assertTrue(records.has_retained_responsibility(root))
            records.append(folder, state, cleanup_state="released_evidence_retained")
            self.assertTrue(records.has_retained_responsibility(root))

    def test_release_requires_matching_original_receipt(self):
        with tempfile.TemporaryDirectory() as root:
            folder = records.folder(root, "st-" + "a" * 32); folder.mkdir(parents=True)
            receipt = {"task_id": folder.name, "exit_confirmed": True, "cleanup_state": "released_evidence_retained",
                       "job_name": "fixture-job", "process": None}
            raw = c.encoded(receipt); (folder / "process-receipt.json").write_bytes(raw)
            records.append(folder, {"id": folder.name, "status": "failed", "exit_confirmed": True,
                "cleanup_state": "released_evidence_retained", "job_name": "fixture-job", "process": None,
                "artifacts": {"process-receipt.json": {"bytes": len(raw), "sha256": c.digest(raw)}}})
            self.assertFalse(records.has_retained_responsibility(root))
            (folder / "process-receipt.json").write_bytes(b"changed")
            self.assertTrue(records.has_retained_responsibility(root))

    def test_missing_task_event_does_not_release_responsibility(self):
        with tempfile.TemporaryDirectory() as root:
            records.folder(root, "st-" + "a" * 32).mkdir(parents=True)
            self.assertTrue(records.has_retained_responsibility(root))

    def test_missing_tool_is_not_ready(self):
        with tempfile.TemporaryDirectory() as root:
            self.assertFalse(tool_status(root)["ready"])


class OSVCompatibilityRepairTests(unittest.TestCase):
    """Repair fixtures only; these are not actual OSV execution evidence."""

    def legacy(self):
        return {"name": "fixture", "lockfileVersion": 1, "dependencies": {"npm": {
            "version": "5.6.0", "resolved": "https://registry.example.invalid/npm.tgz",
            "dependencies": {"dezalgo": {"version": "1.0.3", "resolved": False,
                "integrity": "fixture-integrity", "dev": True, "requires": {"asap": "^2.0.0"}}}}}}

    def derive(self, value):
        raw = json.dumps(value).encode()
        entry = source("package-lock.json", raw)
        derived, changes = prepare_engine_input(entry, raw)
        return raw, entry, derived, changes

    def test_nested_false_changes_only_resolved_metadata(self):
        original = self.legacy()
        raw, entry, derived, changes = self.derive(original)
        expected = self.legacy()
        del expected["dependencies"]["npm"]["dependencies"]["dezalgo"]["resolved"]
        self.assertEqual(strict_json(derived), expected)
        self.assertIs(original["dependencies"]["npm"]["dependencies"]["dezalgo"]["resolved"], False)
        self.assertEqual(entry["sha256"], c.digest(raw))
        self.assertNotEqual(entry["sha256"], c.digest(derived))
        self.assertEqual(changes, [{"pointer": "/dependencies/npm/dependencies/dezalgo/resolved",
                                   "operation": "remove", "original_value": False}])

    def test_normal_lock_keeps_exact_bytes(self):
        raw = b'{ "lockfileVersion": 1, "dependencies": {"x":{"version":"1.0.0","resolved":"https://example.invalid/x"}}}\n'
        self.assertEqual(prepare_engine_input(source("package-lock.json", raw), raw), (raw, []))

    def test_requirements_keep_exact_bytes(self):
        raw = b"Django==4.1.7\ncrispy_bootstrap4\n"
        self.assertEqual(prepare_engine_input(source("requirements.txt", raw), raw), (raw, []))

    def test_changed_source_identity_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "IDENTITY_CHANGED"):
            prepare_engine_input(source("package-lock.json", b"original"), b"changed")

    def test_other_resolved_types_are_not_silently_repaired(self):
        for bad in (True, 0, 1, [], {}):
            value = self.legacy()
            value["dependencies"]["npm"]["dependencies"]["dezalgo"]["resolved"] = bad
            with self.subTest(value=bad), self.assertRaisesRegex(ValueError, "RESOLVED_TYPE"):
                self.derive(value)

    def test_v2_v3_package_dependency_strings_and_pointer_escaping(self):
        for version in (2, 3):
            value = {"lockfileVersion": version, "packages": {"node_modules/@scope/x~y": {
                "version": "1.0.0", "resolved": False, "dependencies": {"nested": "^2.0.0"}}}}
            with self.subTest(version=version):
                _, _, derived, changes = self.derive(value)
                self.assertEqual(strict_json(derived)["packages"]["node_modules/@scope/x~y"]["dependencies"], {"nested": "^2.0.0"})
                self.assertEqual(changes[0]["pointer"], "/packages/node_modules~1@scope~1x~0y/resolved")

    def test_unrelated_resolved_fields_are_not_changed(self):
        value = {"lockfileVersion": 1, "metadata": {"resolved": False}}
        raw, _, derived, changes = self.derive(value)
        self.assertEqual(derived, raw)
        self.assertEqual(changes, [])

    def test_compatibility_is_disclosed_before_start(self):
        raw, entry, _, _ = self.derive(self.legacy())
        spec = OSVAdapter().prepare({}, {"snapshot": {"files": [entry]}, "reader": lambda _: raw})
        self.assertEqual(spec["schema"], "osv-specification/v2")
        self.assertEqual(spec["adapter_version"], "osv-adapter/v2")
        self.assertEqual(spec["compatibility_policy"], COMPATIBILITY_POLICY)
        self.assertEqual(spec["inputs"], [entry])
        self.assertTrue(any("resolved:false" in text for text in spec["gaps"]))

    def test_registry_uses_same_descriptor_as_adapter(self):
        from product_console.security.catalog import default_registry
        descriptor, _, adapter = default_registry().get("osv-scanner")
        self.assertEqual(descriptor, adapter.descriptor)

    def test_empty_output_error_prioritizes_engine_reason(self):
        item = OSVContractTests().artifact(code=127)
        item["stdout"] = b""
        item["stderr"] = b"Error during extraction: file: could not extract: json: cannot unmarshal bool into Go struct field .resolved of type string\nextraction failed on specified lockfile\n"
        with self.assertRaises(OSVExecutionError) as caught:
            OSVAdapter().parse(item)
        self.assertIn("127", str(caught.exception))
        self.assertIn("cannot unmarshal bool", str(caught.exception))
        self.assertIn("stderr.log", str(caught.exception))
        self.assertNotIn("JSONDecodeError", str(caught.exception))

    def test_non_success_exit_cannot_hide_behind_valid_json(self):
        with self.assertRaises(OSVExecutionError):
            OSVAdapter().parse(OSVContractTests().artifact(code=127))

    def test_empty_success_and_bad_json_have_clear_errors(self):
        for raw, expected in ((b"  \n", "没有生成JSON"), (b"not-json", "不是有效的结果JSON")):
            item = OSVContractTests().artifact()
            item["stdout"] = raw
            with self.subTest(raw=raw), self.assertRaises(OSVExecutionError) as caught:
                OSVAdapter().parse(item)
            self.assertIn(expected, str(caught.exception))

    def test_diagnostic_is_bounded_and_has_no_terminal_escapes(self):
        item = OSVContractTests().artifact(code=127)
        item["stderr"] = b"\x1b[31mError during extraction: could not extract: " + b"x" * 20000 + b"\x1b[0m"
        with self.assertRaises(OSVExecutionError) as caught:
            OSVAdapter().parse(item)
        self.assertLess(len(str(caught.exception)), 1600)
        self.assertNotIn("\x1b", str(caught.exception))

    def test_derived_result_still_binds_original_source_hash(self):
        raw, entry, _, _ = self.derive(self.legacy())
        item = OSVContractTests().artifact()
        engine_path = item["work"] / "engine-inputs/package-lock.json"
        item["engine_paths"] = {"package-lock.json": engine_path}
        item["inputs"] = [entry]
        item["gaps"] = ["resolved:false compatibility metadata gap"]
        item["stdout"] = c.encoded({"results": [{"source": {"path": str(engine_path), "type": "lockfile"},
            "packages": [{"package": {"name": "dezalgo", "version": "1.0.3", "ecosystem": "npm"}}]}]})
        result = OSVAdapter().parse(item)
        self.assertEqual(result["packages"][0]["source"]["sha256"], c.digest(raw))
        self.assertEqual(result["analysis_state"], "selected_inputs_partial")

    def test_worker_records_original_and_derived_before_any_process(self):
        from product_console.security.tasks import SecurityTasks
        raw, entry, derived, _ = self.derive(self.legacy())
        with tempfile.TemporaryDirectory() as root:
            task_id = "st-" + "b" * 32
            directory = records.folder(root, task_id)
            directory.mkdir(parents=True)
            spec = OSVAdapter().prepare({}, {"snapshot": {"files": [entry]}, "reader": lambda _: raw})
            request = {"snapshot": {"upload_id": "fixture-upload"}, "specification": spec}
            (directory / "request.json").write_bytes(c.encoded(request))
            records.append(directory, {"id": task_id, "launch_intent": False, "job_name": "fixture-job",
                                       "status": "queued", "process": None})
            manager = SecurityTasks(SimpleNamespace(root=Path(root), store=None))
            manager.indexed = Mock(return_value=request)
            manager.cancel_flags[task_id] = SimpleNamespace(is_set=lambda: False)
            projects = SimpleNamespace(sources=SimpleNamespace(read=lambda upload_id, item: raw))
            with patch("product_console.security.tasks.inspect_tool", return_value={"ready": True}), \
                    patch("product_console.security.tasks.SecurityProjects", return_value=projects), \
                    patch("product_console.security.tasks.WindowsJob", side_effect=ValueError("FIXTURE_BEFORE_PROCESS")), \
                    patch("product_console.security.tasks.subprocess.Popen") as launch:
                manager.run(task_id)
            launch.assert_not_called()
            self.assertEqual((directory / "work/package-lock.json").read_bytes(), raw)
            self.assertEqual((directory / "engine-inputs/package-lock.json").read_bytes(), derived)
            manifest = strict_json((directory / "input-compatibility.json").read_bytes())
            self.assertFalse(manifest["source_modified"])
            self.assertEqual(manifest["inputs"][0]["source"]["sha256"], c.digest(raw))
            self.assertEqual(manifest["inputs"][0]["engine_input"]["sha256"], c.digest(derived))
            state, _, _ = records.load(directory)
            self.assertEqual(state["status"], "failed")
            self.assertIn("input-compatibility.json", state["artifacts"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
