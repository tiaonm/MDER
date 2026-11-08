# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Schema evidence byte limits retain exact namespace, totals and original bytes."""
from copy import deepcopy
import hashlib
from pathlib import Path
import tempfile
import unittest
from uuid import uuid4

from verification.test_d4_evidence import subject, payloads
from quality_platform import d4_evidence as evidence
from quality_platform.d4_evidence import D4EvidenceStore, EvidenceError


class SchemaEvidenceLimits(unittest.TestCase):
    def setUp(self):
        base = Path(__file__).resolve().parents[2] / "runtime/d4/component-tests"
        base.mkdir(parents=True, exist_ok=True)
        self.temporary = tempfile.TemporaryDirectory(dir=base)
        self.addCleanup(self.temporary.cleanup)
        self.store = D4EvidenceStore(Path(self.temporary.name) / "store")
        self.binding = subject()

    def test_exact_json_and_yaml_source_roundtrip_at_four_mib_and_tamper_rejected(self):
        for filename in ("source.json", "source.yaml"):
            binding = subject()
            files = payloads(binding, "openapi")
            files.pop(binding["task_id"] + "/contract/source.yaml")
            path = binding["task_id"] + "/contract/" + filename
            raw = b"x" * evidence.MAX_SCHEMA_DOCUMENT_BYTES
            files[path] = raw
            staged = self.store.stage("openapi", binding, files)
            reference = self.store.finish(staged)
            verified = self.store.verify(reference, expected_subject=binding)
            self.assertTrue(verified["available"])
            entry = next(item for item in verified["files"] if item["path"] == path)
            self.assertEqual(entry["sha256"], hashlib.sha256(raw).hexdigest())
            target = self.store.final / binding["run_id"] / path
            self.assertEqual(target.read_bytes(), raw)
            target.write_bytes(b"changed")
            self.assertFalse(self.store.verify(reference, expected_subject=binding)["available"])

    def test_source_one_byte_over_four_mib_is_rejected_before_staging(self):
        files = payloads(self.binding, "openapi")
        files[self.binding["task_id"] + "/contract/source.yaml"] = b"x" * (evidence.MAX_SCHEMA_DOCUMENT_BYTES + 1)
        with self.assertRaisesRegex(EvidenceError, "FILE_BYTES_LIMIT"):
            self.store.stage("openapi", self.binding, files)
        self.assertEqual(list(self.store.staging.iterdir()), [])

    def test_ordinary_logs_xml_json_and_http_files_keep_two_mib_limit(self):
        for kind, suffix in (("pytest", "pytest/junit.xml"), ("pytest", "pytest/stdout.log"),
                             ("pytest", "pytest/execution.json"), ("openapi", "first/response.json"),
                             ("flow", "first/meta.json"), ("openapi", "observation.json")):
            binding = subject()
            files = payloads(binding, kind)
            files[binding["task_id"] + "/" + suffix] = b"x" * (evidence.MAX_FILE_BYTES + 1)
            with self.subTest(kind=kind, suffix=suffix), self.assertRaisesRegex(EvidenceError, "FILE_BYTES_LIMIT"):
                self.store.stage(kind, binding, files)

    def test_kind_task_parent_spelling_and_path_cannot_masquerade_as_schema_source(self):
        task = self.binding["task_id"]
        for kind, path in (("flow", task + "/contract/source.json"), ("pytest", task + "/contract/source.yaml"),
                           ("openapi", str(uuid4()) + "/contract/source.json"), ("openapi", task + "/Contract/source.json"),
                           ("openapi", task + "/contract/source.json/extra"), ("openapi", task + "/contract/../source.json"),
                           ("openapi", "/" + task + "/contract/source.json")):
            with self.subTest(kind=kind, path=path), self.assertRaises(EvidenceError):
                evidence.evidence_file_limit(kind, self.binding, path)
        for field in ("workspace_id", "scope_id", "task_id"):
            wrong = deepcopy(self.binding)
            wrong[field] = "invalid"
            with self.subTest(field=field), self.assertRaises(EvidenceError):
                evidence.evidence_file_limit("openapi", wrong, task + "/contract/source.json")

    def test_stage_and_finish_revalidate_source_size_parent_and_original_digest(self):
        files = payloads(self.binding, "openapi")
        path = self.binding["task_id"] + "/contract/source.yaml"
        files[path] = b"x" * (evidence.MAX_FILE_BYTES + 1)
        staged = self.store.stage("openapi", self.binding, files)
        source = self.store.staging / staged["stage_id"] / path
        source.write_bytes(b"y" * (evidence.MAX_FILE_BYTES + 1))
        with self.assertRaisesRegex(EvidenceError, "DIGEST_MISMATCH"):
            self.store.finish(staged)
        self.assertFalse((self.store.final / self.binding["run_id"]).exists())

    def test_manifest_is_still_two_mib_and_total_includes_manifest_at_eight_mib(self):
        self.assertEqual(evidence.MAX_FILE_BYTES, 2097152)
        self.assertEqual(evidence.MAX_TOTAL_BYTES, 8388608)
        self.assertEqual(evidence.MAX_FILES, 128)
        task = self.binding["task_id"]
        entries = [{"path": task + "/observation.json", "size_bytes": 0, "sha256": "0" * 64},
                   {"path": task + "/contract/source.json", "size_bytes": evidence.MAX_SCHEMA_DOCUMENT_BYTES, "sha256": "0" * 64}]
        for name in ("request.json", "response.json", "meta.json", "body.sha256"):
            entries.append({"path": task + "/request/" + name, "size_bytes": evidence.MAX_FILE_BYTES if name in {"request.json", "response.json"} else 0, "sha256": "0" * 64})
        evidence._entries("openapi", self.binding, entries, manifest_size=0)
        with self.assertRaisesRegex(EvidenceError, "TOTAL_BYTES_LIMIT"):
            evidence._entries("openapi", self.binding, entries, manifest_size=1)
        with self.assertRaisesRegex(EvidenceError, "FILE_BYTES_LIMIT"):
            evidence._write(Path(self.temporary.name) / "manifest.json", b"x" * (evidence.MAX_FILE_BYTES + 1))


if __name__ == "__main__":
    unittest.main(verbosity=2)
