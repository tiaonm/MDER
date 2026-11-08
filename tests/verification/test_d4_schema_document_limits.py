# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Closed Worker purpose and document/response limits; all HTTP is a fixture."""
import hashlib
import http.client
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock
from uuid import uuid4

from verification.test_d4_schema_supervisor_limits import Connection
from verification.test_d4_openapi import document, compile_schema
from quality_platform import d4_worker as worker
from quality_platform import d4_openapi as oas


class SchemaDocumentLimits(unittest.TestCase):
    def setUp(self):
        base = Path(__file__).resolve().parents[2] / "runtime/d4/component-tests"
        base.mkdir(parents=True, exist_ok=True)
        self.temporary = tempfile.TemporaryDirectory(dir=base)
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.command = {"schema": "d4-http-command/v1", "operation_id": str(uuid4()), "action_id": str(uuid4()),
                        "sequence": 1, "kind": "http", "port": 18786, "method": "GET", "path": "/api/schema/",
                        "query": {"format": "json"}, "json_body": None, "identity_ref": "operator",
                        "credential": {"scheme": "token", "token": "test-only-credential"},
                        "headers": {"Accept": "application/json"}, "timeout_seconds": 1}

    def capture(self, command, raw, label):
        folder = self.root / label
        meta = worker.capture_http(command, folder, connector=lambda *_a, **_k: Connection(raw))
        return meta, json.loads((folder / "response.json").read_bytes()), folder

    def test_schema_capture_accepts_exact_four_mib_and_hashes_original_bytes(self):
        raw = b"x" * oas.MAX_DOCUMENT_BYTES
        meta, response, folder = self.capture(self.command | {"purpose": "schema_document"}, raw, "schema")
        self.assertIsNone(meta["error"])
        self.assertTrue(response["body_complete"])
        self.assertEqual(response["body_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual((folder / "wire.body").read_bytes(), raw)

    def test_schema_four_mib_plus_one_is_truncated_without_claiming_complete_document(self):
        meta, response, folder = self.capture(self.command | {"purpose": "schema_document"}, b"x" * (oas.MAX_DOCUMENT_BYTES + 1), "truncated")
        self.assertEqual(meta["error"], "WORKER_HTTP_BODY_TRUNCATED")
        self.assertFalse(response["body_complete"])
        self.assertEqual(response["captured_bytes"], oas.MAX_DOCUMENT_BYTES)
        self.assertEqual((folder / "wire.body").stat().st_size, oas.MAX_DOCUMENT_BYTES)

    def test_missing_or_ordinary_purpose_keeps_two_mib_even_for_schema_url_and_accept(self):
        for label, extra in (("missing", {}), ("ordinary", {"purpose": "http_response"})):
            meta, response, folder = self.capture(self.command | extra, b"x" * (worker.MAX_BYTES + 1), label)
            self.assertEqual(meta["error"], "WORKER_HTTP_BODY_TRUNCATED")
            self.assertEqual(response["captured_bytes"], worker.MAX_BYTES)
            self.assertFalse(response["body_complete"])

    def test_unknown_purpose_numeric_limit_post_and_body_are_rejected_before_connection(self):
        mutations = ({"purpose": "any"}, {"purpose": 4194304}, {"purpose": True},
                     {"purpose": "schema_document", "max_bytes": 4194304},
                     {"purpose": "schema_document", "method": "POST"},
                     {"purpose": "schema_document", "json_body": {"input": 1}})
        for mutation in mutations:
            connector = Mock(side_effect=AssertionError("must not connect"))
            with self.subTest(mutation=mutation), self.assertRaises(worker.WorkerError):
                worker.capture_http(self.command | mutation, self.root / uuid4().hex, connector=connector)
            connector.assert_not_called()

    def test_incomplete_schema_capture_retains_bounded_prefix_and_error(self):
        response = Mock(status=200)
        response.getheaders.return_value = [("Content-Type", "application/json")]
        response.read.side_effect = http.client.IncompleteRead(b"x" * (oas.MAX_DOCUMENT_BYTES + 1))
        connection = Mock()
        connection.getresponse.return_value = response
        meta = worker.capture_http(self.command | {"purpose": "schema_document"}, self.root / "incomplete", connector=Mock(return_value=connection))
        self.assertEqual(meta["error"], "WORKER_HTTP_BODY_INCOMPLETE")
        self.assertFalse(meta["body_complete"])
        self.assertEqual((self.root / "incomplete/wire.body").stat().st_size, oas.MAX_DOCUMENT_BYTES)

    def test_document_parser_accepts_four_mib_but_response_comparison_stays_two(self):
        source = json.dumps(document()).encode()
        raw = source + b" " * (oas.MAX_DOCUMENT_BYTES - len(source))
        self.assertEqual(oas.load_openapi_document(raw, "application/json"), document())
        with self.assertRaisesRegex(oas.OpenAPIProfileError, "DOCUMENT_SIZE_LIMIT"):
            oas.load_openapi_document(raw + b" ", "application/json")
        issues = oas.compare_response(compile_schema({"type": "object"}), 200, b" " * (oas.MAX_BYTES + 1))["issues"]
        self.assertEqual(issues[0]["code"], "RESPONSE_SIZE_LIMIT")
        self.assertEqual((oas.MAX_DEPTH, oas.MAX_SCHEMA_NODES, oas.MAX_DOCUMENT_NODES), (32, 4096, 100000))

    def test_raw_source_exception_does_not_enlarge_command_json_or_other_response_reads(self):
        path = self.root / "wire.body"
        raw = b"x" * (worker.MAX_BYTES + 1)
        path.write_bytes(raw)
        self.assertEqual(worker._raw(path, schema_document=True), raw)
        with self.assertRaises(worker.WorkerError):
            worker._raw(path)
        with self.assertRaises(worker.WorkerError):
            worker._read(path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
