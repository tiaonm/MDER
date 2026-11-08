"""Schema-only byte limits cross real capture, intake and evidence components.

The HTTP connection and Control authorization are explicit local fixtures. No
daemon, socket, database or upstream project is used by this component suite.
"""
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
from uuid import uuid4
from unittest.mock import patch
import unittest

from verification.test_d4_supervisor import Fixture
from quality_platform.d2_common import write_json
from quality_platform.d4_control import D4Repository, build_actions, evidence_subject
from quality_platform.d4_evidence import D4EvidenceStore, MAX_FILE_BYTES, MAX_SCHEMA_DOCUMENT_BYTES
from quality_platform.d4_supervisor import SupervisorError
from quality_platform import d4_worker as worker


class Wire:
    status = 200

    def __init__(self, raw):
        self.raw = io.BytesIO(raw)

    def getheaders(self):
        return [("Content-Type", "application/json")]

    def read(self, limit):
        return self.raw.read(limit)


class Connection:
    def __init__(self, raw):
        self.raw = raw

    def connect(self):
        pass

    def request(self, *_args, **_kwargs):
        pass

    def getresponse(self):
        return Wire(self.raw)

    def close(self):
        pass


class SchemaSupervisorLimits(Fixture):
    def operation(self):
        for field in ("run_id", "task_id", "attempt_id", "operation_id"):
            self.manifest[field] = str(uuid4())
        self.manifest["entry"] = "openapi"
        self.manifest["actions"] = build_actions(self.manifest["project"], "openapi")
        operation = super().operation()
        operation.helper = {"output": str(self.root / ("helper-" + operation.folder.name))}
        operation.captured_commands = []
        return operation

    def schema_request(self, operation):
        contract = operation.project["contract"]
        return {"method": "GET", "path": contract["schema_path"], "query": contract["schema_query"],
                "identity_ref": contract["operation"]["identity_ref"], "headers": {"Accept": contract["document_media_type"]}}

    def capture(self, operation, key, request, raw):
        output = Path(operation.helper["output"])

        def wait_file(path, _timeout):
            command = json.loads((output / "commands" / (path.parent.name + ".json")).read_bytes())
            operation.captured_commands.append(command)
            worker.capture_http(command, path.parent, connector=lambda *_a, **_k: Connection(raw))
            write_json(path, {"ok": True})
            return {"ok": True}

        with patch.object(operation, "check_live"), patch.object(operation, "wait_file", side_effect=wait_file):
            return operation.http(key, request)

    def document(self, size):
        document = {"openapi": "3.0.3", "info": {"title": "component fixture", "version": "1", "description": ""},
                    "paths": {"/api/items/{pk}/": {"get": {"responses": {"200": {"description": "fixture", "content": {
                        "application/json": {"schema": {"type": "object"}}}}}}}}}
        raw = json.dumps(document, separators=(",", ":")).encode()
        document["info"]["description"] = "x" * (size - len(raw))
        raw = json.dumps(document, separators=(",", ":")).encode()
        self.assertEqual(len(raw), size)
        return raw

    def test_complete_large_schema_original_bytes_cross_capture_parser_control_stage_and_verify(self):
        operation = self.operation()
        raw = self.document(MAX_FILE_BYTES + 1024)
        result = self.capture(operation, "schema", self.schema_request(operation), raw)
        self.assertEqual(operation.captured_commands[0]["purpose"], "schema_document")
        self.assertEqual(result["raw"], raw)
        self.assertTrue(result["response"]["body_complete"])
        self.assertEqual(result["response"]["body_sha256"], hashlib.sha256(raw).hexdigest())
        output = Path(operation.helper["output"])
        command = {"kind": "contract_compile", "operation_id": operation.m["operation_id"], "action_id": operation.captured_commands[0]["action_id"],
                   "sequence": 2, "source_sequence": result["sequence"], "port": 18786, "media_type": "application/json", "method": "GET", "path_template": "/api/items/{pk}/"}
        compiled = worker.parser_command(command, output, {})
        self.assertIsNone(compiled["error"])
        self.assertEqual(compiled["inputs"], [{"sequence": result["sequence"], "body_sha256": hashlib.sha256(raw).hexdigest()}])
        source = operation.folder / "original-source.json"
        source.write_bytes(result["raw"])
        relative = operation.m["task_id"] + "/contract/source.json"
        operation.intake_files[relative] = source
        intake = operation.intake(None)
        body = operation.m | {"received_at": datetime.now(timezone.utc).isoformat(), "intake": intake}
        repository = object.__new__(D4Repository)
        repository.intake_root = self.root / "intake"
        files, _ = repository.intake_bytes(body, operation.m)
        self.assertEqual(files[relative], raw)
        store = D4EvidenceStore(self.root / "store")
        subject = evidence_subject(body)
        reference = store.finish(store.stage("openapi", subject, files))
        verified = store.verify(reference, expected_subject=subject)
        self.assertTrue(verified["available"])
        saved = store.final / operation.m["run_id"] / relative
        self.assertEqual(saved.read_bytes(), raw)
        saved.write_bytes(b"altered")
        self.assertFalse(store.verify(reference, expected_subject=subject)["available"])

    def test_schema_at_four_mib_is_complete_but_one_extra_byte_is_explicitly_truncated(self):
        for size, complete in ((MAX_SCHEMA_DOCUMENT_BYTES, True), (MAX_SCHEMA_DOCUMENT_BYTES + 1, False)):
            with self.subTest(size=size):
                operation = self.operation()
                result = self.capture(operation, "schema", self.schema_request(operation), b"x" * size)
                self.assertEqual(result["response"]["body_complete"], complete)
                self.assertEqual(len(result["raw"]), MAX_SCHEMA_DOCUMENT_BYTES)
                self.assertEqual(result["meta"]["error"], None if complete else "WORKER_HTTP_BODY_TRUNCATED")

    def test_schema_looking_url_accept_and_caller_purpose_do_not_enlarge_ordinary_action(self):
        operation = self.operation()
        request = self.schema_request(operation) | {"purpose": "schema_document", "max_bytes": MAX_SCHEMA_DOCUMENT_BYTES}
        result = self.capture(operation, "contract", request, b"x" * (MAX_FILE_BYTES + 1))
        self.assertEqual(operation.captured_commands[0]["purpose"], "http_response")
        self.assertNotIn("max_bytes", operation.captured_commands[0])
        self.assertEqual(len(result["raw"]), MAX_FILE_BYTES)
        self.assertEqual(result["meta"]["error"], "WORKER_HTTP_BODY_TRUNCATED")

    def test_schema_action_requires_original_registered_request_and_entry(self):
        changes = ({"path": "/other/"}, {"method": "POST"}, {"query": {}}, {"identity_ref": "other"},
                   {"headers": {"Accept": "application/yaml"}}, {"body": {"input": 1}})
        for change in changes:
            with self.subTest(change=change):
                operation = self.operation()
                with self.assertRaisesRegex(SupervisorError, "SCHEMA_ACTION_BINDING_INVALID"):
                    self.capture(operation, "schema", self.schema_request(operation) | change, b"{}")
                self.assertEqual(operation.captured_commands, [])
        operation = self.operation()
        operation.m["entry"] = "flow"
        with self.assertRaisesRegex(SupervisorError, "SCHEMA_ACTION_BINDING_INVALID"):
            self.capture(operation, "schema", self.schema_request(operation), b"{}")

    def test_denied_schema_authorization_creates_no_command_or_capture(self):
        operation = self.operation()
        self.control.responses["/supervisor/action"] = {"allowed": False, "execute": False}
        with self.assertRaisesRegex(SupervisorError, "ACTION_NOT_EXECUTABLE"):
            self.capture(operation, "schema", self.schema_request(operation), b"{}")
        self.assertEqual(operation.captured_commands, [])
        self.assertFalse(Path(operation.helper["output"]).exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
