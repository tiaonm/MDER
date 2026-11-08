"""Regression checks for output decoding and durable-record recovery only."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from uuid import uuid4

SPEC = importlib.util.spec_from_file_location("d1_verifier", Path(__file__).with_name("run_d1_checks.py"))
VERIFIER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFIER)


class VerifierRegressionTests(unittest.TestCase):
    def test_utf8_chinese_path_is_decoded_after_byte_capture(self):
        body = {"ok": True, "state_path": "C:/测试/实例/state.json"}
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.assertEqual(VERIFIER.decode_cli_response(raw), body)

    def test_non_utf8_console_output_is_a_failed_observation(self):
        raw = json.dumps({"ok": True, "state_path": "C:/测试/state.json"}, ensure_ascii=False).encode("cp936")
        self.assertEqual(VERIFIER.decode_cli_response(raw), {"ok": False, "error": "CLI_UTF8_RESPONSE_INVALID"})

    def test_json_nonobject_does_not_become_success(self):
        self.assertEqual(VERIFIER.decode_cli_response(b"[]"), {"ok": False, "error": "CLI_JSON_RESPONSE_MISSING"})

    def test_unique_record_recovers_identity_even_without_cli_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            instance = str(uuid4())
            path = root / "instances" / instance / "state.json"
            path.parent.mkdir(parents=True)
            body = {"kind": "d1_owned_process", "profile": "d1-local-windows-v1",
                "instance_id": instance, "pid": 12345, "create_time": 123456.5}
            raw = json.dumps(body).encode("utf-8")
            path.write_bytes(raw)
            recovered_path, recovered_bytes, recovered = VERIFIER.discover_owned_record(root)
            self.assertEqual((recovered_path, recovered_bytes, recovered), (path, raw, body))
            self.assertEqual(VERIFIER.decode_cli_response(b"bad output")["ok"], False)

    def test_missing_or_ambiguous_record_is_not_cleanup_proof(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaisesRegex(ValueError, "OWNED_PROCESS_RECORD_NOT_UNIQUE"):
                VERIFIER.discover_owned_record(root)
            for _ in range(2):
                path = root / "instances" / str(uuid4()) / "state.json"
                path.parent.mkdir(parents=True)
                path.write_text("{}", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "OWNED_PROCESS_RECORD_NOT_UNIQUE"):
                VERIFIER.discover_owned_record(root)


if __name__ == "__main__":
    unittest.main()
