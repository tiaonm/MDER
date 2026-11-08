# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Offline probe failure-path checks; no Kali, HTTP or real credentials."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import secrets
import signal
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/d8_lab"))
import common
import secret_probe


class SecretProbeChecks(unittest.TestCase):
    def setUp(self):
        self.canaries = [secrets.token_hex(32), secrets.token_hex(32)]
        self.bootstrap = dict(zip(("password_canary", "session_canary"), self.canaries))
        self.files = [{"path": "safe.json", "base64": base64.b64encode(b"{}").decode()}]

    def test_empty_noncanonical_or_identical_canaries_cannot_create_a_false_pass(self):
        for invalid in (None, "", "x", self.canaries[0].upper()):
            with self.subTest(shape=type(invalid).__name__), self.assertRaises(ValueError):
                secret_probe.validate_canaries({**self.bootstrap, "session_canary": invalid})
        with self.assertRaises(ValueError):
            secret_probe.validate_canaries({**self.bootstrap, "session_canary": self.canaries[0]})

    def test_leaked_candidate_is_failed_without_claiming_absence_or_echoing_canary(self):
        files = [{"path": "candidate.bin", "base64": base64.b64encode(self.canaries[0].encode()).decode()}]
        with tempfile.TemporaryDirectory(prefix="d8-probe-check-") as directory:
            receipt = secret_probe.scan_candidate(files, self.canaries, Path(directory))
        self.assertIs(receipt["passed"], False)
        self.assertIs(receipt["raw_canaries_absent_from_scanned_bytes"], False)
        self.assertNotIn("raw_canaries_written", receipt)
        self.assertNotIn("secret_values_retained", receipt)
        self.assertTrue(all(value not in json.dumps(receipt) for value in self.canaries))

    def test_owned_temporary_files_are_actually_included_in_scan_coverage(self):
        with tempfile.TemporaryDirectory(prefix="d8-probe-check-") as directory:
            verifier = hashlib.sha256(self.canaries[0].encode()).hexdigest().encode()
            (Path(directory) / "verifier.txt").write_bytes(verifier)
            receipt = secret_probe.scan_candidate(self.files, self.canaries, Path(directory))
        self.assertIs(receipt["passed"], True)
        self.assertEqual(receipt["files_scanned"], 2)
        self.assertEqual(receipt["bytes_scanned"], len(verifier) + 2)
        self.assertEqual(len(self.files), 1)

    def test_empty_public_candidate_set_is_not_accepted(self):
        with self.assertRaises(ValueError):
            secret_probe.scan_candidate([], self.canaries)

    def _run_main(self, files):
        writes = {}
        journal = MagicMock()
        commands = [{**self.bootstrap}, {"operation": "scan", "files": files}, {"operation": "finish"}]
        def store(path, value):
            writes[path.name] = json.loads(json.dumps(value))
        with patch.object(secret_probe, "disable_core_dumps", return_value=True), \
             patch.object(secret_probe.signal, "signal") as handlers, \
             patch.object(secret_probe, "JsonJournal", return_value=journal), \
             patch.object(secret_probe.sqlite3, "connect", return_value=MagicMock()), \
             patch.object(secret_probe, "read_message", side_effect=commands) as read, \
             patch.object(secret_probe, "write_new", side_effect=store), \
             patch.object(secret_probe, "stdout_event"), \
             patch.object(secret_probe, "scan_candidate", side_effect=lambda f, v: common.scan_records(f, v)):
            code = secret_probe.main()
        return code, writes, read.call_count, handlers.call_args_list, journal

    def test_failed_scan_exits_nonzero_before_reading_finish(self):
        files = [{"path": "candidate.bin", "base64": base64.b64encode(self.canaries[1].encode()).decode()}]
        code, writes, reads, _, journal = self._run_main(files)
        self.assertEqual((code, reads), (2, 2))
        receipt = writes["secret-channel-scan.json"]
        self.assertIs(receipt["passed"], False)
        self.assertIs(receipt["canary_reference_slots_cleared"], True)
        self.assertNotIn("raw_canaries_written", receipt)
        journal.close.assert_called_once()

    def test_success_requires_finish_and_installs_both_signal_handlers(self):
        code, writes, reads, handlers, journal = self._run_main(self.files)
        self.assertEqual((code, reads), (0, 3))
        self.assertIs(writes["secret-channel-scan.json"]["passed"], True)
        self.assertEqual({entry.args[0] for entry in handlers}, {signal.SIGTERM, signal.SIGINT})
        journal.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
