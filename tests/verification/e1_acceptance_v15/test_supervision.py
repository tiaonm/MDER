"""Eight authored H01-H08 methods. Pure metadata; no E1/native/Docker execution."""

import copy
import json
from pathlib import Path
import tempfile
import unittest

from .receipts import (
    ContractError, EventLedger, claim_once, digest_guard, exact_ids, final_acceptance,
    owned_container,
)


def literal(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def wire(seq, event, method=None, payload=None):
    return literal({"schema": "e1-engineering-event/1", "tool_version": "0.2.10-rc1",
                    "run_id": "h8-fixture", "suite": "public100", "seq": seq,
                    "event": event, "method_id": method, "payload": payload or {}}) + b"\n"


def start():
    # Independent standard-library literal hash, not the subject serializer.
    import hashlib
    return wire(1, "run_start", payload={"expected_count": 1,
                "expected_ids_sha256": hashlib.sha256(b'["fixture.method"]').hexdigest()})


def completed():
    ledger = EventLedger("h8-fixture", "public100", ["fixture.method"])
    ledger.feed(start(), now=0)
    ledger.feed(wire(2, "method_start", "fixture.method"), now=1)
    ledger.feed(wire(3, "method_result", "fixture.method", {"status": "passed"}), now=1)
    ledger.feed(wire(4, "method_end", "fixture.method", {"elapsed_ms": 1}), now=1)
    ledger.feed(wire(5, "run_result", payload={"status": "passed", "tests_run": 1}), now=1)
    return ledger


class SupervisionTests(unittest.TestCase):
    def test_h01_wrong_binding_before_launch(self):
        launched = []
        with self.assertRaises(ContractError) as caught:
            digest_guard("1" * 64, "2" * 64)
            launched.append("must never reach launch")
        self.assertEqual(caught.exception.code, "IDENTITY")
        self.assertEqual(launched, [])
        digest_guard("a" * 64, "a" * 64)

    def test_h02_exact_method_inventory(self):
        exact_ids(["a", "b"], ["a", "b"])
        for actual in ([], ["a"], ["a", "a"], ["b", "a"], ["a", "b", "c"]):
            with self.subTest(actual=actual), self.assertRaises(ContractError):
                exact_ids(["a", "b"], actual)

    def test_h03_empty_success_rejected(self):
        ledger = EventLedger("h8-fixture", "public100", ["fixture.method"])
        ledger.feed(start(), now=0)
        with self.assertRaises(ContractError) as caught:
            ledger.feed(wire(2, "run_result", payload={"status": "passed", "tests_run": 0}), now=1)
        self.assertEqual(caught.exception.code, "RESULT")
        with self.assertRaises(ContractError):
            EventLedger("h8-fixture", "public100", []).finish()

    def test_h04_strict_event_framing(self):
        for data in (start()[:-1], start()[:-1] + b"{}\n",
                     b'{"schema":"one","schema":"two"}\n', b"\xef\xbb\xbf{}\n",
                     start() + wire(2, "unknown"), start() + b"trailing"):
            with self.subTest(data=data), self.assertRaises(ContractError):
                ledger = EventLedger("h8-fixture", "public100", ["fixture.method"])
                ledger.feed(data, now=0)
                ledger.finish()
        good = completed().finish()
        self.assertEqual(good["result"]["tests_run"], 1)

    def test_h05_subtest_failure_latches(self):
        ledger = EventLedger("h8-fixture", "public100", ["fixture.method"])
        ledger.feed(start(), now=0)
        ledger.feed(wire(2, "method_start", "fixture.method"), now=1)
        ledger.feed(wire(3, "subtest", "fixture.method", {"status": "failed", "id": "literal.bad"}), now=1)
        with self.assertRaises(ContractError) as caught:
            ledger.feed(wire(4, "method_result", "fixture.method", {"status": "passed"}), now=1)
        self.assertEqual(caught.exception.code, "STATUS_REWRITE")
        ledger.guard_time(5.9)
        with self.assertRaises(ContractError):
            ledger.guard_time(6.1)

    def test_h06_result_without_exit(self):
        process = {k: True for k in ("exit_seen", "container_exited", "removed",
                                    "absent_after_remove", "configuration_verified", "limits_verified",
                                    "exit_observation_within_deadline")}
        process.update(exit_code=0, timed_out=False, oom_killed=False,
                       stdout_truncated=False, stderr_truncated=False)
        self.assertEqual(final_acceptance(completed(), process)["result"]["status"], "passed")
        for field in ("exit_seen", "container_exited", "removed", "absent_after_remove", "limits_verified"):
            with self.subTest(field=field), self.assertRaises(ContractError):
                final_acceptance(completed(), {**process, field: False})
        with self.assertRaises(ContractError):
            final_acceptance(completed(), {**process, "exit_code": 1})

    def test_h07_owned_cleanup_only(self):
        expected = {"cid": "a" * 64, "image_id": "sha256:" + "b" * 64,
                    "labels": {"com.hegua.e1.run": "owned-run", "com.hegua.e1.suite": "public100"}}
        actual = {"Id": expected["cid"], "Image": expected["image_id"],
                  "Config": {"Labels": dict(expected["labels"])}}
        self.assertEqual(owned_container(expected, actual), actual)
        wrong = copy.deepcopy(actual)
        wrong["Config"]["Labels"]["com.hegua.e1.run"] = "another-run"
        for item in (wrong, {**actual, "Id": "c" * 64}, {**actual, "Image": "sha256:" + "d" * 64}):
            with self.subTest(actual=item), self.assertRaises(ContractError):
                owned_container(expected, item)
        self.assertEqual(actual["Config"]["Labels"], expected["labels"])

    def test_h08_one_shot_marker(self):
        import os
        parent = Path(os.environ["E1_H8_TEMP_ROOT"]).resolve()
        self.assertTrue(parent.is_dir())
        directory = Path(tempfile.mkdtemp(prefix="e1-h8-owned-", dir=parent))
        self.assertTrue(directory.resolve().is_relative_to(parent))
        first = claim_once(directory, {"run_id": "literal.once"})
        raw = (directory / first["path"]).read_bytes()
        with self.assertRaises(FileExistsError):
            claim_once(directory, {"run_id": "must.not.replace"})
        self.assertEqual((directory / first["path"]).read_bytes(), raw)
        # Retain the tiny literal fixture, including on failure; no cache deletion.
