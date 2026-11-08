# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Completed exec exits; active SUT and original-netns helper keep their bounds.

Local stdlib fixtures only: no Docker, network or third-party project execution.
The accepted /run-work path is mapped to a temporary directory for Windows.
"""
from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "platform/src"))
from quality_platform import d4_worker as worker


class AcceptedOutput:
    def __init__(self, path):self.path = path
    def is_absolute(self):return True
    def is_relative_to(self, value):return value == "/run-work"
    @property
    def parts(self):return ("/", "run-work", "fixture")
    def __truediv__(self, value):return self.path / value


class WorkerLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.output = AcceptedOutput(self.root)
        self.action, self.operation = str(uuid4()), str(uuid4())

    def args(self, *, parse=True, mode="exec", seconds="600", command=None):
        result = ["d4_worker.py", mode, "--output", "/run-work/fixture", "--action-id", self.action,
                  "--operation-id", self.operation, "--nonce", "a" * 64, "--seconds", seconds]
        if mode == "exec":
            result += ["--command-json", json.dumps(command or [sys.executable, "-B", "-m", "pytest", "tests.py::test_one"])]
        if parse:result.append("--parse-junit")
        return result

    def path(self, value):
        return self.output if value == "/run-work/fixture" else Path(value.path if isinstance(value, AcceptedOutput) else value)

    def write_execution(self, output, code=0):
        worker._json_file(output / "execution.json", {"schema": "d4-command-result/v1", "exit_code": code,
                          "exit_reason": "exited", "stdout_complete": True, "stderr_complete": True})
        (output / "stdout.log").write_bytes(b"original stdout\n")
        (output / "stderr.log").write_bytes(b"")
        (output / "junit.xml").write_bytes(b'<testsuite tests="1" failures="0" errors="0" skipped="0"><testcase name="one"/></testsuite>')

    def test_completed_pytest_durably_parses_then_returns_without_idle_stop_window(self):
        with patch.object(worker, "Path", side_effect=self.path), patch.object(sys, "argv", self.args()), \
             patch.object(worker, "_gate") as gate, \
             patch.object(worker, "execute_original", side_effect=lambda argv, output, **kwargs: self.write_execution(output)), \
             patch.object(worker.time, "sleep", side_effect=AssertionError("completed exec must not keep PID1 idle")):
            worker.main()
        gate.assert_called_once()
        parser = json.loads((self.root / "parser-observation.json").read_bytes())
        self.assertIsNone(parser["error"])
        self.assertEqual(parser["observation"]["tool_status"], "observed_consistent")
        self.assertEqual((self.root / "stdout.log").read_bytes(), b"original stdout\n")

    def test_abnormal_original_exit_is_preserved_before_wrapper_returns(self):
        with patch.object(worker, "Path", side_effect=self.path), patch.object(sys, "argv", self.args()), \
             patch.object(worker, "_gate"), \
             patch.object(worker, "execute_original", side_effect=lambda argv, output, **kwargs: self.write_execution(output, 3)), \
             patch.object(worker.time, "sleep", side_effect=AssertionError("no completed-exec idle loop")):
            worker.main()
        self.assertEqual(json.loads((self.root / "execution.json").read_bytes())["exit_code"], 3)
        parser = json.loads((self.root / "parser-observation.json").read_bytes())
        self.assertEqual(parser["observation"]["tool_status"], "internal_error")
        self.assertEqual(parser["observation"]["observation"], "错误")

    def test_active_original_sut_lifetime_still_waits_for_original_command(self):
        entered, release = threading.Event(), threading.Event()
        errors = []
        command = [sys.executable, "-B", "/source/manage.py", "runserver", "127.0.0.1:18786", "--noreload"]
        def original(argv, output, *, timeout_seconds):
            self.assertEqual(argv, command); self.assertEqual(timeout_seconds, 1800)
            entered.set()
            if not release.wait(2):raise AssertionError("controlled SUT release missing")
            self.write_execution(output)
        def main():
            try:worker.main()
            except BaseException as error:errors.append(error)
        with patch.object(worker, "Path", side_effect=self.path), \
             patch.object(sys, "argv", self.args(parse=False, seconds="1800", command=command)), \
             patch.object(worker, "_gate"), patch.object(worker, "execute_original", side_effect=original), \
             patch.object(worker.time, "sleep", side_effect=AssertionError("no post-SUT idle loop")):
            thread = threading.Thread(target=main)
            thread.start()
            try:
                self.assertTrue(entered.wait(1))
                self.assertTrue(thread.is_alive())
                self.assertFalse((self.root / "execution.json").exists())
            finally:
                release.set(); thread.join(timeout=2)
            self.assertFalse(thread.is_alive()); self.assertEqual(errors, [])
        self.assertFalse((self.root / "parser-observation.json").exists())

    def test_http_helper_still_uses_original_namespace_loop_and_no_exec(self):
        with patch.object(worker, "Path", side_effect=self.path), \
             patch.object(sys, "argv", self.args(parse=False, mode="http-loop", seconds="60")), \
             patch.object(worker, "http_loop") as helper, \
             patch.object(worker, "execute_original", side_effect=AssertionError("helper must not execute original command")), \
             patch.object(worker, "parse_pytest", side_effect=AssertionError("helper has no pytest parser")):
            worker.main()
        helper.assert_called_once_with(self.output, operation_id=self.operation, nonce="a" * 64,
                                       action_id=self.action, port=18786, seconds=60)


if __name__ == "__main__":
    unittest.main(verbosity=2)
