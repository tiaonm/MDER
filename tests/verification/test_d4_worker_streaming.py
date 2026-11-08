# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Original subprocess bytes become visible before EOF, with bounded capture.

The only real subprocess is this test's fixed stdlib fixture. An injected Popen
maps an otherwise admitted argv to it; no project, Docker or network is used.
"""
from __future__ import annotations

import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "platform/src"))
from quality_platform import d4_worker as worker


class PrefixThenError(io.RawIOBase):
    def __init__(self, prefix):
        super().__init__()
        self.prefix = prefix

    def readable(self):
        return True

    def readinto(self, destination):
        if self.prefix is None:
            raise OSError("controlled pipe read failure")
        prefix, self.prefix = self.prefix, None
        destination[:len(prefix)] = prefix
        return len(prefix)


class ControlledProcess:
    def __init__(self, stdout=b"", stderr=b"", code=0):
        self.pid = 123
        self.stdout = io.BytesIO(stdout) if isinstance(stdout, bytes) else stdout
        self.stderr = io.BytesIO(stderr) if isinstance(stderr, bytes) else stderr
        self.code = code
        self.kills = 0

    def wait(self, timeout=None):
        return self.code

    def kill(self):
        self.kills += 1


class WorkerStreamingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.argv = [sys.executable, "-B", "-m", "pytest", "tests.py::test_fixed"]

    def collect(self, process):
        try:
            result = worker.execute_original(self.argv, self.root / "output", timeout_seconds=2,
                                             popen=lambda *args, **kwargs: process)
        finally:
            process.stdout.close()
            process.stderr.close()
        self.assertEqual(json.loads((self.root / "output/execution.json").read_bytes()), result)
        return result

    def captured(self, stream):
        return (self.root / "output" / (stream + ".log")).read_bytes()

    def wait_for(self, condition, message, seconds=3):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if condition():
                return
            time.sleep(.01)
        self.fail(message)

    def test_small_binary_stdout_and_stderr_visible_twice_while_child_alive(self):
        first_out, first_err = b"first\x00\xff\xe4\xb8", b"stderr\x80\x00\r\n"
        next_out, next_err = b"\xad\nsecond", bytes(range(256)) * 2
        fixture = r'''
import os
from pathlib import Path
import sys
import time
root = Path(sys.argv[1])
def wait(name):
    end = time.monotonic() + 12
    while not (root / name).exists():
        if time.monotonic() >= end:
            sys.exit(23)
        time.sleep(.01)
os.write(1, b"first\x00\xff\xe4\xb8")
os.write(2, b"stderr\x80\x00\r\n")
(root / "first-emitted").write_bytes(b"ready")
wait("continue")
os.write(1, b"\xad\nsecond")
os.write(2, bytes(range(256)) * 2)
(root / "second-emitted").write_bytes(b"ready")
wait("release")
'''
        processes, results, errors = [], [], []
        def popen(argv, **kwargs):
            self.assertEqual(argv, self.argv)
            self.assertFalse(kwargs["shell"])
            process = subprocess.Popen([sys.executable, "-I", "-S", "-B", "-c", fixture, str(self.root)], **kwargs)
            processes.append(process)
            return process
        def run():
            try:
                results.append(worker.execute_original(self.argv, self.root / "output",
                                                       timeout_seconds=15, popen=popen))
            except BaseException as error:
                errors.append(error)
        thread = threading.Thread(target=run)
        thread.start()
        try:
            self.wait_for(lambda: (self.root / "first-emitted").exists(), "fixture never emitted its first bytes")
            self.wait_for(lambda: self.captured("stdout") == first_out and self.captured("stderr") == first_err,
                          "small original stdout/stderr waited for EOF instead of becoming visible")
            self.assertIsNone(processes[0].poll())
            self.assertTrue(thread.is_alive())
            self.assertFalse((self.root / "output/execution.json").exists())
            (self.root / "continue").write_bytes(b"continue")
            self.wait_for(lambda: (self.root / "second-emitted").exists(), "fixture never emitted its second bytes")
            self.wait_for(lambda: self.captured("stdout") == first_out + next_out and
                          self.captured("stderr") == first_err + next_err,
                          "later small output did not incrementally append its exact bytes")
            self.assertIsNone(processes[0].poll())
            self.assertFalse((self.root / "output/execution.json").exists())
        finally:
            (self.root / "continue").touch()
            (self.root / "release").touch()
            thread.join(timeout=8)
            for process in processes:
                if process.poll() is None:
                    # This is only the fixture created above, never an external PID.
                    process.kill()
                    process.wait(timeout=3)
                process.stdout.close()
                process.stderr.close()
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(results[0]["exit_reason"], "exited")
        self.assertEqual(results[0]["exit_code"], 0)
        self.assertTrue(results[0]["stdout_complete"])
        self.assertTrue(results[0]["stderr_complete"])
        self.assertEqual(self.captured("stdout"), first_out + next_out)
        self.assertEqual(self.captured("stderr"), first_err + next_err)

    def test_both_streams_at_exact_independent_limit_preserve_all_bytes(self):
        stdout = bytes(range(256)) * (worker.MAX_BYTES // 256)
        stderr = stdout[::-1]
        process = ControlledProcess(stdout, stderr)
        result = self.collect(process)
        self.assertEqual(self.captured("stdout"), stdout)
        self.assertEqual(self.captured("stderr"), stderr)
        self.assertEqual(process.kills, 0)
        self.assertEqual(result["exit_reason"], "exited")
        self.assertTrue(result["stdout_complete"])
        self.assertTrue(result["stderr_complete"])

    def test_one_byte_above_stdout_limit_keeps_exact_prefix_and_marks_incomplete(self):
        raw = b"\x00\xff" * (worker.MAX_BYTES // 2) + b"x"
        process = ControlledProcess(raw, b"stderr remains original", code=-9)
        result = self.collect(process)
        self.assertEqual(self.captured("stdout"), raw[:worker.MAX_BYTES])
        self.assertEqual(self.captured("stderr"), b"stderr remains original")
        self.assertGreaterEqual(process.kills, 1)
        self.assertEqual(result["exit_reason"], "capture_truncated")
        self.assertEqual(result["exit_code"], -9)
        self.assertFalse(result["stdout_complete"])
        self.assertFalse(result["stderr_complete"])

    def test_stderr_overflow_cannot_borrow_unused_stdout_capacity(self):
        raw = b"e" * (worker.MAX_BYTES + 1)
        process = ControlledProcess(b"out", raw)
        result = self.collect(process)
        self.assertEqual(self.captured("stderr"), raw[:worker.MAX_BYTES])
        self.assertEqual(self.captured("stdout"), b"out")
        self.assertGreaterEqual(process.kills, 1)
        self.assertEqual(result["exit_reason"], "capture_truncated")
        self.assertFalse(result["stdout_complete"])
        self.assertFalse(result["stderr_complete"])

    def test_read_failure_keeps_already_emitted_prefix_and_marks_capture_error(self):
        prefix = b"before error\x00\xff"
        process = ControlledProcess(io.BufferedReader(PrefixThenError(prefix)), b"original stderr", code=7)
        result = self.collect(process)
        self.assertEqual(self.captured("stdout"), prefix)
        self.assertEqual(self.captured("stderr"), b"original stderr")
        self.assertEqual(result["exit_code"], 7)
        self.assertEqual(result["exit_reason"], "capture_error")
        self.assertFalse(result["stdout_complete"])
        self.assertFalse(result["stderr_complete"])
        self.assertEqual(process.kills, 0)

    def test_immediate_stderr_read_failure_does_not_claim_complete_empty_stream(self):
        process = ControlledProcess(b"original stdout", io.BufferedReader(PrefixThenError(None)))
        result = self.collect(process)
        self.assertEqual(self.captured("stdout"), b"original stdout")
        self.assertEqual(self.captured("stderr"), b"")
        self.assertEqual(result["exit_reason"], "capture_error")
        self.assertFalse(result["stdout_complete"])
        self.assertFalse(result["stderr_complete"])

    def test_empty_normal_exit_is_complete_without_any_kill(self):
        process = ControlledProcess()
        result = self.collect(process)
        self.assertEqual(self.captured("stdout"), b"")
        self.assertEqual(self.captured("stderr"), b"")
        self.assertEqual(result["exit_code"], 0)
        self.assertEqual(result["exit_reason"], "exited")
        self.assertTrue(result["stdout_complete"])
        self.assertTrue(result["stderr_complete"])
        self.assertEqual(process.kills, 0)

    def test_nonzero_tool_exit_preserves_binary_logs_without_becoming_capture_error(self):
        stdout, stderr = b"not UTF8\xff\x00", b"original failure\xfe\r\n"
        process = ControlledProcess(stdout, stderr, code=4)
        result = self.collect(process)
        self.assertEqual(self.captured("stdout"), stdout)
        self.assertEqual(self.captured("stderr"), stderr)
        self.assertEqual(result["exit_code"], 4)
        self.assertEqual(result["exit_reason"], "exited")
        self.assertTrue(result["stdout_complete"])
        self.assertTrue(result["stderr_complete"])
        self.assertEqual(process.kills, 0)

    def test_real_popen_launch_failure_preserves_empty_logs_but_marks_incomplete(self):
        missing = self.root / "not-created" / "missing-python.exe"
        def popen(argv, **kwargs):
            self.assertEqual(argv, self.argv)
            return subprocess.Popen([str(missing)], **kwargs)
        result = worker.execute_original(self.argv, self.root / "output", timeout_seconds=2, popen=popen)
        self.assertEqual(self.captured("stdout"), b"")
        self.assertEqual(self.captured("stderr"), b"")
        self.assertEqual(result["exit_reason"], "launch_error")
        self.assertIsNone(result["exit_code"])
        self.assertFalse(result["stdout_complete"])
        self.assertFalse(result["stderr_complete"])
        self.assertFalse((self.root / "output/child.json").exists())
        self.assertEqual(json.loads((self.root / "output/execution.json").read_bytes()), result)


if __name__ == "__main__":
    unittest.main(verbosity=2)
