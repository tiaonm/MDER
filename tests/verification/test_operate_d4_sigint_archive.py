"""Pure fixed archive wrapper checks; no SSH, Docker daemon, PG or signals."""
from contextlib import redirect_stdout
from io import StringIO
import ast
import json
from pathlib import Path
from types import SimpleNamespace
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import operate_d4_sigint_archive as operator


class ArchiveWrapperTests(unittest.TestCase):
    def pins(self):
        return {name: "a" * 64 for name in operator.PINS}

    def driver(self):
        tree = ast.parse(operator.build_producer("old-managers", pins=self.pins()))
        return next(node.value for node in ast.walk(tree)
                    if isinstance(node, ast.Constant) and isinstance(node.value, str)
                    and node.value.startswith("import datetime,json,os,pathlib,subprocess,sys,time"))

    def test_all_defaults_have_no_transport_or_task_io(self):
        with patch.object(operator, "run_python", side_effect=AssertionError("unexpected transport")):
            for phase in (*operator.previous.PHASES, "resume"):
                with self.subTest(phase=phase), redirect_stdout(StringIO()) as output:
                    self.assertEqual(operator.main([phase]), 0)
                    row = json.loads(output.getvalue())
                    self.assertEqual([row[key] for key in ("task_reads", "task_writes", "network_requests", "signals_sent")], [0, 0, 0, 0])

    def test_unknown_tool_bytes_or_replacement_job_fail_before_dispatch(self):
        with patch.object(operator, "run_python", side_effect=AssertionError("unexpected transport")):
            for pins in ({}, {**self.pins(), "continue_d4_sigint_archive.py": None}, {**self.pins(), "extra.py": "a" * 64}):
                with self.subTest(pins=pins), self.assertRaises(ValueError):
                    operator.build_producer("old-managers", pins=pins)
            for value in (None, "a" * 64, "/tmp/plan.json", "../sigint-archive-v4-20261023T000000Z-12345678",
                          "sigint-followup-v3-old-managers-20261023T000000Z-12345678"):
                with self.subTest(value=value), self.assertRaises(ValueError):operator.build_resume(value, pins=self.pins())

    def test_both_producers_and_resume_contain_parseable_bounded_bodies(self):
        start = operator.ROOT + "/operator-events/20261023T000000Z-recovery-rc4-12345678/management-start-result.json"
        codes = [operator.build_producer("old-managers", pins=self.pins()),
                 operator.build_producer("rc4-supervisor", start, pins=self.pins()),
                 operator.build_resume("sigint-archive-v4-20261023T000000Z-12345678", pins=self.pins())]
        for code in codes:
            tree = ast.parse(code)
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.startswith((
                    "import datetime,json,os,pathlib,subprocess,sys,time", "import json,os,pathlib,subprocess,sys,time",
                    "import json,pathlib,subprocess,sys,time")):
                    ast.parse(node.value)

    def test_host_finalizer_is_after_actual_operator_removal_and_keeps_failure_facts(self):
        # Execute the real driver's finally block with a stopped owned fixture.
        # The fake daemon only accepts this one container and reports its absence
        # after nonforce removal; no subprocess/network access occurs.
        driver = ast.parse(self.driver())
        final = next(node.finalbody for node in driver.body if isinstance(node, ast.Try) and node.finalbody)
        with tempfile.TemporaryDirectory() as folder:
            job = Path(folder); runtime = job / "runtime"; runtime.mkdir()
            reference = {"archive_plan": "/fixed/events/archive-plan.json", "archive_plan_sha256": "b" * 64}
            (job / "archive-reference.json").write_text(json.dumps(reference))
            (runtime / "stdout").write_bytes(json.dumps(reference).encode())
            calls = []
            handle = {"id": "c" * 64, "name": "owned-one", "created": "fixed", "image": "sha256:" + "d" * 64}
            def save(path, value):path.write_text(json.dumps(value))
            def docker(argv, allow=False):
                calls.append(tuple(argv))
                if argv == ["rm", handle["id"]]:return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
                self.assertEqual(argv[:2], ["container", "inspect"])
                self.assertTrue(allow)
                return SimpleNamespace(returncode=1, stdout=b"[]", stderr=("Error response from daemon: No such container: " + argv[-1]).encode())
            def native(argv, **kwargs):
                self.assertEqual(calls[0], ("rm", handle["id"]))
                self.assertEqual(len(calls), 3)
                self.assertTrue(json.loads((job / "producer-result.json").read_bytes())["successful"])
                self.assertTrue(json.loads((job / "producer-completed.json").read_bytes())["operator_cleanup"]["confirmed"])
                raise subprocess.TimeoutExpired(argv, 90, output=b"partial", stderr=b"bounded timeout")
            result = {"worker": {"exit_code": 0}, "cleanup": {"attempts": [], "confirmed": False}}
            namespace = {"json": json, "pathlib": __import__("pathlib"), "subprocess": subprocess, "time": __import__("time"),
                         "os": SimpleNamespace(open=lambda *args: 1001, fsync=lambda fd: None, close=lambda fd: None, O_RDONLY=0, O_DIRECTORY=0),
                         "job": job, "runtime": runtime, "result": result, "handle": handle, "original": {"pid": 101, "starttime": 200},
                         "plan": {"nonce": "e" * 32, "tool_sha256": {}}, "save": save, "docker": docker,
                         "owned": lambda: {"State": {"Running": False, "Pid": 0}}, "process": lambda pid: None}
            with patch.object(subprocess, "run", side_effect=native):
                exec(compile(ast.Module(body=final, type_ignores=[]), "<actual-driver-finally>", "exec"), namespace)
            aggregate = json.loads((job / "result.json").read_bytes())
            self.assertFalse(aggregate["successful"])
            self.assertTrue(aggregate["cleanup"]["confirmed"])
            self.assertTrue(aggregate["resume_same_plan_only"])
            self.assertEqual(aggregate["host_finalizer_error_type"], "TimeoutExpired")
            self.assertTrue(json.loads((job / "producer-result.json").read_bytes())["successful"])
            self.assertEqual((job / "host-finalizer.stdout").read_bytes(), b"partial")

    def test_resume_has_only_host_finalizer_and_records_timeout_without_resignalling(self):
        source = operator.build_resume("sigint-archive-v4-20261023T000000Z-12345678", pins=self.pins())
        tree = ast.parse(source)
        worker = next(node.value for node in ast.walk(tree)
                      if isinstance(node, ast.Constant) and isinstance(node.value, str)
                      and node.value.startswith("import json,pathlib,subprocess,sys,time"))
        argv_node = next(node.value for node in tree.body if isinstance(node, ast.Assign)
                         and any(isinstance(target, ast.Name) and target.id == "argv" for target in node.targets))
        self.assertNotIn("continue_d4_sigint_archive.py", ast.unparse(argv_node))
        self.assertIn("finalize_d4_sigint_archive.py", ast.unparse(argv_node))
        self.assertNotIn("docker", worker)
        with tempfile.TemporaryDirectory() as folder, patch.object(sys, "argv", ["worker", folder, '["/fixed/finalizer"]']), \
             patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired(["/fixed/finalizer"], 90, output=b"partial")):
            exec(compile(worker, "<resume-finalizer-worker>", "exec"), {})
            row = json.loads((Path(folder) / "result.json").read_bytes())
            self.assertFalse(row["successful"])
            self.assertEqual(row["error_type"], "TimeoutExpired")
            self.assertFalse(row["producer_reexecuted"])
            self.assertEqual(row["signals_sent_by_resume"], 0)

    def test_worker_success_without_confirmed_cleanup_creates_no_completion_or_archive_call(self):
        tree = ast.parse(self.driver())
        final = next(node.finalbody for node in tree.body if isinstance(node, ast.Try) and node.finalbody)
        with tempfile.TemporaryDirectory() as folder:
            job = Path(folder)
            result = {"worker": {"exit_code": 0}, "cleanup": {"attempts": [], "confirmed": False}}
            namespace = {"job": job, "result": result, "handle": None,
                         "save": lambda path, value: path.write_text(json.dumps(value))}
            with patch.object(subprocess, "run", side_effect=AssertionError("unconfirmed cleanup must not archive")):
                exec(compile(ast.Module(body=final, type_ignores=[]), "<actual-driver-finally>", "exec"), namespace)
            self.assertFalse(json.loads((job / "result.json").read_bytes())["successful"])
            self.assertFalse((job / "producer-completed.json").exists())
            self.assertFalse((job / "producer-result.json").exists())

    def test_preserved_v3_template_change_fails_closed(self):
        with patch.object(operator.previous, "build_script", return_value="unexpected revised source"):
            with self.assertRaises(ValueError):operator.build_producer("old-managers", pins=self.pins())


if __name__ == "__main__":
    unittest.main(verbosity=2)
