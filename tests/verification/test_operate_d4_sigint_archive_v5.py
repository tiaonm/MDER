"""Small pure v5 adapter checks; no SSH, daemon, PG or signal action."""
import ast
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import operate_d4_sigint_archive_v5 as operator


class V5AdapterTests(unittest.TestCase):
    def pins(self):return {name: "a" * 64 for name in operator.PINS}

    def start(self):
        return operator.ROOT + "/operator-events/20261023T000000Z-recovery-rc4-12345678/management-start-result.json"

    def test_default_is_inert_and_old_managers_are_outside_this_continuation(self):
        with patch.object(operator, "run_python", side_effect=AssertionError("unexpected transport")):
            for phase in ("rc4-supervisor", "resume"):
                with redirect_stdout(StringIO()) as output:
                    self.assertEqual(operator.main([phase]), 0)
                    row = json.loads(output.getvalue())
                    self.assertEqual((row["task_reads"], row["task_writes"], row["signals_sent"]), (0, 0, 0))

    def test_unknown_tool_bytes_replacement_start_and_old_job_cannot_dispatch(self):
        with patch.object(operator, "run_python", side_effect=AssertionError("unexpected transport")):
            with self.assertRaises(ValueError):operator.build_producer(self.start(), pins={})
            for start in (None, "a" * 64, self.start().replace("recovery-rc4", "other")):
                with self.subTest(start=start), self.assertRaises(ValueError):operator.build_producer(start, pins=self.pins())
            for job in (None, "/tmp/plan.json", "sigint-archive-v4-20261023T000000Z-12345678", "../sigint-archive-v5-20261023T000000Z-12345678"):
                with self.subTest(job=job), self.assertRaises(ValueError):operator.build_resume(job, pins=self.pins())

    def test_new_source_map_and_exact_failed_event_mounts_preserve_parseable_durable_protocol(self):
        source = operator.build_producer(self.start(), pins=self.pins())
        self.assertIn("mount(root/'" + operator.OLD_EVENT + "')", source)
        self.assertIn("mount(root/'" + operator.OLD_JOB + "/result.json')", source)
        self.assertIn(operator.TOOLS, source)
        self.assertIn("continue_d4_sigint_archive_v5.py", source)
        self.assertIn("finalize_d4_sigint_archive_v5.py", source)
        codes = [source, operator.build_resume("sigint-archive-v5-20261023T000000Z-12345678", pins=self.pins())]
        for code in codes:
            for node in ast.walk(ast.parse(code)):
                if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.startswith((
                    "import datetime,json,os,pathlib,subprocess,sys,time", "import json,pathlib,subprocess,sys,time",
                    "import json,os,pathlib,subprocess,sys,time")):
                    ast.parse(node.value)
        resume = codes[-1]
        tree = ast.parse(resume)
        command = next(node.value for node in tree.body if isinstance(node, ast.Assign)
                       and any(isinstance(target, ast.Name) and target.id == "argv" for target in node.targets))
        self.assertIn("finalize_d4_sigint_archive_v5.py", ast.unparse(command))
        self.assertNotIn("continue_d4_sigint_archive_v5.py", ast.unparse(command))


if __name__ == "__main__":
    unittest.main(verbosity=2)
