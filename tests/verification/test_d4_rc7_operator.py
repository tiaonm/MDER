"""Pure RC7 preparation guards; no guest or DB is contacted."""
import ast
from contextlib import redirect_stdout
import io
from pathlib import Path
import unittest
from unittest.mock import patch

import operate_d4_normal_rc7 as normal
import operate_d4_project_checks_rc7 as project
import operate_d4_normal_rc6 as previous
from prepare_d4_profile import profile_paths, PROFILE_VERSIONS, verify_execution_baseline
from setup_d4_linux import database_target


class RC7OperatorTests(unittest.TestCase):
    def test_fresh_rc7_paths_and_database_never_select_an_older_profile(self):
        root = Path("fixture")
        current = profile_paths(root, "rc7")
        self.assertEqual(PROFILE_VERSIONS["rc7"], "0.4.0rc7")
        for old in ("rc1", "rc2", "rc3", "rc4", "rc5", "rc6"):
            self.assertTrue(all(current[k] != profile_paths(root, old)[k] for k in current))
        control = {"host": "127.0.0.1", "port": 15442, "dbname": "quality_d4_rc7", "user": "d2_control", "password": "fixture-not-live"}
        self.assertEqual(database_target(control | {"user": "d4_admin"}, control), "quality_d4_rc7")
        with self.assertRaises(ValueError):
            verify_execution_baseline("rc7", "a" * 64)

    def test_defaults_and_missing_freeze_bindings_are_inert_before_any_task_io(self):
        with patch.object(Path, "read_bytes", side_effect=AssertionError("task IO")), redirect_stdout(io.StringIO()):
            self.assertEqual(normal.main(["prepare-profile"]), 0)
            self.assertEqual(project.main(["inventree"]), 0)
            with patch.object(normal, "BASELINE", None), self.assertRaises(RuntimeError):
                normal.main(["prepare-profile", "--baseline-sha256", "a" * 64, "--execute"])
            with patch.object(project, "BASELINE", None), self.assertRaises(ValueError):
                project.build("inventree")

    def test_only_explicit_complete_baseline_builds_original_bounded_programs(self):
        with patch.object(normal, "BASELINE", "a" * 64), patch.object(normal, "EXPECTED_FILES", 46):
            self.assertEqual(normal.fixed_binding("a" * 64)["platform_files"], 46)
            with self.assertRaises(RuntimeError):
                normal.fixed_binding("b" * 64)
        with patch.object(project, "BASELINE", "a" * 64), patch.object(project, "EXPECTED_FILES", 46):
            for baseline, limit in ((None, 6000), ("00000000-0000-4000-8000-000000000001", 2100)):
                program = project.build("inventree", baseline)
                tree = ast.parse(program)
                strings = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
                worker = next(s for s in strings if "subprocess.run" in s and "timeout=" + str(limit) in s)
                ast.parse(worker)
                self.assertIn("normal-runtime-rc7-v2", program)
                self.assertIn("acceptance/rc7", program)
            with self.assertRaises(ValueError):
                project.build("paperless", "00000000-0000-4000-8000-000000000001")

    def test_approved_inputs_images_wheels_and_preparation_tools_stay_fixed(self):
        for name in ("APPLICATIONS", "WHEELS", "BUILDER", "BUILDER_SHA", "RECIPE_DIR", "PENDING_SHA"):
            self.assertEqual(getattr(normal, name), getattr(previous, name))
        self.assertIn("quality_d4_rc7", normal.CREATE_DATABASE)
        self.assertNotIn("quality_d4_rc6", normal.CREATE_DATABASE)
        self.assertIn("pending-rc7-v1.json", Path(normal.__file__).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
