# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Boundary checks for the new D1 recipe, without launching any target."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "platform" / "src"))
from quality_platform.recipe import RecipeError, load_recipe


class RecipeBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.platform = working_path(self.root, 'platform')
        self.platform.mkdir()
        self.target = self.root / "target"
        self.target.mkdir()
        self.script = self.target / "server.py"
        self.script.write_text("# controlled fixture, not executed\n", encoding="utf-8")
        self.config = self.root / "startup.yaml"
        self.value = {"schema": "startup/v1", "profile": "d1-local-windows-v1", "target_ref": str(uuid4()),
            "ownership": "platform_started", "environment_refs": [], "command": {
                "interpreter": sys.executable, "args": ["-B", "server.py"], "working_directory": "target",
                "script_sha256": hashlib.sha256(self.script.read_bytes()).hexdigest()},
            "listen": {"host": "127.0.0.1", "port": 18761}, "health": {"path": "/health",
                "expected_status": 200, "timeout_seconds": 5, "interval_seconds": 0.1, "response_limit_bytes": 4096},
            "initialize": {"mode": "in_process"}, "stop": {"mode": "terminate_owned_process", "timeout_seconds": 5}}

    def load(self, value=None, text=None):
        self.config.write_text(json.dumps(value or self.value) if text is None else text, encoding="utf-8")
        return load_recipe(self.config, platform_root=self.platform)

    def denied(self, value=None, text=None, code=None):
        with self.assertRaises(RecipeError) as error:
            self.load(value, text)
        self.assertRegex(error.exception.code, r"^[A-Z][A-Z0-9_]+$")
        if code:
            self.assertEqual(error.exception.code, code)

    def test_valid_recipe_is_declarative_and_resolves_separate_paths(self):
        recipe = self.load()
        self.assertEqual(recipe.script_path, self.script.resolve())
        self.assertEqual(recipe.argv, (str(Path(sys.executable).resolve()), "-B", str(self.script.resolve())))
        self.assertEqual(recipe.target_ref, self.value["target_ref"])
        self.assertFalse(recipe.script_path.is_relative_to(self.platform))

    def test_unknown_fields_duplicate_keys_alias_and_tags_are_rejected(self):
        extra = deepcopy(self.value)
        extra["authenticated"] = True
        self.denied(extra, code="RECIPE_FIELDS_INVALID")
        self.denied(text='{"schema":"startup/v1","schema":"evil"}', code="RECIPE_DUPLICATE_KEY")
        self.denied(text="a: &root [1,2]\nb: *root\n", code="RECIPE_YAML_ALIAS_FORBIDDEN")
        self.denied(text="!!python/object/apply:os.system ['SECRET']", code="RECIPE_YAML_TAG_FORBIDDEN")

    def test_size_depth_and_non_finite_boolean_numbers_are_rejected(self):
        self.denied(text="x"*65537, code="RECIPE_SIZE_INVALID")
        self.denied(text="["*14+"0"+"]"*14, code="RECIPE_YAML_COMPLEXITY_EXCEEDED")
        for invalid in (True, float("nan"), float("inf"), 0, -1):
            changed = deepcopy(self.value)
            changed["health"]["timeout_seconds"] = invalid
            self.denied(changed, code="RECIPE_DURATION_INVALID")
        changed = deepcopy(self.value)
        changed["listen"]["port"] = True
        self.denied(changed, code="RECIPE_LOOPBACK_PORT_REQUIRED")

    def test_shell_inline_code_external_environment_and_remote_hosts_are_rejected(self):
        for args in (["-c", "print('SECRET')"], ["-B", "server.py", "--extra"], "python server.py"):
            changed = deepcopy(self.value)
            changed["command"]["args"] = args
            self.denied(changed, code="RECIPE_COMMAND_SHAPE_UNSUPPORTED")
        changed = deepcopy(self.value)
        changed["environment_refs"] = ["SECRET"]
        self.denied(changed, code="RECIPE_ENVIRONMENT_REFERENCES_UNSUPPORTED")
        changed = deepcopy(self.value)
        changed["listen"]["host"] = "0.0.0.0"
        self.denied(changed, code="RECIPE_LOOPBACK_PORT_REQUIRED")

    def test_changed_target_bytes_and_target_within_platform_are_rejected(self):
        self.script.write_text("# altered\n", encoding="utf-8")
        self.denied(code="RECIPE_SCRIPT_DIGEST_MISMATCH")
        platform_script = self.platform / "server.py"
        platform_script.write_text("# invalid placement\n", encoding="utf-8")
        changed = deepcopy(self.value)
        changed["command"]["working_directory"] = str(self.platform)
        self.denied(changed, code="RECIPE_INPUT_MUST_BE_OUTSIDE_PLATFORM")

    def test_script_must_stay_in_declared_working_directory(self):
        outside = self.root / "outside.py"
        outside.write_text("# not in target\n", encoding="utf-8")
        changed = deepcopy(self.value)
        changed["command"]["args"] = ["-B", "../outside.py"]
        self.denied(changed, code="RECIPE_SCRIPT_OUTSIDE_WORKING_DIRECTORY")

    def test_errors_never_echo_config_or_source_material(self):
        self.denied(text="SECRET: !!python/name:os.system ''", code="RECIPE_YAML_TAG_FORBIDDEN")
        try:
            self.load(text="SECRET: [unterminated")
        except RecipeError as exc:
            self.assertNotIn("SECRET", str(exc))


if __name__ == "__main__":
    unittest.main()
