# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Pure local checks for the one approved RC6 input publication, never SSH."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
from contextlib import redirect_stdout
import copy
import io
import json
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import prepare_d4_rc6_inputs as inputs


ROOT = Path(__file__).resolve().parents[2]


class Rc6InputPreparationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.payload, cls.tool_raw = inputs.local_payload(ROOT)
        cls.files = {name: inputs.base64.b64decode(raw) for name, raw in cls.payload["files"].items()}
        cls.baseline = inputs.validate_inputs(cls.files)
        cls.originals = {f"{p}/{n}": (working_path(ROOT, 'verification/projects/d4') / p / n).read_bytes()
                         for p in inputs.PROJECTS for n in inputs.NAMES}

    def registry(self, root):
        return {"schema": "d4-registry/v1", "generation": 1,
            "projects": {project: {"config_dir": str(root / "project-configs" / project),
                "config_sha256": {name: self.baseline["files"][project + "/" + name]["original_sha256"]
                                  for name in inputs.NAMES},
                "source_root": str(root / binding["source"]), "source_tree_sha256": binding["tree"],
                "snapshot_at": "2026-10-22T15:04:28Z", "environment": {"fixed": {"arbitrary-existing": "retain exactly"}},
                "prepared": False} for project, binding in inputs.PROJECTS.items()}}

    def test_default_does_not_read_write_or_invoke_transport(self):
        with patch.object(Path, "read_bytes", side_effect=AssertionError("unexpected read")), \
             patch.object(Path, "open", side_effect=AssertionError("unexpected file I/O")), \
             patch.object(inputs, "local_payload", side_effect=AssertionError("unexpected task I/O")), \
             redirect_stdout(io.StringIO()) as output:
            self.assertEqual(inputs.main([]), 0)
        self.assertEqual(json.loads(output.getvalue())["task_io"], 0)

    def test_actual_nine_inputs_pinned_and_only_two_startup_byte_changes(self):
        self.assertEqual(len(self.files), 9)
        self.assertEqual(inputs.sha(self.files[inputs.BASELINE]), inputs.BASELINE_SHA)
        self.assertEqual(inputs.sha(self.files[inputs.APPROVAL]), inputs.APPROVAL_SHA)
        changed = []
        for project in inputs.PROJECTS:
            for name in inputs.NAMES:
                old = self.originals[f"{project}/{name}"]
                new = self.files[f"{inputs.CONFIG_ROOT}/{project}/{name}"]
                inputs.validate_diff(project, name, old, new, self.baseline)
                if old != new:
                    changed.append(f"{project}/{name}")
        self.assertEqual(changed, ["inventree/startup.yaml", "paperless/startup.yaml"])

    def test_registry_projection_retains_environment_source_scope_and_prepared_values(self):
        root = Path("fixture")
        original = self.registry(root)
        before = copy.deepcopy(original)
        result = inputs.revise_registry(root, original, self.originals, self.files, self.baseline)
        self.assertEqual(original, before)
        self.assertEqual(result["generation"], 1)
        for project in inputs.PROJECTS:
            old, new = original["projects"][project], result["projects"][project]
            self.assertEqual(new["config_dir"], str(root / inputs.CONFIG_ROOT / project))
            self.assertIs(new["prepared"], False)
            for field in ("environment", "source_root", "source_tree_sha256", "snapshot_at"):
                self.assertEqual(new[field], old[field])
            for name in ("identity_data.yaml", "business_rules.yaml"):
                self.assertEqual(new["config_sha256"][name], old["config_sha256"][name])

    def test_adjusting_another_startup_parameter_is_rejected_even_with_matching_digest(self):
        key = "inventree/startup.yaml"
        original = self.originals[key]
        revised = self.files[f"{inputs.CONFIG_ROOT}/{key}"].replace(b"  attempts: 5", b"  attempts: 6")
        baseline = copy.deepcopy(self.baseline)
        baseline["files"][key]["sha256"] = inputs.sha(revised)
        with self.assertRaisesRegex(ValueError, "ONLY_APPROVED_INTERVAL_CHANGE_ALLOWED"):
            inputs.validate_diff("inventree", "startup.yaml", original, revised, baseline)

    def test_source_field_change_and_ready_registry_are_rejected(self):
        root = Path("fixture")
        for field, value in (("source_tree_sha256", "0" * 64), ("source_root", "somewhere-else"), ("prepared", True)):
            original = self.registry(root)
            original["projects"]["inventree"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                inputs.revise_registry(root, original, self.originals, self.files, self.baseline)

    def test_extra_payload_path_or_tampered_approval_cannot_authorize_writes(self):
        for files in (self.files | {"arbitrary/path": b"x"}, self.files | {inputs.APPROVAL: b"{}"}):
            with self.assertRaises(ValueError):
                inputs.validate_inputs(files)

    def test_new_publication_never_changes_old_bytes_and_replay_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "owner.json").write_bytes(inputs.encoded({"session": inputs.SESSION}))
            registry = self.registry(root)
            registry_raw = inputs.encoded(registry)
            (root / "registries").mkdir()
            (root / inputs.OLD_REGISTRY).write_bytes(registry_raw)
            for name, raw in self.originals.items():
                path = root / "project-configs" / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(raw)
            before = {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}
            with patch.object(inputs, "GUEST_ROOT", root), patch.object(inputs, "OLD_REGISTRY_SHA", inputs.sha(registry_raw)):
                result = inputs.publish_guest(self.payload, self.tool_raw)
                self.assertEqual(result["container_actions"], 0)
                self.assertEqual(result["database_writes"], 0)
                self.assertFalse(result["source_tree_rehashed"])
                self.assertEqual(inputs.sha((root / inputs.NEW_REGISTRY).read_bytes()), result["pending_registry_sha256"])
                after = {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}
                self.assertEqual({name: after[name] for name in before}, before)
                with self.assertRaisesRegex(ValueError, "OUTPUT_ALREADY_EXISTS"):
                    inputs.publish_guest(self.payload, self.tool_raw)
                self.assertEqual({p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}, after)

    def test_existing_destination_rejects_before_first_publication_write(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "owner.json").write_bytes(inputs.encoded({"session": inputs.SESSION}))
            registry_raw = inputs.encoded(self.registry(root))
            (root / "registries").mkdir()
            (root / inputs.OLD_REGISTRY).write_bytes(registry_raw)
            for name, raw in self.originals.items():
                path = root / "project-configs" / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(raw)
            (root / inputs.NEW_REGISTRY).write_bytes(b"prior object")
            with patch.object(inputs, "GUEST_ROOT", root), patch.object(inputs, "OLD_REGISTRY_SHA", inputs.sha(registry_raw)), \
                 patch.object(inputs, "write_new", side_effect=AssertionError("no write allowed")), \
                 self.assertRaisesRegex(ValueError, "OUTPUT_ALREADY_EXISTS"):
                inputs.publish_guest(self.payload, self.tool_raw)
            self.assertEqual((root / inputs.NEW_REGISTRY).read_bytes(), b"prior object")
            self.assertFalse((root / inputs.CONFIG_ROOT).exists())

    def test_symlink_metadata_is_rejected_without_opening_a_file(self):
        path = Path("fixture-link").absolute()
        original_lstat = Path.lstat
        def lstat(value):
            if value == path:
                return SimpleNamespace(st_mode=stat.S_IFLNK, st_file_attributes=0)
            return original_lstat(value)
        with patch.object(Path, "lstat", lstat), self.assertRaisesRegex(ValueError, "LINK_PATH_DENIED"):
            inputs.nonlink(path)

    def test_guest_script_contains_exact_operator_source_and_compiles_without_execution(self):
        script = inputs.guest_script(self.payload, self.tool_raw)
        compile(script, "guest-script.py", "exec")
        self.assertIn(inputs.base64.b64encode(self.tool_raw).decode("ascii"), script)
        self.assertNotIn("subprocess", script)


if __name__ == "__main__":
    unittest.main(verbosity=2)
