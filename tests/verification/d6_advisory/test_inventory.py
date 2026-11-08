# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Offline original-input and negative checks for the D6 inventory parser."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest
import sys

import yaml


ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/d6_advisory/src"))
from d6_advisory.inventory import InventoryError, load_inventory


class InventoryChecks(unittest.TestCase):
    def fixture(self, files, *, primary="requirements.txt", kind="requirements", environment=None, groups=None, public=True, binding_extra=None):
        # These are disposable fixtures; no original input or platform file is modified.
        base = ROOT / "runtime/d6/components/inventory-fixtures"
        base.mkdir(parents=True, exist_ok=True)
        directory = Path(tempfile.mkdtemp(prefix="component-", dir=base))
        rows = []
        for name, value in files.items():
            raw = value.encode() if isinstance(value, str) else value
            path = directory / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            rows.append({"path": name, "sha256": hashlib.sha256(raw).hexdigest()})
        startup = {"schema": "d6-inventory-input/v1", "project_ref": "fixture:inventory", "snapshot_ref": "local:fixture-inventory", "inventory_format": kind, "primary_file": primary, "source_files": rows}
        rules = {"schema": "d6-advisory-policy/v1", "ecosystem": "PyPI", "environment": environment or {}, "optional_groups": groups or []}
        identity = {"schema": "d6-input-provenance/v1", "provenance_ref": "source_binding.json", "public_pypi_declared": public, "operator_ref": "offline-component-check"}
        for name, value in zip(("startup.yaml", "business_rules.yaml", "identity_data.yaml"), (startup, rules, identity)):
            (directory / name).write_text(yaml.safe_dump(value, sort_keys=False), encoding="utf-8")
        binding = {"schema": "d6-input-source-binding/v1", "public_pypi_declared": public, "source_files": rows}
        binding.update(binding_extra or {})
        (directory / "source_binding.json").write_text(json.dumps(binding), encoding="utf-8")
        return directory

    def test_initial_approved_fixture_is_a_real_eligible_declaration(self):
        result = load_inventory(ROOT / "runtime/d6/inputs/django-old-v1")
        self.assertEqual(result["coverage"]["declared_records"], 1)
        row = result["components"][0]
        self.assertEqual((row["name"], row["version"], row["status"]), ("django", "4.2.2", "eligible"))
        self.assertEqual(result["raw_files"]["requirements.txt"], b"Django==4.2.2\n")

    def test_extras_hashes_comments_and_continuations_keep_exact_source(self):
        text = "\n".join(("# origin", "Example_Package[http, xml]==1.2.0 " + chr(92), "    --hash=sha256:" + "a" * 64 + " " + chr(92), "    --hash=sha256:" + "b" * 64, "    # via parent", ""))
        result = load_inventory(self.fixture({"requirements.txt": text}))
        self.assertEqual(len(result["components"]), 1)
        row = result["components"][0]
        self.assertEqual((row["name"], row["version"], row["status"]), ("example-package", "1.2.0", "eligible"))
        self.assertEqual(row["extras"], ["http", "xml"])
        self.assertEqual(row["source_refs"][0]["line"], 2)
        self.assertEqual(result["raw_files"]["requirements.txt"], text.encode())

    def test_nonexact_local_pre_dev_post_epoch_versions_never_become_eligible(self):
        text = "a>=1\nb==1.*\nc==1.0rc1\nd==1.0.dev1\ne==1.0.post1\nf==1!1.0\ng==1.0+local\n"
        result = load_inventory(self.fixture({"requirements.txt": text}))
        self.assertEqual(len(result["components"]), 7)
        self.assertTrue(all(x["status"] == "unknown" for x in result["components"]))

    def test_missing_marker_environment_never_uses_the_current_machine(self):
        result = load_inventory(self.fixture({"requirements.txt": 'example==1.0; python_version >= "3.0"\n'}))
        row = result["components"][0]
        self.assertEqual(row["status"], "unknown")
        self.assertIn("MARKER_ENVIRONMENT_OR_SYNTAX_UNRESOLVED", row["reasons"])

    def test_explicit_marker_true_and_false_are_distinguished(self):
        result = load_inventory(self.fixture({"requirements.txt": 'a==1.0; python_version >= "3.10" and sys_platform == "linux"\nb==2.0; python_version < "3.10"\n'}, environment={"python_version": "3.12", "sys_platform": "linux"}))
        self.assertEqual([x["status"] for x in result["components"]], ["eligible", "unexecuted"])

    def test_marker_calls_attributes_and_python_expression_are_not_executed(self):
        result = load_inventory(self.fixture({"requirements.txt": 'a==1.0; __import__("os").getcwd() == "x"\n'}))
        self.assertEqual(result["components"][0]["status"], "unknown")

    def test_registered_include_and_constraint_validate_but_never_solve_versions(self):
        files = {"requirements.txt": "-r nested/base.txt\n-c constraints.txt\n", "nested/base.txt": "a==1.0\nb>=2\n", "constraints.txt": "a>=1.0,<2\nb==2.0\nunused==9.0\n"}
        result = load_inventory(self.fixture(files))
        self.assertEqual([(x["name"], x["status"]) for x in result["components"]], [("a", "eligible"), ("b", "unknown")])
        self.assertEqual(result["coverage"]["constraint_records"], 3)
        self.assertEqual(result["coverage"]["declared_records"], 2)

    def test_constraint_conflict_and_duplicate_version_conflict_stay_unknown(self):
        files = {"requirements.txt": "a==1.0\na==2.0\nb==1.0\n-c constraints.txt\n", "constraints.txt": "b==2.0\n"}
        result = load_inventory(self.fixture(files))
        self.assertEqual(len(result["components"]), 3)
        self.assertTrue(all(x["status"] == "unknown" for x in result["components"]))

    def test_duplicate_normalized_name_and_semantically_equal_pin_are_one_component(self):
        result = load_inventory(self.fixture({"requirements.txt": "Example_Package==1.0\nexample.package==1.0.0\n"}))
        self.assertEqual(len(result["components"]), 1)
        self.assertEqual(len(result["components"][0]["source_refs"]), 2)
        self.assertEqual(result["coverage"]["declared_records"], 2)

    def test_include_escape_unregistered_file_and_cycle_are_rejected(self):
        for files in ({"requirements.txt": "-r ../outside.txt\n"}, {"requirements.txt": "-r undeclared.txt\n"}, {"requirements.txt": "-r other.txt\n", "other.txt": "-r requirements.txt\n"}):
            with self.subTest(files=list(files)):
                with self.assertRaises(InventoryError):
                    load_inventory(self.fixture(files))

    def test_changed_bytes_and_source_binding_mismatch_are_rejected(self):
        directory = self.fixture({"requirements.txt": "a==1\n"})
        (directory / "requirements.txt").write_text("a==2\n", encoding="utf-8")
        with self.assertRaisesRegex(InventoryError, "DIGEST"):
            load_inventory(directory)
        directory = self.fixture({"requirements.txt": "a==1\n"}, binding_extra={"source_files": []})
        with self.assertRaisesRegex(InventoryError, "BINDING"):
            load_inventory(directory)

    def test_private_source_override_unknown_and_direct_url_are_never_queriable(self):
        result = load_inventory(self.fixture({"requirements.txt": "--extra-index-url https://private.invalid/simple\na==1.0\nb @ https://private.invalid/package.whl\n"}))
        self.assertTrue(all(x["status"] == "unknown" for x in result["components"]))
        self.assertTrue(result["coverage"]["input_gaps"])
        result = load_inventory(self.fixture({"requirements.txt": "a==1\n"}, public=False))
        self.assertEqual(result["components"][0]["status"], "unknown")

    def test_unknown_directive_invalid_hash_and_dangling_continuation_are_visible(self):
        result = load_inventory(self.fixture({"requirements.txt": "--unsupported-option value\na==1 --hash=sha256:bad\nb==2 \\"}))
        self.assertEqual(result["coverage"]["declared_records"], 3)
        self.assertTrue(all(x["status"] == "unknown" for x in result["components"]))

    def test_static_pyproject_selected_groups_and_dynamic_gap_are_explicit(self):
        text = '[project]\ndependencies = ["a==1.0", "b>=2"]\n[project.optional-dependencies]\ntest = ["c==3.0"]\ndocs = ["d==4.0"]\n'
        result = load_inventory(self.fixture({"pyproject.toml": text}, primary="pyproject.toml", kind="pyproject", groups=["test"]))
        self.assertEqual([(x["name"], x["status"]) for x in result["components"]], [("a", "eligible"), ("b", "unknown"), ("c", "eligible")])
        self.assertEqual(result["coverage"]["unselected_groups"], ["docs"])
        text = '[project]\ndynamic = ["dependencies"]\n'
        result = load_inventory(self.fixture({"pyproject.toml": text}, primary="pyproject.toml", kind="pyproject"))
        self.assertEqual(result["components"][0]["status"], "unknown")

    def test_environment_exports_require_explicit_origin_and_mark_direct_sources(self):
        data = json.dumps([{"name": "Example", "version": "1.0"}])
        result = load_inventory(self.fixture({"installed.json": data}, primary="installed.json", kind="pip-list"))
        self.assertEqual(result["components"][0]["status"], "unknown")

        result = load_inventory(self.fixture({"installed.json": data}, primary="installed.json", kind="pip-list", binding_extra={"environment_ref": "user:env-a", "exported_at": "2026-10-24T15:00:00Z"}))
        self.assertEqual(result["components"][0]["status"], "eligible")
        data = json.dumps({"installed": [{"metadata": {"name": "example", "version": "1.0"}, "requested": True, "direct_url": {"url": "file:///local"}}]})
        result = load_inventory(self.fixture({"installed.json": data}, primary="installed.json", kind="pip-inspect", binding_extra={"environment_ref": "user:env-a", "exported_at": "2026-10-24T15:00:00Z"}))
        self.assertEqual(result["components"][0]["status"], "unknown")

    def test_dynamic_optional_groups_and_conflicting_dynamic_static_are_not_silent(self):
        text = '[project]\ndependencies = ["a==1.0"]\ndynamic = ["dependencies", "optional-dependencies"]\n[project.optional-dependencies]\ntest = ["b==2.0"]\n'
        result = load_inventory(self.fixture({"pyproject.toml": text}, primary="pyproject.toml", kind="pyproject", groups=["test"]))
        self.assertTrue(all(x["status"] == "unknown" and x["name"] is None for x in result["components"]))
        self.assertTrue(any(x["reason"] == "DYNAMIC_OPTIONAL_DEPENDENCIES_UNSUPPORTED" for x in result["coverage"]["input_gaps"]))

    def test_extra_yaml_and_duplicate_config_fields_are_rejected(self):
        directory = self.fixture({"requirements.txt": "a==1\n"})
        (directory / "fourth.yaml").write_text("{}", encoding="utf-8")
        with self.assertRaisesRegex(InventoryError, "THREE_YAML"):
            load_inventory(directory)
        directory = self.fixture({"requirements.txt": "a==1\n"})
        with (directory / "business_rules.yaml").open("a", encoding="utf-8") as stream:
            stream.write("ecosystem: npm\n")
        with self.assertRaisesRegex(InventoryError, "DUPLICATE"):
            load_inventory(directory)

    def test_original_inventree_lock_retains_165_declarations_and_15_unsupported_versions(self):
        source = ROOT / "runtime/d4/projects/inventree-b9793b0a1fb8/source/src/backend/requirements.txt"
        raw = source.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), "95687aa18c7bdb11c0b5b7990d4d3f34a1f13a7462a8ea5cbf2721109e7f55f5")
        result = load_inventory(self.fixture({"requirements.txt": raw}))
        self.assertEqual(result["coverage"]["declared_records"], 165)
        self.assertEqual(len(result["components"]), 165)
        self.assertEqual(result["coverage"]["eligible_components"], 150)
        self.assertEqual(result["coverage"]["unknown_items"], 15)
        unsupported = [x for x in result["components"] if x["status"] == "unknown"]
        self.assertTrue(all(x["version"] and x["reasons"] == ["VERSION_FORMAT_UNSUPPORTED"] for x in unsupported))
        self.assertEqual(next(x["version"] for x in unsupported if x["name"] == "python-dateutil"), "2.9.0.post0")
        self.assertEqual(result["raw_files"]["requirements.txt"], raw)


if __name__ == "__main__":
    unittest.main(verbosity=2)
