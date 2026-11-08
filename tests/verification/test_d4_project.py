# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Three-YAML declarations and source hashes; no target or network is executed."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import sys

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "platform/src"))
from quality_platform.d4_project import (
    FILES, ProjectValidationError, load_project_config, validate_project,
    verify_source_files,
)


SCRIPT = b"raise RuntimeError('source verification must never execute this')\n"
FIXTURE = b'{"items":[{"id":1,"quantity":4}]}\n'
SHA = hashlib.sha256(SCRIPT).hexdigest()
FIXTURE_SHA = hashlib.sha256(FIXTURE).hexdigest()
SOURCE = {"ref": "source:unit-oracle", "sha256": "0" * 64, "locator": "test:expected-values"}


def declarations():
    command = {"script": "manage.py", "sha256": SHA, "argv": ["runserver", "0.0.0.0:8000", "--noreload"]}
    startup = {
        "schema": "d4-startup/v1", "profile": "d4-linux-private-v1",
        "target_ref": "target:unit", "instance_ref": "af01d777-0878-4701-bda3-341f838433e7",
        "snapshot": {"source_ref": "https://example.invalid/source/commit/" + "a" * 40,
                     "revision": "a" * 40, "tree_sha256": "b" * 64},
        "environment_ref": "environment:prepared-unit", "cwd": "src",
        "initialize": [{"script": "manage.py", "sha256": SHA, "argv": ["migrate", "--noinput"]}],
        "serve": command, "pytest": {"paths": ["tests/test_api.py::ItemTests::test_read"],
                                       "plugins": ["django"], "timeout_seconds": 60},
        "readiness": {"path": "/api/items/", "status": 200, "identity_ref": "operator",
                      "attempts": 5, "timeout_seconds": 1, "interval_seconds": 0.1},
        "timeouts": {"run_seconds": 120, "request_seconds": 5, "stop_seconds": 10},
    }
    business = {"schema": "d4-business-rules/v1", "flow": {
        "version": 1, "flow_id": "unit_flow", "steps": [{
            "step_id": "read", "method": "GET", "path": "/api/items/1/",
            "identity_ref": "operator", "expect": {"status": 200, "json": [
                {"pointer": "/quantity", "equals": 4}]}, "source": deepcopy(SOURCE)}]},
        "contract": {"schema_path": "/api/schema/", "document_media_type": "application/json",
                     "schema_query": {"format": "json"}, "operation": {
                         "method": "GET", "path_template": "/api/items/{pk}/", "path": "/api/items/1/",
                         "identity_ref": "operator", "expected_status": 200, "source": deepcopy(SOURCE)}}}
    identity = {"schema": "d4-identity-data/v1", "identities": {
        "operator": {"scheme": "token", "credential_ref": "credential:unit-operator", "roles": ["operator"]}},
        "data": {"quantity": 4}, "fixtures": [{"path": "fixtures/items.json", "sha256": FIXTURE_SHA,
                                                 "source": deepcopy(SOURCE)}]}
    return startup, business, identity


class D4ProjectTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.platform = working_path(self.root, 'platform')
        self.config = self.root / "config"
        self.source = self.root / "source"
        for path in (self.platform, self.config, self.source / "src", self.source / "fixtures"):
            path.mkdir(parents=True, exist_ok=True)
        (self.source / "src/manage.py").write_bytes(SCRIPT)
        (self.source / "fixtures/items.json").write_bytes(FIXTURE)
        self.write()

    def write(self, inputs=None):
        for name, document in zip(FILES, inputs or declarations()):
            (self.config / name).write_text(yaml.safe_dump(document, allow_unicode=True), encoding="utf-8")

    def load(self):
        return load_project_config(self.config, platform_root=self.platform)

    def test_three_files_compile_with_independent_original_byte_digests(self):
        result = self.load()
        self.assertEqual(set(result["input_sha256"]), set(FILES))
        for name in FILES:
            self.assertEqual(result["input_sha256"][name], hashlib.sha256((self.config / name).read_bytes()).hexdigest())
        self.assertEqual(result["compiled_flow"]["flow_id"], "unit_flow")
        self.assertNotIn("authorized", result)
        self.assertNotIn("prepared", result)
        json.dumps(result, allow_nan=False)

    def test_validation_is_pure_and_input_mutation_cannot_change_compiled_values(self):
        inputs = declarations()
        with patch("builtins.open", side_effect=AssertionError("unexpected file read")), \
                patch("os.system", side_effect=AssertionError("unexpected execution")), \
                patch("subprocess.run", side_effect=AssertionError("unexpected execution")), \
                patch("socket.socket", side_effect=AssertionError("unexpected network")):
            project = validate_project(*inputs)
        inputs[0]["serve"]["argv"][0] = "changed"
        inputs[1]["flow"]["steps"][0]["expect"]["status"] = 404
        inputs[2]["data"]["quantity"] = 100
        self.assertEqual(project["startup"]["serve"]["argv"][0], "runserver")
        self.assertEqual(project["compiled_flow"]["steps"][0]["expect"]["status"], 200)
        self.assertEqual(project["data"], {"quantity": 4})

    def test_fourth_file_hidden_file_and_extra_directory_are_all_rejected(self):
        for name in ("adapter.py", ".secret", "nested"):
            extra = self.config / name
            try:
                extra.mkdir() if name == "nested" else extra.write_text("not configuration", encoding="utf-8")
                with self.subTest(name=name), self.assertRaisesRegex(ProjectValidationError, "EXACTLY_THREE"):
                    self.load()
            finally:
                extra.rmdir() if extra.is_dir() else extra.unlink()

    def test_missing_or_renamed_configuration_is_not_silently_defaulted(self):
        original = (self.config / "startup.yaml").read_bytes()
        (self.config / "startup.yaml").unlink()
        (self.config / "Startup.yaml").write_bytes(original)
        with self.assertRaisesRegex(ProjectValidationError, "EXACTLY_THREE"):
            self.load()

    def test_configuration_directory_inside_platform_is_denied(self):
        self.config = self.platform / "project"
        self.config.mkdir()
        self.write()
        with self.assertRaisesRegex(ProjectValidationError, "INSIDE_PLATFORM"):
            self.load()

    def test_yaml_duplicate_key_is_rejected_before_last_value_wins(self):
        path = self.config / "startup.yaml"
        path.write_bytes(path.read_bytes() + b"\nenvironment_ref: environment:other\n")
        with self.assertRaisesRegex(ProjectValidationError, "DUPLICATE_KEY"):
            self.load()

    def test_yaml_alias_anchor_merge_and_custom_constructor_are_not_evaluated(self):
        cases = ("x: &unused 1\n", "x: *missing\n", "x: {<<: {a: 1}}\n",
                 "x: !!python/object/apply:os.system ['echo not-executed']\n",
                 "x: !!binary YQ==\n")
        for text in cases:
            (self.config / "startup.yaml").write_text(text, encoding="utf-8")
            with self.subTest(text=text), self.assertRaises(ProjectValidationError):
                self.load()

    def test_nonfinite_numbers_timestamp_nonstring_keys_and_multiple_documents_are_denied(self):
        for text in ("x: .nan\n", "x: .inf\n", "x: 2026-10-22\n", "true: value\n", "{}\n---\n{}\n",
                     "x: 0.10000000000000001\n", "x: 1.0e+400\n"):
            (self.config / "startup.yaml").write_text(text, encoding="utf-8")
            with self.subTest(text=text), self.assertRaises(ProjectValidationError):
                self.load()

    def test_invalid_utf8_and_raw_64k_limit_include_comments(self):
        for raw in (b"x: \xff\n", b"#" + b"a" * 65536):
            (self.config / "startup.yaml").write_bytes(raw)
            with self.subTest(size=len(raw)), self.assertRaises(ProjectValidationError):
                self.load()

    def test_yaml_depth_and_node_limits_fail_closed(self):
        for text in ("x: " + "[" * 18 + "0" + "]" * 18, "x: [" + ",".join("0" for _ in range(4097)) + "]"):
            (self.config / "startup.yaml").write_text(text, encoding="utf-8")
            with self.subTest(length=len(text)), self.assertRaisesRegex(ProjectValidationError, "STRUCTURE_LIMIT"):
                self.load()

    def test_secret_literal_or_binary_interpreter_environment_cannot_enter_closed_shape(self):
        for field, value in (("password", "sensitive-literal"), ("token", "sensitive-literal"),
                             ("interpreter", "/usr/bin/python"), ("mounts", ["/control"]), ("env", {"PATH": "/bin"})):
            inputs = declarations()
            if field in {"password", "token"}:
                inputs[2]["identities"]["operator"][field] = value
            else:
                inputs[0][field] = value
            with self.subTest(field=field), self.assertRaises(ProjectValidationError) as raised:
                validate_project(*inputs)
            self.assertNotIn("sensitive-literal", str(raised.exception))

    def test_environment_and_credential_values_must_be_opaque_references(self):
        for ref in ("/usr/bin/python", "../environment", "https://example.invalid/env", "secret value", "$(command)"):
            for field in ("environment_ref", "credential_ref"):
                inputs = declarations()
                if field == "environment_ref":
                    inputs[0][field] = ref
                else:
                    inputs[2]["identities"]["operator"][field] = ref
                with self.subTest(field=field, ref=ref), self.assertRaises(ProjectValidationError):
                    validate_project(*inputs)

    def test_script_and_cwd_are_relative_without_traversal_or_glob_interpretation(self):
        for path in ("../manage.py", "/manage.py", "C:/manage.py", "a\\manage.py", "a/./manage.py", "a//manage.py", "%2e%2e/manage.py", "a/*.py"):
            inputs = declarations()
            inputs[0]["serve"]["script"] = path
            with self.subTest(path=path), self.assertRaises(ProjectValidationError):
                validate_project(*inputs)
        inputs = declarations()
        inputs[0]["cwd"] = ".."
        with self.assertRaises(ProjectValidationError):
            validate_project(*inputs)

    def test_shell_python_c_install_and_command_joining_are_denied(self):
        for argv in (["shell"], ["dbshell"], ["-c", "print(1)"], ["-m", "pip"], ["install"],
                     ["migrate;other"], ["migrate", "&&", "other"], ["$(other)"], ["`other`"], ["x\ny"]):
            inputs = declarations()
            inputs[0]["serve"]["argv"] = argv
            with self.subTest(argv=argv), self.assertRaises(ProjectValidationError):
                validate_project(*inputs)

    def test_plugin_and_test_node_selection_are_bounded_without_shell_or_autodetection(self):
        for paths, plugins in ((["tests/*.py"], []), (["/tmp/test_api.py"], []),
                               (["tests/test_api.py::test_read[dynamic]"], []),
                               (["tests/test_api.py", "tests/test_api.py"], []),
                               (["tests/test_api.py"], ["custom_plugin"]),
                               (["tests/test_api.py"], ["django", "django"])):
            inputs = declarations()
            inputs[0]["pytest"].update(paths=paths, plugins=plugins)
            with self.subTest(paths=paths, plugins=plugins), self.assertRaises(ProjectValidationError):
                validate_project(*inputs)

    def test_missing_identity_is_denied_for_flow_readiness_and_contract(self):
        for location in ("flow", "readiness", "contract"):
            inputs = declarations()
            if location == "flow":
                inputs[1]["flow"]["steps"][0]["identity_ref"] = "missing"
            elif location == "readiness":
                inputs[0]["readiness"]["identity_ref"] = "missing"
            else:
                inputs[1]["contract"]["operation"]["identity_ref"] = "missing"
            with self.subTest(location=location), self.assertRaises(ProjectValidationError):
                validate_project(*inputs)

    def test_contract_absolute_url_control_encoded_traversal_or_template_mismatch_are_denied(self):
        for path in ("https://example.invalid/api/items/1/", "//example.invalid/", "/api/%2e%2e/1/", "/api/%252e/1/",
                     "/api/%2fother/", "/api/%ff/", "/api/%0d%0a/", "/api/%/", "/api/items/1/?next=a", "/api/items/1/#x",
                     "/api/items/1/extra/", "/api/other/1/", "/api/items//"):
            inputs = declarations()
            inputs[1]["contract"]["operation"]["path"] = path
            with self.subTest(path=path), self.assertRaises(ProjectValidationError):
                validate_project(*inputs)

    def test_contract_only_registered_get_media_and_scalar_schema_query(self):
        for mutation in ("method", "media", "query"):
            inputs = declarations()
            contract = inputs[1]["contract"]
            if mutation == "method":
                contract["operation"]["method"] = "POST"
            elif mutation == "media":
                contract["document_media_type"] = "text/html"
            else:
                contract["schema_query"] = {"format": ["json"]}
            with self.subTest(mutation=mutation), self.assertRaises(ProjectValidationError):
                validate_project(*inputs)

    def test_public_accept_header_is_explicit_while_identity_and_routing_headers_are_denied(self):
        inputs = declarations()
        self.assertEqual(validate_project(*inputs)["http_headers"], {"Accept": "application/json"})
        inputs[1]["http_headers"] = {"Accept": "application/json; version=9"}
        self.assertEqual(validate_project(*inputs)["http_headers"], inputs[1]["http_headers"])
        for headers in ({"Authorization": "token secret"}, {"Accept": "application/json", "Cookie": "secret"},
                        {"Host": "other"}, {"Proxy-Authorization": "secret"}, {"accept": "application/json"},
                        {"Accept": "application/json\r\nHost: other"}, {"Accept": "a" * 129}, {}):
            inputs[1]["http_headers"] = headers
            with self.subTest(keys=list(headers)), self.assertRaises(ProjectValidationError):
                validate_project(*inputs)

    def test_timeout_limits_canonical_uuid_and_revision_hashes_are_required(self):
        for key, value in (("run_seconds", 0), ("request_seconds", float("nan")), ("stop_seconds", True),
                           ("run_seconds", 3601), ("run_seconds", 30)):
            inputs = declarations()
            inputs[0]["timeouts"][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ProjectValidationError):
                validate_project(*inputs)
        for instance in ("opaque", declarations()[0]["instance_ref"].upper(), True):
            inputs = declarations()
            inputs[0]["instance_ref"] = instance
            with self.subTest(instance=instance), self.assertRaises(ProjectValidationError):
                validate_project(*inputs)
        inputs = declarations()
        inputs[0]["snapshot"]["revision"] = "a" * 39
        with self.assertRaisesRegex(ProjectValidationError, "REVISION"):
            validate_project(*inputs)

    def test_frozen_source_hashes_verify_without_executing_registered_script(self):
        with patch("subprocess.run", side_effect=AssertionError("target execution forbidden")), \
                patch("os.system", side_effect=AssertionError("target execution forbidden")):
            result = verify_source_files(self.source, self.load())
        self.assertTrue(result["verified"])
        self.assertFalse(result["executed"])
        files = {item["path"]: item for item in result["files"]}
        self.assertEqual(files["src/manage.py"]["kinds"], ["initialize", "serve"])
        self.assertEqual(files["src/manage.py"]["bytes"], len(SCRIPT))
        self.assertEqual(files["fixtures/items.json"]["sha256"], FIXTURE_SHA)

    def test_source_and_fixture_tampering_are_denied_without_rewriting_expectations(self):
        project = self.load()
        for relative in ("src/manage.py", "fixtures/items.json"):
            path = self.source / relative
            original = path.read_bytes()
            path.write_bytes(original + b"#changed")
            try:
                with self.subTest(relative=relative), self.assertRaisesRegex(ProjectValidationError, "DIGEST_MISMATCH"):
                    verify_source_files(self.source, project)
            finally:
                path.write_bytes(original)

    def test_conflicting_script_hash_and_fixture_traversal_are_denied(self):
        inputs = declarations()
        inputs[0]["initialize"][0]["sha256"] = "1" * 64
        with self.assertRaisesRegex(ProjectValidationError, "DIGEST_CONFLICT"):
            verify_source_files(self.source, validate_project(*inputs))
        inputs = declarations()
        inputs[2]["fixtures"][0]["path"] = "../outside.json"
        with self.assertRaisesRegex(ProjectValidationError, "RELATIVE_PATH"):
            validate_project(*inputs)

    def test_source_root_cannot_select_the_platform_as_original_project_code(self):
        platform = Path(__file__).resolve().parents[2] / "platform"
        with self.assertRaisesRegex(ProjectValidationError, "PLATFORM_SCRIPT_DENIED"):
            verify_source_files(platform, self.load())

    def test_directory_in_place_of_yaml_or_registered_script_is_denied(self):
        path = self.config / "startup.yaml"
        path.unlink()
        path.mkdir()
        with self.assertRaisesRegex(ProjectValidationError, "REGULAR_FILE"):
            self.load()
        path.rmdir()
        self.write()
        script = self.source / "src/manage.py"
        script.unlink()
        script.mkdir()
        with self.assertRaisesRegex(ProjectValidationError, "REGULAR_FILE"):
            verify_source_files(self.source, self.load())

    def test_windows_reparse_attribute_is_denied_before_file_read(self):
        original = Path.lstat
        selected = self.config / "startup.yaml"

        def fake_lstat(path, *args, **kwargs):
            info = original(path, *args, **kwargs)
            if path == selected:
                return SimpleNamespace(st_mode=info.st_mode, st_file_attributes=0x400)
            return info

        with patch.object(Path, "lstat", fake_lstat):
            with self.assertRaisesRegex(ProjectValidationError, "REPARSE"):
                self.load()

    def test_symlink_source_or_yaml_is_rejected_when_host_supports_symlinks(self):
        original = self.source / "src/manage.py"
        target = self.source / "src/original.py"
        target.write_bytes(original.read_bytes())
        original.unlink()
        try:
            original.symlink_to(target)
        except (OSError, NotImplementedError):
            original.write_bytes(target.read_bytes())
            self.skipTest("host does not permit creating a symlink; reparse denial is tested separately")
        with self.assertRaisesRegex(ProjectValidationError, "LINK_OR_REPARSE"):
            verify_source_files(self.source, self.load())
        original.unlink()
        original.write_bytes(target.read_bytes())
        config_file = self.config / "startup.yaml"
        outside = self.root / "startup-original.yaml"
        outside.write_bytes(config_file.read_bytes())
        config_file.unlink()
        config_file.symlink_to(outside)
        with self.assertRaisesRegex(ProjectValidationError, "LINK_OR_REPARSE"):
            self.load()


if __name__ == "__main__":
    unittest.main(verbosity=2)
