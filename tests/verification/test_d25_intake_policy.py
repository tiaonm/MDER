"""Optional engineering cases: written, not part of the three authorized runs."""
import unittest
from product_console.store import StoreError
from product_console.security import contracts as c
from product_console.security import intake_policy as p
from product_console.security.planning import build
from product_console.security.catalog import default_registry


def entry(path, raw=b"module.exports = {};\n"):
    return {"path": path, "bytes": len(raw), "sha256": c.digest(raw)}


def payload(files, excluded=None):
    return {"schema": "security-upload-request/v2", "policy_version": p.VERSION,
            "name": "Configuration source", "version_label": "fixed-source",
            "files": files, "excluded": excluded or []}


class IntakePolicyTests(unittest.TestCase):
    def test_application_config_env_files_are_admitted(self):
        rows = [entry("config/env/" + name) for name in ("all.js", "development.js", "production.js", "test.js")]
        selected = c.manifest(payload(rows))
        self.assertEqual(selected["files"], sorted(rows, key=lambda row: row["path"]))
        self.assertEqual(selected["environment_roots"], [])

    def test_env_name_alone_is_not_virtual_environment_evidence(self):
        self.assertIsNone(c.exclusion_reason("env/app.js"))

    def test_secret_and_binary_filters_still_apply(self):
        for name in ("config/env/.env", "config/env/.env.production", "config/env/credentials.json",
                     "config/env/server.key", "config/env/cert.pem", "node_modules/pkg/index.js", ".aws/config"):
            with self.subTest(path=name), self.assertRaises(StoreError): c.manifest(payload([entry(name)]))

    def test_explicit_venv_directories_still_excluded(self):
        for name in ("venv/pkg.py", ".venv/pkg.py"):
            with self.subTest(path=name), self.assertRaises(StoreError): c.manifest(payload([entry(name)]))

    def test_environment_marker_confines_whole_environment(self):
        body = payload([entry("app.py")], [{"path": "env/pyvenv.cfg", "reason": "environment marker"},
                        {"path": "env/Lib/site-packages/pkg.py", "reason": "environment"}])
        self.assertEqual(c.manifest(body)["environment_roots"], ["env"])

    def test_client_cannot_submit_file_under_marked_environment(self):
        body = payload([entry("env/Lib/site-packages/pkg.py")], [{"path": "env/pyvenv.cfg", "reason": "marker"}])
        with self.assertRaises(StoreError): c.manifest(body)

    def test_environment_root_selected_as_project_is_rejected(self):
        with self.assertRaises(StoreError): c.manifest(payload([entry("pyvenv.cfg")]))

    def test_legacy_upload_does_not_silently_change_scope(self):
        body = payload([entry("config/env/production.js")]); body.pop("policy_version"); body["schema"] = "security-upload-request/v1"
        with self.assertRaises(StoreError): c.manifest(body)

    def test_unknown_policy_version_is_rejected(self):
        body = payload([entry("app.py")]); body["policy_version"] = "security-intake-policy/v99"
        with self.assertRaises(StoreError): c.manifest(body)

    def test_v1_selection_digest_is_unchanged(self):
        body = payload([entry("app.py")]); body.pop("policy_version"); body["schema"] = "security-upload-request/v1"
        selected = c.manifest(body)
        self.assertNotIn("intake_policy_version", selected)
        self.assertEqual(selected["selection_sha256"], c.digest(c.encoded({"files": selected["files"], "excluded": []})))

    def test_v2_selection_binds_policy_and_environment_roots(self):
        selected = c.manifest(payload([entry("app.py")]))
        self.assertEqual(selected["selection_sha256"], c.digest(c.encoded(c.selection_scope(selected))))
        self.assertNotEqual(selected["selection_sha256"], c.digest(c.encoded({"files": selected["files"], "excluded": []})))

    def test_new_plan_is_separate_version_and_source_bound(self):
        selected = c.manifest(payload([entry("app.py")]))
        snapshot = {**selected, "id": "ss-" + "a" * 32, "workspace": "b" * 64}
        inventory = {"languages": [{"id": "python", "sources": []}], "dependency_files": []}
        plan = build(snapshot, inventory, default_registry())
        self.assertEqual(plan["schema"], "security-applicability-plan/v2")
        self.assertEqual(plan["intake_policy_version"], p.VERSION)


if __name__ == "__main__":
    unittest.main(verbosity=2)
