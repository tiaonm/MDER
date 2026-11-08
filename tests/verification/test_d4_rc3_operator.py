"""Pure RC3 operator guards and bounded temporary input checks; no VM/PG/API."""
from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from prepare_d4_profile import profile_paths, profile_manifest, reused_database_credentials
from prepare_d4_environments import (BASELINE, PreparationError, execution_binding,
                                    reviewed_image_environment, write_new)
from setup_d4_linux import database_target, normal_profile_binding, require_ordinary_service_operation
from retire_d4_approved_supervisor import (ACTION_ID, HANDLE, OPERATION_ID, ORIGINAL, ORIGINAL_JOURNAL_SHA256, RUN_ID, SCOPE_ID, SOURCE_BASELINE,
    UNKNOWN_DIGEST, canonical, committed_report, exact_handle, fixed_management_client, group_events,
    inactive_original, service_cgroup)


def committed_fixture():
    binding = {"management_platform_version": "0.4.0rc3", "management_baseline_sha256": "a" * 64}
    body = {"schema": "d4-created-never-started-proof/v1", "proof_kind": "created_never_started", "status": "resolved", "error": None,
            "run_id": RUN_ID, "operation_id": OPERATION_ID,
            "action_id": ACTION_ID, "subject": {"scope_id": SCOPE_ID}, "unknown_digest": UNKNOWN_DIGEST,
            "source_execution_platform_version": "0.4.0rc2", "source_execution_baseline_sha256": SOURCE_BASELINE,
            **binding, "never_started": {"journal_sha256": ORIGINAL_JOURNAL_SHA256, "create_attempted": True, "start_attempted": False},
            "new_business_actions": 0, "cleanup": {"confirmed": True}}
    # This fixture represents the already-verified-body boundary only. Actual
    # authoritative_report calls frozen d2_common.verify before this guard.
    envelope = {"body": body, "signature": "already-verified-component-fixture"}
    report = {"schema": "d4-created-never-started-management-report/v1", "run_id": RUN_ID,
              "operation_id": OPERATION_ID, "unknown_digest": UNKNOWN_DIGEST,
              "source_execution_binding": {"execution_platform_version": "0.4.0rc2", "execution_baseline_sha256": SOURCE_BASELINE},
              "management_binding": binding, "resolution_envelope": envelope,
              "resolution_digest": hashlib.sha256(canonical(envelope)).hexdigest(), "resolution_seq": 42,
              "observation_id": "507b443b-92a1-4e08-a07e-0abbecb7de1f", "execution_outcome": "error",
              "cleanup_confirmed": True, "responsibility_retained": False, "target_lock_absent": True,
              "reservations_settled": True, "resolution_signature_verified": True, "original_evidence_verified": True,
              "management_proof_verified": True, "proof_reference": {"schema": "d4-management-proof-reference/v1",
                  "manifest_ref": OPERATION_ID + "/proof-manifest.json", "manifest_sha256": "b" * 64}}
    return report, binding, body


class RC3OperatorTests(unittest.TestCase):
    def test_rc3_profile_has_fresh_private_runtime_store_and_manifest_paths(self):
        root = Path("owned-directory")
        first, second, third = (profile_paths(root, revision) for revision in ("rc1", "rc2", "rc3"))
        self.assertEqual(set(first), set(third))
        for key in third:
            self.assertNotIn(third[key], {first[key], second[key]})
            self.assertEqual(third[key], root / key / "rc3")
        self.assertEqual(profile_manifest(root, "rc3"), root / "profile-preparation.rc3.json")
        for revision in ("rc8", "../rc2", "rc3/../rc2"):
            with self.assertRaises(ValueError):
                profile_paths(root, revision)

    def test_reused_cluster_credentials_change_only_fresh_db_and_preserve_original_bytes(self):
        with tempfile.TemporaryDirectory(prefix="d4-rc3-credentials-") as folder:
            root = Path(folder)
            original = {"host": "127.0.0.1", "port": 15442, "dbname": "quality_d4", "user": "d2_control", "password": "bounded-fixture"}
            paths = [root / "control-secrets/db.json", root / "preparation-secrets/db-admin.json"]
            for path, value in zip(paths, ({"control": original}, {**original, "user": "d4_admin"})):
                path.parent.mkdir(parents=True); path.write_text(json.dumps(value), encoding="utf-8")
            before = [path.read_bytes() for path in paths]
            control, admin, source_hashes = reused_database_credentials(root, "rc3")
            self.assertEqual(control, {**original, "dbname": "quality_d4_rc3"})
            self.assertEqual(admin["dbname"], "quality_d4_rc3")
            self.assertEqual(set(source_hashes), {str(path) for path in paths})
            self.assertEqual(before, [path.read_bytes() for path in paths])
            paths[1].write_text(json.dumps({**original, "user": "d4_admin", "port": 5432}), encoding="utf-8")
            with self.assertRaises(ValueError):
                reused_database_credentials(root, "rc3")

    def test_database_target_rejects_cross_revision_or_foreign_cluster_admin(self):
        control = {"host": "127.0.0.1", "port": 15442, "dbname": "quality_d4_rc3", "user": "d2_control", "password": "fixture"}
        admin = {**control, "user": "d4_admin"}
        self.assertEqual(database_target(admin, control), "quality_d4_rc3")
        for value in ({**admin, "dbname": "quality_d4_rc2"}, {**admin, "user": "postgres"}, {**admin, "host": "remote"}, {**admin, "port": 5432}):
            with self.assertRaises(ValueError):
                database_target(value, control)

    def test_rc3_normal_settings_reject_rc2_database_or_store_even_if_version_text_was_changed(self):
        root = Path("owned-root")
        settings = {"profile": "d4-linux-private-v1", "profile_revision": "rc3",
                    "platform_root": str(root / "releases/platform-0.4.0rc3"),
                    "baseline_path": str(root / "baselines/platform-0.4.0rc3.json"),
                    "db_file": str(root / "control-secrets/rc3/db.json"), "evidence_root": str(root / "store/rc3"),
                    "intake_root": str(root / "intake/rc3")}
        self.assertEqual(normal_profile_binding(settings, root), "rc3")
        for key, value in (("db_file", str(root / "control-secrets/rc2/db.json")),
                           ("evidence_root", str(root / "store/rc2")), ("platform_root", str(root / "releases/platform-0.4.0rc2"))):
            with self.assertRaises(ValueError):
                normal_profile_binding({**settings, key: value}, root)

    def test_old_approved_supervisor_cannot_bypass_management_gate_via_generic_stop_or_retire(self):
        with self.assertRaises(RuntimeError):
            require_ordinary_service_operation(HANDLE)
        require_ordinary_service_operation({**HANDLE, "id": "c" * 64})

    def test_rc3_requires_explicit_original_final_baseline_and_rc2_keeps_its_pin(self):
        self.assertEqual(execution_binding("rc2", None), ("0.4.0rc2", BASELINE))
        self.assertEqual(execution_binding("rc3", "c" * 64), ("0.4.0rc3", "c" * 64))
        for revision, digest in (("rc3", None), ("rc3", "placeholder"), ("rc2", "d" * 64), ("rc8", "a" * 64)):
            with self.assertRaises(PreparationError):
                execution_binding(revision, digest)

    def test_reserved_image_label_collision_is_rejected_before_new_registry_preparation(self):
        image = "sha256:" + "a" * 64
        config = {"Volumes": None, "Labels": {"quality-platform.preparation.d4.session": "approved"},
                  "Env": ["PATH=/usr/local/bin:/usr/bin:/bin", "PYTHON_VERSION=3.12.15"]}
        self.assertEqual(reviewed_image_environment([{"Id": image, "Config": config}], image)["PYTHON_VERSION"], "3.12.15")
        for labels in ({"quality-platform.d4.session": "original"}, {"quality-platform.d4.operation_id": "untrusted"}):
            with self.assertRaises(PreparationError):
                reviewed_image_environment([{"Id": image, "Config": {**config, "Labels": labels}}], image)

    def test_new_settings_file_can_never_overwrite_original_rc2_bytes(self):
        with tempfile.TemporaryDirectory(prefix="d4-preserve-old-settings-") as folder:
            path = Path(folder) / "settings.ready-v1.json"
            original = b"original RC2 settings bytes\n"; path.write_bytes(original)
            with self.assertRaises(PreparationError):
                write_new(path, {"replacement": "forbidden"})
            self.assertEqual(path.read_bytes(), original)

    def test_retirement_requires_exact_approved_old_supervisor_not_same_name_replacement(self):
        self.assertEqual(exact_handle(dict(HANDLE)), HANDLE)
        for key in ("id", "created", "image", "name", "role"):
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    exact_handle({**HANDLE, key: "different"})

    def test_fixed_management_mtls_endpoint_and_original_operator_refs_only(self):
        root = Path("/owned-root")
        parent = root / "client-secrets/rc2/inventree"
        client = {"url": "https://127.0.0.1:18555", "cert": str(parent / "service.pem"), "key": str(parent / "service.key.pem"),
                  "ca": str(parent / "ca.pem"), "project_ref": "inventree", "scope_id": SCOPE_ID}
        self.assertEqual(fixed_management_client(client, root), client)
        for key, value in (("url", "https://127.0.0.1:18553"), ("scope_id", "foreign"), ("key", str(parent / "replacement.pem"))):
            with self.assertRaises(ValueError):
                fixed_management_client({**client, key: value}, root)

    def test_signed_physical_stop_or_placement_without_db_commit_never_authorizes_signal(self):
        report, binding, body = committed_fixture()
        self.assertEqual(committed_report(report, binding, body), report)
        for key, value in (("responsibility_retained", True), ("target_lock_absent", False), ("reservations_settled", False),
                           ("observation_id", None), ("execution_outcome", "completed"), ("resolution_signature_verified", False),
                           ("original_evidence_verified", False), ("management_proof_verified", False), ("resolution_seq", True),
                           ("cleanup_confirmed", 1), ("resolution_digest", hashlib.sha256(canonical(body)).hexdigest())):
            with self.subTest(key=key):
                with self.assertRaises(RuntimeError):
                    committed_report({**report, key: value}, binding, body)

    def test_foreign_case_or_release_or_rewritten_signed_body_is_never_retirable(self):
        report, binding, body = committed_fixture()
        for key, value in (("run_id", "foreign"), ("operation_id", "foreign"), ("unknown_digest", "c" * 64),
                           ("management_binding", {**binding, "management_baseline_sha256": "d" * 64})):
            with self.assertRaises(RuntimeError):
                committed_report({**report, key: value}, binding, body)
        for changes in ({"never_started": True}, {"never_started": {**body["never_started"], "start_attempted": True}},
                        {"never_started": {**body["never_started"], "journal_sha256": "e" * 64}},
                        {"new_business_actions": 1}, {"status": "unknown"}, {"management_baseline_sha256": "e" * 64}):
            changed = {**body, **changes}
            changed_report = deepcopy(report)
            changed_report["resolution_envelope"]["body"] = changed
            changed_report["resolution_digest"] = hashlib.sha256(canonical(changed_report["resolution_envelope"])).hexdigest()
            with self.assertRaises(RuntimeError):
                committed_report(changed_report, binding, changed)

    def test_only_captured_full_id_cgroup_and_real_hierarchical_empty_fact_are_usable(self):
        path = "/system.slice/docker-" + HANDLE["id"] + ".scope"
        self.assertEqual(service_cgroup("0::" + path + "\n", HANDLE["id"]), path)
        self.assertEqual(group_events("populated 0\nfrozen 0\n")["populated"], 0)
        for raw in ("0::/system.slice/docker-foreign.scope\n", "0::relative\n", "0::" + path + "/../foreign\n", "1:cpu:/legacy\n"):
            with self.assertRaises(RuntimeError):
                service_cgroup(raw, HANDLE["id"])
        for raw in ("frozen 0\n", "populated unknown\n", "populated 0\npopulated 1\n"):
            with self.assertRaises((RuntimeError, ValueError)):
                group_events(raw)
        self.assertFalse(inactive_original({**ORIGINAL, "state": "S"}))
        self.assertTrue(inactive_original({**ORIGINAL, "state": "Z"}))
        self.assertTrue(inactive_original({**ORIGINAL, "starttime": ORIGINAL["starttime"] + 1, "state": "S"}))

    def test_special_retirement_default_cli_is_inert_even_with_nonexistent_root(self):
        script = Path(__file__).resolve().parent / "setup_d4_linux.py"
        result = subprocess.run([sys.executable, "-B", str(script), "retire-approved-supervisor", "--root", "not-a-real-root"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15, check=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(json.loads(result.stdout)["side_effects"], "none")


if __name__ == "__main__":
    unittest.main(verbosity=2)
