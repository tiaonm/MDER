"""Candidate RC5 operator guards only; no guest, DB, daemon or service actions."""

import hashlib

import json

from pathlib import Path

import subprocess

import sys

import tempfile

import unittest



sys.path.insert(0, str(Path(__file__).resolve().parent))

from prepare_d4_profile import (PROFILE_VERSIONS, profile_manifest, profile_paths,

                                reused_database_credentials, verify_execution_baseline)

from prepare_d4_environments import (PreparationError, execution_binding, parse_args)

from setup_d4_linux import database_target, normal_profile_binding





class RC5OperatorTests(unittest.TestCase):

    def settings(self, root, *, supervisor=False):

        paths = profile_paths(root, "rc5")

        settings = {"profile": "d4-linux-private-v1", "profile_revision": "rc5",

                    "platform_root": str(root / "releases/platform-0.4.0rc5"),

                    "baseline_path": str(root / "baselines/platform-0.4.0rc5.json"),

                    "intake_root": str(paths["intake"])}

        if supervisor:

            settings.update(receipt_private_key=str(paths["supervisor-secrets"] / "project/receipt-private.pem"),

                            project_ref="project", runs_root=str(paths["runs"] / "project"),

                            journal_root=str(paths["supervisor"] / "project"),

                            runtime_root=str(paths["supervisor"] / "project"),

                            docker_config_dir=str(paths["docker-config"] / "project"))

        else:

            settings.update(db_file=str(paths["control-secrets"] / "db.json"),

                            evidence_root=str(paths["store"]))

        return settings



    def test_candidate_has_new_paths_and_never_selects_an_unrecognized_or_latest_revision(self):

        root = Path("owned-fixture")

        candidate = profile_paths(root, "rc5")

        for old in ("rc1", "rc2", "rc3", "rc4"):

            previous = profile_paths(root, old)

            self.assertTrue(all(candidate[key] != previous[key] for key in candidate))

        self.assertEqual(profile_manifest(root, "rc5"), root / "profile-preparation.rc5.json")

        for revision in ("latest", "rc8", "../rc5", "rc5/../rc3"):

            with self.subTest(revision=revision), self.assertRaises(ValueError):

                profile_paths(root, revision)

        self.assertEqual(PROFILE_VERSIONS["rc5"], "0.4.0rc5")

        self.assertEqual(parse_args([]).profile_revision, "rc2")



    def test_profile_and_environment_both_require_explicit_matching_original_candidate_baseline(self):

        actual = hashlib.sha256(b"bounded original baseline bytes").hexdigest()

        self.assertEqual(verify_execution_baseline("rc5", actual, actual), actual)

        self.assertEqual(execution_binding("rc5", actual), ("0.4.0rc5", actual))

        for supplied in (None, "placeholder", "A" * 64, "d" * 64, True):

            with self.subTest(supplied=supplied), self.assertRaises(ValueError):

                verify_execution_baseline("rc5", actual, supplied)

        for supplied in (None, "placeholder", "A" * 64, True):

            with self.subTest(supplied=supplied), self.assertRaises(PreparationError):

                execution_binding("rc5", supplied)

        # Legacy profile behavior is retained; RC3 scores are not an RC5 digest.

        self.assertEqual(verify_execution_baseline("rc3", actual), actual)



    def test_normal_control_rejects_old_store_intake_credentials_release_and_management_mode(self):

        root = Path("owned-fixture")

        original = self.settings(root)

        self.assertEqual(normal_profile_binding(original, root), "rc5")

        for revision in ("rc1", "rc2", "rc3", "rc4"):

            paths = profile_paths(root, revision)

            changes = {"db_file": str(paths["control-secrets"] / "db.json"),

                       "evidence_root": str(paths["store"]), "intake_root": str(paths["intake"]),

                       "platform_root": str(root / ("releases/platform-0.4.0" + revision)),

                       "baseline_path": str(root / ("baselines/platform-0.4.0" + revision + ".json"))}

            for key, value in changes.items():

                with self.subTest(revision=revision, field=key), self.assertRaises(ValueError):

                    normal_profile_binding({**original, key: value}, root)

        with self.assertRaises(ValueError):

            normal_profile_binding({**original, "mode": "d4-created-never-started-management/v1"}, root)



    def test_normal_supervisor_cannot_reuse_old_run_journal_docker_or_intake_roots(self):

        root = Path("owned-fixture")

        original = self.settings(root, supervisor=True)

        self.assertEqual(normal_profile_binding(original, root), "rc5")

        for revision in ("rc2", "rc3"):

            paths = profile_paths(root, revision)

            changes = {"runs_root": str(paths["runs"] / "project"),

                       "journal_root": str(paths["supervisor"] / "project"),

                       "runtime_root": str(paths["supervisor"] / "project"),

                       "docker_config_dir": str(paths["docker-config"] / "project"),

                       "intake_root": str(paths["intake"])}

            for key, value in changes.items():

                with self.subTest(revision=revision, field=key), self.assertRaises(ValueError):

                    normal_profile_binding({**original, key: value}, root)



    def test_fresh_database_uses_exact_existing_roles_and_preserves_original_credential_bytes(self):

        with tempfile.TemporaryDirectory(prefix="d4-rc5-credential-fixture-") as folder:

            root = Path(folder)

            control = {"host": "127.0.0.1", "port": 15442, "dbname": "quality_d4",

                       "user": "d2_control", "password": "fixture-not-a-live-secret"}

            admin = {**control, "user": "d4_admin"}

            files = [(root / "control-secrets/db.json", {"control": control}),

                     (root / "preparation-secrets/db-admin.json", admin)]

            for path, value in files:

                path.parent.mkdir(parents=True)

                path.write_bytes(json.dumps(value).encode("utf-8"))

            before = {path: path.read_bytes() for path, _ in files}

            fresh, fresh_admin, source_hashes = reused_database_credentials(root, "rc5")

            self.assertEqual(fresh, {**control, "dbname": "quality_d4_rc5"})

            self.assertEqual(fresh_admin, {**admin, "dbname": "quality_d4_rc5"})

            self.assertEqual(database_target(fresh_admin, fresh), "quality_d4_rc5")

            self.assertEqual({path: path.read_bytes() for path, _ in files}, before)

            self.assertEqual(source_hashes, {str(path): hashlib.sha256(raw).hexdigest() for path, raw in before.items()})

            for changed in ({**fresh_admin, "dbname": "quality_d4_rc3"}, {**fresh_admin, "user": "postgres"},

                            {**fresh_admin, "host": "remote"}, {**fresh_admin, "port": 5432}):

                with self.assertRaises(ValueError):

                    database_target(changed, fresh)

            with self.assertRaises(ValueError):

                database_target({**fresh_admin, "dbname": "quality_d4_rc8"}, {**fresh, "dbname": "quality_d4_rc8"})



    def test_candidate_default_commands_do_not_read_missing_paths_or_execute_guest_actions(self):

        directory = Path(__file__).resolve().parent

        commands = [

            [str(directory / "prepare_d4_profile.py"), "--profile-revision", "rc5", "--root", "missing-root",

             "--platform-root", "missing-platform", "--baseline-path", "missing-baseline", "--registry-path", "missing-registry"],

            [str(directory / "prepare_d4_environments.py"), "--profile-revision", "rc5", "--root", "missing-root"],

            [str(directory / "setup_d4_linux.py"), "migrate", "--root", "missing-root", "--settings", "missing-settings"],

        ]

        for argv in commands:

            with self.subTest(command=Path(argv[0]).name):

                completed = subprocess.run([sys.executable, "-B", *argv], capture_output=True, timeout=15, check=False)

                self.assertEqual(completed.returncode, 0, completed.stderr.decode("utf-8"))

                value = json.loads(completed.stdout)

                self.assertTrue(value["prepared_only"])

                self.assertEqual(value.get("side_effects", "none"), "none")





if __name__ == "__main__":

    unittest.main(verbosity=2)

