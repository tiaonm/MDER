"""Candidate RC6 operator guards only; no guest, DB, daemon or service actions."""

import hashlib
import ast
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import patch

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
import operate_d4_normal_rc6 as normal
import operate_d4_project_checks_rc6 as project_checks
import operate_d4_normal_rc5 as previous_normal





class RC6OperatorTests(unittest.TestCase):

    def settings(self, root, *, supervisor=False):

        paths = profile_paths(root, "rc6")

        settings = {"profile": "d4-linux-private-v1", "profile_revision": "rc6",

                    "platform_root": str(root / "releases/platform-0.4.0rc6"),

                    "baseline_path": str(root / "baselines/platform-0.4.0rc6.json"),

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

        candidate = profile_paths(root, "rc6")

        for old in ("rc1", "rc2", "rc3", "rc4", "rc5"):

            previous = profile_paths(root, old)

            self.assertTrue(all(candidate[key] != previous[key] for key in candidate))

        self.assertEqual(profile_manifest(root, "rc6"), root / "profile-preparation.rc6.json")

        for revision in ("latest", "rc8", "../rc6", "rc6/../rc3"):

            with self.subTest(revision=revision), self.assertRaises(ValueError):

                profile_paths(root, revision)

        self.assertEqual(PROFILE_VERSIONS["rc6"], "0.4.0rc6")

        self.assertEqual(parse_args([]).profile_revision, "rc2")



    def test_profile_and_environment_both_require_explicit_matching_original_candidate_baseline(self):

        actual = hashlib.sha256(b"bounded original baseline bytes").hexdigest()

        self.assertEqual(verify_execution_baseline("rc6", actual, actual), actual)

        self.assertEqual(execution_binding("rc6", actual), ("0.4.0rc6", actual))

        for supplied in (None, "placeholder", "A" * 64, "d" * 64, True):

            with self.subTest(supplied=supplied), self.assertRaises(ValueError):

                verify_execution_baseline("rc6", actual, supplied)

        for supplied in (None, "placeholder", "A" * 64, True):

            with self.subTest(supplied=supplied), self.assertRaises(PreparationError):

                execution_binding("rc6", supplied)

        # Legacy profile behavior is retained; RC3 scores are not an RC6 digest.

        self.assertEqual(verify_execution_baseline("rc3", actual), actual)



    def test_normal_control_rejects_old_store_intake_credentials_release_and_management_mode(self):

        root = Path("owned-fixture")

        original = self.settings(root)

        self.assertEqual(normal_profile_binding(original, root), "rc6")

        for revision in ("rc1", "rc2", "rc3", "rc4", "rc5"):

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

        self.assertEqual(normal_profile_binding(original, root), "rc6")

        for revision in ("rc1", "rc2", "rc3", "rc4", "rc5"):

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

        with tempfile.TemporaryDirectory(prefix="d4-rc6-credential-fixture-") as folder:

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

            fresh, fresh_admin, source_hashes = reused_database_credentials(root, "rc6")

            self.assertEqual(fresh, {**control, "dbname": "quality_d4_rc6"})

            self.assertEqual(fresh_admin, {**admin, "dbname": "quality_d4_rc6"})

            self.assertEqual(database_target(fresh_admin, fresh), "quality_d4_rc6")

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

            [str(directory / "prepare_d4_profile.py"), "--profile-revision", "rc6", "--root", "missing-root",

             "--platform-root", "missing-platform", "--baseline-path", "missing-baseline", "--registry-path", "missing-registry"],

            [str(directory / "prepare_d4_environments.py"), "--profile-revision", "rc6", "--root", "missing-root"],

            [str(directory / "setup_d4_linux.py"), "migrate", "--root", "missing-root", "--settings", "missing-settings"],

        ]

        for argv in commands:

            with self.subTest(command=Path(argv[0]).name):

                completed = subprocess.run([sys.executable, "-B", *argv], capture_output=True, timeout=15, check=False)

                self.assertEqual(completed.returncode, 0, completed.stderr.decode("utf-8"))

                value = json.loads(completed.stdout)

                self.assertTrue(value["prepared_only"])

                self.assertEqual(value.get("side_effects", "none"), "none")

    def test_previous_rc5_is_still_known_and_requires_its_own_explicit_baseline(self):
        root=Path('known-previous-fixture');actual='c'*64
        self.assertEqual(PROFILE_VERSIONS['rc5'],'0.4.0rc5')
        self.assertEqual(profile_manifest(root,'rc5'),root/'profile-preparation.rc5.json')
        self.assertEqual(verify_execution_baseline('rc5',actual,actual),actual)
        self.assertEqual(execution_binding('rc5',actual),('0.4.0rc5',actual))
        with self.assertRaises(ValueError):verify_execution_baseline('rc5',actual)
        with self.assertRaises(ValueError):profile_paths(root,'rc8')

    def test_both_new_launchers_defaults_are_inert_and_placeholders_refuse_before_io(self):
        with patch.object(Path,'read_bytes',side_effect=AssertionError('task IO')),redirect_stdout(StringIO()):
            self.assertEqual(normal.main(['prepare-profile']),0)
            self.assertEqual(project_checks.main(['inventree']),0)
            with patch.object(normal,'BASELINE','__RC6_BASELINE_NOT_FROZEN__'),self.assertRaises(RuntimeError):
                normal.main(['prepare-profile','--baseline-sha256','a'*64,'--execute'])
            with patch.object(normal,'BASELINE','__RC6_BASELINE_NOT_FROZEN__'),self.assertRaises(RuntimeError):
                normal.main(['--guest-host','missing/request.json','--execute'])
            with patch.object(project_checks,'BASELINE','__RC6_BASELINE_NOT_FROZEN__'),self.assertRaises(ValueError):
                project_checks.main(['inventree','--execute'])
            with patch.object(normal,'BASELINE','a'*64),patch.object(normal,'PENDING_SHA','__RC6_PENDING_NOT_PREPARED__'),self.assertRaises(RuntimeError):
                normal.main(['prepare-profile','--baseline-sha256','a'*64,'--execute'])

    def test_rc6_pending_is_existing_approved_input_and_never_a_copy_of_rc2(self):
        source=Path(normal.__file__).read_text(encoding='utf-8')
        self.assertNotIn('registries/pending-rc2-v1.json',source)
        self.assertNotIn('copy_new(original_pending',source)
        self.assertIn('require(pending.is_file(), "APPROVED_RC6_PENDING_MUST_ALREADY_BE_PREPARED")',source)
        self.assertIn('already_prepared_identical_bytes',source)
        with patch.object(normal,'BASELINE','a'*64),patch.object(normal,'PENDING_SHA','b'*64):normal.require_frozen_inputs()
        with self.assertRaises(RuntimeError):normal.named_job('normal-rc5-prepare-ready-20261023T000000Z-12345678','prepare-ready')

    def test_original_images_wheels_recipes_stay_identical_and_new_tools_are_isolated(self):
        for name in ('APPLICATIONS','WHEELS','BUILDER','BUILDER_SHA','RECIPE_DIR'):
            self.assertEqual(getattr(normal,name),getattr(previous_normal,name))
        source=Path(normal.__file__).read_text(encoding='utf-8')
        self.assertIn('operator/normal-runtime-rc6-v2',source)
        self.assertIn('quality_d4_rc6',normal.CREATE_DATABASE)
        self.assertEqual(normal.EXPECTED_FILES,46)

    def test_three_entry_and_single_retest_deadlines_and_generated_programs_preserved(self):
        with patch.object(project_checks,'BASELINE','a'*64):
            for baseline,limit in ((None,6000),('00000000-0000-4000-8000-000000000001',2100)):
                source=project_checks.build('inventree',baseline);tree=ast.parse(source)
                self.assertIn('operator/normal-runtime-rc6-v2',source)
                self.assertIn('acceptance/rc6',source)
                strings=[n.value for n in ast.walk(tree) if isinstance(n,ast.Constant) and isinstance(n.value,str)]
                worker=next(value for value in strings if 'timeout='+str(limit) in value and 'subprocess.run' in value)
                ast.parse(worker)
                self.assertNotIn('client-secrets/rc5',source)





if __name__ == "__main__":

    unittest.main(verbosity=2)

