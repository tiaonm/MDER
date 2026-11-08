"""Pure closed-input/default-inert guards for the fixed normal RC4 driver."""
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path, PurePosixPath
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import operate_d4_normal_rc4 as normal


class NormalOperatorTests(unittest.TestCase):
    def test_no_baseline_guess_or_cross_release_execution_binding(self):
        self.assertEqual(normal.fixed_binding(normal.BASELINE), {"platform_version": "0.4.0rc4", "baseline_sha256": normal.BASELINE, "platform_files": 45})
        for value in (None, "latest", "a" * 64, "392bed8ac03e2ae6e40cab78299f5d4a936b8b26776e0b5d8541b6ebe8950722", True):
            with self.subTest(value=value), self.assertRaises(RuntimeError):normal.fixed_binding(value)

    def test_all_public_phase_defaults_do_not_read_inputs_or_call_ssh(self):
        for phase in normal.PHASES:
            with self.subTest(phase=phase), redirect_stdout(StringIO()) as output:
                self.assertEqual(normal.main([phase, "--preflight-result", "missing-file", "--preparation-job", "missing-job"]), 0)
                result = json.loads(output.getvalue())
                self.assertEqual(result["task_reads"], 0)
                self.assertEqual(result["task_writes"], 0)
                self.assertEqual(result["network_requests"], 0)

    def test_internal_phase_is_also_inert_without_explicit_execute(self):
        with redirect_stdout(StringIO()) as output:
            self.assertEqual(normal.main(["--guest-host", "not-a-real-request"]), 0)
        self.assertTrue(json.loads(output.getvalue())["internal_host_phase_not_executed"])

    def test_ready_publication_requires_explicit_successful_phase_reference_before_dispatch(self):
        with self.assertRaisesRegex(RuntimeError, "EXPLICIT_PREFLIGHT_RESULT_REQUIRED"):
            normal.main(["prepare-ready", "--baseline-sha256", normal.BASELINE, "--execute"])
        for job in (None, "latest", "normal-rc4-preflight-20261023T000000Z-12345678", "../normal-rc4-prepare-ready-20261023T000000Z-12345678"):
            with self.subTest(job=job), self.assertRaises(RuntimeError):
                normal.named_job(job, "prepare-ready")
        self.assertEqual(normal.named_job("normal-rc4-prepare-ready-20261023T000000Z-12345678", "prepare-ready"), "normal-rc4-prepare-ready-20261023T000000Z-12345678")

    def test_only_empty_owned_profile_stage_can_be_mounted_as_root(self):
        root = PurePosixPath(normal.ROOT)
        stage = root / "operator-jobs/normal-rc4-prepare-profile-20261023T000000Z-12345678/profile-root"
        self.assertEqual(normal.validate_mount(stage, root, True, stage=stage)["source"], str(stage))
        for source, destination, rw, alias in (
            (root, root, False, None), (root, root, True, stage),
            (stage, root, False, stage), (stage, root, True, None),
            (root / "control-secrets", root, True, root / "control-secrets"),
            (root / "operator-jobs/job/arbitrary", root, True, root / "operator-jobs/job/arbitrary"),
        ):
            with self.subTest(source=source, destination=destination, rw=rw), self.assertRaises(RuntimeError):
                normal.validate_mount(source, destination, rw, stage=alias)

    def test_mounts_deny_foreign_sources_destinations_traversal_and_socket_replacement(self):
        root = PurePosixPath(normal.ROOT)
        for source, destination in (("/etc", root / "input"), (root / "input", "/etc"),
                (root / "../foreign", root / "input"), ("relative", root / "input"),
                ("/var/run/docker.sock", "/run/other.sock"), ("/usr/bin/docker", root / "tool")):
            with self.subTest(source=source, destination=destination), self.assertRaises(RuntimeError):
                normal.validate_mount(source, destination)
        self.assertEqual(normal.validate_mount("/var/run/docker.sock", "/var/run/docker.sock", True)["writable"], True)

    def test_profile_publication_is_closed_to_40_new_revision_files(self):
        expected = normal.profile_files()
        self.assertEqual(len(expected), 40)
        self.assertIn("profile-preparation.rc4.json", expected)
        self.assertIn("control-secrets/rc4/db.json", expected)
        self.assertIn("supervisor-secrets/rc4/inventree/receipt-private.pem", expected)
        self.assertNotIn("control-secrets/db.json", expected)
        self.assertNotIn("control-secrets/rc2/settings.ready-v1.json", expected)
        self.assertNotIn("supervisor-secrets/rc4/inventree/unregistered.json", expected)
        self.assertTrue(all(not PurePosixPath(path).is_absolute() and ".." not in PurePosixPath(path).parts for path in expected))

    def test_preflight_requires_each_supervisor_public_certificate_without_its_private_keys(self):
        root = PurePosixPath(normal.ROOT)
        def tls(folder):
            return {"cert": str(root / folder / "service.pem"), "key": str(root / folder / "service.key.pem"),
                    "ca": str(root / folder / "ca.pem"), "receipt_private_key": str(root / folder / "receipt-private.pem")}
        control = {**tls("control-secrets/rc4"), "db_file": str(root / "control-secrets/rc4/db.json")}
        clients = {ref: tls("client-secrets/rc4/" + ref) for ref in normal.APPLICATIONS}
        supervisors = {ref: tls("supervisor-secrets/rc4/" + ref) for ref in normal.APPLICATIONS}
        unauthorized = tls("client-secrets/rc4/unauthorized")
        closure = normal.preflight_materials(control, clients, supervisors, unauthorized)
        for profile in supervisors.values():
            self.assertIn(profile["cert"], closure)
            self.assertNotIn(profile["key"], closure)
            self.assertNotIn(profile["receipt_private_key"], closure)
        for changed in ({**supervisors, "paperless": {"key": supervisors["paperless"]["key"]}},
                        {**supervisors, "paperless": {**supervisors["paperless"], "cert": "/other-scope/service.pem"}}):
            with self.assertRaises(RuntimeError):normal.preflight_materials(control, clients, changed, unauthorized)

    def test_operator_cleanup_binds_original_handle_name_after_profile_directory_iteration(self):
        job = "normal-rc4-prepare-profile-20261023T000000Z-12345678"
        handle = {"id": "c" * 64, "created": "2026-10-23T00:00:00Z", "image": normal.IMAGE, "name": "d4-" + job}
        inspected = {"Id": handle["id"], "Created": handle["created"], "Image": normal.IMAGE, "Name": "/" + handle["name"],
                     "Config": {"Labels": {"quality-platform.preparation.d4.session": normal.SESSION,
                                           "quality-platform.preparation.d4.normal-job": job}}}
        # Same directory names used by publication must never become identity.
        for name in normal.NEW_DIRS:
            self.assertEqual(normal.owned_operator_identity(handle, inspected, job), inspected)
        for changed in ({**inspected, "Name": "/" + name}, {**inspected, "Id": "d" * 64},
                        {**inspected, "Created": "2026-10-23T00:00:01Z"}):
            with self.assertRaises(RuntimeError):normal.owned_operator_identity(handle, changed, job)
        with self.assertRaises(RuntimeError):normal.owned_operator_identity({**handle, "name": name}, inspected, job)


if __name__ == "__main__":
    unittest.main(verbosity=2)
