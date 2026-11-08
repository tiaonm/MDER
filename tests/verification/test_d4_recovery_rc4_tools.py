# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Pure RC4 operator checks; no VM, Docker, database connection or project run."""
from contextlib import redirect_stdout, redirect_stderr
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "platform/src"))
import prepare_d4_recovery_profile_rc4 as prepare
import setup_d4_recovery_rc4 as setup
from quality_platform.d4_recovery_proof import same_original_inspect
from test_setup_d4_recovery import RecoverySetupTests


class RC4OperatorTests(unittest.TestCase):
    def test_prepare_default_has_no_read_write_or_subprocess(self):
        argv = ["prepare", "--root", "/missing", "--platform-root", "/missing", "--baseline-path", "/missing"]
        output = StringIO()
        with patch.object(sys, "argv", argv), patch.object(prepare, "prepare", side_effect=AssertionError("no I/O")) as action, redirect_stdout(output):
            prepare.main()
        action.assert_not_called(); self.assertEqual(json.loads(output.getvalue())["side_effects"], "none")

    def test_setup_default_never_loads_credentials_or_constructs_operator(self):
        argv = ["setup", "start", "--root", "/missing", "--control-settings", "/missing", "--supervisor-settings", "/missing", "--service-image", "invalid"]
        output = StringIO()
        with patch.object(sys, "argv", argv), patch.object(setup, "RC4RecoverySetup", side_effect=AssertionError("no I/O")) as action, redirect_stdout(output):
            setup.main()
        action.assert_not_called(); self.assertEqual(json.loads(output.getvalue())["side_effects"], "none")

    def test_setup_has_no_migrate_stop_or_resolve_action(self):
        for action in ("migrate-source", "stop", "resolve"):
            with self.subTest(action=action), patch.object(sys, "argv", ["setup", action]), redirect_stderr(StringIO()):
                with self.assertRaises(SystemExit): setup.main()

    def previous_result(self):
        return {"schema": "d4-exact-unissued-management-attempt/v1", "verified": True,
            "run_id": prepare.RUN, "operation_id": prepare.OP, "case_sha256": prepare.RC3_CASE,
            "signed_file_count": 8, "remove_dispatch_proved_absent": True,
            "both_original_inspects_full_spec_verified": True, "only_mounts_order_differs": True,
            "retry_authorized_by_this_tool": False, "live_container_state_checked_by_this_tool": False,
            "docker_calls": 0, "database_calls": 0, "business_actions": 0,
            "signed_files": [{"path": "request.json", "sha256": "0" * 64}], "request_digest": "1" * 64}

    def test_historical_verifier_is_separate_bounded_process_with_no_inherited_environment(self):
        result = self.previous_result()
        runner = Mock(return_value=subprocess.CompletedProcess([], 0, json.dumps(result).encode(), b""))
        with patch.object(prepare, "bootstrap_release", return_value=prepare.RC3_BASELINE), patch.object(prepare, "fixed_read", return_value=b"fixed"):
            actual, retained, invocation, out, err = prepare.verify_previous_attempt(Path("/owned"), runner=runner)
        self.assertEqual(actual, result)
        argv = runner.call_args.args[0]
        self.assertEqual(argv[:2], [sys.executable, "-B"])
        self.assertEqual(Path(argv[2]).name, "verify_d4_unissued_management_attempt.py")
        self.assertIn("--execute", argv)
        self.assertEqual(runner.call_args.kwargs["timeout"], 60)
        self.assertEqual(set(runner.call_args.kwargs["env"]), {"PATH", "HOME", "LANG", "PYTHONDONTWRITEBYTECODE"})
        self.assertNotIn("PYTHONPATH", runner.call_args.kwargs["env"])
        self.assertEqual(retained["intent"]["path"], str(prepare.original_attempt_paths(Path("/owned"))["command_path"]))

    def test_historical_unknown_dispatch_or_changed_case_never_counts_as_unissued(self):
        for replacement in ({"remove_dispatch_proved_absent": False}, {"verified": False}, {"case_sha256": "0" * 64}, {"docker_calls": 1}):
            result = {**self.previous_result(), **replacement}
            runner = Mock(return_value=subprocess.CompletedProcess([], 0, json.dumps(result).encode(), b""))
            with self.subTest(replacement=replacement), patch.object(prepare, "bootstrap_release", return_value=prepare.RC3_BASELINE), patch.object(prepare, "fixed_read", return_value=b"fixed"):
                with self.assertRaises(ValueError): prepare.verify_previous_attempt(Path("/owned"), runner=runner)

    def live_fixture(self):
        root = Path("/owned")
        folder = root / prepare.LIVE_RELATIVE
        case = {"container": {"container_id": "a" * 64, "name": "owned", "image_id": "sha256:" + "b" * 64}}
        inspections = {"id": {"Id": "a" * 64, "Mounts": [{"Source": "/source", "RW": False}, {"Source": "/work", "RW": True}]},
            "name": {"Id": "a" * 64, "Mounts": [{"Source": "/work", "RW": True}, {"Source": "/source", "RW": False}]},
            "image": {"Id": "sha256:" + "b" * 64}}
        raw = {}
        for label, kind, identifier in (("id", "container", case["container"]["container_id"]), ("name", "container", case["container"]["name"]), ("image", "image", case["container"]["image_id"])):
            raw["original-" + label + ".stdout.json"] = json.dumps([inspections[label]]).encode()
            raw["original-" + label + ".execution.json"] = json.dumps({"argv": ["/usr/bin/docker", "--host", "unix:///var/run/docker.sock", kind, "inspect", identifier], "exit_code": 0, "observed_at": "2026-10-23T02:34:06.500000+00:00"}).encode()
        hashes = {name: prepare.sha(value) for name, value in raw.items()}
        observation = {"schema": "d4-rc4-original-live-precheck/v1", "root": str(folder), "observed_at": "2026-10-23T02:34:06.600994+00:00",
            "files": [{"path": str(folder / name), "sha256": value} for name, value in hashes.items()], "mutations": 0, "new_business_actions": 0}
        precheck = json.dumps(observation).encode()
        def read_bound(path, expected):
            value = precheck if Path(path).name == "precheck.json" else raw[Path(path).name]
            if prepare.sha(value) != expected: raise ValueError("raw SHA mismatch")
            return value
        return root, case, inspections, hashes, precheck, read_bound, raw

    def test_live_preflight_checks_six_raw_hashes_and_each_side_independently(self):
        root, case, inspections, hashes, precheck, reader, raw = self.live_fixture()
        rebuild = Mock(return_value={"bound": True}); verify = Mock()
        with patch.object(prepare, "LIVE_FILES", hashes), patch.object(prepare, "LIVE_SHA", prepare.sha(precheck)):
            result = prepare.verify_live_observation(root, case, {}, {}, read_bound=reader, rebuild=rebuild, verify=verify, compare=same_original_inspect)
        self.assertEqual(verify.call_count, 2)
        self.assertEqual(verify.call_args_list[0].args[3], inspections["id"])
        self.assertEqual(verify.call_args_list[1].args[3], inspections["name"])
        self.assertEqual(len(result["files"]), 6)
        self.assertEqual(result["new_daemon_calls_by_preparer"], 0)

    def test_live_preflight_rejects_tampered_raw_before_full_spec_or_output(self):
        root, case, inspections, hashes, precheck, reader, raw = self.live_fixture()
        raw["original-name.stdout.json"] += b" "
        verify = Mock()
        with patch.object(prepare, "LIVE_FILES", hashes), patch.object(prepare, "LIVE_SHA", prepare.sha(precheck)):
            with self.assertRaisesRegex(ValueError, "SHA mismatch"):
                prepare.verify_live_observation(root, case, {}, {}, read_bound=reader, rebuild=Mock(), verify=verify, compare=Mock())
        verify.assert_not_called()

    def test_live_name_spec_failure_blocks_even_if_id_spec_passed(self):
        root, case, inspections, hashes, precheck, reader, raw = self.live_fixture()
        verify = Mock(side_effect=[None, ValueError("changed mount binding")])
        with patch.object(prepare, "LIVE_FILES", hashes), patch.object(prepare, "LIVE_SHA", prepare.sha(precheck)):
            with self.assertRaisesRegex(ValueError, "changed mount"):
                prepare.verify_live_observation(root, case, {}, {}, read_bound=reader, rebuild=Mock(), verify=verify, compare=Mock())
        self.assertEqual(verify.call_count, 2)

    def test_live_execution_rejects_different_reference_nonzero_status_or_shell(self):
        row = {"argv": ["/usr/bin/docker", "--host", "unix:///var/run/docker.sock", "container", "inspect", "id"], "exit_code": 0, "observed_at": "2026-10-23T02:34:06.500000+00:00"}
        prepare.verify_live_execution(row, "container", "id")
        for update in ({"argv": ["sh", "-c", "docker inspect id"]}, {"exit_code": 1}, {"observed_at": "unverified"}, {"exit_code": False}):
            with self.subTest(update=update), self.assertRaises(ValueError): prepare.verify_live_execution({**row, **update}, "container", "id")

    def history_db(self, *, changed=False, writable=False, identity=None):
        expected = {"0001_d2.sql": "1" * 64, "0005_d4_resolution.sql": "5" * 64}
        rows = [identity or ("quality_d4_rc2", "d4_admin", "on"), list({**expected, **({"0005_d4_resolution.sql": "x" * 64} if changed else {})}.items()), (True, True, writable), (1,)]
        class Database:
            def __init__(self): self.sql = []; self.current = None
            def execute(self, sql): self.sql.append(sql); self.current = rows[len(self.sql) - 1]; return self
            def fetchone(self): return self.current
            def fetchall(self): return self.current
        return Database(), expected

    def test_existing_history_verifier_executes_only_select_and_never_replays_sql(self):
        db, expected = self.history_db()
        self.assertEqual(setup.verify_history(db, expected), expected)
        self.assertTrue(all(sql.startswith("SELECT ") for sql in db.sql))

    def test_changed_history_or_writable_fact_table_blocks(self):
        for args in ({"changed": True}, {"writable": True}, {"identity": ("other", "d4_admin", "on")}, {"identity": ("quality_d4_rc2", "d4_admin", "off")}):
            db, expected = self.history_db(**args)
            with self.subTest(args=args), self.assertRaises(ValueError): setup.verify_history(db, expected)
            self.assertTrue(all(sql.startswith("SELECT ") for sql in db.sql))

    def test_rc4_reuses_exact_mount_validator_without_expanding_authority(self):
        # Exercise the same inherited policy on an RC4 class instance; it is
        # independent of release bytes and never constructs a real operator.
        import tempfile
        with tempfile.TemporaryDirectory() as root:
            original = RecoverySetupTests().fixture(root)
            operator = setup.RC4RecoverySetup.__new__(setup.RC4RecoverySetup)
            operator.__dict__.update(original.__dict__)
            operator.history_admin = Path(root) / "preparation-secrets/rc2/db-admin.json"
            _, _, control_mounts = operator.service_plan(False)
            _, _, supervisor_mounts = operator.service_plan(True)
            self.assertNotIn(operator.history_admin, control_mounts)
            self.assertNotIn(operator.history_admin, supervisor_mounts)
            self.assertNotIn(Path("/var/run/docker.sock"), control_mounts)
            self.assertNotIn(Path(operator.control["db_file"]), supervisor_mounts)
            self.assertEqual({str(p) for p, rw in control_mounts.items() if rw}, {operator.control["evidence_root"], operator.control["management_proof_root"]})
            self.assertEqual({str(p) for p, rw in supervisor_mounts.items() if rw}, {operator.supervisor["proof_root"], operator.supervisor["docker_config_dir"], str(Path("/var/run/docker.sock"))})


if __name__ == "__main__": unittest.main()
