"""Pure guards and real temporary-file archive checks; no Docker/VM execution."""
from copy import deepcopy
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from setup_d4_linux import (Operator, SESSION, absent_owned_inspect, atomic_archive_noreplace,
    require_stopped, supervisor_management_options, validate_service_handle, validate_service_identity)


def handle():
    return {"id": "a" * 64, "created": "2026-10-23T01:00:00.123456789Z",
            "image": "sha256:" + "b" * 64, "name": "quality-d4-" + SESSION + "-control", "role": "control"}


def inspection(record):
    return {"Id": record["id"], "Created": record["created"], "Image": record["image"], "Name": "/" + record["name"],
            "Config": {"Labels": {"quality-platform.d4.session": SESSION, "quality-platform.d4.service": record["role"]}},
            "State": {"Running": False, "Pid": 0, "Paused": False, "Restarting": False, "Status": "exited"}}


class D4OperatorGuardTests(unittest.TestCase):
    def test_exact_stopped_identity_is_accepted_without_claiming_original_pid_observation(self):
        record = handle(); observed = inspection(record)
        self.assertEqual(validate_service_identity(record, observed, expected_role="control"), observed)
        self.assertEqual(require_stopped(observed)["Pid"], 0)

    def test_foreign_session_role_created_image_id_and_name_never_authorize_retire(self):
        record = handle(); original = inspection(record)
        mutations = [lambda item: item.update(Id="c" * 64), lambda item: item.update(Created="2026-10-23T02:00:00Z"),
            lambda item: item.update(Image="sha256:" + "c" * 64), lambda item: item.update(Name="/another-owned-name"),
            lambda item: item["Config"]["Labels"].update({"quality-platform.d4.session": "foreign"}),
            lambda item: item["Config"]["Labels"].update({"quality-platform.d4.service": "postgres"})]
        for mutate in mutations:
            with self.subTest(mutation=mutate):
                observed = deepcopy(original); mutate(observed)
                with self.assertRaises(RuntimeError):
                    validate_service_identity(record, observed, expected_role="control")
        with self.assertRaises(ValueError):
            validate_service_handle(record, expected_role="postgres")
        for value in ("../control", "--all", "control/other"):
            with self.assertRaises(ValueError):
                validate_service_handle({**record, "role": value})

    def test_running_paused_restarting_unknown_or_boolean_pid_is_not_stopped(self):
        original = inspection(handle())
        for changes in ({"Running": True}, {"Pid": 12}, {"Pid": False}, {"Paused": True},
                        {"Restarting": True}, {"Status": "removing"}, {"Status": "dead"}, {"Running": None}):
            with self.subTest(changes=changes):
                observed = deepcopy(original); observed["State"].update(changes)
                with self.assertRaises(RuntimeError):
                    require_stopped(observed)

    def test_only_exact_missing_container_inspect_confirms_removal_not_daemon_failure(self):
        identifier = handle()["id"]
        absent_owned_inspect(subprocess.CompletedProcess([], 1, b"[]\n", ("Error: No such object: " + identifier + "\n").encode()), identifier)
        for status, output, error in ((1, b"", b"Cannot connect to Docker daemon"), (0, b"[]", b""),
                                      (1, b"[]", b"Error: No such object: foreign"), (1, b"[{}]", ("Error: No such object: " + identifier).encode())):
            with self.subTest(status=status, output=output):
                with self.assertRaises(RuntimeError):
                    absent_owned_inspect(subprocess.CompletedProcess([], status, output, error), identifier)

    def test_real_atomic_archive_keeps_original_bytes_and_refuses_overwrite(self):
        with tempfile.TemporaryDirectory(prefix="d4-retire-archive-") as folder:
            root = Path(folder); archive = root / "events"; archive.mkdir()
            source, target = root / "control.json", archive / "retired.json"
            source.write_bytes(b"original-handle\n")
            target.write_bytes(b"old-archive\n")
            with self.assertRaises(OSError):
                atomic_archive_noreplace(source, target)
            self.assertEqual(source.read_bytes(), b"original-handle\n")
            self.assertEqual(target.read_bytes(), b"old-archive\n")
            actual_target = archive / "fresh-retired.json"
            atomic_archive_noreplace(source, actual_target)
            self.assertFalse(source.exists())
            self.assertEqual(actual_target.read_bytes(), b"original-handle\n")

    def test_pending_unknown_retirement_blocks_creation_before_any_docker_call(self):
        with tempfile.TemporaryDirectory(prefix="d4-retire-pending-") as folder:
            operator = Operator.__new__(Operator)
            operator.root = Path(folder)
            marker = operator.retirement_path("control")
            marker.parent.mkdir(); marker.write_bytes(b"retirement remains unknown")
            # No Docker client/runtime is configured on this pure guard object.
            # Reaching one would fail, instead of satisfying this denial check.
            with self.assertRaisesRegex(RuntimeError, "unresolved service retirement"):
                operator.create_service("control", "sha256:" + "b" * 64, [], [])

    def test_host_pid_and_cgroup_namespaces_belong_only_to_trusted_supervisor_options(self):
        options = supervisor_management_options()
        self.assertEqual(options[options.index("--pid") + 1], "host")
        self.assertEqual(options[options.index("--cgroupns") + 1], "host")
        self.assertNotIn("--privileged", options)
        self.assertNotIn("--force", options)


if __name__ == "__main__":
    unittest.main(verbosity=2)
