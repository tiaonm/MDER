# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""CLI doubles only: no Docker, networking, VM or third-party target execution."""
from copy import deepcopy
from decimal import Decimal
import hashlib
import json
from pathlib import Path
from io import BytesIO
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "platform/src"))
from quality_platform.d4_docker import CLIResult, DockerBackend, DockerBackendError, DockerUnknown, MAX_STREAM_BYTES, run_cli


IMAGE = "sha256:" + "a" * 64
REPO_IMAGE = "example.invalid/project@sha256:" + "b" * 64


class FakeDocker:
    def __init__(self):
        self.calls, self.containers = [], {}
        self.create_mode = self.start_mode = self.stop_mode = self.remove_mode = "normal"
        self.log_result = CLIResult(0, b"stdout\xff", b"stderr\x00")
        self.inspect_unavailable = False
        self.image_env = ["PATH=/usr/bin"]
        self.image_labels = {}

    def __call__(self, argv, **kwargs):
        self.calls.append((deepcopy(argv), deepcopy(kwargs)))
        args = argv[1:]
        if args[:2] == ["image", "inspect"]:
            return CLIResult(0, json.dumps([{"Id": IMAGE, "RepoDigests": [REPO_IMAGE], "Config": {"Env": self.image_env, "Labels": self.image_labels}}]).encode())
        if args[:2] == ["container", "inspect"]:
            if self.inspect_unavailable:
                return CLIResult(1, stderr=b"permission denied connecting to daemon")
            found = next((item for item in self.containers.values() if item["Id"] == args[2] or item["Name"] == "/" + args[2]), None)
            return CLIResult(0, json.dumps([found]).encode()) if found else CLIResult(1, stderr=b"Error: No such container: " + args[2].encode())
        if args[:2] == ["container", "create"]:
            def option(name):
                return args[args.index(name) + 1]
            def options(name):
                return [args[index + 1] for index, value in enumerate(args) if value == name]
            name = option("--name")
            identifier = hashlib.sha256(name.encode()).hexdigest()
            image_index = next(index for index, value in enumerate(args) if value in {IMAGE, REPO_IMAGE})
            mounts = []
            for value in options("--mount"):
                pieces = {part.split("=", 1)[0]: part.split("=", 1)[1] if "=" in part else True for part in value.split(",")}
                mounts.append({"Type": "bind", "Source": pieces["src"], "Destination": pieces["dst"],
                               "RW": not pieces.get("readonly", False), "Propagation": "rprivate"})
            payload = {
                "Id": identifier, "Name": "/" + name, "Created": "2026-10-22T13:20:00.123456789Z", "Image": IMAGE,
                "Config": {"Image": args[image_index], "Labels": dict(item.split("=", 1) for item in options("--label")),
                           "User": option("--user"), "Entrypoint": [option("--entrypoint")], "Cmd": args[image_index + 1:],
                           "Env": options("--env"), "WorkingDir": option("--workdir"), "Tty": False, "OpenStdin": False, "Volumes": None},
                "HostConfig": {"ReadonlyRootfs": "--read-only" in args, "Privileged": False, "CapDrop": [option("--cap-drop")],
                               "CapAdd": None, "SecurityOpt": options("--security-opt"), "PidsLimit": int(option("--pids-limit")),
                               "Memory": int(option("--memory")), "MemorySwap": int(option("--memory-swap")),
                               "NanoCpus": int(Decimal(option("--cpus")) * 1000000000), "NetworkMode": option("--network"),
                               "RestartPolicy": {"Name": option("--restart")}, "AutoRemove": False,
                               "PidMode": "", "IpcMode": option("--ipc"), "CgroupnsMode": option("--cgroupns"), "Devices": [],
                               "DeviceRequests": None, "VolumesFrom": None, "PortBindings": {}, "Tmpfs": None},
                "Mounts": mounts, "NetworkSettings": {"Networks": {"none": {}} if option("--network") == "none" else {}},
                "State": {"Running": False, "Pid": 0, "Status": "created", "ExitCode": 0,
                          "StartedAt": "0001-01-01T00:00:00Z", "FinishedAt": "0001-01-01T00:00:00Z", "OOMKilled": False},
            }
            if self.create_mode != "unknown_without_resource":
                self.containers[identifier] = payload
            if self.create_mode != "normal":
                return CLIResult(None, timed_out=True)
            return CLIResult(0, (identifier + "\n").encode())
        if args[:2] == ["container", "start"]:
            payload = self.containers[args[2]]
            if self.start_mode != "unknown_not_started":
                payload["State"].update(Running=True, Pid=12345, Status="running", StartedAt="2026-10-22T13:21:00Z")
            return CLIResult(None, timed_out=True) if self.start_mode != "normal" else CLIResult(0, args[2].encode())
        if args[:2] == ["container", "stop"]:
            if self.stop_mode != "ack_but_running":
                self.containers[args[-1]]["State"].update(Running=False, Pid=0, Status="exited", FinishedAt="2026-10-22T13:22:00Z")
            return CLIResult(None, timed_out=True) if self.stop_mode == "unknown_but_stopped" else CLIResult(0, args[-1].encode())
        if args[:2] == ["container", "rm"]:
            if self.remove_mode != "ack_but_present":
                self.containers.pop(args[2])
            return CLIResult(None, timed_out=True) if self.remove_mode == "unknown_but_removed" else CLIResult(0, args[2].encode())
        if args[:2] == ["container", "logs"]:
            return self.log_result
        raise AssertionError("unregistered Docker CLI command")

    def mutations(self, command):
        return sum(argv[1:3] == ["container", command] for argv, _ in self.calls)


class D4DockerTests(unittest.TestCase):
    def setUp(self):
        self.workspace = Path(__file__).resolve().parents[2]
        self.temporary = tempfile.TemporaryDirectory(prefix="d4-docker-unit-", dir=self.workspace / "runtime")
        self.root = Path(self.temporary.name)
        self.assertTrue(self.root.resolve().is_relative_to(self.workspace))
        self.source, self.runs, self.secrets, self.config = [self.root / name for name in ("source", "runs", "control-secrets", "docker-config")]
        for path in (self.source, self.runs, self.secrets, self.config):
            path.mkdir()
        self.ids = {key: str(uuid4()) for key in ("workspace_id", "scope_id", "run_id")}
        self.fake = FakeDocker()
        self.backend = self.new_backend()
        self.args = self.create_args()

    def tearDown(self):
        self.assertTrue(self.root.resolve().is_relative_to(self.workspace / "runtime"))
        self.temporary.cleanup()

    def new_backend(self, **changes):
        values = dict(self.ids, allowed_input_roots=[self.source], runs_root=self.runs,
                      forbidden_roots=[self.secrets], allowed_programs=["/usr/local/bin/python"],
                      allowed_env_keys={"PATH", "TMPDIR", "TARGET_PASSWORD"}, docker_config_dir=self.config, runner=self.fake)
        values.update(changes)
        return DockerBackend(**values)

    def create_args(self, **changes):
        operation, action = changes.pop("operation_id", str(uuid4())), changes.pop("action_id", str(uuid4()))
        role = changes.pop("role", "worker")
        path = self.runs / self.ids["run_id"] / operation / ("driver" if role == "helper" else "workspace")
        path.mkdir(parents=True, exist_ok=True)
        values = dict(role=role, operation_id=operation, action_id=action, image_digest=IMAGE,
                      argv=["/usr/local/bin/python", "-m", "pytest", "/inputs/source/tests/test_api.py"],
                      cwd="/inputs/source", env={"PATH": "/usr/bin", "TMPDIR": "/run-work/tmp"},
                      input_mounts=[{"source": str(self.source), "target": "/inputs/source"}], run_dir=str(path),
                      memory_bytes=256 * 1024 * 1024, cpus="0.5", pids_limit=32)
        values.update(changes)
        return values

    def create(self, **changes):
        return self.backend.create(**(self.args | changes))["handle"]

    def payload(self, handle):
        return self.fake.containers[handle["container_id"]]

    def test_image_execution_reserved_labels_are_rejected_before_create(self):
        for key in ("quality-platform.d4.session", "quality-platform.d4.scope_id", "quality-platform.d4.unrecognized"):
            with self.subTest(key=key):
                self.fake.image_labels = {key: "image-inherited"}
                with self.assertRaisesRegex(DockerBackendError, "DOCKER_IMAGE_EXECUTION_LABELS_RESERVED"):
                    self.create()
                self.assertEqual(self.fake.mutations("create"), 0)
        self.fake.image_labels = {"quality-platform.preparation.d4.session": "preparation-only"}
        handle = self.create()
        self.assertEqual(len(self.payload(handle)["Config"]["Labels"]), 8)

    def test_image_label_map_must_be_a_string_map(self):
        for labels in (["quality-platform.d4.session"], {"public-label": 3}):
            self.fake.image_labels = labels
            with self.assertRaisesRegex(DockerBackendError, "DOCKER_IMAGE_LABELS_INVALID"):
                self.create()
            self.assertEqual(self.fake.mutations("create"), 0)

    def test_create_has_closed_sandbox_flags_no_pull_or_secret_handle(self):
        handle = self.create(env=self.args["env"] | {"TARGET_PASSWORD": "opaque-test-secret"})
        self.assertNotIn("opaque-test-secret", json.dumps(handle))
        command = next(argv for argv, _ in self.fake.calls if argv[1:3] == ["container", "create"])
        self.assertIn("--pull=never", command)
        self.assertEqual(command[command.index("--ipc") + 1], "none")
        self.assertEqual(command[command.index("--network") + 1], "none")
        self.assertEqual(command[command.index("--user") + 1], "10001:10001")
        self.assertNotIn("--privileged", command)
        self.assertNotIn("--publish", command)
        self.assertTrue(all(kwargs["environment"]["DOCKER_HOST"] == "unix:///var/run/docker.sock" for _, kwargs in self.fake.calls))
        self.assertTrue(all("SSH_AUTH_SOCK" not in kwargs["environment"] for _, kwargs in self.fake.calls))

    def test_duplicate_create_inspects_original_and_changed_inputs_conflict(self):
        first = self.backend.create(**self.args)
        second = self.backend.create(**self.args)
        self.assertTrue(first["created"])
        self.assertFalse(second["created"])
        self.assertEqual(first["handle"], second["handle"])
        self.assertEqual(self.fake.mutations("create"), 1)
        with self.assertRaisesRegex(DockerBackendError, "OWNERSHIP_CONFLICT"):
            self.create(cpus="0.6")
        self.assertEqual(self.fake.mutations("create"), 1)

    def test_uncertain_create_inspects_same_name_without_retry(self):
        self.fake.create_mode = "timeout_but_created"
        handle = self.create()
        self.assertEqual(self.fake.mutations("create"), 1)
        self.assertFalse(self.backend.create(**self.args)["created"])
        self.assertEqual(self.fake.mutations("create"), 1)
        self.assertEqual(self.backend.inspect_owned(handle)["status"], "created")

    def test_unresolved_create_keeps_unknown_and_never_redispatches(self):
        self.fake.create_mode = "unknown_without_resource"
        for _ in range(2):
            with self.assertRaisesRegex(DockerUnknown, "CREATE_UNRESOLVED"):
                self.create()
        self.assertEqual(self.fake.mutations("create"), 1)
        with self.assertRaisesRegex(DockerUnknown, "CREATE_UNRESOLVED"):
            self.new_backend().create(**self.args, inspect_only=True)
        self.assertEqual(self.fake.mutations("create"), 1)

    def test_start_is_not_retried_when_running_or_finished(self):
        handle = self.create()
        self.assertTrue(self.backend.start(handle)["dispatched"])
        self.assertFalse(self.backend.start(handle)["dispatched"])
        self.backend.stop_owned(handle)
        self.assertFalse(self.backend.start(handle)["dispatched"])
        self.assertEqual(self.fake.mutations("start"), 1)

    def test_uncertain_start_uses_actual_state_and_unresolved_start_is_not_repeated(self):
        handle = self.create()
        self.fake.start_mode = "timeout_but_running"
        self.assertTrue(self.backend.start(handle)["facts"]["running"])
        self.assertEqual(self.fake.mutations("start"), 1)
        other = self.backend.create(**self.create_args())["handle"]
        self.fake.start_mode = "unknown_not_started"
        for _ in range(2):
            with self.assertRaisesRegex(DockerUnknown, "START_UNRESOLVED"):
                self.backend.start(other)
        self.assertEqual(self.fake.mutations("start"), 2)
        with self.assertRaisesRegex(DockerUnknown, "START_UNRESOLVED"):
            self.new_backend().start(other, inspect_only=True)

    def test_stop_ack_is_not_confirmation_and_cleanup_has_no_grant_argument(self):
        handle = self.create()
        self.backend.start(handle)
        self.fake.stop_mode = "ack_but_running"
        with self.assertRaisesRegex(DockerUnknown, "STOP_UNCONFIRMED"):
            self.backend.stop_owned(handle)
        self.fake.stop_mode = "unknown_but_stopped"
        result = self.backend.stop_owned(handle)
        self.assertTrue(result["container_stop_confirmed"])
        self.assertTrue(result["supervisor_os_confirmation_required"])
        self.assertFalse(result["facts"]["running"])
        self.assertEqual(result["facts"]["pid"], 0)
        self.assertIn("observed_at", result["facts"])

    def test_remove_needs_stopped_and_confirms_actual_absence(self):
        handle = self.create()
        self.backend.start(handle)
        with self.assertRaisesRegex(DockerBackendError, "REMOVE_RUNNING_DENIED"):
            self.backend.remove_owned(handle)
        self.backend.stop_owned(handle)
        self.fake.remove_mode = "ack_but_present"
        with self.assertRaisesRegex(DockerUnknown, "REMOVE_UNCONFIRMED"):
            self.backend.remove_owned(handle)
        self.fake.remove_mode = "unknown_but_removed"
        self.assertTrue(self.backend.remove_owned(handle)["container_absence_confirmed"])
        self.assertTrue(self.backend.remove_owned(handle)["container_absence_confirmed"])

    def test_wrong_id_name_labels_created_or_image_refuse_all_cleanup_mutation(self):
        handle = self.create()
        original = deepcopy(self.payload(handle))
        for field, value in (("Name", "/different"), ("Created", "2026-10-22T13:20:01Z"), ("Image", "sha256:" + "c" * 64)):
            self.fake.containers[handle["container_id"]] = deepcopy(original)
            self.payload(handle)[field] = value
            with self.subTest(field=field), self.assertRaises(DockerBackendError):
                self.backend.stop_owned(handle)
        self.fake.containers[handle["container_id"]] = deepcopy(original)
        self.payload(handle)["Config"]["Labels"]["quality-platform.d4.scope_id"] = str(uuid4())
        with self.assertRaisesRegex(DockerBackendError, "OWNERSHIP_CONFLICT"):
            self.backend.remove_owned(handle)
        self.assertEqual(self.fake.mutations("stop"), 0)
        self.assertEqual(self.fake.mutations("rm"), 0)

    def test_replacement_same_name_is_never_removed(self):
        handle = self.create()
        replacement = self.fake.containers.pop(handle["container_id"])
        replacement["Id"] = "f" * 64
        self.fake.containers[replacement["Id"]] = replacement
        with self.assertRaisesRegex(DockerBackendError, "OWNERSHIP_CONFLICT"):
            self.backend.remove_owned(handle)
        self.assertEqual(self.fake.mutations("rm"), 0)

    def test_changed_security_or_writable_mounts_are_denied_before_stop(self):
        handle = self.create()
        original = deepcopy(self.payload(handle))
        for key, value in (("Privileged", True), ("ReadonlyRootfs", False), ("IpcMode", "host"), ("PidMode", "host"),
                           ("NetworkMode", "bridge"), ("Devices", [{"PathOnHost": "/dev/sda"}]), ("MemorySwap", -1)):
            self.fake.containers[handle["container_id"]] = deepcopy(original)
            self.payload(handle)["HostConfig"][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(DockerBackendError, "SECURITY_PROFILE_CHANGED"):
                self.backend.stop_owned(handle)
        self.fake.containers[handle["container_id"]] = deepcopy(original)
        self.payload(handle)["Mounts"][0]["RW"] = True
        with self.assertRaisesRegex(DockerBackendError, "MOUNT_PROFILE_CHANGED"):
            self.backend.stop_owned(handle)
        self.assertEqual(self.fake.mutations("stop"), 0)

    def test_malformed_security_fields_or_extra_network_never_pass_ownership_checks(self):
        handle = self.create()
        original = deepcopy(self.payload(handle))
        for path, value in ((["Config", "Entrypoint"], "unexpected string"),
                            (["HostConfig", "PidsLimit"], True), (["HostConfig", "RestartPolicy"], None),
                            (["NetworkSettings", "Networks"], {"none": {}, "bridge": {}}),
                            (["Mounts"], [dict(original["Mounts"][0], RW=None), original["Mounts"][1]])):
            self.fake.containers[handle["container_id"]] = deepcopy(original)
            container = self.payload(handle)
            for key in path[:-1]:
                container = container[key]
            container[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(DockerBackendError):
                self.backend.stop_owned(handle)
        self.assertEqual(self.fake.mutations("stop"), 0)

    def test_inspect_unavailable_is_unknown_not_absence(self):
        handle = self.create()
        self.fake.inspect_unavailable = True
        with self.assertRaisesRegex(DockerUnknown, "INSPECT_UNRESOLVED"):
            self.backend.remove_owned(handle)
        self.assertEqual(self.fake.mutations("rm"), 0)

    def test_logs_are_original_two_byte_streams_and_truncation_is_error(self):
        handle = self.create()
        result = self.backend.logs(handle)
        self.assertEqual(result, {"stdout": b"stdout\xff", "stderr": b"stderr\x00", "complete": True})
        self.fake.log_result = CLIResult(0, b"x" * MAX_STREAM_BYTES, b"", truncated=True)
        with self.assertRaisesRegex(DockerBackendError, "OUTPUT_TRUNCATED") as caught:
            self.backend.logs(handle)
        self.assertEqual(len(caught.exception.result.stdout), MAX_STREAM_BYTES)

    def test_mutable_images_shell_codegen_unknown_env_and_bad_limits_are_denied(self):
        for changes in ({"image_digest": "python:latest"}, {"argv": ["/bin/sh", "anything"]},
                        {"argv": ["/usr/local/bin/python", "-c", "anything"]}, {"env": {"HOST_SECRET": "unregistered"}},
                        {"argv": ["/usr/local/bin/python", "-canything"]},
                        {"argv": ["/usr/local/bin/python", "-Ic", "anything"]},
                        {"env": {"PATH": "/usr/bin", "TMPDIR": "/tmp"}},
                        {"memory_bytes": True}, {"pids_limit": 0}, {"cpus": "0"}, {"cpus": "1;anything"}):
            with self.subTest(changes=changes), self.assertRaises(DockerBackendError):
                self.create(**changes)
        self.assertEqual(self.fake.mutations("create"), 0)

    def test_python_executes_only_registered_module_or_existing_readonly_script(self):
        script = self.source / "manage.py"
        script.write_bytes(b"# controlled inert source fixture\n")
        handle = self.create(argv=["/usr/local/bin/python", "-X", "utf8", "-B", "manage.py", "check"])
        self.assertEqual(self.backend.inspect_owned(handle)["status"], "created")
        for argv in (["/usr/local/bin/python", "-m", "pip", "install", "anything"],
                     ["/usr/local/bin/python", "/run-work/generated.py"],
                     ["/usr/local/bin/python", "-"], ["/usr/local/bin/python", "-X", "presite=anything"]):
            with self.subTest(argv=argv), self.assertRaises(DockerBackendError):
                self.backend.create(**self.create_args(argv=argv))

    def test_default_cli_runner_uses_no_shell_and_bounds_both_byte_streams(self):
        class Process:
            def __init__(self):
                self.stdout = BytesIO(b"a" * (MAX_STREAM_BYTES + 1))
                self.stderr = BytesIO(b"b" * 1024)
                self.returncode = 0
                self.killed = False
            def kill(self):
                self.killed, self.returncode = True, -9
            def wait(self, timeout):
                return self.returncode
        process = Process()
        environment = {"PATH": "/usr/bin", "LANG": "C.UTF-8"}
        with patch("quality_platform.d4_docker.subprocess.Popen", return_value=process) as popen:
            result = run_cli(["/usr/bin/docker", "container", "logs", "owned"], timeout=1,
                             max_bytes=MAX_STREAM_BYTES, environment=environment)
        self.assertTrue(result.truncated)
        self.assertTrue(process.killed)
        self.assertEqual(len(result.stdout), MAX_STREAM_BYTES)
        self.assertEqual(result.stderr, b"b" * 1024)
        self.assertIs(popen.call_args.kwargs["shell"], False)
        self.assertEqual(popen.call_args.kwargs["env"], environment)

    def test_restarting_or_inconsistent_pid_cannot_confirm_stopped(self):
        handle = self.create()
        self.payload(handle)["State"].update(Status="restarting", Restarting=True)
        with self.assertRaisesRegex(DockerUnknown, "STOP_UNCONFIRMED"):
            self.backend.stop_owned(handle)
        self.payload(handle)["State"].update(Status="exited", Restarting=False, Pid=123)
        with self.assertRaisesRegex(DockerUnknown, "STATE_UNRESOLVED"):
            self.backend.stop_owned(handle)

    def test_capture_error_is_explicit_and_keeps_partial_log_bytes(self):
        handle = self.create()
        self.fake.log_result = CLIResult(0, b"partial", b"", capture_error=True)
        with self.assertRaisesRegex(DockerBackendError, "CAPTURE_ERROR") as caught:
            self.backend.logs(handle)
        self.assertEqual(caught.exception.result.stdout, b"partial")

    def test_image_default_environment_must_be_explicitly_overridden(self):
        self.fake.image_env.append("UNEXPECTED_SECRET=not-exported")
        with self.assertRaisesRegex(DockerBackendError, "ENV_UNDECLARED"):
            self.create()
        self.assertEqual(self.fake.mutations("create"), 0)

    def test_repo_digest_is_resolved_to_image_identity_without_pull(self):
        handle = self.create(image_digest=REPO_IMAGE)
        self.assertEqual(handle["binding"]["image_ref"], REPO_IMAGE)
        self.assertEqual(handle["binding"]["image_id"], IMAGE)

    def test_mounts_cannot_expose_hostroot_secrets_socket_or_other_run(self):
        for source, target in ((self.secrets, "/inputs/secret"), (Path(self.root.anchor), "/inputs/root"),
                               (self.source, "/var/run/docker.sock"), (self.source, "/inputs/source/../outside")):
            with self.subTest(source=str(source), target=target), self.assertRaises(DockerBackendError):
                self.create(input_mounts=[{"source": str(source), "target": target}])
        with self.assertRaisesRegex(DockerBackendError, "RUN_DIRECTORY_NOT_OWNED"):
            self.create(run_dir=str(self.runs))
        socket = self.source / "docker.sock"
        socket.write_bytes(b"not a real socket")
        with self.assertRaisesRegex(DockerBackendError, "INPUT_MOUNT_DENIED"):
            self.create(input_mounts=[{"source": str(socket), "target": "/inputs/socket"}])

    def test_input_symlink_is_denied_when_platform_allows_creating_fixture_link(self):
        link = self.source / "link"
        try:
            link.symlink_to(self.secrets, target_is_directory=True)
        except OSError:
            self.skipTest("local account cannot create a symlink fixture")
        with self.assertRaisesRegex(DockerBackendError, "HOST_LINK_DENIED"):
            self.create(input_mounts=[{"source": str(link), "target": "/inputs/link"}])

    def test_only_helper_may_join_owned_same_scope_running_sut(self):
        target = self.backend.create(**self.create_args(role="sut"))["handle"]
        self.backend.start(target)
        helper = self.backend.create(**self.create_args(role="helper", network_target=target))["handle"]
        self.assertEqual(helper["binding"]["network"], "container:" + target["container_id"])
        self.assertTrue(self.backend.start(helper)["facts"]["running"])
        with self.assertRaisesRegex(DockerBackendError, "NETWORK_TARGET_DENIED"):
            self.backend.create(**self.create_args(role="worker", network_target=target))
        alien = self.new_backend(scope_id=str(uuid4()))
        with self.assertRaisesRegex(DockerBackendError, "SCOPE_MISMATCH"):
            alien.inspect_owned(target)
        self.backend.stop_owned(target)
        with self.assertRaisesRegex(DockerBackendError, "NETWORK_TARGET_NOT_RUNNING"):
            self.backend.create(**self.create_args(role="helper", network_target=target))
        # Cleanup does not require a running SUT, a valid business Grant or Lease.
        self.assertTrue(self.backend.stop_owned(helper)["container_stop_confirmed"])

    def test_no_output_or_ownership_boolean_can_decide_core_execution_state(self):
        handle = self.create()
        facts = self.backend.inspect_owned(handle)
        self.assertNotIn("execution_state", facts)
        self.assertNotIn("cleanup_confirmed", facts)
        self.assertNotIn("grant", facts)

    def test_original_operation_init_and_sut_share_only_its_owned_workspace(self):
        first = self.create()
        args = self.create_args(operation_id=self.args["operation_id"], role="sut")
        second = self.backend.create(**args)["handle"]
        first_write = next(item for item in first["binding"]["mounts"] if not item["readonly"])
        second_write = next(item for item in second["binding"]["mounts"] if not item["readonly"])
        self.assertEqual(first_write, second_write)
        self.assertNotEqual(first["container_id"], second["container_id"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
