# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Approved-case proof with real signatures and CLI doubles; no daemon/VM.

Fixtures are deliberately different from the approved live IDs. No project
source, subprocess, HTTP request, real removal or core database write occurs.
"""
from copy import deepcopy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "platform/src"))
from quality_platform import d4_recovery_proof as recovery
from quality_platform.d2_common import canonical, sign, verify
from quality_platform.d4_docker import CLIResult, DockerBackend
from quality_platform.release import release_files
from verification.test_d4_docker import FakeDocker, IMAGE
from verification.test_d4_supervisor import Fixture


# Actual Docker 28.5.2 created/none shape, copied from the public original
# original-create-observation/inspect.stdout.json. No live object is queried.
CREATED_NETWORK = {"Bridge": "", "SandboxID": "", "SandboxKey": "", "Ports": {}, "HairpinMode": False,
    "LinkLocalIPv6Address": "", "LinkLocalIPv6PrefixLen": 0, "SecondaryIPAddresses": None, "SecondaryIPv6Addresses": None,
    "EndpointID": "", "Gateway": "", "GlobalIPv6Address": "", "GlobalIPv6PrefixLen": 0, "IPAddress": "", "IPPrefixLen": 0,
    "IPv6Gateway": "", "MacAddress": "", "Networks": {"none": {"IPAMConfig": None, "Links": None, "Aliases": None,
    "MacAddress": "", "DriverOpts": None, "GwPriority": 0, "NetworkID": "", "EndpointID": "", "Gateway": "", "IPAddress": "",
    "IPPrefixLen": 0, "IPv6Gateway": "", "GlobalIPv6Address": "", "GlobalIPv6PrefixLen": 0, "DNSNames": None}}}


class ProofDocker(FakeDocker):
    def __init__(self):
        super().__init__()
        self.image_env = []
        self.preparation = {key: "original-" + key.rsplit(".", 1)[-1] for key in recovery.PREPARATION_KEYS}
        self.query_failure = False
        self.before_remove = None

    def __call__(self, argv, **kwargs):
        if argv[1:3] == ["image", "inspect"]:
            self.calls.append((deepcopy(argv), deepcopy(kwargs)))
            return CLIResult(0, canonical([{"Id": IMAGE, "Config": {"Env": [], "Labels": self.preparation}}]))
        if argv[1:3] == ["container", "rm"] and self.before_remove:
            self.before_remove()
        if argv[1:3] == ["container", "ls"]:
            self.calls.append((deepcopy(argv), deepcopy(kwargs)))
            filters = [argv[index + 1].split("=", 1)[1] for index, item in enumerate(argv) if item == "--filter"]
            required = dict(item.split("=", 1) for item in filters)
            matched = [value["Id"] for value in self.containers.values()
                if all(value["Config"]["Labels"].get(key) == expected for key, expected in required.items())]
            return CLIResult(0, ("\n".join(matched) + "\n").encode())
        result = super().__call__(argv, **kwargs)
        if argv[1:3] == ["container", "inspect"] and result.returncode == 1 and b"No such container:" in result.stderr:
            return CLIResult(1, stdout=b"[]\n", stderr=result.stderr)
        return result


class RecoveryProofTests(Fixture):
    def setUp(self):
        super().setUp()
        self.version_patch = patch.object(recovery, "__version__", "0.4.0rc3")
        self.version_patch.start()
        self.addCleanup(self.version_patch.stop)
        self.action = str(uuid4())
        self.manifest["execution_platform_version"] = "0.4.0rc2"
        self.manifest["environment"].pop("cleanup_total_seconds", None)  # Original historical profile, not a new normal Run.
        worker = self.platform / "src/quality_platform/d4_worker.py"
        worker.parent.mkdir(parents=True)
        worker.write_bytes(b"raise RuntimeError('must never execute')\n")
        for index in range(41):
            (self.platform / ("source-" + str(index) + ".txt")).write_bytes(str(index).encode())
        self.source_baseline = self.root / "source-baseline.json"
        self.put(self.source_baseline, {"schema": "project-portability-baseline/v1", "files": release_files(self.platform)})
        self.manifest["execution_baseline_sha256"] = self.file_sha(self.source_baseline)
        self.management = self.root / "management-platform"
        (self.management / "src").mkdir(parents=True)
        (self.management / "src/management.py").write_bytes(b"# fixed management fixture\n")
        self.management_baseline = self.root / "management-baseline.json"
        self.put(self.management_baseline, {"schema": "project-portability-baseline/v1", "files": release_files(self.management)})
        self.journal = {"schema": "d4-supervisor-journal/v1", "operation_id": self.manifest["operation_id"],
            "manifest_digest": recovery.digest(self.manifest), "phase": "receipted", "started_at": None,
            "resources": [], "sequence": 0, "stop": None,
            "actions": [{"key": "pytest", "kind": "pytest", "action_id": self.action}],
            "dispatches": [{"key": "pytest", "action_id": self.action, "create_attempted": True, "start_attempted": False}]}
        originals = self.root / "originals"
        originals.mkdir()
        self.manifest_path, self.unknown_path, self.journal_path = [originals / name for name in ("manifest.json", "unknown.json", "journal.json")]
        self.put(self.manifest_path, self.manifest)
        self.put(self.journal_path, self.journal)
        body = {key: self.manifest[key] for key in (*recovery.BINDINGS, *recovery.FROZEN)}
        body.update(schema="d4-supervisor-receipt/v1", status="unknown", error="DOCKER_OWNERSHIP_CONFLICT", started_at=None,
            manifest_digest=recovery.digest(self.manifest), received_at="2026-10-22T18:18:19Z", resources=[],
            cleanup={"confirmed": False, "attempts": []}, actions=self.journal["actions"])
        self.unknown = sign(body, self.key)
        self.put(self.unknown_path, self.unknown)
        self.approval = self.root / "approval.json"
        self.put(self.approval, {"schema": "d4-created-never-started-user-approval/v1", "run_id": self.manifest["run_id"],
            "operation_id": self.manifest["operation_id"], "proposal_original_sha256": "e" * 64,
            "answer": "Fixture only; no authority over any actual object."})
        self.proof_root = self.root / "proof"
        self.proof_root.mkdir()
        self.runs = Path(self.settings["runs_root"])
        work = self.runs / self.manifest["run_id"] / self.manifest["operation_id"] / "workspace"
        work.mkdir(parents=True)
        self.settings = {"mode": recovery.MODE, "owned_root": str(self.root), "case_path": str(self.root / "case.json"),
            "case_sha256": "0" * 64, "platform_root": str(self.management), "baseline_path": str(self.management_baseline),
            "proof_root": str(self.proof_root), "docker_config_dir": str(self.root / "docker-config"),
            "receipt_private_key": str(self.key), "receipt_public_key": str(self.public),
            "allowed_control_fingerprints": ["1" * 64], "host": "127.0.0.1", "port": 18556,
            "cert": str(self.public), "key": str(self.key), "ca": str(self.public), "cli_timeout_seconds": 10}
        self.case = {"schema": recovery.CASE_SCHEMA, "approval": {"path": str(self.approval), "sha256": self.file_sha(self.approval)},
            "source_release": {"version": "0.4.0rc2", "platform_root": str(self.platform), "baseline_path": str(self.source_baseline),
                "baseline_sha256": self.file_sha(self.source_baseline)},
            "original": {"manifest": {"path": str(self.manifest_path), "sha256": self.file_sha(self.manifest_path), "digest": recovery.digest(self.manifest)},
                "unknown": {"path": str(self.unknown_path), "sha256": self.file_sha(self.unknown_path), "digest": recovery.digest(self.unknown)},
                "journal": {"path": str(self.journal_path), "sha256": self.file_sha(self.journal_path)}},
            "original_supervisor": {"runs_root": str(self.runs), "source_root": str(self.source)},
            "bindings": {key: self.manifest[key] for key in ("workspace_id", "scope_id", "run_id", "operation_id")},
            "container": {"container_id": "a" * 64, "name": "d4-" + "b" * 40, "created_at": "2026-10-22T13:20:00.123456789Z", "image_id": IMAGE}}
        self.case["bindings"]["action_id"] = self.action
        output = "/run-work/actions/" + self.action
        selected = self.manifest["project"]["startup"]["pytest"]
        original = ["/usr/local/bin/python", "-B", "-m", "pytest", "-o", "addopts=", "-o", "junit_family=xunit2", "-p", "no:cacheprovider", "--junitxml=" + output + "/junit.xml", "-p", "pytest_django.plugin", *selected["paths"]]
        self.argv = ["/usr/local/bin/python", "-I", "-S", "-B", "/platform/src/quality_platform/d4_worker.py", "exec", "--output", output,
            "--operation-id", self.manifest["operation_id"], "--action-id", self.action, "--nonce", "c" * 64, "--seconds", str(selected["timeout_seconds"]),
            "--port", "18786", "--command-json", canonical(original).decode(), "--parse-junit"]
        initial = FakeDocker()
        initial.image_env = []
        backend = DockerBackend(**{key: self.manifest[key] for key in ("workspace_id", "scope_id", "run_id")},
            allowed_input_roots=[self.source, self.platform], runs_root=self.runs, forbidden_roots=[self.secrets],
            allowed_programs=["/usr/local/bin/python"], allowed_env_keys=set(self.manifest["environment"]["base_env"]) | {"PYTEST_DISABLE_PLUGIN_AUTOLOAD"},
            docker_config_dir=Path(self.settings["docker_config_dir"]), runner=initial)
        limits = self.manifest["environment"]["limits"]
        handle = backend.create(role="worker", operation_id=self.manifest["operation_id"], action_id=self.action, image_digest=IMAGE,
            argv=self.argv, cwd="/source/src", env=self.manifest["environment"]["base_env"] | {"PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"},
            input_mounts=[{"source": str(self.source), "target": "/source"}, {"source": str(self.platform), "target": "/platform"}],
            run_dir=str(work), **limits)["handle"]
        self.fake = ProofDocker()
        self.payload = deepcopy(initial.containers[handle["container_id"]])
        self.payload["Config"]["Labels"].update(self.fake.preparation)
        self.payload["RestartCount"] = 0
        self.payload["State"].update(Paused=False, Restarting=False, Dead=False, Error="")
        self.payload["NetworkSettings"] = deepcopy(CREATED_NETWORK)
        self.fake.containers[handle["container_id"]] = self.payload
        self.case["container"].update(container_id=handle["container_id"], name=handle["name"], created_at=handle["created_at"])
        self.save_case()
        self.request = {"run_id": self.manifest["run_id"], "unknown_digest": recovery.digest(self.unknown), "expected_version": 5, "idempotency_key": "one-approved-case"}

    @staticmethod
    def put(path, value):
        path.write_bytes(canonical(value) + b"\n")

    @staticmethod
    def file_sha(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def save_case(self):
        path = Path(self.settings["case_path"])
        self.put(path, self.case)
        self.settings["case_sha256"] = self.file_sha(path)

    def provider(self):
        return recovery.RecoveryProof(self.settings, runner=self.fake)

    def test_exact_never_started_object_removed_once_with_real_signed_independent_proof(self):
        before = {name: path.read_bytes() for name, path in (("manifest", self.manifest_path), ("unknown", self.unknown_path), ("journal", self.journal_path))}
        provider = self.provider()
        self.fake.before_remove = lambda: self.assertTrue((provider.folder / "remove-dispatch.json").is_file())
        with patch("subprocess.Popen", side_effect=AssertionError("no real process")), patch("socket.socket", side_effect=AssertionError("no network")):
            result = provider.resolve(self.request)
        body = verify(result["envelope"], self.public)
        self.assertEqual(body["status"], "resolved")
        self.assertTrue(body["cleanup"]["confirmed"])
        self.assertEqual(body["new_business_actions"], 0)
        self.assertEqual({item["path"] for item in body["files"]}, recovery.PROOF_FILES)
        self.assertEqual(self.fake.mutations("rm"), 1)
        self.assertEqual(self.fake.mutations("start"), 0)
        self.assertEqual(self.fake.mutations("create"), 0)
        for argv, _ in self.fake.calls:
            if argv[1:3] == ["container", "rm"]:
                self.assertEqual(argv, ["/usr/bin/docker", "container", "rm", self.case["container"]["container_id"]])
        self.assertEqual(provider.resolve(self.request), result)
        self.assertEqual(self.fake.mutations("rm"), 1)
        self.assertEqual(before, {name: path.read_bytes() for name, path in (("manifest", self.manifest_path), ("unknown", self.unknown_path), ("journal", self.journal_path))})

    def inspect_provider(self, mutation, suffix):
        """Use the real resolve/CLI decoding path; only daemon bytes are doubled."""
        settings = deepcopy(self.settings)
        directory = self.root / ("proof-" + suffix)
        directory.mkdir()
        settings["proof_root"] = str(directory)
        fake = ProofDocker()
        fake.containers[self.case["container"]["container_id"]] = deepcopy(self.payload)
        reads = []
        def runner(argv, **kwargs):
            result = fake(argv, **kwargs)
            if argv[1:3] == ["container", "inspect"] and result.returncode == 0:
                value = json.loads(result.stdout)
                reads.append(argv[-1])
                mutation(value[0], argv[-1] == self.case["container"]["name"], len(reads))
                return replace(result, stdout=canonical(value))
            return result
        return recovery.RecoveryProof(settings, runner=runner), fake, reads

    def test_mount_order_variation_in_both_inspect_pairs_resolves_once_after_four_independent_checks(self):
        def rotate(value, named, ordinal):
            offset = ordinal % len(value["Mounts"])
            value["Mounts"] = value["Mounts"][offset:] + value["Mounts"][:offset]
        provider, fake, reads = self.inspect_provider(rotate, "mount-order")
        original_verify = recovery.verify_created
        with patch.object(recovery, "verify_created", wraps=original_verify) as verified:
            result = provider.resolve(self.request)
        body = verify(result["envelope"], self.public)
        self.assertEqual(body["status"], "resolved")
        self.assertEqual(body["error"], None)
        self.assertEqual(verified.call_count, 4)
        self.assertEqual(reads, [self.case["container"]["container_id"], self.case["container"]["name"], self.case["container"]["container_id"], self.case["container"]["name"]])
        self.assertEqual(fake.mutations("rm"), 1)
        before = json.loads((provider.folder / "container-before-id.json").read_bytes())
        named = json.loads((provider.folder / "container-before-name.json").read_bytes())
        import base64
        before_raw = base64.b64decode(before["stdout_b64"])
        named_raw = base64.b64decode(named["stdout_b64"])
        self.assertNotEqual(before_raw, named_raw)  # Original daemon order remains in evidence.
        self.assertEqual(provider.resolve(self.request), result)
        self.assertEqual(fake.mutations("rm"), 1)

    def test_mount_or_identity_change_in_either_named_inspection_is_rejected_before_remove(self):
        changes = [
            ("source", lambda p: p["Mounts"][0].update(Source="/changed-source"), "DOCKER_MOUNT_PROFILE_CHANGED"),
            ("destination", lambda p: p["Mounts"][0].update(Destination="/changed-target"), "DOCKER_MOUNT_PROFILE_CHANGED"),
            ("read-write", lambda p: p["Mounts"][0].update(RW=not p["Mounts"][0]["RW"]), "DOCKER_MOUNT_PROFILE_CHANGED"),
            ("propagation", lambda p: p["Mounts"][0].update(Propagation="rshared"), "DOCKER_MOUNT_PROFILE_CHANGED"),
            ("duplicate", lambda p: p["Mounts"].append(deepcopy(p["Mounts"][0])), "DOCKER_MOUNT_PROFILE_CHANGED"),
            ("mount-extra-field", lambda p: p["Mounts"][0].update(AdditionalField="different"), "RECOVERY_NAME_ID_CONFLICT"),
            ("id", lambda p: p.update(Id="d" * 64), "DOCKER_OWNERSHIP_CONFLICT"),
            ("created", lambda p: p.update(Created="2026-10-22T13:20:01.123456789Z"), "DOCKER_OWNERSHIP_CONFLICT"),
            ("image", lambda p: p.update(Image="sha256:" + "d" * 64), "DOCKER_OWNERSHIP_CONFLICT"),
            ("state", lambda p: p["State"].update(Status="running", Running=True, Pid=1234), "RECOVERY_NOT_NEVER_STARTED"),
            ("started-at", lambda p: p["State"].update(StartedAt="2026-10-22T19:13:36Z"), "RECOVERY_NOT_NEVER_STARTED"),
            ("other-field", lambda p: p.update(AdditionalTopLevelField="different"), "RECOVERY_NAME_ID_CONFLICT"),
        ]
        for phase in (2, 4):
            for name, mutate, expected in changes:
                with self.subTest(phase=phase, difference=name):
                    def changed(value, named, ordinal):
                        if ordinal == phase:
                            mutate(value)
                    provider, fake, reads = self.inspect_provider(changed, str(phase) + "-" + name)
                    result = provider.resolve(self.request)
                    body = verify(result["envelope"], self.public)
                    self.assertEqual(body["status"], "unknown")
                    self.assertEqual(body["error"], expected)
                    self.assertFalse(body["cleanup"]["confirmed"])
                    self.assertEqual(fake.mutations("rm"), 0)
                    self.assertFalse((provider.folder / "remove-dispatch.json").exists())
                    self.assertEqual(len(reads), phase)

    def test_mount_comparison_retains_multiplicity_all_item_fields_and_other_array_order(self):
        left = {"Mounts": [{"Destination":"/one", "RW":True}, {"Destination":"/two", "RW":False}], "Other":["first", "second"]}
        original = deepcopy(left)
        right = deepcopy(left); right["Mounts"].reverse()
        self.assertTrue(recovery.same_original_inspect(left, right))
        self.assertEqual(left, original)
        right["Mounts"].append(deepcopy(right["Mounts"][0]))
        self.assertFalse(recovery.same_original_inspect(left, right))
        right = deepcopy(left); right["Mounts"][0]["AdditionalField"] = None
        self.assertFalse(recovery.same_original_inspect(left, right))
        right = deepcopy(left); right["Other"].reverse()
        self.assertFalse(recovery.same_original_inspect(left, right))
        right = deepcopy(left); right["Mounts"][0]["RW"] = 1
        self.assertFalse(recovery.same_original_inspect(left, right))

    def test_unknown_remove_ack_retains_responsibility_and_never_retries_even_after_restart(self):
        self.fake.remove_mode = "unknown_but_removed"
        provider = self.provider()
        first = provider.resolve(self.request)
        body = first["envelope"]["body"]
        self.assertEqual(body["status"], "unknown")
        self.assertFalse(body["cleanup"]["confirmed"])
        self.assertEqual(self.fake.mutations("rm"), 1)
        self.assertEqual(self.provider().resolve(self.request), first)
        self.assertEqual(self.fake.mutations("rm"), 1)

    def test_remove_ack_without_absence_is_unknown(self):
        self.fake.remove_mode = "ack_but_present"
        result = self.provider().resolve(self.request)
        self.assertEqual(result["envelope"]["body"]["status"], "unknown")
        self.assertEqual(self.fake.mutations("rm"), 1)

    def test_same_case_different_request_cannot_dispatch_again(self):
        provider = self.provider()
        provider.resolve(self.request)
        with self.assertRaisesRegex(recovery.RecoveryProofError, "COMMAND_CONFLICT"):
            provider.resolve(self.request | {"idempotency_key": "another-key"})
        self.assertEqual(self.fake.mutations("rm"), 1)

    def test_durable_claim_without_envelope_is_not_resumed(self):
        provider = self.provider()
        provider.folder.mkdir()
        self.put(provider.folder / "request.json", self.request)
        with self.assertRaisesRegex(recovery.RecoveryProofError, "ORIGINAL_MANAGEMENT_DISPATCH_UNRESOLVED"):
            provider.resolve(self.request)
        self.assertEqual(self.fake.calls, [])

    def test_extra_caller_targets_or_state_and_wrong_case_are_rejected_without_daemon(self):
        provider = self.provider()
        for changed in (self.request | {"container_id": "b" * 64}, self.request | {"execution_state": "error"},
                        self.request | {"run_id": str(uuid4())}, self.request | {"unknown_digest": "d" * 64},
                        self.request | {"expected_version": True}):
            with self.subTest(changed=sorted(changed)), self.assertRaises(recovery.RecoveryProofError):
                provider.resolve(changed)
        self.assertEqual(self.fake.calls, [])

    def test_running_started_restarting_pid_namespace_and_untrusted_spec_never_removed(self):
        variations = [("State", "Running", True), ("State", "StartedAt", "2026-10-22T18:20:00Z"),
            ("State", "Pid", 11), ("State", "Paused", True), ("State", "Restarting", True),
            ("NetworkSettings", "SandboxID", "original-namespace"), ("HostConfig", "Privileged", True),
            ("HostConfig", "ReadonlyRootfs", False), ("HostConfig", "MemorySwap", -1),
            ("Config", "User", "0:0"), ("Config", "WorkingDir", "/"), ("HostConfig", "PidMode", "host")]
        original = deepcopy(self.payload)
        for index, (group, key, value) in enumerate(variations):
            with self.subTest(group=group, key=key):
                self.settings["proof_root"] = str(self.proof_root / ("negative-" + str(index)))
                Path(self.settings["proof_root"]).mkdir()
                self.payload.clear(); self.payload.update(deepcopy(original)); self.payload[group][key] = value
                result = self.provider().resolve(self.request)
                self.assertEqual(result["envelope"]["body"]["status"], "unknown")
                self.assertEqual(self.fake.mutations("rm"), 0)

    def test_extra_or_changed_inherited_execution_labels_are_never_stripped_silently(self):
        original = deepcopy(self.payload["Config"]["Labels"])
        for index, labels in enumerate((original | {recovery.PREFIX + "extra": "bad"},
                original | {next(iter(recovery.PREPARATION_KEYS)): "changed"},
                original | {recovery.PREFIX + "scope_id": str(uuid4())})):
            with self.subTest(index=index):
                self.settings["proof_root"] = str(self.proof_root / ("labels-" + str(index)))
                Path(self.settings["proof_root"]).mkdir()
                self.payload["Config"]["Labels"] = labels
                self.assertEqual(self.provider().resolve(self.request)["envelope"]["body"]["status"], "unknown")
                self.assertEqual(self.fake.mutations("rm"), 0)

    def test_nonce_is_only_bounded_original_command_exception(self):
        self.payload["Config"]["Cmd"][self.payload["Config"]["Cmd"].index("--nonce") + 1] = "bad-nonce"
        result = self.provider().resolve(self.request)
        self.assertEqual(result["envelope"]["body"]["error"], "RECOVERY_ORIGINAL_NONCE_INVALID")
        self.assertEqual(self.fake.mutations("rm"), 0)

    def test_actual_none_endpoint_shape_without_legacy_top_level_endpoint_id_is_accepted(self):
        del self.payload["NetworkSettings"]["EndpointID"]
        self.assertEqual(self.provider().resolve(self.request)["envelope"]["body"]["status"], "resolved")

    def test_nonempty_actual_none_endpoint_is_not_never_started(self):
        self.payload["NetworkSettings"]["Networks"]["none"]["EndpointID"] = "an-original-endpoint"
        self.assertEqual(self.provider().resolve(self.request)["envelope"]["body"]["status"], "unknown")
        self.assertEqual(self.fake.mutations("rm"), 0)

    def test_additional_original_operation_resource_is_not_ignored_or_managed(self):
        unexpected = deepcopy(self.payload)
        unexpected["Id"], unexpected["Name"] = "f" * 64, "/unexpected-original-operation-resource"
        self.fake.containers[unexpected["Id"]] = unexpected
        result = self.provider().resolve(self.request)
        self.assertEqual(result["envelope"]["body"]["error"], "RECOVERY_OPERATION_RESOURCE_INVENTORY_MISMATCH")
        self.assertEqual(self.fake.mutations("rm"), 0)

    def test_non_nonce_command_change_is_not_copied_as_expected(self):
        index = self.payload["Config"]["Cmd"].index("--seconds") + 1
        self.payload["Config"]["Cmd"][index] = "9999"
        self.assertEqual(self.provider().resolve(self.request)["envelope"]["body"]["error"], "RECOVERY_ORIGINAL_COMMAND_MISMATCH")
        self.assertEqual(self.fake.mutations("rm"), 0)

    def test_original_journal_start_dispatch_or_changed_approval_blocks_provider(self):
        self.approval.write_bytes(b"changed approval")
        with self.assertRaisesRegex(recovery.RecoveryProofError, "BOUND_FILE_CHANGED"):
            self.provider()
        self.assertEqual(self.fake.calls, [])

    def test_original_start_dispatch_is_not_signed_as_never_started_or_removed(self):
        self.journal["dispatches"][0]["start_attempted"] = True
        self.put(self.journal_path, self.journal)
        self.case["original"]["journal"]["sha256"] = self.file_sha(self.journal_path)
        self.save_case()
        body = self.provider().resolve(self.request)["envelope"]["body"]
        self.assertEqual(body["status"], "unknown")
        self.assertTrue(body["never_started"]["start_attempted"])
        self.assertEqual(self.fake.mutations("rm"), 0)

    def test_source_release_extra_file_blocks_provider(self):
        (self.platform / "unregistered.txt").write_bytes(b"not frozen")
        with self.assertRaisesRegex(ValueError, "PLATFORM_RELEASE_CHANGED"):
            self.provider()
        self.assertEqual(self.fake.calls, [])

    def test_approval_for_another_run_is_not_accepted_even_with_updated_file_hash(self):
        approval = json.loads(self.approval.read_bytes())
        approval["run_id"] = str(uuid4())
        self.put(self.approval, approval)
        self.case["approval"]["sha256"] = self.file_sha(self.approval)
        self.save_case()
        with self.assertRaisesRegex(recovery.RecoveryProofError, "APPROVAL_BINDING_INVALID"):
            self.provider()
        self.assertEqual(self.fake.calls, [])

    def test_signed_original_unknown_is_required(self):
        self.unknown["body"]["error"] = "DIFFERENT_ERROR"
        self.put(self.unknown_path, self.unknown)
        self.case["original"]["unknown"].update(sha256=self.file_sha(self.unknown_path), digest=recovery.digest(self.unknown))
        self.save_case()
        with self.assertRaisesRegex(Exception, "SIGNATURE_INVALID"):
            self.provider()

    def test_provider_has_no_database_grant_or_arbitrary_settings(self):
        for extra in ("db_file", "grant_private_key", "credential_registry_path"):
            with self.subTest(extra=extra), self.assertRaisesRegex(recovery.RecoveryProofError, "FIELDS_INVALID"):
                recovery.RecoveryProof(self.settings | {extra: "private"}, runner=self.fake)

    def test_replay_detects_proof_bytes_changed_and_does_not_remove_again(self):
        provider = self.provider()
        provider.resolve(self.request)
        (provider.folder / "remove-result.json").write_bytes(b"changed")
        with self.assertRaisesRegex(recovery.RecoveryProofError, "REPLAY_BYTES_CHANGED"):
            provider.resolve(self.request)
        self.assertEqual(self.fake.mutations("rm"), 1)

    def test_management_api_has_only_two_narrow_routes_and_socket_fingerprint_gate(self):
        from starlette.requests import Request
        provider = self.provider()
        app = recovery.create_app(self.settings, provider=provider)
        self.assertEqual({route.path for route in app.routes}, {"/management/created-never-started", "/management/inspect"})
        route = next(route for route in app.routes if route.path.endswith("created-never-started"))
        request = Request({"type": "http", "method": "POST", "path": route.path, "headers": [], "tls_fingerprint": "2" * 64})
        pending = route.endpoint(request)
        try:
            with self.assertRaisesRegex(recovery.RecoveryProofError, "CALLER_DENIED"):
                pending.send(None)  # Authorization precedes the first await/socket.
        finally:
            pending.close()
        self.assertEqual(self.fake.calls, [])


if __name__ == "__main__":
    unittest.main()
