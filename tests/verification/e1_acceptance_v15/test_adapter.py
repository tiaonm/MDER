"""D66 32 authored methods. No Docker, network, native grammar or services."""

import copy
import hashlib
import json
from pathlib import Path
import unittest

from . import adapter as A
from . import receipts as R


HERE = Path(__file__).resolve().parent
POLICY = {"context_name": "desktop-linux", "engine_endpoint": "npipe:////./pipe/dockerDesktopLinuxEngine",
          "builder_name": "desktop-linux", "driver": "docker", "node_name": "desktop-linux",
          "node_endpoint": "desktop-linux", "node_status": "running", "text_format": "buildx-inspect-text/1"}
EXE = "D:/Docker/Desktop/resources/bin/docker.exe"


def recorded():
    return (HERE / "fixtures/d65-builder-inspect.stdout.txt").read_bytes()


def altered(old, new):
    raw = recorded()
    if raw.count(old) != 1:
        raise AssertionError("fixture replacement is not unique")
    return raw.replace(old, new, 1)


class AdapterTests(unittest.TestCase):
    def test_a01_real_d65_output(self):
        provenance = json.loads((HERE / "fixtures/d65-builder-inspect.provenance.json").read_bytes())
        self.assertEqual(hashlib.sha256(recorded()).hexdigest(), provenance["source"]["sha256"])
        facts = A.builder_projection(recorded(), POLICY)
        self.assertEqual((facts["builder_name"], facts["driver"], facts["node"]["Endpoint"],
                          facts["node"]["Status"]), ("desktop-linux", "docker", "desktop-linux", "running"))
        self.assertTrue(facts["requires_matching_context_observation"])

    def test_a02_crlf_and_lf_same_projection(self):
        lf = recorded().replace(b"\r\n", b"\n")
        self.assertEqual(A.builder_projection(lf, POLICY), A.builder_projection(lf.replace(b"\n", b"\r\n"), POLICY))

    def test_a03_wrong_builder_name(self):
        with self.assertRaises(R.ContractError):
            A.builder_projection(altered(b"Name:          desktop-linux", b"Name:          other"), POLICY)

    def test_a04_wrong_driver(self):
        with self.assertRaises(R.ContractError):
            A.builder_projection(altered(b"Driver:        docker", b"Driver:        docker-container"), POLICY)

    def test_a05_wrong_node_name(self):
        with self.assertRaises(R.ContractError):
            A.builder_projection(altered(b"Name:             desktop-linux", b"Name:             other"), POLICY)

    def test_a06_wrong_node_endpoint(self):
        with self.assertRaises(R.ContractError):
            A.builder_projection(altered(b"Endpoint:         desktop-linux", b"Endpoint:         tcp://remote:2375"), POLICY)

    def test_a07_stopped_node(self):
        with self.assertRaises(R.ContractError):
            A.builder_projection(altered(b"Status:           running", b"Status:           inactive"), POLICY)

    def test_a08_multiple_nodes(self):
        raw = recorded() + b"\nName: second\nEndpoint: desktop-linux\nStatus: running\nPlatforms: linux/amd64\n"
        with self.assertRaises(R.ContractError):
            A.builder_projection(raw, POLICY)

    def test_a09_duplicate_identity_fields(self):
        for old, new in ((b"Driver:        docker", b"Driver: docker\nDriver: docker"),
                         (b"Status:           running", b"Status: running\nStatus: running")):
            with self.subTest(field=old), self.assertRaises(R.ContractError):
                A.builder_projection(altered(old, new), POLICY)

    def test_a10_missing_identity_fields(self):
        for old in (b"Endpoint:         desktop-linux", b"Status:           running", b"Driver:        docker"):
            with self.subTest(field=old), self.assertRaises(R.ContractError):
                A.builder_projection(altered(old, b""), POLICY)

    def test_a11_empty_or_banner_only(self):
        for raw in (b"", b"Name: desktop-linux\nDriver: docker\n", b"builder running\n", b"WARNING\n" + recorded()):
            with self.subTest(raw=raw[:40]), self.assertRaises(R.ContractError):
                A.builder_projection(raw, POLICY)

    def test_a12_bad_utf8_bom_controls(self):
        for raw in (b"\xff" + recorded(), b"\xef\xbb\xbf" + recorded(), b"\x00" + recorded(),
                    b"\x1b[31m" + recorded(), recorded().replace(b"\r\n", b"\n").replace(b"\n", b"\r")):
            with self.subTest(raw=raw[:12]), self.assertRaises(R.ContractError):
                A.builder_projection(raw, POLICY)

    def test_a13_oversized_output(self):
        with self.assertRaises(R.ContractError):
            A.builder_projection(b"x" * 65_536 + b"\n", POLICY)

    def test_a14_missing_amd64(self):
        with self.assertRaises(R.ContractError):
            A.builder_projection(recorded().replace(b"linux/amd64", b"linux/arm64"), POLICY)

    def test_a15_explicit_context_projection(self):
        actual = {"Name": "desktop-linux", "Host": "npipe:////./pipe/dockerDesktopLinuxEngine"}
        self.assertEqual(A.context_projection(actual, POLICY), actual)

    def test_a16_remote_context_rejected(self):
        with self.assertRaises(R.ContractError):
            A.context_projection({"Name": "desktop-linux", "Host": "tcp://remote:2375"}, POLICY)

    def test_a17_wrong_context_name_rejected(self):
        with self.assertRaises(R.ContractError):
            A.context_projection({"Name": "default", "Host": POLICY["engine_endpoint"]}, POLICY)

    def test_a18_invalid_policy_closed(self):
        for value in ({k: v for k, v in POLICY.items() if k != "node_name"}, {**POLICY, "extra": True},
                      {**POLICY, "driver": "remote"}, {**POLICY, "builder_name": "--use"},
                      {**POLICY, "node_endpoint": "default"}, {**POLICY, "node_status": True}):
            with self.subTest(value=value), self.assertRaises(R.ContractError):
                A.selection_policy(value)

    def test_a19_docker_commands_scoped(self):
        self.assertEqual(A.native_argv(EXE, POLICY, ["version", "--format", "{{json .}}"]),
                         [EXE, "--context=desktop-linux", "version", "--format", "{{json .}}"])
        with self.assertRaises(R.ContractError):
            A.native_argv(EXE, POLICY, ["info", "--context=other"])

    def test_a20_build_and_inspect_same_selection(self):
        self.assertEqual(A.inspect_args(POLICY), ["buildx", "inspect", "desktop-linux"])
        build = A.build_args(POLICY, ["--network=none", "context"])
        self.assertEqual(build, ["buildx", "build", "--builder=desktop-linux", "--network=none", "context"])
        self.assertEqual(A.native_argv(EXE, POLICY, build)[1], "--context=desktop-linux")
        for op in (["buildx", "inspect"], ["buildx", "inspect", "other"],
                   ["buildx", "build", "context"], ["buildx", "build", "--builder=other", "context"]):
            with self.subTest(op=op), self.assertRaises(R.ContractError):
                A.native_argv(EXE, POLICY, op)

    def test_a21_mutating_builder_ops_rejected(self):
        for op in (["buildx", "use", "default"], ["buildx", "create"], ["system", "prune"], ["context", "use", "other"]):
            with self.subTest(op=op), self.assertRaises(R.ContractError):
                A.native_argv(EXE, POLICY, op)

    def test_a22_saved_scoped_operations(self):
        for op in (["container", "inspect", "a" * 64], ["container", "rm", "a" * 64],
                   ["container", "wait", "a" * 64], ["image", "pull", "pinned"]):
            self.assertEqual(A.command_operation(A.native_argv(EXE, POLICY, op), POLICY), op)
        self.assertIsNone(A.command_operation(["python.exe", "-I", "subject.py"], POLICY))

    def test_a23_saved_unscoped_or_other_context_rejected(self):
        for argv in ([EXE, "container", "inspect", "a" * 64],
                     [EXE, "--context=other", "container", "inspect", "a" * 64]):
            with self.subTest(argv=argv), self.assertRaises(R.ContractError):
                A.command_operation(argv, POLICY)

    def test_a24_resource_memory_parse(self):
        self.assertEqual(A.linux_available(b"MemTotal: 4000000 kB\nMemAvailable: 2097152 kB\n"), 2_147_483_648)

    def test_a25_duplicate_or_bad_memory_rejected(self):
        for raw in (b"MemAvailable: 1 kB\nMemAvailable: 2 kB\n", b"MemAvailable: 2 MB\n", b"MemTotal: 2 kB\n"):
            with self.subTest(raw=raw), self.assertRaises(R.ContractError):
                A.linux_available(raw)

    def test_a26_df_parse_and_bad_rows(self):
        header = b"Filesystem 1024-blocks Used Available Capacity Mounted on\n"
        self.assertEqual(A.df_available(header + b"/dev/sda 8000000 2000000 6000000 25% /var/lib/docker\n"), 6_144_000_000)
        for raw in (header, header + b"/dev/sda 8 bad 6 25% /var/lib/docker\n", header + b"/dev/sda 8 2 -1 25% /var/lib/docker\n"):
            with self.subTest(raw=raw), self.assertRaises(R.ContractError):
                A.df_available(raw)

    def test_a27_resources_thresholds_unchanged(self):
        root = HERE.parents[1]
        profile = json.loads((root / "execution_profiles/e1_engineering_v15/profile.json").read_bytes())
        self.assertEqual(profile["host"]["minimum_windows_available_ram"], 4_294_967_296)
        self.assertEqual(profile["host"]["minimum_linux_mem_available"], 2_147_483_648)
        self.assertEqual((profile["worker"]["memory_bytes"], profile["worker"]["cpu_nanos"], profile["worker"]["pids"]),
                         (1_073_741_824, 2_000_000_000, 64))
        self.assertEqual(profile["phase_limits"]["Materialize"]["docker_calls"], 24)
        self.assertEqual(profile["phase_limits"]["Adapter32"]["docker_calls"], 0)

    def test_a28_partial_resource_projection_before_failure(self):
        rows = []
        with self.assertRaises(R.ContractError):
            A.record_resource("windows_available_ram", 4_294_967_295, rows.append)
        self.assertEqual(rows, [{"kind": "windows_available_ram", "actual_bytes": 4_294_967_295,
                               "required_bytes": 4_294_967_296, "sufficient": False, "scope": "current observation only"}])
        A.record_resource("windows_available_ram", 4_294_967_296, rows.append)
        self.assertTrue(rows[-1]["sufficient"])

    def test_a29_create_unknown_detection_scoped(self):
        row = {"argv": A.native_argv(EXE, POLICY, ["container", "create", "image"]), "exit_seen": True, "timed_out": False}
        self.assertTrue(A.cleanup_unknown([row], [], POLICY, "Materialize"))
        resource = {k: True for k in ("exit_seen", "container_exited", "removed", "absent_after_remove")}
        self.assertFalse(A.cleanup_unknown([row], [resource], POLICY, "Materialize"))

    def test_a30_pull_build_timeout_detection_scoped(self):
        for op in (["image", "pull", "pinned"], A.build_args(POLICY, ["context"])):
            row = {"argv": A.native_argv(EXE, POLICY, op), "exit_seen": True, "timed_out": True}
            self.assertTrue(A.cleanup_unknown([row], [], POLICY, "Materialize"))
        self.assertTrue(A.cleanup_unknown([{"argv": [EXE, "image", "pull", "pinned"], "exit_seen": True}], [], POLICY, "Materialize"))

    def test_a31_core_context_paths_and_recipe(self):
        from . import collect_once as C
        root = HERE.parents[1]
        recipe = (root / "execution_profiles/e1_engineering_v15/Dockerfile").read_text(encoding="utf-8")
        self.assertIn("/opt/project/verification/e1_acceptance_v15/collect_once.py", recipe)
        self.assertNotIn("/opt/project/verification/e1_acceptance_v1/", recipe)
        self.assertEqual(C.ROOT, root)
        policy = json.loads((root / "execution_profiles/e1_engineering_v15/profile.json").read_bytes())["docker_selection"]
        self.assertEqual(A.selection_policy(policy), POLICY)

    def test_a32_runtime_input_inventory_and_version_isolation(self):
        root = HERE.parents[1]
        literal = json.loads((HERE / "case_inventory.json").read_bytes())
        legacy = root / literal["legacy_inventory"]["path"]
        self.assertEqual(hashlib.sha256(legacy.read_bytes()).hexdigest(), literal["legacy_inventory"]["sha256"])
        self.assertEqual(R.VERSION, "0.2.10-rc1")
        self.assertEqual(literal["adapter32"]["count"], 32)
        self.assertEqual(literal["harness8_proposed"]["count"], 8)
        self.assertTrue(all(x["method_id"].startswith("verification.e1_acceptance_v15.")
                            for group in ("adapter32", "harness8_proposed") for x in literal[group]["methods"]))
        self.assertEqual(literal["unchanged_suites"], {"public100": 100, "engine80": 80})
