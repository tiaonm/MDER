"""Pure/local-file checks only: never invoke Docker, build, VM or a network."""
from copy import deepcopy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile


SPEC = importlib.util.spec_from_file_location("locked_five_operator", Path(__file__).with_name("build_d4_locked_sdists.py"))
builder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(builder)


def manifest():
    return {"schema": "d4-finite-dependency-preparation-candidate/v1", "finite_source_candidates": [
        {"name": name, "version": version, "source_sha256": digest,
         "source_archive": builder.ALLOWED_ROOT + "/source-only/" + name + "/source.tar.gz"}
        for (name, version), digest in builder.ALLOWLIST.items()]}


def approval():
    return {"schema": "d4-locked-sdist-approval/v1", "confirmed": True,
            "choice_doc_sha256": "a" * 64, "manifest_sha256": "b" * 64,
            "packages": [{"name": name, "version": version, "sdist_sha256": digest}
                         for (name, version), digest in builder.ALLOWLIST.items()]}


def inspected():
    return {"Id": "a" * 64, "Name": "/owned-trial", "Image": "sha256:" + "b" * 64, "Created": "2026-10-23T00:00:00Z",
            "Config": {"User": "10001:10001", "Labels": {"batch": "owned"}, "Entrypoint": ["/usr/local/bin/python3.12"], "Cmd": ["fixed"]},
            "HostConfig": {"NetworkMode": "none", "IpcMode": "none", "ReadonlyRootfs": True, "Privileged": False,
                           "PidsLimit": 64, "Memory": 512 * 1024 * 1024, "MemorySwap": 512 * 1024 * 1024,
                           "NanoCpus": 1000000000, "CapDrop": ["ALL"], "SecurityOpt": ["no-new-privileges:true"], "PidMode": "", "PortBindings": {}, "RestartPolicy": {"Name": "no"}},
            "Mounts": [{"Type": "bind", "Source": "/original", "Destination": "/inputs/sdist", "RW": False, "Propagation": "rprivate"},
                       {"Type": "bind", "Source": "/owned/output", "Destination": "/run-work", "RW": True, "Propagation": "rprivate"}],
            "State": {"Running": False, "Pid": 0, "ExitCode": 0}}


def validate_container(value):
    return builder.validate_container(value, identifier="a" * 64, name="owned-trial", image="sha256:" + "b" * 64,
                                      labels={"batch": "owned"}, source_parent="/original", output="/owned/output", argv=["fixed"])


class LockedFiveBuilderTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)

    def wheel(self, metadata=b"Metadata-Version: 2.1\nName: img2pdf\nVersion: 0.6.1\n\n", extra=()):
        path = self.directory / "img2pdf-0.6.1-py3-none-any.whl"
        with zipfile.ZipFile(path, "w") as bundle:
            bundle.writestr("img2pdf-0.6.1.dist-info/METADATA", metadata)
            for item, raw in extra:
                if type(item) is str:
                    # Windows ZipInfo normalizes backslashes on construction.
                    # Assign the raw archive spelling explicitly for this attack.
                    name = item
                    item = zipfile.ZipInfo(name)
                    item.filename = name
                    item.orig_filename = name
                bundle.writestr(item, raw)
        return path

    def test_default_does_not_read_write_start_or_access_network(self):
        arguments = ["--root", "does-not-exist", "--platform-root", "not-read", "--baseline-path", "not-read",
                     "--builder-image", "not-read", "--manifest", "not-read", "--approval-file", "not-read"]
        output = io.StringIO()
        with patch("builtins.open", side_effect=AssertionError("file access")), \
                patch.object(Path, "read_bytes", side_effect=AssertionError("file access")), \
                patch("subprocess.run", side_effect=AssertionError("execution")), \
                patch("subprocess.Popen", side_effect=AssertionError("execution")), \
                patch("socket.socket", side_effect=AssertionError("network")), patch("sys.stdout", output):
            self.assertEqual(builder.main(arguments), 0)
        value = json.loads(output.getvalue())
        self.assertEqual(value["source_builds"], 0)
        self.assertFalse(value["read_files"])
        self.assertFalse(value["written_files"])

    def test_literal_five_sources_are_the_only_manifest_selection(self):
        values = builder.validate_manifest(manifest())
        self.assertEqual(len(values), 5)
        self.assertEqual({(item["name"], item["version"]): item["sdist_sha256"] for item in values}, builder.ALLOWLIST)

    def test_sixth_package_missing_package_duplicate_and_wrong_hash_are_denied(self):
        for mutation in ("sixth", "missing", "duplicate", "hash", "version"):
            value = manifest()
            rows = value["finite_source_candidates"]
            if mutation == "sixth": rows.append({"name": "another", "version": "1", "source_sha256": "0" * 64})
            elif mutation == "missing": rows.pop()
            elif mutation == "duplicate": rows[-1] = deepcopy(rows[0])
            elif mutation == "hash": rows[0]["source_sha256"] = "0" * 64
            else: rows[0]["version"] = "4.10.2"
            with self.subTest(mutation=mutation), self.assertRaises(builder.BuildError):
                builder.validate_manifest(value)

    def test_source_paths_cannot_escape_root_or_inject_mount_options(self):
        bad = (builder.ALLOWED_ROOT + "/../elsewhere/source.tar.gz", "/tmp/source.tar.gz",
               builder.ALLOWED_ROOT + "/x,dst=/etc/source.tar.gz", builder.ALLOWED_ROOT + "/x\\source.tar.gz",
               builder.ALLOWED_ROOT + "/x\n/source.tar.gz", builder.ALLOWED_ROOT + "-other/source.tar.gz")
        for path in bad:
            value = manifest(); value["finite_source_candidates"][0]["source_archive"] = path
            with self.subTest(path=path), self.assertRaises(builder.BuildError):
                builder.validate_manifest(value)

    def test_root_and_mutable_image_tags_are_not_implicitly_accepted(self):
        builder.exact_root(builder.ALLOWED_ROOT)
        for value in (builder.ALLOWED_ROOT + "/", "/srv/other", "/"):
            with self.assertRaises(builder.BuildError): builder.exact_root(value)
        self.assertIsNone(builder.IMAGE.fullmatch("python:3.12"))
        self.assertIsNotNone(builder.IMAGE.fullmatch("sha256:" + "a" * 64))

    def test_approval_binds_user_choice_exact_five_and_original_manifest_digest(self):
        builder.validate_approval(approval(), "b" * 64)
        for mutation in ("confirmed", "choice", "manifest", "extra", "duplicate", "hash"):
            value = approval()
            if mutation == "confirmed": value["confirmed"] = False
            elif mutation == "choice": value["choice_doc_sha256"] = "unrecorded"
            elif mutation == "manifest": value["manifest_sha256"] = "c" * 64
            elif mutation == "extra": value["packages"].append(value["packages"][0])
            elif mutation == "duplicate": value["packages"][-1] = value["packages"][0]
            else: value["packages"][0]["sdist_sha256"] = "0" * 64
            with self.subTest(mutation=mutation), self.assertRaises(builder.BuildError):
                builder.validate_approval(value, "b" * 64)

    def test_json_duplicate_keys_and_nonfinite_are_denied(self):
        for raw in (b'{"confirmed":true,"confirmed":false}', b'{"value":NaN}'):
            with self.assertRaises(builder.BuildError): builder.read_json(raw)

    def test_frozen_platform_file_set_and_hash_are_checked_before_build(self):
        platform = self.directory / "platform"; platform.mkdir()
        (platform / "original.py").write_bytes(b"not executed")
        baseline = self.directory / "baseline.json"
        baseline.write_bytes(json.dumps({"schema": "project-portability-baseline/v1", "files": {"original.py": hashlib.sha256(b"not executed").hexdigest()}}).encode())
        self.assertEqual(len(builder.verify_frozen_platform(platform, baseline)["platform_files"]), 1)
        (platform / "extra.txt").write_bytes(b"extra")
        with self.assertRaisesRegex(builder.BuildError, "PLATFORM_CHANGED"):
            builder.verify_frozen_platform(platform, baseline)

    def test_actual_container_identity_image_labels_and_boundaries_are_checked(self):
        validate_container(inspected())
        for mutation in ("id", "image", "name", "label", "root", "network", "ipc", "writable", "cap", "privileged", "pid", "memory", "cpu"):
            value = inspected()
            if mutation == "id": value["Id"] = "c" * 64
            elif mutation == "image": value["Image"] = "sha256:" + "c" * 64
            elif mutation == "name": value["Name"] = "/unrelated"
            elif mutation == "label": value["Config"]["Labels"]["batch"] = "other"
            elif mutation == "root": value["Config"]["User"] = "0:0"
            elif mutation == "network": value["HostConfig"]["NetworkMode"] = "bridge"
            elif mutation == "ipc": value["HostConfig"]["IpcMode"] = "host"
            elif mutation == "writable": value["HostConfig"]["ReadonlyRootfs"] = False
            elif mutation == "cap": value["HostConfig"]["CapDrop"] = []
            elif mutation == "privileged": value["HostConfig"]["Privileged"] = True
            elif mutation == "pid": value["HostConfig"]["PidMode"] = "host"
            elif mutation == "memory": value["HostConfig"]["Memory"] *= 2
            else: value["HostConfig"]["NanoCpus"] *= 2
            with self.subTest(mutation=mutation), self.assertRaises(builder.BuildError): validate_container(value)

    def test_extra_mount_writable_source_or_altered_gate_command_are_denied(self):
        for mutation in ("extra", "source", "rw", "command"):
            value = inspected()
            if mutation == "extra": value["Mounts"].append({"Destination": "/secrets", "Source": "/control", "RW": False})
            elif mutation == "source": value["Mounts"][0]["Source"] = "/control"
            elif mutation == "rw": value["Mounts"][0]["RW"] = True
            else: value["Config"]["Cmd"] = ["altered"]
            with self.subTest(mutation=mutation), self.assertRaises(builder.BuildError): validate_container(value)

    def test_engine_stopped_does_not_override_same_live_original_pid(self):
        captured = {"pid": 123, "start_ticks": 456, "state": "R"}
        with patch.object(builder, "proc_identity", return_value=captured):
            self.assertFalse(builder.stopped_fact(inspected(), captured)["confirmed"])
        with patch.object(builder, "proc_identity", return_value=None):
            self.assertTrue(builder.stopped_fact(inspected(), captured)["confirmed"])
        reused = {"pid": 123, "start_ticks": 999, "state": "R"}
        with patch.object(builder, "proc_identity", return_value=reused):
            self.assertTrue(builder.stopped_fact(inspected(), captured)["confirmed"])
        value = inspected(); value["State"]["Running"] = True
        self.assertFalse(builder.stopped_fact(value, None)["confirmed"])

    def test_wheel_metadata_identity_and_original_bytes_are_verified(self):
        path = self.wheel(extra=(("img2pdf.py", b"literal source, never imported"),))
        result = builder.inspect_wheel(path, "img2pdf", "0.6.1")
        self.assertEqual(result["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(result["metadata_name"], "img2pdf")
        self.assertEqual(result["metadata_version"], "0.6.1")

    def test_wrong_duplicate_or_missing_metadata_identity_is_rejected(self):
        for raw in (b"Name: other\nVersion: 0.6.1\n", b"Name: img2pdf\nVersion: 0.6.2\n",
                    b"Name: img2pdf\nName: other\nVersion: 0.6.1\n", b"Name: img2pdf\n"):
            path = self.wheel(metadata=raw)
            with self.assertRaisesRegex(builder.BuildError, "IDENTITY_MISMATCH"):
                builder.inspect_wheel(path, "img2pdf", "0.6.1")

    def test_wheel_traversal_absolute_windows_path_duplicate_and_special_entry_are_rejected(self):
        for name in ("../escaped.py", "/absolute.py", "C:/drive.py", "a\\b.py", "a/./b.py", "a//b.py"):
            path = self.wheel(extra=((name, b"no execution"),))
            with self.subTest(name=name), self.assertRaisesRegex(builder.BuildError, "PATH_INVALID"):
                builder.inspect_wheel(path, "img2pdf", "0.6.1")
        link = zipfile.ZipInfo("link.py"); link.create_system = 3; link.external_attr = (stat.S_IFLNK | 0o777) << 16
        path = self.wheel(extra=((link, b"/etc/passwd"),))
        with self.assertRaisesRegex(builder.BuildError, "LINK_OR_SPECIAL"):
            builder.inspect_wheel(path, "img2pdf", "0.6.1")

    def test_fixed_gate_does_not_ask_pip_to_resolve_or_download(self):
        compile(builder.GATE, "trusted-fixed-build-gate", "exec")
        for value in ("--no-build-isolation", "--no-deps", "--no-index", "--no-cache-dir", "1761091200", "80.9.0", "0.45.1", "8.3.1", "24.2", "25.0.1"):
            self.assertIn(value, builder.GATE)
        self.assertNotIn("pip install", builder.GATE)

    def test_host_proxy_docker_credentials_and_endpoint_are_not_inherited(self):
        with patch.dict("os.environ", {"HTTPS_PROXY": "http://secret.invalid", "DOCKER_HOST": "tcp://outside.invalid:2375",
                                       "DOCKER_AUTH_CONFIG": "secret", "INHERITED_SECRET": "secret"}):
            actual = builder.host_environment(self.directory, self.directory / "empty-config")
        self.assertEqual(set(actual), {"PATH", "LANG", "LC_ALL", "HOME", "DOCKER_CONFIG"})
        self.assertFalse(any("secret" in value for value in actual.values()))

    def test_ambiguous_create_is_never_retried_or_started_and_is_not_cleaned_as_success(self):
        operator = builder.Operator(SimpleNamespace(builder_image="sha256:" + "b" * 64))
        operator.batch = self.directory / "batch"; operator.batch.mkdir()
        operator.docker = ["not-executed-docker"]
        source_dir = self.directory / "source"; source_dir.mkdir()
        source = source_dir / "source.tar.gz"; source.write_bytes(b"controlled fixture, no build")
        package = {"name": "img2pdf", "version": "0.6.1", "source_archive": str(source), "sdist_sha256": hashlib.sha256(source.read_bytes()).hexdigest()}
        with patch.object(builder.os, "chown", create=True), \
                patch.object(operator, "command", return_value={"stdout": b"", "stderr": b"", "timed_out": True, "exit_code": None}) as command, \
                patch("subprocess.Popen", side_effect=AssertionError("must not start")):
            with self.assertRaisesRegex(builder.BuildError, "CREATE_OUTCOME_UNRESOLVED"):
                operator.trial(package, 1)
        self.assertEqual(command.call_count, 1)
        self.assertEqual(operator.trials[0]["container_create_attempts"], 1)
        self.assertEqual(operator.trials[0]["container_start_attempts"], 0)
        self.assertFalse(operator.trials[0]["cleanup"]["confirmed"])

    def test_different_repeat_wheel_hash_stops_batch_without_environment_baseline(self):
        operator = builder.Operator(SimpleNamespace(platform_root="not-read", baseline_path="not-read"))
        operator.batch = self.directory / "batch"; operator.batch.mkdir()
        operator.sources = builder.validate_manifest(manifest())
        operator.freeze = {"baseline_sha256": "b" * 64, "platform_files": {}}
        first = {"filename": "same-name.whl", "sha256": "a" * 64}
        second = {"filename": "same-name.whl", "sha256": "c" * 64}
        with patch.object(operator, "prepare"), patch.object(operator, "trial", side_effect=[first, second]) as trial, \
                patch.object(builder, "verify_frozen_platform", return_value=operator.freeze), patch("sys.stdout", io.StringIO()):
            self.assertEqual(operator.execute(), 1)
        self.assertEqual(trial.call_count, 2)
        self.assertFalse((operator.batch / "environment-baseline.json").exists())
        recorded = json.loads((operator.batch / "result.json").read_text(encoding="utf-8"))
        self.assertFalse(recorded["successful"])
        self.assertEqual(recorded["error"]["code"], "BUILD_REPEAT_WHEEL_BYTES_DIFFER")


if __name__ == "__main__":
    unittest.main(verbosity=2)
