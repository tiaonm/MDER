"""Pure launcher checks; no SSH, container, management API or project executes.

Driver tests execute its actual control flow with explicit daemon/process
fixtures. They do not certify a real PID, Docker cleanup or DB transaction.
"""
import ast
from contextlib import redirect_stdout
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import operate_d4_stopped_acceptance as launcher


def nested_sources():
    tree = ast.parse(launcher.build(launcher.FINAL_BASELINE))
    result = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in {"worker", "driver"}:
                value = node.value
                while isinstance(value, ast.Call):
                    value = value.func.value
                result[name] = ast.literal_eval(value)
    result["driver"] = result["driver"].replace("NETWORK", repr("host")).replace("WORKER", repr(result["worker"]))
    return tree, result


class LauncherTests(unittest.TestCase):
    def test_default_has_no_task_io_transport_or_acceptance_claim(self):
        with patch.object(launcher, "run_python", side_effect=AssertionError("transport")), redirect_stdout(StringIO()) as output:
            self.assertEqual(launcher.main([]), 0)
        self.assertEqual(json.loads(output.getvalue()), {"prepared_only": True, "task_io": 0,
            "network_requests": 0, "business_actions": 0, "acceptance_completed": False})

    def test_only_explicit_actual_rc5_baseline_can_reach_transport(self):
        for value in (None, "", "0" * 64, "f" * 64, "1" * 64, launcher.SOURCE_BASELINE, launcher.FINAL_BASELINE.upper()):
            with self.subTest(value=value), patch.object(launcher, "run_python", side_effect=AssertionError("transport")):
                with self.assertRaises(ValueError):launcher.main(["--execute", *([] if value is None else ["--baseline-sha256", value])])
        self.assertEqual(launcher.explicit_frozen_baseline(launcher.FINAL_BASELINE), launcher.FINAL_BASELINE)

    def test_actual_tool_bytes_and_nested_programs_are_bound(self):
        tree, sources = nested_sources()
        self.assertEqual(set(sources), {"worker", "driver"})
        for value in sources.values():ast.parse(value)
        for filename, digest in launcher.TOOL_PINS.items():
            self.assertEqual(hashlib.sha256(Path(__file__).with_name(filename).read_bytes()).hexdigest(), digest)
        source = ast.unparse(tree)
        self.assertLess(source.index("assert actual == entries"), source.index("job.mkdir"))
        self.assertIn("len(entries) == 46", source)
        driver_constants = [node.value for node in ast.walk(ast.parse(sources["driver"])) if isinstance(node, ast.Constant)]
        self.assertNotIn("--pid", driver_constants)
        self.assertNotIn("--cgroupns", driver_constants)
        self.assertIn("'--cap-drop', 'ALL'", ast.unparse(ast.parse(sources["driver"])))

    def test_regular_inputs_reject_traversal_hardlinks_and_mount_secrets(self):
        tree = ast.parse(launcher.build(launcher.FINAL_BASELINE))
        functions = ast.Module(body=[node for node in tree.body if isinstance(node, ast.FunctionDef)
                                   and node.name in {"regular", "read", "mount"}], type_ignores=[])
        with tempfile.TemporaryDirectory(prefix="d4-launcher-") as folder:
            root = Path(folder)
            env = {"root": root, "pathlib": __import__("pathlib"), "stat": stat, "hashlib": hashlib, "mounts": {}}
            exec(compile(functions, "<launcher-input-guards>", "exec"), env)
            regular, mount = env["regular"], env["mount"]
            file = root / "public.json"; file.write_bytes(b"{}")
            self.assertEqual(regular(file), file)
            with self.assertRaises(AssertionError):regular(root / "x" / ".." / "public.json")
            with self.assertRaises(AssertionError):mount(root)
            for name in ("db.json", "db-admin.json", "receipt-private.pem", "grant-private.pem", "credentials.json", "docker.sock"):
                denied = root / name; denied.write_bytes(b"not-a-secret-fixture")
                with self.subTest(name=name), self.assertRaises(AssertionError):mount(denied)
            original_stat = type(file).stat
            def reported_hardlink(path, *args, **kwargs):
                value = original_stat(path, *args, **kwargs)
                if path == file:
                    fields = list(value); fields[3] = 2; return os.stat_result(fields)
                return value
            # The guard consumes filesystem metadata. Windows sandbox cannot
            # create links, so inject only that metadata rather than skip it.
            with patch.object(type(file), "stat", new=reported_hardlink), self.assertRaises(AssertionError):regular(file)
            original_lstat = type(file).lstat
            def reported_symlink(path):
                value = original_lstat(path)
                if path == file:
                    fields = list(value); fields[0] = stat.S_IFLNK; return os.stat_result(fields)
                return value
            with patch.object(type(file), "lstat", new=reported_symlink), self.assertRaises(AssertionError):regular(file)

    def test_only_eight_client_inputs_and_scoped_readonly_mounts(self):
        tree, sources = nested_sources()
        command = next(node.value for node in tree.body if isinstance(node, ast.Assign)
                       and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "command")
        switches = [item.value for item in command.elts if isinstance(item, ast.Constant)
                    and isinstance(item.value, str) and item.value.startswith("--")]
        self.assertEqual(switches, ["--client-settings", "--platform-root", "--baseline-path", "--case-path",
            "--receipt-public-key", "--store-root", "--management-proof-root", "--output-root", "--execute"])
        source = ast.unparse(tree)
        self.assertIn("mount(out, True)", source)
        mount_calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "mount"]
        self.assertEqual(sum(len(node.args) == 2 for node in mount_calls), 1)
        self.assertNotIn("settings.ready", launcher.PREFIX)
        self.assertNotIn("control-settings.json", launcher.PREFIX)
        self.assertNotIn("supervisor-settings.json", launcher.PREFIX)
        self.assertNotIn("mount(root", launcher.PREFIX)
        # The trusted HOST driver alone talks to Docker. Its client container
        # receives precisely plan.mounts + /operator-runtime; no socket mount.
        self.assertNotIn("--mount','type=bind,src=/var/run/docker.sock", sources["driver"])

    def run_driver(self, *, exit_code=0, container_exit_code=0, still_running=False):
        _, sources = nested_sources()
        tree = ast.parse(sources["driver"])
        tree.body = [node for node in tree.body if not isinstance(node, ast.FunctionDef) or node.name not in {"docker", "inspect", "process"}]
        calls, inspections, processes, time_calls = [], [], [], []
        cid = "a" * 64
        with tempfile.TemporaryDirectory(prefix="d4-driver-fixture-") as folder:
            job = Path(folder) / "operator-jobs" / "fixture-job"; job.mkdir(parents=True)
            runtime = job / "runtime"; runtime.mkdir()
            plan = {"phase": "stopped-acceptance-rc5", "command": ["fixture-client"], "mounts": {}, "nonce": "fixture-nonce", "image": "sha256:" + "b" * 64}
            (job / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
            (runtime / "worker-result.json").write_text(json.dumps({"exit_code": exit_code}), encoding="utf-8")
            def docker(args, allow=False):
                calls.append(list(args))
                if args[0] == "create":return SimpleNamespace(stdout=cid.encode(), stderr=b"", returncode=0)
                if args[0] in {"start", "rm"}:return SimpleNamespace(stdout=b"", stderr=b"", returncode=0)
                if args[:2] == ["container", "inspect"]:
                    return SimpleNamespace(returncode=1, stdout=b"[]\n", stderr=("Error response from daemon: No such container: " + args[2]).encode())
                raise AssertionError("unexpected daemon fixture call")
            def inspect(identifier):
                self.assertEqual(identifier, cid); inspections.append(identifier)
                running = len(inspections) >= 3 and (len(inspections) == 3 or still_running)
                return {"Id": cid, "Created": "fixture-created", "Image": plan["image"], "Name": "/d4-" + job.name,
                    "Config": {"Labels": {"quality-platform.preparation.d4.operator-job": job.name,
                                           "quality-platform.preparation.d4.session": "6a76cca0b89a"}},
                    "State": {"Running": running, "Pid": 123 if running else 0, "ExitCode": container_exit_code, "OOMKilled": False}}
            def process(pid):
                processes.append(pid)
                return {"pid": pid, "starttime": 456, "state": "S"} if len(processes) == 1 else None
            def monotonic():time_calls.append(True); return len(time_calls) * 100
            scope = {"docker": docker, "inspect": inspect, "process": process}
            with patch.object(sys, "argv", ["fixture-driver", str(job)]), patch("time.monotonic", side_effect=monotonic):
                exec(compile(tree, "<actual-driver-fake-daemon>", "exec"), scope)
            result = json.loads((job / "result.json").read_bytes())
            return result, calls

    def test_real_driver_controlflow_requires_client_exit_and_owned_cleanup(self):
        result, calls = self.run_driver()
        self.assertTrue(result["successful"])
        self.assertTrue(result["cleanup"]["confirmed"])
        self.assertEqual([args[0] for args in calls], ["create", "start", "rm", "container", "container"])
        self.assertEqual(calls[2], ["rm", "a" * 64])
        failed, calls = self.run_driver(exit_code=1)
        self.assertFalse(failed["successful"])
        self.assertTrue(failed["cleanup"]["confirmed"])
        abnormal, calls = self.run_driver(container_exit_code=137)
        self.assertFalse(abnormal["successful"])
        self.assertTrue(abnormal["cleanup"]["confirmed"])

    def test_real_driver_retains_live_own_container_without_signal_or_remove(self):
        result, calls = self.run_driver(still_running=True)
        self.assertFalse(result["successful"])
        self.assertFalse(result["cleanup"]["confirmed"])
        self.assertEqual([args[0] for args in calls], ["create", "start"])
        self.assertEqual(result["cleanup"]["attempts"][-1]["error_message"], "no signal or force fallback")

    def test_dispatch_ack_does_not_claim_real_acceptance_completed(self):
        response = {"exit_code": 0, "timed_out": False, "diagnostics": [], "stdout": json.dumps({"launched": True, "job": "fixture"})}
        with patch.object(launcher, "run_python", return_value=response) as transport, redirect_stdout(StringIO()) as output:
            self.assertEqual(launcher.main(["--baseline-sha256", launcher.FINAL_BASELINE, "--execute"]), 0)
        report = json.loads(output.getvalue())
        self.assertTrue(report["dispatch_only"])
        self.assertFalse(report["acceptance_completed"])
        self.assertEqual(transport.call_count, 1)


if __name__ == "__main__":unittest.main()
