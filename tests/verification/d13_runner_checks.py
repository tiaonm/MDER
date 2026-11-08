# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Offline regressions at the D13 executor's admission and cleanup boundaries.

Docker, subprocess execution and advisory transport are never called. Real
guards and orchestration functions receive explicit engineering fixtures at
their external boundaries; fixtures do not constitute project execution.
"""
from __future__ import annotations

import base64
from copy import deepcopy
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
from types import ModuleType, SimpleNamespace
from unittest.mock import patch
import uuid

ROOT = Path(__file__).resolve().parents[2]


def load_runner():
    path = ROOT / "tools/d13_project_checks/run.py"
    specification = importlib.util.spec_from_file_location("_d13_runner_under_check", path)
    module = importlib.util.module_from_spec(specification)
    sys.modules[specification.name] = module
    specification.loader.exec_module(module)
    return module


def blocked_external(*args, **kwargs):
    raise AssertionError("OFFLINE_CHECK_UNEXPECTED_EXTERNAL_EXECUTION")


class Checks:
    def __init__(self):
        self.runner = load_runner()
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
        self.output = ROOT / "runtime/d13/runner-checks" / stamp
        self.output.mkdir(parents=True, exist_ok=False)
        self.results = []

    def check(self, name, condition):
        self.results.append({"name": name, "passed": bool(condition)})
        if not condition:
            raise AssertionError(name)

    def rejects(self, name, action, expected):
        try:
            action()
        except (ValueError, RuntimeError) as exc:
            self.check(name, expected in str(exc))
        else:
            self.check(name, False)

    def freeze_fixture(self):
        runner = self.runner
        root = self.output / "frozen-layout-fixture"
        here = root / "tools/d13_project_checks"
        here.mkdir(parents=True)
        runner.save(here / "run.py", b"# Engineering byte fixture only.\n")
        runner.save(here / "profile.json", {"engineering_fixture": True})
        name = "d13-project-checks-" + runner.VERSION
        release = root / "releases" / name
        for path in here.iterdir():
            destination = release / "tools/d13_project_checks" / path.name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, destination)
        baseline_path = root / "runtime/d13/baselines" / (name + ".json")
        baseline = {"schema": "d13-release-baseline/v1", "version": runner.VERSION,
                    "release_root": "releases/" + name,
                    "files": {"tools/d13_project_checks/" + key: value for key, value in runner.files(here).items()}}
        def write_baseline(value):
            baseline_path.parent.mkdir(parents=True, exist_ok=True)
            raw = runner.encoded(value)
            baseline_path.write_bytes(raw)
            Path(str(baseline_path) + ".sha256").write_text(runner.sha(raw) + "  " + baseline_path.name + "\n", encoding="ascii")
        write_baseline(baseline)
        with patch.object(runner, "HERE", here):
            self.check("freeze_release_root_layout_is_compatible", runner.verify_tool(root) == baseline_path)
            write_baseline(dict(baseline, files={}))
            self.rejects("empty_baseline_rejected", lambda: runner.verify_tool(root), "BASELINE_SCHEMA_OR_DIGEST")
            write_baseline(baseline)
            extra = here / "new_unfrozen.py"
            extra.write_bytes(b"# Unfrozen engineering fixture.\n")
            self.rejects("added_working_file_rejected", lambda: runner.verify_tool(root), "COMPLETE_EXECUTOR_FILE_SET")
            extra.unlink()
            released = release / "tools/d13_project_checks/run.py"
            released.write_bytes(b"# Changed released fixture.\n")
            self.rejects("changed_release_file_rejected", lambda: runner.verify_tool(root), "COMPLETE_EXECUTOR_FILE_SET")
            released.write_bytes((here / "run.py").read_bytes())
            Path(str(baseline_path) + ".sha256").write_text("0" * 64 + "  " + baseline_path.name + "\n", encoding="ascii")
            self.rejects("baseline_sidecar_mismatch_rejected", lambda: runner.verify_tool(root), "BASELINE_SCHEMA_OR_DIGEST")

    def execution_fixture(self):
        runner = self.runner
        root = self.output / "execute-fixture"
        here = root / "tools/d13_project_checks"
        here.mkdir(parents=True)
        source = root / "runtime/d13/preparation/engineering/context/source"
        source.mkdir(parents=True)
        runner.save(source / "example.txt", b"Engineering source fixture only.\n")
        runner.save(here / "container_entry.py", b"# Not executed.\n")
        runner.save(here / "review.json", {"observations": []})
        d6_release = root / "releases/d6-advisory-0.1.0rc4"
        runner.save(d6_release / "oracles/django-initial-v1.json", {
            "package": {"name": "django", "version": "1.0"}, "expected_advisory_id": "ENGINEERING-ORACLE"})
        d6_baseline_path = root / "runtime/d6/baselines/d6-advisory-0.1.0rc4.json"
        runner.save(d6_baseline_path, {"files": runner.files(d6_release)})
        profile = {"revision": "engineering-revision", "container_seconds": 1, "advisory_seconds": 10,
                   "component_limit": 2, "target_id": "engineering", "target_title": "Engineering fixture",
                   "repository": "https://example.invalid/fixture", "subdirectory": ".",
                   "project_config_sha256": {name: runner.sha(b"engineering_fixture: true\n") for name in
                                             ("startup.yaml", "business_rules.yaml", "identity_data.yaml")},
                   "d6_baseline_sha256": runner.sha(d6_baseline_path.read_bytes())}
        runner.save(here / "profile.json", profile)
        prepared = {"profile_sha256": runner.sha((here / "profile.json").read_bytes()),
                    "container_entry_sha256": runner.sha((here / "container_entry.py").read_bytes()),
                    "source_revision": profile["revision"], "source_root": source.relative_to(root).as_posix(),
                    "source_files": runner.files(source), "source_sha256": runner.sha(runner.encoded(runner.files(source))),
                    "image_id": "sha256:engineering-image"}
        prepared_path = source.parent.parent / "prepared.json"
        runner.save(prepared_path, prepared)
        baseline_path = root / "runtime/d13/engineering-executor-baseline.json"
        runner.save(baseline_path, {"engineering_fixture": True})
        for name in ("startup.yaml", "business_rules.yaml", "identity_data.yaml"):
            runner.save(root / "project-configs/d13-flaskr" / name, b"engineering_fixture: true\n")
        with patch.object(runner, "HERE", here), patch.object(runner, "verify_tool", return_value=baseline_path):
            wrong = dict(prepared, source_sha256="0" * 64)
            prepared_path.write_bytes(runner.encoded(wrong))
            self.rejects("wrong_source_digest_stops_before_docker", lambda: runner.execute(root, prepared_path), "SOURCE_SNAPSHOT_CHANGED")
            self.check("source_rejection_creates_no_run", not (root / "runtime/d13/runs").exists())
            prepared_path.write_bytes(runner.encoded(prepared))
            fake_parent = ModuleType("d6_advisory")
            fake_parent.__path__ = []
            fake_analysis = ModuleType("d6_advisory.analysis")
            def analyze_component(folder, row, deadline, expected_id=None):
                # This intentionally exercises the real call-site directory
                # contract without transporting requests or interpreting data.
                self.check("advisory_parent_exists_at_actual_boundary", (folder / "advisories").is_dir())
                match = {"id": expected_id, "evaluation": {"status": "match"}}
                row.update(query_complete=True, advisories=[match], source_failures=[])
                return [{"label": "engineering-only", "helper": {"exit_confirmed": False}}], match
            fake_analysis.analyze_component = analyze_component
            quality = {"method": "upstream-pytest", "status": "error", "counts": {
                "passed": 0, "failed": 0, "errors": 0, "skipped": 0, "total": 0}}
            fake_docker = lambda *a, **k: SimpleNamespace(stdout=runner.encoded([{"Id": prepared["image_id"]}]), stderr=b"", returncode=0)
            with patch.dict(sys.modules, {"d6_advisory": fake_parent, "d6_advisory.analysis": fake_analysis}), \
                    patch.object(runner, "docker", side_effect=fake_docker), \
                    patch.object(runner, "tests", return_value=(quality, {"distributions": []})):
                self.rejects("unknown_source_helper_aborts_execute", lambda: runner.execute(root, prepared_path),
                             "SOURCE_HELPER_EXIT_UNKNOWN_RESPONSIBILITY_RETAINED")
            runs = list((root / "runtime/d13/runs").iterdir())
            source_receipt = runner.read(runs[0] / "original/security/source-process-receipt.json")
            self.check("unknown_helper_retains_durable_responsibility", len(runs) == 1
                       and source_receipt["cleanup_state"] == "unknown"
                       and source_receipt["responsibility_retained"] is True)
            self.check("unknown_helper_cannot_publish_delivery_or_zip", not list((root / "runtime/d13/runs").glob("*.zip"))
                       and not any((runs[0] / name).exists() for name in ("delivery.json", "manifest.json", "report.md")))

    def lifecycle_fixture(self):
        runner = self.runner
        prepared = {"image_id": "sha256:engineering-image", "source_files": {}}
        profile = {"container_seconds": 1}
        bad_folder = self.output / "profile-rejection-fixture"
        bad_folder.mkdir()
        calls = []
        def mismatch(*args, **kwargs):
            calls.append(args)
            if args[0] == "create":
                return SimpleNamespace(stdout=b"engineering-container", stderr=b"", returncode=0)
            return SimpleNamespace(stdout=runner.encoded([{"Config": {"User": "0:0"}, "HostConfig": {}}]), stderr=b"", returncode=0)
        with patch.object(runner, "docker", side_effect=mismatch):
            self.rejects("container_profile_mismatch_rejected", lambda: runner.tests(ROOT, bad_folder, prepared, profile), "ACTUAL_CONTAINER_BOUNDARY_MISMATCH")
        failure_path = next((bad_folder / "original/tests/lifecycle").glob("failure-*.json"))
        failure = runner.read(failure_path)
        self.check("container_failure_keeps_intent_created_and_responsibility", all(
            (bad_folder / "original/tests/lifecycle" / name).exists() for name in ("intent.json", "created.json"))
            and failure["container_id"] == "engineering-container" and failure["responsibility_retained"] is True)
        self.check("rejected_profile_never_started", not any(args[0] == "start" for args in calls))

        good_initial = {"Config": {"User": "65532:65532", "Entrypoint": ["python", "-I", "-B", "/opt/d13_entry.py"]}, "HostConfig": {"ReadonlyRootfs": True, "NetworkMode": "none",
                        "CapDrop": ["ALL"], "Privileged": False, "Binds": None, "PortBindings": {},
                        "Memory": 512 * 1024 * 1024, "PidsLimit": 64, "SecurityOpt": ["no-new-privileges:true"],
                        "NanoCpus": 1_000_000_000, "Init": True, "Tmpfs": {"/tmp": "fixture", "/work/instance": "fixture"}}, "Mounts": []}
        raw = {"uid": 65532, "gid": 65532, "source_before": {}, "source_after": {}, "distributions": [],
               "collection": {"exit_code": 0, "stdout_b64": "", "stderr_b64": ""},
               "test": {"exit_code": 0, "stdout_b64": "", "stderr_b64": ""},
               "junit_b64": base64.b64encode(b'<testsuite tests="1"><testcase name="engineering-only"/></testsuite>').decode(),
               "install_report_b64": base64.b64encode(b"{}").decode()}
        for mode in ("oom", "exit-mismatch", "wait-unknown"):
            folder = self.output / (mode + "-fixture")
            folder.mkdir()
            inspect_count = 0
            def docker_fixture(*args, **kwargs):
                nonlocal inspect_count
                action = args[0]
                if action == "create":
                    return SimpleNamespace(stdout=b"engineering-container", stderr=b"", returncode=0)
                if action == "inspect":
                    inspect_count += 1
                    if inspect_count == 1:
                        value = good_initial
                    elif inspect_count == 2:
                        value = {"State": {"Running": False, "Pid": 0, "Status": "exited",
                                          "ExitCode": 1 if mode == "exit-mismatch" else 0, "OOMKilled": mode == "oom"}}
                    else:
                        return SimpleNamespace(stdout=b"[]", stderr=b"No such container: engineering-container", returncode=1)
                    return SimpleNamespace(stdout=runner.encoded([value]), stderr=b"", returncode=0)
                if action == "wait":
                    if mode == "wait-unknown":
                        raise subprocess.TimeoutExpired("engineering-docker-wait", 1)
                    return SimpleNamespace(stdout=b"0\n", stderr=b"", returncode=0)
                if action == "logs":
                    return SimpleNamespace(stdout=runner.encoded(raw), stderr=b"", returncode=0)
                if action in {"start", "kill", "rm"}:
                    return SimpleNamespace(stdout=b"", stderr=b"", returncode=0)
                return blocked_external()
            with patch.object(runner, "docker", side_effect=docker_fixture):
                if mode == "oom":
                    quality, _ = runner.tests(ROOT, folder, prepared, profile)
                    self.check("oom_cannot_turn_valid_junit_into_pass", quality["status"] == "error"
                               and quality["exit_reason"] == "container_error" and quality["counts"]["passed"] == 1)
                    self.check("known_stopped_removed_container_may_be_cleaned", runner.read(folder / "original/tests/container-receipt.json")["cleanup_state"] == "cleaned")
                elif mode == "exit-mismatch":
                    self.rejects("container_exit_observations_must_agree", lambda: runner.tests(ROOT, folder, prepared, profile), "CONTAINER_EXIT_CODE_OBSERVATION_MISMATCH")
                else:
                    self.rejects("double_wait_timeout_keeps_unknown", lambda: runner.tests(ROOT, folder, prepared, profile), "CONTAINER_EXIT_UNKNOWN_RESPONSIBILITY_RETAINED")
                    record = runner.read(next((folder / "original/tests/lifecycle").glob("failure-*.json")))
                    self.check("unknown_wait_failure_is_durable", record["responsibility_retained"] is True
                               and record["cleanup_state"] == "unknown" and record["deadline_exceeded"] is True)

    def run(self):
        with patch.object(self.runner, "command", side_effect=blocked_external), \
                patch.object(subprocess, "run", side_effect=blocked_external), \
                patch.object(subprocess, "Popen", side_effect=blocked_external):
            self.freeze_fixture()
            self.execution_fixture()
            self.lifecycle_fixture()


def main():
    checks = Checks()
    result = {"schema": "d13-offline-runner-checks/v1", "checks": checks.results,
              "docker_requests": 0, "network_requests": 0, "target_executions": 0,
              "fixtures_only": True, "started_at": datetime.now(timezone.utc).isoformat()}
    try:
        checks.run()
        result["passed"] = True
    except Exception as exc:
        result.update(passed=False, error=type(exc).__name__ + ": " + str(exc))
    result.update(check_count=len(checks.results), finished_at=datetime.now(timezone.utc).isoformat())
    path = checks.output / "result.json"
    path.write_bytes(checks.runner.encoded(result))
    print(json.dumps({"passed": result["passed"], "checks": len(checks.results), "result": str(path)}, ensure_ascii=False))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
