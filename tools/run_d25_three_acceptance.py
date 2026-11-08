"""Explicitly authorized: PyGoat regression, running cancellation, restart readback.

No unit suites, NodeGoat engine run, dependency installation or data reset.
Use --execute only after the human has authorized these three operations.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
PYGOAT = "ss-b844c3a01af25dd99a4519ab35f753fd"
NODEGOAT = "ss-1d67a7ee6043573ca565a23f91374271"
OLD_TASKS = ("st-bf0d25afd0ac54c5b70208727128aeef", "st-f960871cc7d25fc4a960233b5eac083d",
             "st-2ee05b3bef9a54ecb76943cda207fc4e")
ENDED = {"completed", "failed", "cancelled", "timed_out"}


def now():
    return datetime.now(timezone.utc).isoformat()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def bytes_sha(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def require(condition, label):
    if not condition:
        raise RuntimeError(label)


class Acceptance:
    def __init__(self):
        self.root = ROOT
        self.folder = ROOT / "runtime/d25/acceptance" / ("rc3-three-" + uuid.uuid4().hex)
        self.folder.mkdir(parents=True, exist_ok=False)
        self.cookie = self.csrf = None
        self.created = []
        self.was_running = None
        self.report = {"schema": "d25-three-authorized-acceptance/v1", "started_at": now(),
            "authorization": "用户明确授权助手仅执行PyGoat回归、运行中取消、重启回读三项；必要构建/启停。",
            "scope": ["pygoat-regression-on-rc3", "running-cancellation", "restart-readback"],
            "unittest_executed": False, "other_engine_or_target_checks": False, "cases": {}, "created_tasks": self.created}

    def save(self, name, value):
        path = self.folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = value if isinstance(value, bytes) else json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2).encode("utf-8")
        with path.open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())

    def session(self, lifecycle):
        identity, self.cookie, self.csrf = lifecycle.handshake()
        return identity

    def api(self, method, path, body=None, *, maximum=64 * 1024 * 1024, key=None):
        require(path.startswith("/api/security/v1/"), "HTTP_SCOPE_NOT_APPROVED")
        headers = {"Cookie": self.cookie, "Accept": "application/json"}
        raw = None
        if body is not None:
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers.update({"Content-Type": "application/json", "Origin": "http://127.0.0.1:18769",
                            "X-Console-CSRF": self.csrf, "Idempotency-Key": key or "d25-approved-" + uuid.uuid4().hex})
        connection = http.client.HTTPConnection("127.0.0.1", 18769, timeout=30)
        try:
            connection.request(method, path, body=raw, headers=headers)
            response = connection.getresponse()
            payload = response.read(maximum + 1)
            require(len(payload) <= maximum, "HTTP_RESPONSE_LIMIT")
            trace = {"at": now(), "method": method, "path": path, "status": response.status,
                     "bytes": len(payload), "sha256": digest(payload)}
            with (self.folder / "api-trace.jsonl").open("ab") as stream:
                stream.write((json.dumps(trace, ensure_ascii=False) + "\n").encode())
            if response.status not in {200, 202}:
                self.save("http-failure-" + uuid.uuid4().hex + ".json", payload)
                error = json.loads(payload).get("error", {})
                raise RuntimeError("API_" + str(response.status) + ":" + str(error.get("code")) + ":" + str(error.get("message")))
            return payload
        finally:
            connection.close()

    def get(self, suffix):
        raw = self.api("GET", "/api/security/v1/" + suffix)
        return json.loads(raw), raw

    def post(self, suffix, body, *, key=None):
        raw = self.api("POST", "/api/security/v1/" + suffix, body, key=key)
        return json.loads(raw), raw

    def originals(self):
        result = {}
        for task_id in OLD_TASKS:
            directory = self.root / "runtime/security/v1/tasks" / task_id
            require(directory.is_dir(), "OLD_TASK_MISSING:" + task_id)
            for parent, directories, files in os.walk(directory, followlinks=False):
                for name in [*directories, *files]:
                    path = Path(parent) / name
                    require(not path.is_symlink() and not (getattr(path.lstat(), "st_file_attributes", 0) & 0x400), "OLD_ORIGINAL_LINK")
                for name in files:
                    path = Path(parent) / name
                    result[path.relative_to(self.root).as_posix()] = {"bytes": path.stat().st_size, "sha256": bytes_sha(path)}
        return result

    def start_task(self, label):
        ready, raw = self.get("projects/" + PYGOAT + "/osv-readiness")
        self.save(label + "/readiness.json", raw)
        require(ready["ready"] is True and ready["snapshot_id"] == PYGOAT, "PYGOAT_NOT_READY")
        key = "d25-approved-" + uuid.uuid4().hex
        anticipated = "st-" + uuid.uuid5(uuid.NAMESPACE_URL, self.workspace + ":osv:" + key).hex
        self.created.append(anticipated)
        self.save(label + "/request-intent.json", {"task_id": anticipated, "idempotency_key": key, "snapshot_id": PYGOAT})
        state, raw = self.post("tasks", {"schema": "security-run-request/v2", "snapshot_id": PYGOAT,
            "expected_plan_sha256": ready["expected_plan_sha256"], "expected_tool_sha256": ready["tool"]["expected_sha256"],
            "engines": ["osv-scanner"], "network_confirmed": True}, key=key)
        require(re.fullmatch(r"st-[0-9a-f]{32}", state["id"]) is not None, "TASK_ID_INVALID")
        require(state["id"] == anticipated, "TASK_ID_BINDING")
        self.save(label + "/admission.json", raw)
        return state

    def wait_end(self, task_id, label):
        deadline = time.monotonic() + 350
        while time.monotonic() < deadline:
            state, raw = self.get("tasks/" + task_id)
            if state["status"] in ENDED:
                self.save(label + "/final-state.json", raw)
                return state
            require(state["observed_status"] != "execution_unknown", "TASK_RESPONSIBILITY_UNKNOWN:" + task_id)
            time.sleep(.2)
        raise RuntimeError("TASK_DID_NOT_END_WITHIN_ACCEPTANCE_WINDOW:" + task_id)

    def artifacts(self, state, label):
        result = {}
        for name, reference in state["artifacts"].items():
            require(name in {"request.json", "invocation.json", "input-compatibility.json", "stdout.json", "stderr.log",
                             "result.json", "process-receipt.json", "reconciliation.json"}, "ARTIFACT_SCOPE")
            raw = self.api("GET", "/api/security/v1/tasks/" + state["id"] + "/artifacts/" + name)
            require(len(raw) == reference["bytes"] and digest(raw) == reference["sha256"], "ARTIFACT_DIGEST:" + name)
            self.save(label + "/" + name, raw)
            result[name] = raw
        return result

    def released(self, state, artifacts):
        require(state["exit_confirmed"] is True and state["cleanup_state"] == "released_evidence_retained", "RESOURCE_RELEASE_NOT_CONFIRMED")
        receipt = json.loads(artifacts["process-receipt.json"])
        require(receipt["task_id"] == state["id"] and receipt["exit_confirmed"] is True
                and receipt["job_active_processes_observed"] == 0 and receipt["capture_threads_ended"] is True
                and receipt["job_name"] == state["job_name"] and receipt["process"] == state["process"], "EXIT_RECEIPT_NOT_BOUND")
        return receipt

    def run(self):
        sys.path.insert(0, str(self.root))
        from product_console import __version__
        from product_console.__main__ import ConsoleLifecycle
        require(__version__ == "0.16.0rc3", "REQUIRED_FIX_VERSION_RC3")
        before_files = self.originals()
        self.save("old-originals-before.json", before_files)
        owner_path = self.root / "runtime/d9/http-owner.json"
        owner = json.loads(owner_path.read_bytes()) if owner_path.is_file() else {}
        expected = owner.get("version", "0.16.0rc2")
        require(expected in {"0.16.0rc1", "0.16.0rc2", "0.16.0rc3"}, "UNEXPECTED_OLD_PLATFORM_VERSION")
        old = ConsoleLifecycle(self.root, expected_version=expected)
        before_status = old.status()
        self.was_running = before_status["http"]["state"] == "running"
        self.save("platform-before.json", before_status)
        self.save("stop-before-build.json", old.stop())
        node = Path(os.environ["USERPROFILE"]) / ".cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node.exe"
        require(node.is_file(), "EXISTING_NODE_REQUIRED_NO_INSTALL")
        build = subprocess.run([str(node), str(self.root / "frontend/build.mjs")], cwd=self.root,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        self.save("build.stdout.log", build.stdout); self.save("build.stderr.log", build.stderr)
        self.save("build.json", {"exit_code": build.returncode, "purpose": "named acceptance prerequisite, not a unit suite"})
        require(build.returncode == 0, "FRONTEND_BUILD_FAILED")
        lifecycle = ConsoleLifecycle(self.root)
        self.workspace = lifecycle.workspace
        self.save("start-before-cases.json", lifecycle.start())
        before_identity = self.session(lifecycle)
        self.save("http-identity-before.json", before_identity)
        policy, raw = self.get("policy")
        self.save("current-policy.json", raw)
        require(policy["schema"] == "security-intake-policy/v2", "EXPECTED_POLICY_NOT_LOADED")
        original_sources = {}
        for sid in (PYGOAT, NODEGOAT):
            value, raw = self.get("projects/" + sid)
            self.save("sources-before/" + sid + ".json", raw)
            require(value["snapshot"]["id"] == sid, "SOURCE_IDENTITY")
            original_sources[sid] = raw

        state = self.start_task("regression")
        state = self.wait_end(state["id"], "regression")
        artifacts = self.artifacts(state, "regression/artifacts")
        self.released(state, artifacts)
        require(state["status"] == "completed", "PYGOAT_REGRESSION_FAILED")
        result = json.loads(artifacts["result.json"])
        invocation = json.loads(artifacts["request.json"])
        baseline = json.loads((self.root / "runtime/security/v1/tasks" / OLD_TASKS[0] / "result.json").read_bytes())
        components = lambda item: sorted((row["ecosystem"], row["name"], row["version"], row["source"]["sha256"]) for row in item["packages"])
        require(components(result) == components(baseline), "REGRESSION_COMPONENT_SET_CHANGED")
        require(result["adapter_version"] == "osv-adapter/v2" and invocation["platform_version"] == __version__, "REGRESSION_VERSION_IDENTITY")
        require(result["analysis_state"] == "selected_inputs_partial" and any("requirements.txt:8" in gap for gap in result["gaps"]), "UNPINNED_GAP_LOST")
        provenance = result["input_provenance"]
        require(all(not item["changes"] and item["engine_input"]["path"] == item["original_copy"] for item in provenance), "ORDINARY_INPUT_UNEXPECTED_TRANSFORM")
        self.report["cases"]["pygoat_regression"] = {"passed": True, "task_id": state["id"], "execution_version": __version__,
            "purpose": "rc2 adapter regression executed on rc3 fix", "package_count": result["package_count"],
            "observation_count": result["observation_count"], "same_components_as_rc1": True, "gap_preserved": True}
        normal_state = state

        state = self.start_task("cancellation")
        deadline = time.monotonic() + 30
        while state["status"] != "running" and time.monotonic() < deadline:
            require(state["status"] not in ENDED, "CANCEL_CASE_FINISHED_BEFORE_RUNNING_WAS_OBSERVED")
            time.sleep(.05)
            state, _ = self.get("tasks/" + state["id"])
        require(state["status"] == "running", "RUNNING_STATE_NOT_OBSERVED")
        self.save("cancellation/running-observed.json", {"observed_at": now(), "task": state})
        stopped, raw = self.post("tasks/" + state["id"] + "/stop", {"schema": "security-task-control/v1"})
        self.save("cancellation/stop-response.json", raw)
        require(stopped.get("stop_requested") is True, "CANCEL_REQUEST_ARRIVED_AFTER_COMPLETION")
        state = self.wait_end(state["id"], "cancellation")
        cancelled_artifacts = self.artifacts(state, "cancellation/artifacts")
        receipt = self.released(state, cancelled_artifacts)
        require(state["status"] == "cancelled" and receipt["stop_reason"] == "cancelled" and state["cancel_requested"] is True, "CANCELLATION_NOT_PROVEN")
        require(state["result"] is None and "result.json" not in cancelled_artifacts, "CANCEL_CASE_GENERATED_SUCCESS_ANALYSIS")
        self.report["cases"]["running_cancellation"] = {"passed": True, "task_id": state["id"], "running_observed": True,
            "status": state["status"], "exit_confirmed": True, "job_active_processes": 0, "fake_result_generated": False}

        listing, raw = self.get("tasks"); self.save("restart/tasks-before.json", raw)
        require(all(item["status"] in ENDED and item["cleanup_state"] == "released_evidence_retained" for item in listing["items"]), "OTHER_TASK_OR_UNKNOWN_RESPONSIBILITY")
        before_ids = {item["id"] for item in listing["items"]}
        stable = {}
        for task_id in (*OLD_TASKS, normal_state["id"], state["id"]):
            _, raw = self.get("tasks/" + task_id); stable[task_id] = raw
            self.save("restart/states-before/" + task_id + ".json", raw)
        self.save("restart/stop.json", lifecycle.stop())
        self.save("restart/start.json", lifecycle.start())
        after_identity = self.session(lifecycle); self.save("http-identity-after.json", after_identity)
        require(before_identity["instance_id"] != after_identity["instance_id"], "RESTART_INSTANCE_UNCHANGED")
        for sid, previous in original_sources.items():
            _, raw = self.get("projects/" + sid); self.save("sources-after/" + sid + ".json", raw)
            require(raw == previous, "OLD_SOURCE_OR_PLAN_CHANGED:" + sid)
        for task_id, previous in stable.items():
            current, raw = self.get("tasks/" + task_id); self.save("restart/states-after/" + task_id + ".json", raw)
            require(raw == previous, "TASK_STATE_CHANGED_AFTER_RESTART:" + task_id)
            self.artifacts(current, "restart/artifacts-after/" + task_id)
        after_listing, raw = self.get("tasks"); self.save("restart/tasks-after.json", raw)
        require({item["id"] for item in after_listing["items"]} == before_ids, "RESTART_CREATED_OR_LOST_TASK")
        after_files = self.originals(); self.save("old-originals-after.json", after_files)
        require(after_files == before_files, "OLD_TASK_ORIGINALS_CHANGED")
        self.report["cases"]["restart_readback"] = {"passed": True, "new_http_instance": True,
            "source_and_plan_bytes_unchanged": True, "old_task_files_unchanged": True,
            "task_ids_unchanged": True, "task_state_bytes_unchanged": True, "artifacts_verified_again": True}
        self.report["platform_version"] = __version__
        if not self.was_running:
            self.save("restore-initial-stopped-state.json", lifecycle.stop())
        self.report["final_platform_state"] = lifecycle.status()
        self.report["all_three_passed"] = True

    def failure_cleanup(self):
        # Only request a stop for our own tasks. Never terminate an unknown
        # process, delete a marker or reconcile someone else's responsibility.
        observations = []
        if self.cookie is not None:
            for task_id in self.created:
                try:
                    state, _ = self.get("tasks/" + task_id)
                    if state["status"] not in ENDED and state["observed_status"] != "execution_unknown":
                        self.post("tasks/" + task_id + "/stop", {"schema": "security-task-control/v1"})
                        state = self.wait_end(task_id, "failure-cleanup/" + task_id)
                    observations.append({"id": task_id, "status": state["status"], "cleanup_state": state["cleanup_state"]})
                except Exception as exc:
                    observations.append({"id": task_id, "unconfirmed": type(exc).__name__})
        self.report["failure_cleanup"] = observations


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()
    if not args.execute:
        print(json.dumps({"executed": False, "scope": ["PyGoat regression", "running cancellation", "restart readback"]}))
        return 0
    job = Acceptance()
    try:
        job.run()
        code = 0
    except Exception as exc:
        job.report.update(all_three_passed=False, error=type(exc).__name__ + ":" + str(exc)[:1000])
        job.failure_cleanup()
        code = 1
    job.report["finished_at"] = now()
    job.save("result.json", job.report)
    print(json.dumps({"all_three_passed": job.report.get("all_three_passed", False),
                      "error": job.report.get("error"), "receipt": str(job.folder / "result.json"),
                      "cases": job.report["cases"]}, ensure_ascii=False))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
