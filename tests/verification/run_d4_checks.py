"""External D4 acceptance client; default only prints preparation information.

The trusted services own admission, actual execution, stop proofs and DB commit.
This verifier never starts a VM/target, installs dependencies, retries business,
edits stored observations, clears locks or treats a file placement as a commit.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import stat
import sys
import time
from uuid import UUID, uuid4
import zipfile


ENTRIES = ("pytest", "openapi", "flow")
WAIT_COMMIT_ERRORS = frozenset({"TRUSTED_RESOLVED_RECEIPT_REQUIRED"})
POLL_SECONDS = 1.0
# External waiting only: the final cleanup owns one frozen 180-second budget.
# This does not extend execution authority, deadlines or Supervisor stop limits.
MANAGEMENT_GRACE_SECONDS = 180


class AcceptanceError(RuntimeError):
    pass


def utcnow():
    return datetime.now(timezone.utc).isoformat()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def strict_json(raw):
    def pairs(values):
        result = {}
        for key, value in values:
            if key in result:
                raise AcceptanceError("VERIFIER_DUPLICATE_JSON_KEY")
            result[key] = value
        return result

    def constant(_token):
        raise AcceptanceError("VERIFIER_NONFINITE_JSON")

    if len(raw) > 8 * 1024 * 1024:
        raise AcceptanceError("VERIFIER_JSON_SIZE_LIMIT")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)


def write_json(path, value):
    with path.open("xb") as stream:
        stream.write((json.dumps(value, ensure_ascii=False, allow_nan=False, indent=2) + "\n").encode("utf-8"))


def canonical_uuid(value):
    try:
        return type(value) is str and str(UUID(value)) == value
    except (ValueError, AttributeError, TypeError):
        return False


def bootstrap_release(platform, baseline):
    """Check the frozen file set before importing any supplied platform code."""
    def regular(path, directory=False):
        path = path.absolute()
        for part in [*reversed(path.parents), path]:
            info = part.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                raise AcceptanceError("D4_VERIFIER_BOOTSTRAP_LINK_DENIED")
        if directory and not path.is_dir() or not directory and not path.is_file():
            raise AcceptanceError("D4_VERIFIER_BOOTSTRAP_PATH_KIND")
        return path

    platform, baseline = regular(platform, True), regular(baseline)
    if baseline.is_relative_to(platform):
        raise AcceptanceError("D4_VERIFIER_BASELINE_INSIDE_PLATFORM")
    fixed = strict_json(baseline.read_bytes())
    if fixed.get("schema") != "project-portability-baseline/v1" or type(fixed.get("files")) is not dict:
        raise AcceptanceError("D4_VERIFIER_BOOTSTRAP_BASELINE_INVALID")
    actual = {}
    for path in sorted(platform.rglob("*")):
        regular(path, path.is_dir())
        if path.is_file():
            actual[path.relative_to(platform).as_posix()] = sha(path.read_bytes())
    if actual != fixed["files"]:
        raise AcceptanceError("D4_VERIFIER_PLATFORM_CHANGED_BEFORE_IMPORT")
    return sha(baseline.read_bytes())


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("client-settings", "platform-root", "baseline-path", "store-root", "output-root"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--entry", action="append", choices=ENTRIES)
    parser.add_argument("--baseline-run-id")
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args(argv)
    args.entry = args.entry or list(ENTRIES)
    if len(set(args.entry)) != len(args.entry):
        parser.error("each entry may be selected only once")
    if args.baseline_run_id is not None and (args.entry != ["flow"] or not canonical_uuid(args.baseline_run_id)):
        parser.error("--baseline-run-id requires exactly --entry flow and a canonical Run UUID")
    return args


class Verifier:
    def __init__(self, args):
        self.args = args
        self.directory = None
        self.registration = None
        self.client, self.version = {}, None
        self.baseline_sha256, self.client_settings_sha256 = None, None
        self.current = None
        self.checks, self.runs, self.calls = [], [], []
        self.cleanup = {"attempts": [], "confirmed": False}
        self.started_at, self.tick = utcnow(), time.monotonic()

    def check(self, name, success, *, detail=None, run_id=None):
        self.checks.append({"name": name, "status": "passed" if success else "failed",
                            "observed_at": utcnow(), "run_id": run_id, "detail": detail})
        if not success:
            raise AcceptanceError("D4_ACCEPTANCE_FAILED:" + name)

    def post(self, path, payload):
        tick, started = time.monotonic(), utcnow()
        try:
            value = self.mtls_post(self.client["url"], path, payload,
                                   self.client["cert"], self.client["key"], self.client["ca"])
            self.calls.append({"path": path, "started_at": started, "elapsed_seconds": time.monotonic() - tick,
                               "result": "accepted", "run_id": payload.get("run_id")})
            return value
        except Exception as error:
            self.calls.append({"path": path, "started_at": started, "elapsed_seconds": time.monotonic() - tick,
                               "result": "error", "error": getattr(error, "code", type(error).__name__),
                               "run_id": payload.get("run_id")})
            raise

    def verify_platform(self, label):
        result = self.verify_release(self.platform, self.baseline)
        self.check(label, sha(self.baseline.read_bytes()) == self.baseline_sha256,
                   detail={"baseline_sha256": result["baseline_sha256"], "file_count": result["platform_files_checked"]})

    def prepare(self):
        self.platform = self.args.platform_root.absolute()
        self.baseline_sha256 = bootstrap_release(self.platform, self.args.baseline_path.absolute())
        # Only the explicitly supplied frozen platform is imported.
        sys.path.insert(0, str(self.platform / "src"))
        from quality_platform import __version__
        from quality_platform.d2_common import D2Error, mtls_post
        from quality_platform.d4_evidence import D4EvidenceStore
        from quality_platform.d4_junit import observe_pytest
        from quality_platform.d4_openapi import compile_operation, load_openapi_document
        from quality_platform.d4_report import report_template_metadata
        from quality_platform.release import regular_path, verify_release

        self.version, self.D2Error = __version__, D2Error
        self.mtls_post, self.verify_release = mtls_post, verify_release
        self.observe_pytest = observe_pytest
        self.compile_operation, self.load_openapi_document = compile_operation, load_openapi_document
        self.template_metadata = report_template_metadata()
        self.platform = regular_path(self.platform, directory=True)
        self.baseline = regular_path(self.args.baseline_path)
        self.verify_platform("frozen_platform_before_any_project_request")
        client_path = regular_path(self.args.client_settings)
        self.client = strict_json(client_path.read_bytes())
        required = {"url", "cert", "key", "ca", "project_ref", "scope_id"}
        if type(self.client) is not dict or set(self.client) != required or not canonical_uuid(self.client["scope_id"]):
            raise AcceptanceError("D4_VERIFIER_CLIENT_SETTINGS_INVALID")
        for field in ("cert", "key", "ca"):
            regular_path(Path(self.client[field]))
        self.store_root = regular_path(self.args.store_root, directory=True)
        regular_path(self.store_root / "evidence", directory=True)
        regular_path(self.store_root / "staging", directory=True)
        self.store = D4EvidenceStore(self.store_root)
        output = self.args.output_root.absolute()
        if output.is_relative_to(self.platform) or output.is_relative_to(self.store_root):
            raise AcceptanceError("D4_VERIFIER_OUTPUT_BOUNDARY_INVALID")
        output.mkdir(parents=True, exist_ok=True)
        regular_path(output, directory=True)
        self.directory = output / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8])
        self.directory.mkdir(exist_ok=False)
        (self.directory / "verifier.executed.py").write_bytes(Path(__file__).read_bytes())
        (self.directory / "baseline.executed.json").write_bytes(self.baseline.read_bytes())
        self.client_settings_sha256 = sha(client_path.read_bytes())
        self.registration = self.post("/project/register", {"project_ref": self.client["project_ref"]})
        project = self.registration["project"]
        self.check("registered_project_scope_and_exact_three_yaml_inputs",
                   self.registration["scope_id"] == self.client["scope_id"]
                   and self.registration["project_ref"] == self.client["project_ref"]
                   and set(project["input_sha256"]) == {"startup.yaml", "business_rules.yaml", "identity_data.yaml"},
                   detail={"project_ref": self.client["project_ref"], "input_sha256": project["input_sha256"]})

    def report(self, run_id):
        value = self.post("/report", {"run_id": run_id})
        state = value["run"]["execution_state"]
        if state in {"unknown", "execution_unknown"}:
            raise AcceptanceError("D4_EXECUTION_UNKNOWN_RESPONSIBILITY_RETAINED")
        return value

    def await_commit(self, admitted):
        startup = self.registration["project"]["startup"]
        end = time.monotonic() + startup["timeouts"]["run_seconds"] + startup["timeouts"]["stop_seconds"] + MANAGEMENT_GRACE_SECONDS
        while True:
            try:
                return self.post("/commit", {"run_id": admitted["run_id"]})
            except self.D2Error as error:
                if error.code not in WAIT_COMMIT_ERRORS:
                    raise
                current = self.report(admitted["run_id"])
                if current["observation"] is not None or current["run"]["execution_state"] not in {"preparing", "running", "collecting"}:
                    raise AcceptanceError("D4_COMMIT_NOT_READY_STATE_CONFLICT") from error
                if time.monotonic() >= end:
                    raise AcceptanceError("D4_COMMIT_BOUNDED_WAIT_EXPIRED") from error
                time.sleep(min(POLL_SECONDS, max(0, end - time.monotonic())))

    def expected_subject(self, admitted, report):
        f, c, observation = self.registration, report["context"], report["observation"]
        return {"workspace_id": f["workspace_id"], "scope_id": f["scope_id"],
                **{key: admitted[key] for key in ("run_id", "task_id", "attempt_id", "operation_id")},
                "target_snapshot_id": f["target_snapshot_id"], "identity_ref": c["target"]["identity_ref"],
                "provenance_ref": f["provenance_ref"], "source_assurance_ref": f["source_assurance_ref"],
                "driver_revision": f["revisions"]["driver"]["id"], "received_at": observation["occurred_at"],
                "execution_platform_version": c["run"]["execution_platform_version"]}

    def validate_committed(self, entry, admitted, commit, report):
        run_id, context, observation = admitted["run_id"], report["context"], report["observation"]
        self.check(entry + ":db_committed_observation_precedes_export",
                   observation is not None and observation["observation_id"] == commit["observation_id"]
                   and context["observation"].get("verified") is True and bool(observation.get("committed_at")), run_id=run_id)
        self.check(entry + ":execution_completed_without_formal_quality_verdict",
                   report["run"]["execution_state"] == "completed"
                   and observation["payload"]["formal_verdict"] is None, run_id=run_id)
        self.check(entry + ":real_cleanup_confirmed_with_attempts",
                   context["run"]["cleanup"].get("confirmed") is True
                   and bool(context["run"]["cleanup"].get("attempts")), run_id=run_id)
        self.check(entry + ":frozen_execution_version_and_original_baseline",
                   context["run"]["execution_platform_version"] == self.version
                   and self.baseline_sha256 in context["run"]["execution_version_source"], run_id=run_id)
        self.check(entry + ":nonempty_observed_gaps_preserved",
                   bool(observation["payload"]["report"].get("gaps")) and bool(context.get("gaps")), run_id=run_id)
        markdown = report["markdown"]
        self.check(entry + ":customer_report_has_traceable_metadata_observation_limit_and_retest_slot",
                   all(text in markdown for text in ("只记录观察，不做质量/安全判定", "## 4 缺口", "## 6 复测对比",
                                                     "报告模板 " + self.template_metadata["version"],
                                                     "模板文件摘要（SHA256）：" + self.template_metadata["sha256"]))
                   and "目标：" in markdown
                   and context["target"]["target_ref"] == self.registration["project"]["startup"]["target_ref"], run_id=run_id)
        subject = self.expected_subject(admitted, report)
        verification = self.store.verify(commit["reference"], expected_subject=subject)
        self.check(entry + ":committed_subject_and_all_original_evidence_bytes_verified",
                   verification["available"] is True and report["verification"]["available"] is True
                   and verification["manifest"] == report["verification"]["manifest"], run_id=run_id)
        self.check(entry + ":observation_and_manifest_share_entry_and_parent",
                   verification["manifest"]["kind"] == entry and observation["payload"]["entry"] == entry
                   and observation["attempt_id"] == admitted["attempt_id"]
                   and observation["related_task_id"] == admitted["task_id"], run_id=run_id)
        raw = {}
        for item in verification["files"]:
            path = self.store.final / run_id / item["path"]
            payload = path.read_bytes()
            self.check(entry + ":export_original_file:" + item["path"],
                       len(payload) == item["size_bytes"] and sha(payload) == item["sha256"], run_id=run_id)
            raw[item["path"]] = payload
        task = admitted["task_id"]
        captured = strict_json(raw[task + "/observation.json"])
        self.check(entry + ":observation_payload_is_the_committed_original",
                   captured == observation["payload"]["report"] and captured["operation_id"] == admitted["operation_id"], run_id=run_id)
        coverage = captured["coverage"]
        self.check(entry + ":one_planned_started_node_and_separate_capability_denominator",
                   coverage["nodes"] == {"planned": 1, "started": 1, "implemented": 3}, run_id=run_id)
        if entry == "pytest":
            command = strict_json(raw[task + "/pytest/execution.json"])
            observed = self.observe_pytest(command["exit_code"], raw.get(task + "/pytest/junit.xml"), exit_reason=command["exit_reason"])
            counts = (observed.get("junit") or {}).get("counts", {})
            self.check("pytest:real_original_xml_logs_and_exit_observation",
                       observed["tool_status"] in {"observed_consistent", "test_failures", "test_errors"}
                       and counts.get("records", 0) > counts.get("skipped", 0)
                       and all(task + "/pytest/" + name in raw for name in ("stdout.log", "stderr.log", "execution.json", "junit.xml")), run_id=run_id,
                       detail={"tool_status": observed["tool_status"], "counts": counts, "exit_code": command["exit_code"]})
            self.check("pytest:junit_records_match_report_denominator",
                       coverage["pytest"] == {"records": counts["records"], "failures": counts["failed"],
                                              "errors": counts["errors"], "skipped": counts["skipped"]}, run_id=run_id)
        else:
            groups = sorted({path.rsplit("/", 1)[0] for path in raw if path.endswith("/request.json")})
            self.check(entry + ":real_http_four_file_groups_and_distinct_body_digest",
                       bool(groups) and self.check_http_groups(groups, raw, admitted), run_id=run_id)
            if entry == "openapi":
                contract = self.registration["project"]["contract"]
                filename = "source.json" if contract["document_media_type"] == "application/json" else "source.yaml"
                document = self.load_openapi_document(raw[task + "/contract/" + filename], contract["document_media_type"])
                self.compile_operation(document, contract["operation"]["method"], contract["operation"]["path_template"])
                self.check("openapi:original_exact_303_source_and_full_selected_response_closure",
                           document["openapi"] == "3.0.3" and coverage["oas"] == {"registered": 1, "selected": 1, "supported": 1, "executed": 1}, run_id=run_id)
                request = strict_json(raw[task + "/contract/request.json"])
                response = strict_json(raw[task + "/contract/response.json"])
                self.check("openapi:registered_actual_http_operation_and_expected_status_captured",
                           request["actually_sent"] is True and request["method"] == contract["operation"]["method"]
                           and request["path"] == contract["operation"]["path"]
                           and response["status"] == contract["operation"]["expected_status"]
                           and response["body_complete"] is True, run_id=run_id)
            else:
                expected = self.registration["project"]["compiled_flow"]["steps"]
                rows = [item for item in captured["checks"] if item["unit"] == "流程步骤"]
                self.check("flow:all_registered_sourced_steps_executed_with_exact_denominator",
                           [item["name"] for item in rows] == [item["step_id"] for item in expected]
                           and all(item["started"] is True and item["observation"] == "观察一致" for item in rows)
                           and all(row["source"] == step["source"] for row, step in zip(rows, expected))
                           and coverage["flow"] == {"planned": len(expected), "started": len(expected), "blocked": 0}, run_id=run_id)
        if self.args.baseline_run_id:
            self.check("flow:retest_bound_to_original_run_with_real_comparison",
                       context["retest"]["baseline_run_id"] == self.args.baseline_run_id
                       and bool(context["retest"]["comparison"]), run_id=run_id)
        return subject, raw

    def check_http_groups(self, groups, files, admitted):
        for group in groups:
            if not all(group + "/" + name in files for name in ("request.json", "response.json", "body.sha256", "meta.json")):
                return False
            request, response, meta = (strict_json(files[group + "/" + name]) for name in ("request.json", "response.json", "meta.json"))
            if (request.get("host") != "127.0.0.1"
                    or set(key.casefold() for key in request.get("headers", {})) - {"accept", "connection", "content-type"}
                    or meta.get("operation_id") != admitted["operation_id"]):
                return False
            digest = files[group + "/body.sha256"]
            if response.get("body_available"):
                if not response.get("received") or digest != (response["body_sha256"] + "\n").encode("ascii"):
                    return False
            elif digest != b"" or response.get("body_sha256") is not None:
                return False
        return True

    def export(self, entry, admitted, commit, report, subject, files):
        run_id = admitted["run_id"]
        manifest = (self.store.final / run_id / "manifest.json").read_bytes()
        self.check(entry + ":original_manifest_sha_matches_db_reference", sha(manifest) == commit["reference"]["manifest_sha256"], run_id=run_id)
        destination = self.directory / (entry + "-" + run_id + ".zip")
        # ZIP is the sole customer package; no duplicate expanded report folder.
        with zipfile.ZipFile(destination, "x", compression=zipfile.ZIP_DEFLATED) as bundle:
            bundle.writestr("report.md", report["markdown"].encode("utf-8"))
            bundle.writestr("report_context.json", canonical(report["context"]) + b"\n")
            bundle.writestr("evidence/" + run_id + "/manifest.json", manifest)
            for path, raw in sorted(files.items()):
                bundle.writestr("evidence/" + run_id + "/" + path, raw)
        verification = self.store.verify(commit["reference"], expected_subject=subject)
        self.check(entry + ":original_bytes_unchanged_after_customer_export", verification["available"] is True, run_id=run_id)
        with zipfile.ZipFile(destination) as bundle:
            expected_names = {"report.md", "report_context.json", "evidence/" + run_id + "/manifest.json"}
            expected_names.update("evidence/" + run_id + "/" + path for path in files)
            valid = set(bundle.namelist()) == expected_names and len(bundle.namelist()) == len(expected_names)
            valid = valid and bundle.read("evidence/" + run_id + "/manifest.json") == manifest
            valid = valid and all(bundle.read("evidence/" + run_id + "/" + path) == raw for path, raw in files.items())
        self.check(entry + ":zip_contains_only_original_evidence_and_report_projection", valid, run_id=run_id)
        return {"path": destination.name, "sha256": sha(destination.read_bytes()), "report_sha256": sha(report["markdown"].encode("utf-8"))}

    def one_entry(self, entry):
        self.verify_platform(entry + ":frozen_platform_before_run")
        command = {"project_ref": self.client["project_ref"], "entry": entry, "scope_id": self.client["scope_id"],
                   "idempotency_key": self.directory.name + ":" + entry, "baseline_run_id": self.args.baseline_run_id}
        admitted = self.post("/run", command)
        self.current = admitted
        run_record = {"entry": entry, **admitted, "started_at": utcnow(), "completed": False}
        self.runs.append(run_record)
        self.check(entry + ":stable_run_command_replay_does_not_admit_a_new_run", self.post("/run", command) == admitted, run_id=admitted["run_id"])
        dispatch = self.post("/dispatch", {"run_id": admitted["run_id"]})
        self.check(entry + ":dispatch_ack_binds_the_original_operation",
                   dispatch.get("operation_id") == admitted["operation_id"] and type(dispatch.get("pending")) is bool, run_id=admitted["run_id"], detail=dispatch)
        if dispatch.get("status") == "unknown":
            raise AcceptanceError("D4_EXECUTION_UNKNOWN_RESPONSIBILITY_RETAINED")
        commit = self.await_commit(admitted)
        report = self.report(admitted["run_id"])
        subject, files = self.validate_committed(entry, admitted, commit, report)
        replay = self.post("/dispatch", {"run_id": admitted["run_id"]})
        after = self.report(admitted["run_id"])
        self.check(entry + ":original_operation_replay_retains_committed_observation_and_bytes",
                   replay.get("operation_id") == admitted["operation_id"] and replay.get("replayed") is True
                   and replay.get("acknowledged") is True and after["observation"] == report["observation"]
                   and after["verification"] == report["verification"], run_id=admitted["run_id"])
        run_record.update(completed=True, finished_at=utcnow(), observation_id=commit["observation_id"],
                          cleanup=report["context"]["run"]["cleanup"], commit_reference=commit["reference"],
                          package=self.export(entry, admitted, commit, report, subject, files))
        self.cleanup["attempts"].append({"run_id": admitted["run_id"], "source": "authenticated committed observation and trusted stop receipt",
                                         "confirmed": True, "cleanup": run_record["cleanup"]})
        self.current = None
        self.verify_platform(entry + ":frozen_platform_after_run_and_export")

    def final_cleanup_observation(self):
        if self.current is not None:
            try:
                report = self.post("/report", {"run_id": self.current["run_id"]})
                cleanup = report.get("context", {}).get("run", {}).get("cleanup", {})
                self.cleanup["attempts"].append({"run_id": self.current["run_id"], "source": "final authenticated read only observation",
                    "state": report.get("run", {}).get("execution_state"), "confirmed": cleanup.get("confirmed") is True, "cleanup": cleanup,
                    "responsibility_retained": report.get("run", {}).get("execution_state") in {"execution_unknown", "unknown"}})
            except Exception as error:
                self.cleanup["attempts"].append({"run_id": self.current["run_id"], "confirmed": False,
                    "source": "final authenticated read only observation", "error": getattr(error, "code", type(error).__name__)})
        self.cleanup["confirmed"] = all(item.get("confirmed") is True for item in self.cleanup["attempts"])

    def execute(self):
        error = None
        try:
            self.prepare()
            for entry in self.args.entry:
                self.one_entry(entry)
        except Exception as caught:
            error = {"type": type(caught).__name__, "code": getattr(caught, "code", str(caught))}
        finally:
            if self.directory is not None:
                self.final_cleanup_observation()
                try:
                    self.verify_platform("frozen_platform_at_final_exit")
                except Exception as caught:
                    if error is None:
                        error = {"type": type(caught).__name__, "code": getattr(caught, "code", str(caught))}
                result = {"schema": "d4-real-project-acceptance/v1", "started_at": self.started_at, "finished_at": utcnow(),
                    "elapsed_seconds": time.monotonic() - self.tick, "human_hours": None,
                    "human_hours_source": "not registered; never inferred from machine time", "entries": self.args.entry,
                    "project_ref": self.client.get("project_ref"), "platform_version": self.version, "baseline_sha256": self.baseline_sha256,
                    "client_settings_sha256": self.client_settings_sha256, "checks": self.checks, "runs": self.runs,
                    "api_observations": self.calls, "cleanup": self.cleanup, "error": error,
                    "successful": error is None and all(item["status"] == "passed" for item in self.checks)
                                  and len(self.runs) == len(self.args.entry) and all(item["completed"] for item in self.runs),
                    "limitations": ["Self-test, not independent review or a quality/security verdict.",
                        "HTTP response body digests cannot reconstruct raw bodies for an independent schema recheck.",
                        "Replay checks bind original operation/Observation/evidence; no direct database mutation or independent action-ledger query.",
                        "This verifier does not start/stop shared services or operate the VM; trusted services retain unresolved execution responsibility."]}
                write_json(self.directory / "result.json", result)
                print(json.dumps({"result": str(self.directory / "result.json"), "successful": result["successful"],
                                  "checks": len(self.checks), "runs": len(self.runs), "error": error}, ensure_ascii=False))
        if self.directory is None:
            print(json.dumps({"successful": False, "error": error, "project_requests_started": False}, ensure_ascii=False))
        return 0 if error is None else 1


def main(argv=None):
    args = parse_args(argv)
    if not args.execute:
        print(json.dumps({"action": "prepare-only", "entries": args.entry,
                          "baseline_run_id": args.baseline_run_id, "services_started": False,
                          "project_requests_started": False, "project_executions": 0,
                          "required": "Prepared trusted services, exact frozen platform/baseline, registered environment and operator mTLS; use --execute only after those gates."}, ensure_ascii=False))
        return 0
    return Verifier(args).execute()


if __name__ == "__main__":
    raise SystemExit(main())
