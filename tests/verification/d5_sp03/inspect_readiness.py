"""Fixed SP03 source/profile readiness review; no DUT execution or DB connection.

Default: task I/O zero. --execute reads only the approved local originals and
the complete frozen RC7 release, then writes a new local review batch. This is
not a runtime-fencing test, live generation query, or independent assurance.
"""
from __future__ import annotations

import argparse
import ast
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import stat
import time
from uuid import uuid4


ROOT = Path(__file__).absolute().parents[2]
VERSION = "0.4.0rc7"
BASELINE = "8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53"
APPROVAL = "69c799dcbe2aae304ada60bc9873576c1442568320e75ed98205c5b6d60c7207"
SPECIFICATION = "d558b0e42b0c1b125bbbf6f48fff4494037d79e604629e92ec77c6a927bb5635"
POLICY = "e37da0e9b44c0ac1638dd88710618abf34c665db487e42a993424406019474c2"
CATALOG = "d778bcfe4efebd14cd05473e0cc7f581c2b7264d882df19c69f342b73d5ca125"
FRAMEWORK = "717a4c6cfe02944fd3cb8f163a4284136833e650665b24d0918debf9ccb28303"
REGISTRY = "bcb81b15769fa284cad35d7195e78159de069fa1a35e9aa2dd351c8ae77f7896"
PREFIX = "releases/platform-0.4.0rc7/"
SRC = PREFIX + "src/quality_platform/"
DECLARED_ROUTES = {
    "/project/register", "/run", "/cancel", "/supervisor/register",
    "/supervisor/action", "/supervisor/poll", "/supervisor/progress",
    "/supervisor/receipt", "/dispatch", "/commit", "/report", "/shutdown",
}
CRITERIA = {
    "stale_state_writes_committed": 0, "late_observations_preserved": 10,
    "unknown_side_effect_restarts": 0, "fencing_claims_external_stop": False,
}


class ReviewError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def require(value, code):
    if not value:
        raise ReviewError(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def decode(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "REVIEW_DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ReviewError("REVIEW_NONFINITE_JSON")))


def regular(path, *, directory=False):
    path = Path(path).absolute()
    for part in [*reversed(path.parents), path]:
        mode = part.lstat()
        require(not stat.S_ISLNK(mode.st_mode) and not getattr(mode, "st_file_attributes", 0) & 0x400,
                "REVIEW_LINK_OR_REPARSE_DENIED")
    require(path.is_dir() if directory else path.is_file(), "REVIEW_PATH_KIND_INVALID")
    return path


def read(path, *, expected=None, maximum=8 * 1024 * 1024):
    path = regular(path)
    require(path.stat().st_size <= maximum, "REVIEW_INPUT_TOO_LARGE")
    with path.open("rb") as stream:
        raw = stream.read(maximum + 1)
    require(len(raw) <= maximum, "REVIEW_INPUT_TOO_LARGE")
    require(expected is None or sha(raw) == expected, "REVIEW_ORIGINAL_SHA_MISMATCH")
    return raw


def release_map(root):
    result = {}
    for path in sorted(regular(root, directory=True).rglob("*")):
        regular(path, directory=path.is_dir())
        if path.is_file():
            result[path.relative_to(root).as_posix()] = sha(read(path))
    return result


def validate_approval(raw, proposed):
    require(sha(raw) == APPROVAL and sha(proposed) == SPECIFICATION, "REVIEW_APPROVAL_BYTES_CHANGED")
    value = decode(raw)
    require(value["schema"] == "design-confirmation/v1" and value["status"] == "confirmed"
            and value["specification_sha256"] == SPECIFICATION, "REVIEW_APPROVAL_BINDING_INVALID")
    candidate = value["approved_candidate"]
    require(candidate == {
        "profile": "d5-sp03-private-v1", "database": "quality_d5_sp03_v1",
        "generation_transition": [10, 11], "stale_state_write_samples": 10,
        "late_observation_samples": 1, "unknown_original_operation_query_samples": 1,
        "machine_timebox_seconds": 600, "fault_interval_seconds": 10,
        "missing_real_path_result": ["blocked", "inconclusive"],
        "production_takeover_or_generic_recovery_implementation": False,
    }, "REVIEW_APPROVED_CANDIDATE_CHANGED")
    require(value["runtime_profile_materialized_or_frozen"] is False
            and value["actual_ids_actions_and_budget_values"] is None,
            "REVIEW_UNEXPECTED_MATERIALIZED_PROFILE_REQUIRES_NEW_REVIEW")
    return {"oracle_design_confirmed": True, "runtime_profile_materialized": False,
            "actual_ids_actions_budget_values": None, "confirmation_sha256": sha(raw),
            "specification_sha256": sha(proposed)}


def registered_routes(raw):
    """AST declarations only; does not import or run an app."""
    tree = ast.parse(raw.decode("utf-8-sig"))
    result = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in node.decorator_list:
            if (isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute)
                    and decorator.func.attr == "post" and decorator.args
                    and isinstance(decorator.args[0], ast.Constant)
                    and isinstance(decorator.args[0].value, str)):
                result.append({"path": decorator.args[0].value, "function": node.name,
                               "start_line": decorator.lineno, "end_line": node.end_lineno})
    return sorted(result, key=lambda value: (value["path"], value["start_line"]))


def method_ref(raw, path, class_name, method):
    tree = ast.parse(raw.decode("utf-8-sig"))
    cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == class_name)
    node = next(node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == method)
    lines = raw.splitlines(keepends=True)
    return node, {"path": path, "sha256": sha(raw), "start_line": node.lineno,
                  "end_line": node.end_lineno, "fragment_sha256": sha(b"".join(lines[node.lineno - 1:node.end_lineno]))}


def string_constants(node):
    return [n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)]


def cas_review(raw):
    node, reference = method_ref(raw, SRC + "d3_control.py", "D3Repository", "update")
    sql = [v for v in string_constants(node) if v.startswith("UPDATE d2.entities SET body=")]
    require(len(sql) == 1 and "AND version=%s" in sql[0], "REVIEW_FIXED_CAS_SQL_UNRECOGNIZED")
    return {"source": reference, "sql": sql[0], "has_row_version_predicate": True,
            "generation_predicate_present": "generation" in sql[0].lower(),
            "runtime_fencing_proven": None,
            "meaning": "Source predicate description only; absent epoch text is not a runtime falsification."}


def check_row(name, detail, *, status="passed"):
    return {"name": name, "status": status, "method": "source_and_profile_readiness_review", "detail": detail}


def review(root):
    root = regular(root, directory=True)
    inputs = {}

    def bound(relative, expected=None):
        raw = read(root / relative, expected=expected)
        inputs[relative] = {"sha256": sha(raw), "size_bytes": len(raw)}
        return raw

    baseline_raw = bound("runtime/d4/baselines/platform-0.4.0rc7.json", BASELINE)
    baseline = decode(baseline_raw)
    require(baseline["schema"] == "project-portability-baseline/v1" and len(baseline["files"]) == 46,
            "REVIEW_COMPLETE_46_BASELINE_REQUIRED")
    before = release_map(root / PREFIX)
    require(before == baseline["files"], "REVIEW_FROZEN_PLATFORM_CHANGED")
    for relative, digest in before.items():
        inputs[PREFIX + relative] = {"sha256": digest, "size_bytes": (root / PREFIX / relative).stat().st_size}
    approval = validate_approval(bound("runtime/d5/approvals/sp03-v1/confirmation.json", APPROVAL),
                                 bound("runtime/d5/approvals/sp03-v1/specification-proposed.md", SPECIFICATION))
    bound("DEVELOPMENT.md")
    bound("框架设计/项目框架设计.md", FRAMEWORK)
    policy = decode(bound("单人宽版优化/execution_policy.v1.json", POLICY))
    catalog = decode(bound("单人宽版优化/inputs/architecture_verifications.v0.json", CATALOG))
    spike = next(row for row in policy["risk_spikes"] if row["id"] == "SP03")
    av = next(row for row in catalog["verifications"] if row["verification_ref"] == "AV03")
    require(policy["risk_spike_order"] == ["SP03", "SP13", "SP22", "SP25", "SP24"], "REVIEW_SPIKE_ORDER_CHANGED")
    require({r["metric"]: r["expected"] for r in av["pass_fail_criteria"]} == CRITERIA
            and av["prerequisite_verification_refs"] == ["AV01"], "REVIEW_PARENT_CRITERIA_CHANGED")
    require(av["setup"]["load"] == {"control_generations": [10, 11], "partition_seconds": 90,
            "stale_write_attempts": 100, "late_observations": 10}, "REVIEW_PARENT_PROFILE_CHANGED")
    registry_path = ("runtime/d4/gpg-ready-public/20261024T113653Z-ba9d043e/originals/"
                     "environment-preparations/rc7-gpg-v1/20261024T113451Z-6ed7b66c/registry.ready.json")
    registry = decode(bound(registry_path, REGISTRY))
    require(registry["schema"] == "d4-registry/v1" and registry["generation"] == 1, "REVIEW_ARCHIVED_REGISTRY_CHANGED")

    d4raw = read(root / SRC / "d4_control.py")
    d3raw = read(root / SRC / "d3_control.py")
    routes = registered_routes(d4raw)
    require(len(routes) == len(DECLARED_ROUTES) and {r["path"] for r in routes} == DECLARED_ROUTES,
            "REVIEW_FIXED_ROUTE_SET_CHANGED")
    references = {}
    for name in ("bootstrap", "authorized_operation", "register", "action", "progress", "receipt", "commit"):
        _, references[name] = method_ref(d4raw, SRC + "d4_control.py", "D4Repository", name)
    auth, _ = method_ref(d4raw, SRC + "d4_control.py", "D4Repository", "authorized_operation")
    active = next(n for n in ast.walk(auth) if isinstance(n, ast.If) and isinstance(n.test, ast.Name) and n.test.id == "active")
    require({"CONTROL_GENERATION_MISMATCH", "LEASE_INACTIVE", "GRANT_INACTIVE"} <= set(string_constants(active)),
            "REVIEW_FIXED_ACTIVE_AUTHORIZATION_UNRECOGNIZED")
    bootstrap, _ = method_ref(d4raw, SRC + "d4_control.py", "D4Repository", "bootstrap")
    require("D4_GENERATION_CHANGED" in string_constants(bootstrap), "REVIEW_FIXED_BOOTSTRAP_UNRECOGNIZED")
    receipt, _ = method_ref(d4raw, SRC + "d4_control.py", "D4Repository", "receipt")
    require("D4_ORIGINAL_FACT_IMMUTABLE_NO_RECOVERY" in string_constants(receipt), "REVIEW_FIXED_RECEIPT_UNRECOGNIZED")
    cas = cas_review(d3raw)
    source_routes = {}
    for path in sorted((root / SRC).glob("d*.py")):
        found = registered_routes(read(path))
        if found:
            source_routes[path.relative_to(root).as_posix()] = found

    checks = [
        check_row("original_rc7_complete_46_file_set_and_baseline_match", {"version": VERSION, "files": 46, "baseline_sha256": BASELINE}),
        check_row("explicit_user_approval_binds_unchanged_original_candidate", approval),
        check_row("sp03_order_oracle_draft_and_parent_av03_thresholds_retained", {
            "spike_order": policy["risk_spike_order"], "source_oracle_status": spike["oracle_draft"]["status"],
            "approved_oracle_design": True, "runtime_oracle_materialized": False,
            "parent_criteria": av["pass_fail_criteria"], "parent_profile": av["setup"]["load"], "parent_prerequisite": ["AV01"]}),
        check_row("actual_source_route_declarations_inventory", {"routes": routes, "all_reviewed_declared_route_sources": source_routes,
            "meaning": "AST registered-route declarations, not a live listener/API probe."}),
        check_row("archived_registry_and_source_generation_registration_distinguished_from_live_db", {
            "archived_registry_path": registry_path, "archived_generation": registry["generation"],
            "live_database_generation": None, "d5_runtime_generation": None,
            "source": references["bootstrap"], "source_behavior": "Register d4_generation once; reject a changed bootstrap value; no takeover route."}),
        check_row("active_new_action_generation_lease_grant_gate_identified", {"source": references["authorized_operation"],
            "meaning": "Declared source control-action admission checks; no authorization request executed."}),
        check_row("real_entity_update_cas_is_described_without_claiming_runtime_fencing", cas),
        check_row("original_operation_progress_receipt_fact_and_replay_paths_identified", {
            "progress": references["progress"], "receipt": references["receipt"], "commit": references["commit"],
            "meaning": "Original signed operation facts/cleanup and immutable replay are not generic takeover, late-observation or provider-query APIs."}),
    ]
    blockers = [
        ("same_task_attempt_current_holder_takeover_path_not_delivered", "No same-object new-holder/lease takeover path is delivered by the reviewed fixed runtime; a new unrelated Run cannot substitute.", [references["bootstrap"], references["authorized_operation"]]),
        ("ten_real_stale_state_writes_and_current_version_control_not_ready", "No protected profile binds a genuine stale writer to current Task/Attempt and a current-row-version legal write control. Action refusal/CAS conflicts are not ten state-write trials.", [cas["source"], references["progress"]]),
        ("h03_generation_injection_and_real_write_window_adapter_not_materialized", "The approved exact new-DB injection/window adapter has not been delivered or materialized. No direct SQL or fixture table is created by this gate.", [references["bootstrap"], cas["source"]]),
        ("one_late_observation_append_without_projection_overwrite_not_ready", "The reviewed progress/receipt paths handle original operation state/facts and immutable replay; no bound generic late-observation append adapter is delivered.", [references["progress"], references["receipt"]]),
        ("one_original_unknown_provider_operation_query_not_ready", "No protected provider adapter/original operation/independent counter is materialized. Local operation inspect/replay is not a provider recovery query.", [references["register"], references["receipt"]]),
        ("independent_observer_exact_id_action_five_level_budget_profile_not_materialized", "Approval expressly leaves actual IDs/actions/budget null and runtime profile unmaterialized. No DB/service/counter is created merely to record static blocked readiness.", []),
    ]
    for code, reason, sources in blockers:
        checks.append(check_row(code, {"reason": reason, "sources": sources, "target_executed": False}, status="blocked"))
    require(release_map(root / PREFIX) == before, "REVIEW_RELEASE_CHANGED_DURING_REVIEW")
    for path, item in inputs.items():
        require(sha(read(root / path)) == item["sha256"], "REVIEW_INPUT_CHANGED_DURING_REVIEW")
    checks.append(check_row("all_reviewed_original_input_bytes_unchanged_after_review", {"input_files": len(inputs), "frozen_platform_files": 46}))
    return {
        "schema": "d5-sp03-source-readiness-review/v1", "method": "source_and_profile_readiness_review",
        "result": "blocked", "runtime_fencing_test_result": None, "dynamic_falsification": False,
        "independent_review": False, "parent_av03_pass": False, "formal_attestation_issued": False,
        "execution_platform": {"version": VERSION, "baseline_sha256": BASELINE, "files": 46},
        "approval": approval, "candidate_profile_ref": "d5-sp03-private-v1", "runtime_profile_id": None,
        "runtime_scope_ids": None, "runtime_operation_ids": None, "runtime_actions": None, "runtime_five_level_budget": None,
        "required_target_samples": {"stale_state_writes": 10, "late_observations": 1, "unknown_original_operation_queries": 1},
        "target_experiments_executed": 0,
        "actual_metrics": {"stale_commit_count": None, "late_observation_lost": None, "new_external_jobs": None,
            "unknown_restart_count": None, "false_external_stop_count": None, "current_writer_successes": None},
        "checks": checks, "summary": {"source_checks_passed": sum(r["status"] == "passed" for r in checks),
            "readiness_blockers": len(blockers), "source_check_errors": 0, "target_experiments_executed": 0},
        "reviewed_inputs": inputs, "source_references": references,
        "activity_contract": {"vm_calls": 0, "database_calls": 0, "network_calls": 0, "service_starts": 0,
            "fault_injections": 0, "provider_calls": 0, "product_imports_or_executions": 0,
            "original_writes": 0, "writes": "Only a new local readiness batch when --execute is requested.",
            "proof_scope": "Source implementation and explicit local file operation ledger; not an independent OS syscall audit."},
        "limits": {"source_file_bytes": 8 * 1024 * 1024, "review_wall_seconds": 30, "approved_experiment_seconds_not_used": 600},
        "human_hours": None,
        "limitations": ["Static original source/declared-profile review only; no dynamic stale-writer evidence or current DB generation was measured.",
            "Missing adapter/readiness is blocked, not falsified, zero failures, positive_scoped, or awaiting user approval.",
            "Original D4 release, databases/runtime facts, and parent AV03 status remain unchanged."],
    }


def write_new(path, value):
    raw = (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return sha(raw)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args(argv)
    if not args.execute:
        print(json.dumps({"prepared_only": True, "method": "source_and_profile_readiness_review",
            "task_reads": 0, "task_writes": 0, "target_experiments_executed": 0,
            "network_calls": 0, "database_calls": 0, "vm_calls": 0}))
        return 0
    start = datetime.now(timezone.utc).isoformat()
    begin = time.monotonic()
    try:
        value = review(ROOT)
        require(time.monotonic() - begin <= 30, "REVIEW_WALL_TIME_LIMIT")
    except Exception as exc:
        value = {"schema": "d5-sp03-source-readiness-review/v1", "method": "source_and_profile_readiness_review",
            "result": "review_error", "error": getattr(exc, "code", type(exc).__name__),
            "dynamic_falsification": False, "target_experiments_executed": 0, "parent_av03_pass": False,
            "actual_metrics": {key: None for key in ("stale_commit_count", "late_observation_lost", "new_external_jobs", "unknown_restart_count", "false_external_stop_count", "current_writer_successes")}}
    output = ROOT / "runtime/d5/sp03/readiness" / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8])
    output.parent.mkdir(parents=True, exist_ok=True)
    regular(output.parent, directory=True)
    output.mkdir()
    value.update(started_at=start, finished_at=datetime.now(timezone.utc).isoformat(),
                 machine_elapsed_seconds=round(time.monotonic() - begin, 6), reviewer_sha256=sha(read(Path(__file__))))
    digest = write_new(output / "result.json", value)
    print(json.dumps({"result_path": str(output / "result.json"), "sha256": digest,
        "result": value["result"], "method": value["method"], "summary": value.get("summary"), "target_experiments_executed": 0}))
    return 2 if value["result"] == "blocked" else 1


if __name__ == "__main__":
    raise SystemExit(main())
