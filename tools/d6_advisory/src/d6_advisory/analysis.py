"""Approved external inventory analysis, pilot and bound retest; no target I/O."""
from __future__ import annotations

from collections import Counter
from copy import deepcopy
from pathlib import Path
import time
from uuid import uuid4

from . import __version__
from .inventory import load_inventory
from .matching import evaluate_advisory
from .osv import OSV, SourceFailure, digest, encoded, json_value, utc, write_new
from .runner import APPROVAL_SHA, RELEASE, dependencies, file_map, plain_file, protected, require

VALUES = ("命中", "未命中", "无法判定", "未执行")
PILOT_NAMES = ("annotated-types", "asgiref", "attrs", "babel", "bcrypt", "bleach",
               "blessed", "boto3", "botocore", "django")


def result_kind(mode):
    require(mode in {"calibrate", "analyze", "boundary"}, "D6_MODE_UNSUPPORTED")
    return {"calibrate": "calibration", "analyze": "analysis", "boundary": "boundary"}[mode]


def persist_and_finalize(folder, result, baseline_raw, exporter):
    # A failed presentation must not discard completed analysis facts.
    write_new(folder / "analysis-observation.json", encoded(result))
    return exporter(folder, result, baseline_raw)


def within(base, path):
    path = Path(path).absolute()
    require(".." not in path.parts, "EVIDENCE_PATH_ESCAPE_DENIED")
    path.relative_to(Path(base).absolute())
    for part in (path, *path.parents):
        require(not part.is_symlink() and not part.is_junction(), "EVIDENCE_LINK_DENIED")
    return path


def positive_evidence(root, path, baseline_raw):
    path = within(root / "runtime/d6/positive", path)
    raw = plain_file(path)
    value = json_value(raw)
    require(value.get("tool_version") == __version__ and value.get("initial_gate_only") is True
            and value.get("source_available") is True and value.get("responsibility_retained") is False
            and value.get("oracle", {}).get("positive_established") is True, "SAME_VERSION_POSITIVE_REQUIRED")
    require(plain_file(path.parent / "tool-baseline.json") == baseline_raw, "POSITIVE_TOOL_BASELINE_MISMATCH")
    require(plain_file(path.parent / "oracle.json") == plain_file(RELEASE / "oracles/django-initial-v1.json"),
            "POSITIVE_ORACLE_MISMATCH")
    return value, raw, path


def validated_limits(root, path, inventory, positive_raw):
    path = within(root / "runtime/d6/calibration", path)
    raw = plain_file(path)
    limits = json_value(raw)
    require(limits.get("schema") == "d6-calibrated-batch-limits/v1"
            and limits.get("tool_version") == __version__
            and limits.get("positive_result_sha256") == digest(positive_raw), "CALIBRATED_LIMITS_REQUIRED")
    require(limits.get("source_files") ==
            {name: digest(data) for name, data in inventory["raw_files"].items()}, "CALIBRATED_INPUT_CHANGED")
    result_path = within(root / "runtime/d6/analyses", root / limits["calibration_result_ref"])
    calibration_raw = plain_file(result_path, 16 * 1024 * 1024)
    require(digest(calibration_raw) == limits["calibration_result_sha256"], "CALIBRATION_RESULT_CHANGED")
    calibration = json_value(calibration_raw)
    require(calibration.get("kind") == "calibration" and calibration.get("batch_state") == "completed"
            and calibration.get("tool_version") == __version__ and not calibration.get("source_failures")
            and calibration.get("coverage", {}).get("selected_components") == 10
            and all(row.get("query_complete") is True and row.get("queried") is True
                    for row in calibration["components"]), "TEN_COMPLETE_COMPONENT_MEASUREMENTS_REQUIRED")
    require([row["name"] for row in calibration["components"]] == list(PILOT_NAMES), "FIXED_PILOT_SELECTION_REQUIRED")
    require(type(limits.get("component_limit")) is int and limits["component_limit"] >= len(inventory["components"])
            and type(limits.get("total_seconds")) in {int, float} and 0 < limits["total_seconds"] <= 24 * 3600,
            "FINITE_MEASURED_BATCH_CAP_REQUIRED")
    return limits, raw


def package_summary(evaluations, query_complete):
    statuses = [item["evaluation"]["status"] for item in evaluations]
    if "match" in statuses:
        return "命中", ["ACTIVE_ADVISORY_MATCH"]
    if not query_complete or "undetermined" in statuses:
        return "无法判定", ["CANDIDATE_OR_QUERY_UNRESOLVED"]
    return "未命中", ["NO_ACTIVE_ADVISORY_MATCH_IN_COMPLETE_QUERY"]


def source_ref(folder, component_id, label, pointer):
    relative = "queries/" + component_id + "/" + label
    meta = json_value(plain_file(folder / relative / "response.json"))
    request = json_value(plain_file(folder / relative / "request.json"))
    return {"path": relative + "/" + meta["body_ref"], "pointer": pointer,
            "sha256": meta["sha256"], "queried_at": request["started_at"],
            "response_finished_at": meta["finished_at"]}


def save_advisory(folder, component, advisory, sources):
    identifier = advisory["id"]
    relative = ("advisories/" + component["component_id"] + "-" + digest(identifier.encode())[:20]
                + "-" + digest(encoded(sources))[:12] + ".json")
    enriched = [{**item, "published": advisory.get("published"), "modified": advisory.get("modified"),
                 "withdrawn": advisory.get("withdrawn")} for item in sources]
    write_new(folder / relative, encoded({"schema": "d6-extracted-advisory/v1",
              "extracted_not_original_response": True, "advisory": advisory, "source_refs": enriched}))
    return {"id": identifier, "aliases": advisory.get("aliases", []), "record_ref": relative,
            "source_refs": enriched, "evaluation": evaluate_advisory(component["name"], component["version"], advisory)}


def advisory_groups(advisories):
    """Only source-declared aliases join IDs; raw records are never discarded."""
    parent = {}
    def find(item):
        parent.setdefault(item, item)
        while parent[item] != item:
            parent[item] = parent[parent[item]]
            item = parent[item]
        return item
    for row in advisories:
        identity = find(row["id"])
        aliases = row.get("aliases", [])
        if not isinstance(aliases, list):
            continue
        for alias in aliases:
            if isinstance(alias, str) and 0 < len(alias) <= 200:
                parent[find(alias)] = find(identity)
    groups = {}
    for row in advisories:
        groups.setdefault(find(row["id"]), []).append(row["id"])
    return [sorted(value) for value in groups.values()]


def analyze_component(folder, row, batch_deadline, expected_id=None):
    begin = time.monotonic()
    client = OSV(folder / "queries" / row["component_id"])
    client.deadline = min(client.deadline, batch_deadline)
    row.update(queried=True, query_complete=False, advisories=[], source_failures=[])
    expected = None
    try:
        query = client.query(row["name"], row["version"])
        write_new(folder / "queries" / row["component_id"] / "query-index.json", encoded({
            "schema": "d6-query-index/v1", "complete": query["complete"], "pages": query["pages"],
            "candidate_ids": sorted(query["advisories"])}))
        for identifier, advisory in query["advisories"].items():
            if time.monotonic() >= client.deadline:
                raise SourceFailure("COMPONENT_PROCESSING_TIME_LIMIT", query["pages"][-1]["label"])
            page = next(item for item in query["pages"] if identifier in item["advisory_ids"])
            pointer = "/vulns/" + str(page["advisory_ids"].index(identifier))
            refs = [source_ref(folder, row["component_id"], page["label"], pointer)]
            if not isinstance(advisory.get("affected"), list) and advisory.get("withdrawn") is None:
                label = "detail-" + digest(identifier.encode())[:20]
                advisory = client.detail(identifier, label=label)
                refs.append(source_ref(folder, row["component_id"], label, ""))
                if not isinstance(advisory.get("affected"), list) and advisory.get("withdrawn") is None:
                    raise SourceFailure("DETAIL_AFFECTED_MISSING", label)
            item = save_advisory(folder, row, advisory, refs)
            row["advisories"].append(item)
            if expected_id == identifier:
                expected = item
        if expected_id is not None:
            label = "boundary-expected-detail"
            detail = client.detail(expected_id, label=label)
            fresh_expected = save_advisory(folder, row, detail,
                [source_ref(folder, row["component_id"], label, "")])
            if expected is not None and expected["evaluation"]["status"] != fresh_expected["evaluation"]["status"]:
                raise SourceFailure("BOUNDARY_QUERY_DETAIL_CONFLICT", label)
            expected = fresh_expected
            # The dedicated retest record is evidence, not an invented query hit.
            row["expected_advisory_detail"] = expected
        if time.monotonic() >= client.deadline:
            raise SourceFailure("COMPONENT_PROCESSING_TIME_LIMIT", query["pages"][-1]["label"])
        row["query_complete"] = True
        row["conclusion"], row["reasons"] = package_summary(row["advisories"], True)
        row["queried_advisory_alias_groups"] = advisory_groups(row["advisories"])
        row["matched_advisory_alias_groups"] = advisory_groups(
            [item for item in row["advisories"] if item["evaluation"]["status"] == "match"])
    except SourceFailure as exc:
        row["conclusion"] = "命中" if any(item["evaluation"]["status"] == "match" for item in row["advisories"]) else "无法判定"
        row["reasons"] = ["SOURCE_UNAVAILABLE_OR_INCOMPLETE", exc.code]
        row["source_failures"].append({"component_id": row["component_id"], "code": exc.code,
                                       "exchange_ref": exc.exchange_ref})
    row["network_refs"] = ["queries/" + row["component_id"] + "/" + item["label"] + "/response.json"
                           for item in client.exchanges]
    row["elapsed_seconds"] = time.monotonic() - begin
    return [{"component_id": row["component_id"], **item} for item in client.exchanges], expected


def execute_analysis(root, input_folder, mode, positive_path, limits_path=None):
    from .reporting import finalize_bundle
    root = Path(root).absolute()
    input_folder = within(root / "runtime/d6/inputs", input_folder)
    approval = plain_file(root / "runtime/d6/approvals/d6-v1/confirmation.json")
    require(digest(approval) == APPROVAL_SHA, "EXPLICIT_D6_APPROVAL_REQUIRED")
    baseline_raw = plain_file(root / ("runtime/d6/baselines/d6-advisory-" + __version__ + ".json"))
    require(file_map(RELEASE) == json_value(baseline_raw)["files"], "D6_RELEASE_CHANGED")
    runtime = dependencies()
    originals = protected(root)
    positive, positive_raw, positive_path = positive_evidence(root, positive_path, baseline_raw)
    inventory = load_inventory(input_folder)
    if mode == "calibrate":
        selected = []
        for name in PILOT_NAMES:
            matches = [row for row in inventory["components"] if row["name"] == name]
            require(len(matches) == 1 and matches[0]["status"] == "eligible", "FIXED_PILOT_COMPONENT_NOT_ELIGIBLE")
            selected.append(matches[0])
        limits = {"schema": "d6-pilot-limits/v1", "component_limit": 10,
                  "total_seconds": 10 * 90, "basis": "10 fixed packages; existing per-component 90s only",
                  "formal_batch_limits_frozen": False}
        limits_raw = encoded(limits)
    elif mode == "analyze":
        require(limits_path is not None, "MEASURED_LIMITS_REQUIRED")
        limits, limits_raw = validated_limits(root, limits_path, inventory, positive_raw)
        selected = inventory["components"]
    elif mode == "boundary":
        require(len(inventory["components"]) == 1, "ONE_BOUNDARY_COMPONENT_REQUIRED")
        selected = inventory["components"]
        require(selected[0]["status"] == "eligible" and selected[0]["name"] == positive["component"]["name"]
                and selected[0]["version"] == json_value(plain_file(RELEASE / "oracles/django-initial-v1.json"))["expected_range"]["fixed"],
                "EXACT_BOUNDARY_INPUT_REQUIRED")
        limits = {"schema": "d6-boundary-limits/v1", "component_limit": 1, "total_seconds": 90}
        limits_raw = encoded(limits)
    else:
        raise ValueError("D6_MODE_UNSUPPORTED")
    folder = root / "runtime/d6/analyses" / (utc().replace(":", "").replace("+", "_") + "-" + mode + "-" + uuid4().hex[:8])
    folder.mkdir(parents=True, exist_ok=False)
    (folder / "input").mkdir()
    (folder / "advisories").mkdir()
    (folder / "queries").mkdir()
    for name, data in inventory["raw_files"].items():
        target = folder / "input" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        write_new(target, data)
    write_new(folder / "approval.json", approval)
    write_new(folder / "positive-result.json", positive_raw)
    write_new(folder / "limits.json", limits_raw)
    inventory_fact = {key: value for key, value in inventory.items() if key != "raw_files"}
    write_new(folder / "inventory.json", encoded(inventory_fact))
    started, begin = utc(), time.monotonic()
    deadline = begin + limits["total_seconds"]
    write_new(folder / "started.json", encoded({"started_at": started, "kind": mode,
              "input_file_sha256": {name: digest(data) for name, data in inventory["raw_files"].items()},
              "original_releases": originals, "actual_runtime": runtime, "limits": limits}))
    rows = []
    for source in selected:
        row = deepcopy(source)
        row["source_refs"] = [{**ref, "path": "input/" + ref["path"]} for ref in row["source_refs"]]
        row.update(conclusion="未执行", queried=False, query_complete=False, advisories=[])
        rows.append(row)
    result = {"schema": "d6-advisory-analysis/v1", "analysis_id": folder.name,
              "kind": result_kind(mode),
              "tool_version": __version__, "started_at": started,
              "project_ref": inventory["project_ref"], "snapshot_ref": inventory["snapshot_ref"],
              "native_platform_run": False, "independently_reviewed": False,
              "target_access_count": 0, "quality_statistics_included": False,
              "project_total_dependencies": None, "components": rows,
              "limits": limits, "batch_state": "completed", "source_failures": [],
              "network_exchanges": [], "responsibility_retained": False,
              "positive_result_ref": str(positive_path.relative_to(root)),
              "positive_result_sha256": digest(positive_raw), "input_coverage": inventory["coverage"]}
    expected_id = positive["oracle"]["expected_advisory_id"] if mode == "boundary" else None
    expected = None
    for index, row in enumerate(rows):
        if index >= limits["component_limit"] or time.monotonic() >= deadline:
            result["batch_state"] = "timebox_exhausted"
            break
        if row["status"] == "unknown":
            row["conclusion"] = "无法判定"
            continue
        if row["status"] == "unexecuted":
            row["conclusion"] = "未执行"
            continue
        exchanges, expected = analyze_component(folder, row, deadline, expected_id)
        result["network_exchanges"].extend(exchanges)
        result["source_failures"].extend(row.get("source_failures", []))
        if row.get("source_failures"):
            result["batch_state"] = "blocked"
            break
    result["responsibility_retained"] = any(
        item["helper"]["exit_confirmed"] is not True for item in result["network_exchanges"])
    if mode == "boundary":
        original_detail = positive_path.parent / "queries/expected-advisory-detail/response.raw"
        old_raw = plain_file(original_detail)
        write_new(folder / "baseline-specified-advisory.raw", old_raw)
        unchanged = expected is not None and any(ref["sha256"] == digest(old_raw) for ref in expected["source_refs"])
        established = (result["batch_state"] == "completed" and unchanged
                       and expected["evaluation"]["status"] == "excluded")
        result["retest"] = {"baseline_analysis_id": positive["analysis_id"],
            "baseline_result_ref": "positive-result.json", "baseline_result_sha256": digest(positive_raw),
            "advisory_id": expected_id, "baseline_version": positive["component"]["version"],
            "current_version": rows[0]["version"], "baseline_status": "match",
            "current_status": expected["evaluation"]["status"] if expected else "undetermined",
            "original_source_unchanged": unchanged, "expected_exclusion_established": established}
    counts = Counter(row["conclusion"] for row in rows)
    total_known = None if any(row["name"] is None for row in inventory["components"]) else len(inventory["components"])
    result["coverage"] = {"inventory_components": total_known, "N": total_known,
        "selected_components": len(rows), "unselected_components": len(inventory["components"]) - len(rows),
        "executed_components": sum(row["conclusion"] != "未执行" for row in rows),
        "conclusion_counts": {value: counts[value] for value in VALUES}}
    result.update(finished_at=utc(), elapsed_seconds=time.monotonic() - begin,
                  original_releases_after=protected(root))
    # Preserve facts before any report/ZIP consumer can fail. This does not
    # assert that delivery completed, and it never replaces an earlier fact.
    export = persist_and_finalize(folder, result, baseline_raw, finalize_bundle)
    export["analysis_result_path"] = str((folder / "result.json").relative_to(root))
    return export
