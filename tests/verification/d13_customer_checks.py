# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Verify a D13 customer projection against the preserved, fully checked run.

This is an offline evidence readback. The customer summary does not contain the
calibration originals; their frozen-rule verification happens on the internal
archive before any customer claim is accepted.
"""
from __future__ import annotations

import argparse
from collections import Counter
from copy import deepcopy
from datetime import datetime
import json
from pathlib import Path, PurePosixPath
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from verification import d13_package_checks as internal
from tools.delivery_guard.shape_scan import scan_public_zip

DEFAULT_SOURCE = Path("runtime/d13/runs/d13-20261026T123827Z-1c9c9b4e")
SOURCE_ARCHIVE_SHA256 = "49bf39dbe4c33d8acc15d5457114246b0ebef225e2e98fb1ac697f0d263b8b10"
CALIBRATION_STATEMENT = "客户包不包含完整校准原件；本摘要仅说明内部方法校准状态，与Flaskr目标结论无关，校准不计入目标覆盖。"
SUMMARY = "original/security/positive.json"
ANALYSIS = "original/security/analysis.json"
PROCESSES = "original/security/source-process-receipt.json"
BINDING = "original/inputs/source-binding.json"
CONTAINER = "original/tests/container-receipt.json"
EXCLUDED_EXACT = {
    "manifest.json", "original/tests/container-created.json",
    "original/tests/container-exited.json", "original/tests/container-absence.json",
    "original/tests/upstream-receipt.json", "original/tests/container.stdout",
}
CONTAINER_FIELDS = (
    "container_id", "image_id", "cleanup_state", "exit_confirmed",
    "actual_pid_after_exit", "actual_status", "removed", "container_exit_code",
    "started_at", "finished_at", "network_mode", "no_host_mounts", "no_published_ports",
)

CustomerError = internal.PackageError
require = internal.require
digest = internal.digest


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2,
                       allow_nan=False) + "\n").encode("utf-8")


def document(payload, name):
    require(name in payload, "CUSTOMER_REQUIRED_MEMBER_MISSING:" + name)
    return internal.object_json(payload[name], "CUSTOMER_JSON_INVALID:" + name)


def exclusion_category(name):
    if name.startswith("original/security/positive/"):
        return "internal_calibration"
    if name == "manifest.json":
        return "internal_manifest"
    if name in EXCLUDED_EXACT or name.startswith("original/tests/lifecycle/"):
        return "host_management"
    return None


def excluded(name):
    return exclusion_category(name) is not None


def calibration_commitment(source):
    names = [name for name in source if name == SUMMARY or name.startswith("original/security/positive/")]
    require(len(names) > 1, "INTERNAL_CALIBRATION_ORIGINALS_MISSING")
    return digest(encoded({name: digest(source[name]) for name in sorted(names)})), len(names)


def projected_security(value):
    value = deepcopy(value)
    require(value.pop("positive_established", None) is True, "INTERNAL_POSITIVE_NOT_ESTABLISHED")
    value["source_requests"] = 13
    value["source_request_scope"] = "target_only"
    value["internal_calibration_summary_ref"] = SUMMARY
    return value


def projected_processes(value, component_ids):
    value = deepcopy(value)
    value["exchanges"] = [row for row in value["exchanges"] if row["component_id"] in component_ids]
    for row in value["exchanges"]:
        require(isinstance(row.get("helper"), dict) and "argv" in row["helper"],
                "INTERNAL_EXCHANGE_HELPER_ARGV_MISSING")
        del row["helper"]["argv"]
    value["projection_kind"] = "customer_target_only"
    value["source_request_scope"] = "target_only"
    return value


def projected_container(source):
    receipt = document(source, CONTAINER)
    created = document(source, "original/tests/container-created.json")
    upstream = document(source, "original/tests/upstream-receipt.json")
    host = created["HostConfig"]
    result = {key: receipt[key] for key in CONTAINER_FIELDS}
    result.update({
        "schema": "customer-container-summary/v1",
        "source_kind": "internal_observation_projection",
        "runtime_identity": {key: upstream[key] for key in ("uid", "gid")},
        "isolation": {
            "user": created["Config"]["User"], "read_only_root": host["ReadonlyRootfs"],
            "network_mode": host["NetworkMode"], "cap_drop": host["CapDrop"],
            "no_new_privileges": "no-new-privileges:true" in host["SecurityOpt"],
            "nano_cpus": host["NanoCpus"], "memory_bytes": host["Memory"], "pids_limit": host["PidsLimit"],
        },
        "source_records": {name: digest(source["original/tests/" + name]) for name in (
            "container-created.json", "container-exited.json", "container-receipt.json",
            "container-absence.json", "upstream-receipt.json")},
        "observation_scope": "内部原件的交付摘录；客户包不包含宿主管理原件，不构成独立现场核验。",
    })
    return result


def removed_pointers(before, after, pointer=""):
    """List only removed source nodes, without treating rewritten values as removals."""
    output = []
    if isinstance(before, dict) and isinstance(after, dict):
        for key, value in before.items():
            child = pointer + "/" + key.replace("~", "~0").replace("/", "~1")
            if key not in after:
                output.append(child)
            else:
                output.extend(removed_pointers(value, after[key], child))
    elif isinstance(before, list) and isinstance(after, list):
        # Filtered exchange indexes are source indexes. Helper removals in kept
        # rows are compared by their component/label identity, not shifted index.
        if before and all(isinstance(row, dict) and "component_id" in row and "label" in row for row in before):
            later = {(row["component_id"], row["label"]): row for row in after}
            for index, row in enumerate(before):
                child = pointer + "/" + str(index)
                key = row["component_id"], row["label"]
                if key not in later:
                    output.append(child)
                else:
                    output.extend(removed_pointers(row, later[key], child))
        else:
            for index, value in enumerate(before):
                child = pointer + "/" + str(index)
                if index >= len(after):
                    output.append(child)
                else:
                    output.extend(removed_pointers(value, after[index], child))
    return sorted(output)


def expected_projection(source, archive_sha256):
    """Independently derive every structured rewrite from the original bytes."""
    delivery = document(source, "delivery.json")
    analysis = document(source, ANALYSIS)
    component_ids = {row["component_id"] for row in analysis["components"]}
    expected = {}
    for name in source:
        if excluded(name) or name == "report.md":
            continue
        if name == "delivery.json":
            value = deepcopy(delivery)
            value["security"] = projected_security(delivery["security"])
            value["audience"] = "customer"
            value["evidence_policy"] = "projected-customer-evidence/v1"
            expected[name] = value
        elif name == ANALYSIS:
            expected[name] = projected_security(analysis)
        elif name == BINDING:
            value = document(source, name)
            for key in ("source_root", "prior_preparation_ref", "binding_revision_reason"):
                require(key in value, "INTERNAL_BINDING_PROJECTION_SOURCE_MISSING")
                del value[key]
            value["source_location"] = "original/source"
            expected[name] = value
        elif name == PROCESSES:
            expected[name] = projected_processes(document(source, name), component_ids)
        elif name == CONTAINER:
            expected[name] = projected_container(source)
        elif name == SUMMARY:
            commitment, _count = calibration_commitment(source)
            expected[name] = {
                "schema": "internal-calibration-summary/v1", "established": True,
                "applies_to_target": False, "target_credit": 0,
                "internal_archive_sha256": archive_sha256,
                "original_summary_sha256": digest(source[name]),
                "calibration_evidence_sha256": commitment,
            }
        elif name.startswith("original/security/queries/") and name.endswith("/response.json"):
            value = document(source, name)
            require(isinstance(value.get("helper"), dict) and "argv" in value["helper"],
                    "INTERNAL_RESPONSE_HELPER_ARGV_MISSING")
            del value["helper"]["argv"]
            expected[name] = value
        else:
            expected[name] = source[name]
    return expected


def verify_projection(payload, source, archive_sha256):
    expected = expected_projection(source, archive_sha256)
    require(set(payload) == set(expected) | {"report.md", "provenance.json", "manifest.json"},
            "CUSTOMER_EXACT_PROJECTED_FILE_SET_MISMATCH")
    kinds = {}
    for name, value in expected.items():
        if isinstance(value, bytes):
            require(payload[name] == value, "CUSTOMER_RAW_BYTES_CHANGED:" + name)
            kinds[name] = "copy"
            continue
        actual = document(payload, name)
        if name == "delivery.json":
            presentation = actual.pop("presentation", None)
            require(isinstance(presentation, dict) and set(presentation) == {
                "version", "generated_at", "new_execution", "source_archive_sha256",
                "projection_manifest_ref", "source_batch_id"}, "CUSTOMER_PRESENTATION_FIELDS_INVALID")
            require(presentation["version"] == "0.1.0rc1" and presentation["new_execution"] is False
                    and presentation["source_archive_sha256"] == archive_sha256
                    and presentation["projection_manifest_ref"] == "provenance.json"
                    and presentation["source_batch_id"] == value["batch_id"], "CUSTOMER_PRESENTATION_BINDING_MISMATCH")
            try:
                generated = datetime.fromisoformat(presentation["generated_at"])
            except (ValueError, TypeError) as exc:
                raise CustomerError("CUSTOMER_PRESENTATION_TIME_INVALID") from exc
            require(generated.tzinfo is not None, "CUSTOMER_PRESENTATION_TIME_NOT_QUALIFIED")
        elif name == SUMMARY:
            statement = actual.pop("statement", None)
            require(statement == CALIBRATION_STATEMENT, "CALIBRATION_SUMMARY_STATEMENT_MISMATCH")
        require(encoded(actual) == encoded(value), "CUSTOMER_JSON_PROJECTION_MISMATCH:" + name)
        kinds[name] = ("calibration_summary" if name == SUMMARY else
                       "container_summary" if name == CONTAINER else "json_projection")
    return expected, kinds


def verify_provenance(payload, source, expected, kinds, source_result):
    provenance = document(payload, "provenance.json")
    require(set(provenance) == {"schema", "source_archive_sha256", "source_batch_id",
            "source_archive_members", "transformations", "excluded_members"}, "PROVENANCE_FIELDS_INVALID")
    require(provenance.get("schema") == "customer-evidence-projection/v1", "PROVENANCE_SCHEMA_INVALID")
    require(provenance.get("source_archive_sha256") == source_result["zip"]["archive_sha256"]
            and provenance.get("source_batch_id") == source_result["batch_id"]
            and type(provenance.get("source_archive_members")) is int
            and provenance["source_archive_members"] == len(source), "PROVENANCE_SOURCE_BINDING_MISMATCH")
    transforms = provenance.get("transformations")
    require(isinstance(transforms, list) and all(isinstance(row, dict) for row in transforms), "PROVENANCE_TRANSFORMATIONS_INVALID")
    transformed = {}
    for row in transforms:
        require(set(row) in ({"path", "kind", "source_member", "source_sha256", "output_sha256"},
                            {"path", "kind", "source_member", "source_sha256", "output_sha256", "removed_json_pointers"}),
                "PROVENANCE_TRANSFORMATION_FIELDS_INVALID")
        name = internal.member_name(row.get("path"))
        require(name not in transformed and name in payload and name not in {"manifest.json", "provenance.json"},
                "PROVENANCE_TRANSFORMATION_MEMBER_INVALID")
        transformed[name] = row
        require(row.get("output_sha256") == digest(payload[name]), "PROVENANCE_OUTPUT_DIGEST_MISMATCH:" + name)
        kind = "report_projection" if name == "report.md" else kinds[name]
        require(row.get("kind") == kind and row.get("source_member") == name
                and row.get("source_sha256") == digest(source[name]), "PROVENANCE_TRANSFORMATION_SOURCE_MISMATCH:" + name)
        if "removed_json_pointers" in row:
            removed = row["removed_json_pointers"]
            require(isinstance(removed, list) and all(isinstance(item, str) for item in removed)
                    and len(removed) == len(set(removed)), "PROVENANCE_REMOVED_POINTERS_INVALID")
            require(kind != "copy" or removed == [], "PROVENANCE_COPY_HAS_REMOVED_POINTERS")
            if kind == "json_projection":
                before = document(source, name)
                after = document(payload, name)
                require(sorted(removed) == removed_pointers(before, after), "PROVENANCE_REMOVED_POINTERS_MISMATCH:" + name)
    require(set(transformed) == set(payload) - {"manifest.json", "provenance.json"}, "PROVENANCE_COMPLETE_TRANSFORMATION_SET_MISMATCH")
    exclusions = provenance.get("excluded_members")
    require(isinstance(exclusions, list) and all(isinstance(row, dict) for row in exclusions), "PROVENANCE_EXCLUSIONS_INVALID")
    expected_exclusions = {}
    for name, raw in source.items():
        category = exclusion_category(name)
        if category is not None:
            expected_exclusions.setdefault(category, {})[name] = digest(raw)
    seen = set()
    for row in exclusions:
        category = row.get("category")
        require(set(row) == {"category", "member_count", "manifest_sha256"}
                and isinstance(category, str) and category not in seen
                and category in expected_exclusions, "PROVENANCE_EXCLUDED_GROUP_INVALID")
        seen.add(category)
        group = expected_exclusions[category]
        require(type(row["member_count"]) is int and row["member_count"] == len(group)
                and row["manifest_sha256"] == digest(encoded(group)), "PROVENANCE_EXCLUDED_SOURCE_DIGEST_MISMATCH")
    require(seen == set(expected_exclusions), "PROVENANCE_COMPLETE_EXCLUDED_SET_MISMATCH")
    return {"transformations": len(transformed), "excluded_groups": len(seen),
            "excluded_members": sum(len(group) for group in expected_exclusions.values()),
            "source_commitment_verified": True}


def verify_semantics(root, folder, payload, source, source_result):
    delivery = document(payload, "delivery.json")
    security = delivery["security"]
    require(delivery["native_platform_run"] is False and delivery["formal_verdict"] is None,
            "CUSTOMER_EXTERNAL_EXECUTION_BOUNDARY_CHANGED")
    require(security == document(payload, ANALYSIS), "CUSTOMER_ANALYSIS_DELIVERY_MISMATCH")
    require(delivery["quality"]["counts"] == {"passed": 24, "failed": 0, "errors": 0, "skipped": 0, "total": 24},
            "CUSTOMER_QUALITY_COUNT_MISMATCH")
    quality = internal.quality_check(root, delivery, payload)
    require(quality == source_result["quality"], "CUSTOMER_QUALITY_ORIGINAL_FACT_MISMATCH")
    components = security["components"]
    require(len(components) == 13 and len({row["component_id"] for row in components}) == 13,
            "CUSTOMER_PROJECT_COMPONENT_COUNT_MISMATCH")
    roles = Counter(role for row in components for role in row["roles"])
    require(dict(roles) == security["roles"] == {"runtime": 7, "test": 5, "tooling": 1}, "CUSTOMER_COMPONENT_ROLE_COUNT_MISMATCH")
    require(security["counts"] == {"matched": 1, "not_matched": 12, "inconclusive": 0, "not_executed": 0},
            "CUSTOMER_SECURITY_COUNT_MISMATCH")
    internal.security_check(delivery)
    exchanges = document(payload, PROCESSES)["exchanges"]
    require(len(exchanges) == security["source_requests"] == 13
            and source_result["source_processes"]["exchanges"] == 15
            and source_result["source_processes"]["positive_exchanges"] == 2,
            "CUSTOMER_PROJECT_AND_CALIBRATION_REQUEST_COUNT_MISMATCH")
    response_names = {name for name in payload if name.startswith("original/security/queries/") and name.endswith("/response.json")}
    expected_names = {"original/security/" + ref for row in components for ref in row["network_refs"]}
    require(response_names == expected_names and len(response_names) == 13, "CUSTOMER_PROJECT_EXCHANGE_SET_MISMATCH")
    refs = set()
    for row in components:
        for ref in row["network_refs"]:
            name = "original/security/" + ref
            meta = document(payload, name)
            parent = str(PurePosixPath(name).parent) + "/"
            require("argv" not in meta["helper"] and meta["helper"]["exit_confirmed"] is True,
                    "CUSTOMER_HELPER_PROJECTION_INVALID")
            require(meta["sha256"] == digest(payload[parent + "response.raw"])
                    and meta["bytes"] == len(payload[parent + "response.raw"]), "CUSTOMER_RAW_RESPONSE_DIGEST_MISMATCH")
            projected = {"component_id": row["component_id"], "label": PurePosixPath(name).parts[-2], **meta}
            require(projected in exchanges, "CUSTOMER_SOURCE_PROCESS_EXCHANGE_MISMATCH")
            refs.add(name)
    report = payload["report.md"].decode("utf-8-sig")
    require("客户包" in report and ("不包含" in report or "未包含" in report)
            and "原件" in report and ("校准" in report or "正例" in report), "CUSTOMER_REPORT_CALIBRATION_LIMITATION_MISSING")
    counts = delivery["quality"]["counts"]
    require(f"{counts['passed']}通过、{counts['failed']}失败、{counts['errors']}错误、{counts['skipped']}跳过，共{counts['total']}条JUnit记录" in report,
            "CUSTOMER_REPORT_TEST_COUNTS_MISMATCH")
    labels = {"matched": "命中", "not_matched": "未命中", "inconclusive": "无法判定", "not_executed": "未执行"}
    for role, label in (("runtime", "应用运行依赖"), ("test", "测试依赖"), ("tooling", "测试环境工具链")):
        rows = [row for row in components if role in row["roles"]]
        expected_row = "| " + " | ".join([label, str(len(rows)), *[
            str(sum(row["status"] == state for row in rows)) for state in internal.SECURITY_STATES]]) + " |"
        require(expected_row in report, "CUSTOMER_REPORT_ROLE_COUNTS_MISMATCH")
    for row in components:
        expected_row = f"| {row['name']} | {row['version']} | {', '.join(row['roles'])} | {labels[row['status']]} |"
        require(expected_row in report, "CUSTOMER_REPORT_COMPONENT_CONCLUSION_MISMATCH")
    require("本项目实际查询13次，13个组件" in report and delivery["target"]["revision"] in report,
            "CUSTOMER_REPORT_TARGET_OR_REQUEST_COUNT_MISMATCH")
    for row in security["source_review"]:
        require(all(value in report for value in (row["id"], row["title"], row["observation"], row["recommendation"])),
                "CUSTOMER_REPORT_SOURCE_REVIEW_MISMATCH")
        for reference in row["references"]:
            require(f"[{reference['path']}](original/source/{reference['path']}) 第{reference['line']}行" in report,
                    "CUSTOMER_REPORT_SOURCE_REVIEW_REFERENCE_MISMATCH")
    reports = internal.reports_check(folder, payload)
    return {"quality": quality, "security": {"components": 13, "roles": dict(roles),
            "counts": security["counts"], "project_exchanges": len(refs),
            "internal_exchanges": 15, "internal_calibration_exchanges": 2}, "reports": reports}


def check(root, folder, archive_path=None, source_folder=None, source_archive=None):
    root = internal.no_reparse(root).resolve()
    folder = internal.no_reparse(folder).resolve()
    source_folder = internal.no_reparse(source_folder or root / DEFAULT_SOURCE).resolve()
    archive_path = Path(archive_path) if archive_path is not None else Path(str(folder) + ".zip")
    source_archive = Path(source_archive) if source_archive is not None else Path(str(source_folder) + ".zip")
    # This full check reopens query/detail/calibration originals and frozen rules.
    # A previously saved "passed" JSON or a customer digest cannot replace it.
    source_result = internal.check(root, source_folder, source_archive)
    require(source_result.get("passed") is True, "INTERNAL_SOURCE_PACKAGE_NOT_VERIFIED")
    require(source_result["zip"]["archive_sha256"] == SOURCE_ARCHIVE_SHA256
            and source_result["batch_id"] == DEFAULT_SOURCE.name, "INTERNAL_APPROVED_ARCHIVE_COMMITMENT_MISMATCH")
    source = internal.payload_from_folder(source_folder)
    payload = internal.payload_from_folder(folder)
    manifest = internal.manifest_check(payload)
    manifest_document = document(payload, "manifest.json")
    require(set(manifest_document) == {"schema", "files", "file_count", "payload_bytes"}
            and manifest_document["schema"] == "project-check-manifest/v1"
            and all(set(row) == {"path", "sha256", "bytes"} for row in manifest_document["files"]),
            "CUSTOMER_MANIFEST_FIELDS_INVALID")
    archive = internal.zip_check(payload, archive_path)
    portability = scan_public_zip(archive_path)
    require(portability.get("archive_sha256") == archive["archive_sha256"], "CUSTOMER_PORTABILITY_ARCHIVE_DIGEST_MISMATCH")
    require(portability.get("portability_passed") is True and portability.get("findings") == [],
            "CUSTOMER_JSON_HOST_PATH_OR_SHAPE_DENIED")
    for name in payload:
        require("positive" not in PurePosixPath(name).parts and "gate-django" not in name.lower()
                and not name.startswith("original/execution/") and not name.lower().endswith(".zip"),
                "CUSTOMER_INTERNAL_MATERIAL_PRESENT")
    expected, kinds = verify_projection(payload, source, source_result["zip"]["archive_sha256"])
    provenance = verify_provenance(payload, source, expected, kinds, source_result)
    semantics = verify_semantics(root, folder, payload, source, source_result)
    commitment, calibration_files = calibration_commitment(source)
    return {"schema": "d13-customer-package-check/v1", "passed": True,
            "folder": str(folder), "archive": str(archive_path), "batch_id": source_result["batch_id"],
            "manifest": manifest, "zip": archive, "portability": portability,
            "provenance": provenance, **semantics,
            "internal_source": {"archive_sha256": source_result["zip"]["archive_sha256"],
                "archive_files": source_result["zip"]["archive_files"], "recomputed_package_check": True,
                "calibration_evidence_sha256": commitment, "calibration_originals": calibration_files,
                "full_calibration_originals_present_in_customer_package": False},
            "limitation": "客户包只含内部校准结论与摘要，未包含完整校准原件；本次先离线复核保留的内部原包，再核客户投影关联。无新增目标执行、来源查询或独立现场复核。"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--folder", type=Path, required=True)
    parser.add_argument("--zip", dest="archive", type=Path)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--source-zip", type=Path)
    args = parser.parse_args()
    try:
        result = check(args.root, args.folder, args.archive, args.source, args.source_zip)
    except (OSError, ValueError, KeyError, TypeError, UnicodeError, zipfile.BadZipFile) as exc:
        result = {"schema": "d13-customer-package-check/v1", "passed": False,
                  "error": type(exc).__name__ + ":" + str(exc)}
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
