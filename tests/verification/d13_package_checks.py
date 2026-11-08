"""Read back one D13 delivery folder and its ZIP without executing a target.

The frozen RC7 pure JUnit observer is the only reused interpreter. Package
agreement is evidence integrity, not a new native run or formal verdict.
"""
from __future__ import annotations

import argparse
import base64
from collections import Counter
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import sys
import types
from urllib.parse import unquote, urlsplit
import zipfile


RC7_OBSERVER = "releases/platform-0.4.0rc7/src/quality_platform/d4_junit.py"
RC7_BASELINE = "runtime/d4/baselines/platform-0.4.0rc7.json"
RC7_BASELINE_SHA256 = "8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53"
D6_BASELINE = "runtime/d6/baselines/d6-advisory-0.1.0rc4.json"
D6_BASELINE_SHA256 = "7fe6cb719b50118183b5617478700fd55e6f965b665b3d004a0e7e6e94880797"
SHA = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
REVISION = re.compile(r"[0-9a-fA-F]{40}\Z", re.ASCII)
LINK = re.compile(r"!?\[[^\]]*\]\((<[^>]+>|[^)\s]+)(?:\s+[^)]*)?\)")
REFERENCE_LINK = re.compile(r"(?m)^ {0,3}\[[^\]]+\]:\s*(<[^>]+>|\S+)")
SECURITY_STATES = ("matched", "not_matched", "inconclusive", "not_executed")


class PackageError(ValueError):
    pass


def no_reparse(path):
    path = Path(path).absolute()
    for candidate in [*reversed(path.parents), path]:
        try:
            metadata = candidate.lstat()
        except FileNotFoundError:
            continue
        require(not candidate.is_symlink() and not getattr(metadata, "st_file_attributes", 0) & 0x400, "SYMLINK_OR_REPARSE_PATH_DENIED")
    return path


def require(value, code):
    if not value:
        raise PackageError(code)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def member_name(name):
    require(isinstance(name, str) and bool(name) and "\\" not in name, "INVALID_MEMBER_PATH")
    relative = PurePosixPath(name)
    require(not relative.is_absolute() and all(part not in {"", ".", ".."} and ":" not in part for part in name.split("/")), "UNSAFE_MEMBER_PATH")
    require("private" not in (part.lower() for part in relative.parts), "PRIVATE_MEMBER_DENIED")
    return name


def payload_from_folder(folder):
    no_reparse(folder)
    require(folder.is_dir() and not folder.is_symlink(), "ORDINARY_PACKAGE_FOLDER_REQUIRED")
    payload = {}
    for parent, directories, filenames in os.walk(folder, followlinks=False):
        require(all(name.lower() != "private" for name in directories), "PRIVATE_DIRECTORY_DENIED")
        for name in directories:
            no_reparse(Path(parent) / name)
        for name in sorted(filenames):
            path = Path(parent) / name
            no_reparse(path)
            relative = member_name(path.relative_to(folder).as_posix())
            require(path.is_file() and not path.is_symlink(), "ORDINARY_PACKAGE_FILE_REQUIRED")
            payload[relative] = path.read_bytes()
    return dict(sorted(payload.items()))


def object_json(raw, code):
    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, code + "_DUPLICATE_KEY")
            result[key] = value
        return result
    try:
        value = json.loads(raw, object_pairs_hook=unique_pairs)
    except (ValueError, UnicodeError) as exc:
        raise PackageError(code) from exc
    require(isinstance(value, dict), code)
    return value


def manifest_check(payload):
    require("manifest.json" in payload, "MANIFEST_MISSING")
    manifest = object_json(payload["manifest.json"], "MANIFEST_INVALID_JSON")
    entries = manifest.get("files")
    require(isinstance(entries, list), "MANIFEST_FILES_INVALID")
    seen = set()
    total_bytes = 0
    for entry in entries:
        require(isinstance(entry, dict), "MANIFEST_ENTRY_INVALID")
        name = member_name(entry.get("path"))
        require(name != "manifest.json" and name not in seen, "MANIFEST_DUPLICATE_OR_SELF_REFERENCE")
        seen.add(name)
        checksum, size = entry.get("sha256"), entry.get("bytes")
        require(isinstance(checksum, str) and SHA.fullmatch(checksum) is not None, "MANIFEST_SHA256_INVALID")
        require(type(size) is int and size >= 0, "MANIFEST_SIZE_INVALID")
        require(name in payload, "MANIFEST_MEMBER_MISSING:" + name)
        require(digest(payload[name]) == checksum and len(payload[name]) == size, "MANIFEST_MEMBER_BYTES_CHANGED:" + name)
        total_bytes += size
    require(seen == set(payload) - {"manifest.json"}, "MANIFEST_COMPLETE_FILE_SET_MISMATCH")
    for field in ("file_count",):
        if field in manifest:
            require(type(manifest[field]) is int and manifest[field] == len(seen), "MANIFEST_FILE_COUNT_MISMATCH")
    for field in ("payload_bytes", "total_bytes"):
        if field in manifest:
            require(type(manifest[field]) is int and manifest[field] == total_bytes, "MANIFEST_BYTE_COUNT_MISMATCH")
    return {"listed_files": len(seen), "listed_bytes": total_bytes, "manifest_sha256": digest(payload["manifest.json"])}


def zip_check(payload, archive_path):
    no_reparse(archive_path)
    require(archive_path.is_file() and not archive_path.is_symlink(), "ZIP_MISSING_OR_NOT_ORDINARY")
    with zipfile.ZipFile(archive_path) as archive:
        entries = archive.infolist()
        names = [entry.filename for entry in entries]
        require(len(names) == len(set(names)), "ZIP_DUPLICATE_MEMBERS")
        require(all(not entry.is_dir() for entry in entries), "ZIP_UNEXPECTED_DIRECTORY_MEMBER")
        require(set(names) == set(payload), "ZIP_FOLDER_FILE_SET_MISMATCH")
        for entry in entries:
            member_name(entry.filename)
            require((entry.external_attr >> 16) & 0o170000 != 0o120000, "ZIP_SYMLINK_DENIED")
            require(archive.read(entry) == payload[entry.filename], "ZIP_FOLDER_BYTES_MISMATCH:" + entry.filename)
    return {"archive_sha256": digest(archive_path.read_bytes()), "archive_files": len(payload)}


def load_observer(root):
    path = root / RC7_OBSERVER
    no_reparse(path)
    no_reparse(root / RC7_BASELINE)
    require(path.is_file() and not path.is_symlink(), "FROZEN_RC7_OBSERVER_MISSING")
    baseline_raw = (root / RC7_BASELINE).read_bytes()
    require(digest(baseline_raw) == RC7_BASELINE_SHA256, "APPROVED_RC7_BASELINE_CHANGED")
    baseline = object_json(baseline_raw, "RC7_BASELINE_INVALID")
    raw = path.read_bytes()
    require(baseline.get("schema") == "project-portability-baseline/v1" and baseline.get("files", {}).get("src/quality_platform/d4_junit.py") == digest(raw), "FROZEN_RC7_OBSERVER_CHANGED")
    name = "d13_frozen_rc7_junit"
    module = types.ModuleType(name)
    module.__file__ = str(path)
    sys.modules[name] = module
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module.observe_pytest, digest(raw)


def original_reference(name, payload, code):
    name = member_name(name)
    require(name.startswith("original/") and name in payload, code)
    return name


def quality_check(root, delivery, payload):
    quality = delivery.get("quality")
    require(isinstance(quality, dict) and quality.get("method") == "upstream-pytest", "QUALITY_METHOD_INVALID")
    junit_ref = original_reference(quality.get("junit_ref"), payload, "JUNIT_ORIGINAL_MISSING")
    original_reference(quality.get("log_ref"), payload, "TEST_LOG_ORIGINAL_MISSING")
    observation_name = "original/tests/observation.json"
    recorded = object_json(payload[observation_name], "OBSERVATION_INVALID") if observation_name in payload else None
    require(recorded is not None or "exit_code" in quality, "ORIGINAL_TEST_EXIT_MISSING")
    exit_code = recorded.get("exit_code") if recorded is not None else quality["exit_code"]
    exit_reason = recorded.get("exit_reason", "exited") if recorded is not None else quality.get("exit_reason", "exited")
    require(exit_code is None or type(exit_code) is int, "TEST_EXIT_CODE_INVALID")
    if "exit_code" in quality:
        require(quality["exit_code"] == exit_code and type(quality["exit_code"]) is type(exit_code), "QUALITY_EXIT_CODE_MISMATCH")
    if "exit_reason" in quality:
        require(quality["exit_reason"] == exit_reason, "QUALITY_EXIT_REASON_MISMATCH")
    observe, observer_sha256 = load_observer(root)
    observed = observe(exit_code, payload[junit_ref], exit_reason=exit_reason)
    if recorded is not None:
        require(recorded == observed, "RECORDED_OBSERVATION_DIFFERS_FROM_FROZEN_RECOMPUTATION")
    junit = observed.get("junit")
    counts = junit["counts"] if isinstance(junit, dict) else {"passed": 0, "failed": 0, "errors": 0, "skipped": 0, "records": 0}
    expected = {field: counts[field] for field in ("passed", "failed", "errors", "skipped")}
    expected["total"] = counts["records"]
    actual = quality.get("counts")
    require(isinstance(actual, dict) and all(type(actual.get(field)) is int and actual[field] == count for field, count in expected.items()), "QUALITY_JUNIT_COUNT_MISMATCH")
    expected_status = {"observed_consistent": "passed", "test_failures": "failed", "all_skipped": "not_executed", "no_tests": "not_executed"}.get(observed["tool_status"], "error")
    require(quality.get("status") == expected_status, "QUALITY_STATUS_EXIT_JUNIT_MISMATCH")
    return {"counts": expected, "exit_code": exit_code, "exit_reason": exit_reason,
            "status": expected_status, "tool_status": observed["tool_status"],
            "junit_sha256": digest(payload[junit_ref]), "frozen_observer": RC7_OBSERVER,
            "frozen_observer_sha256": observer_sha256}


def security_check(delivery):
    security = delivery.get("security")
    require(isinstance(security, dict) and security.get("method") == "project-dependency-advisory", "SECURITY_METHOD_INVALID")
    components = security.get("components")
    reviews = security.get("source_review")
    require(isinstance(components, list) and isinstance(reviews, list), "SECURITY_COMPONENTS_OR_REVIEW_INVALID")
    counter = Counter()
    for component in components:
        require(isinstance(component, dict) and component.get("status") in SECURITY_STATES, "SECURITY_COMPONENT_STATUS_INVALID")
        counter[component["status"]] += 1
    actual = security.get("counts")
    expected = {field: counter[field] for field in SECURITY_STATES}
    require(isinstance(actual, dict) and all(type(actual.get(field)) is int and actual[field] == count for field, count in expected.items()), "SECURITY_COMPONENT_COUNT_MISMATCH")
    require(all(isinstance(review, dict) for review in reviews), "SOURCE_REVIEW_ROW_INVALID")
    return {"component_counts": expected, "source_review_count": len(reviews)}


def required_json(payload, name):
    require(name in payload, "ORIGINAL_RECEIPT_MISSING:" + name)
    return object_json(payload[name], "ORIGINAL_RECEIPT_INVALID:" + name)


def decoded_original(value, expected, code):
    require(isinstance(value, str), code)
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as exc:
        raise PackageError(code) from exc
    require(raw == expected, code)


def source_and_cleanup_check(delivery, payload, quality):
    binding = required_json(payload, "original/inputs/source-binding.json")
    profile = required_json(payload, "original/inputs/profile.json")
    require(binding.get("profile_sha256") == digest(payload["original/inputs/profile.json"]), "SOURCE_PROFILE_BYTES_MISMATCH")
    for profile_key, target_key in (("revision", "revision"), ("repository", "repository"), ("subdirectory", "subdirectory"), ("target_id", "id")):
        require(profile.get(profile_key) == delivery["target"].get(target_key), "SOURCE_PROFILE_TARGET_BINDING_MISMATCH")
    original_review = required_json(payload, "original/inputs/source-review.json")
    require(original_review.get("observations") == delivery["security"]["source_review"]
            and original_review.get("revision") == delivery["target"]["revision"], "SOURCE_REVIEW_ORIGINAL_MISMATCH")
    executor = required_json(payload, "original/inputs/executor-baseline.json")
    require(executor.get("schema") == "d13-release-baseline/v1" and executor.get("version") == profile.get("version") == delivery.get("producer_version")
            and executor.get("files", {}).get("tools/d13_project_checks/profile.json") == digest(payload["original/inputs/profile.json"])
            and executor.get("files", {}).get("tools/d13_project_checks/review.json") == digest(payload["original/inputs/source-review.json"]), "EXECUTOR_PROFILE_OR_REVIEW_BASELINE_MISMATCH")
    source_files = binding.get("source_files")
    require(isinstance(source_files, dict) and bool(source_files), "SOURCE_FILE_MAP_MISSING")
    for name, checksum in source_files.items():
        member_name(name)
        require(isinstance(checksum, str) and SHA.fullmatch(checksum) is not None, "SOURCE_FILE_SHA256_INVALID")
    actual_source = {name.removeprefix("original/source/"): digest(raw)
                     for name, raw in payload.items() if name.startswith("original/source/")}
    require(actual_source == source_files, "SOURCE_FILE_SET_OR_BYTES_MISMATCH")
    canonical_source = (json.dumps(source_files, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")
    source_sha256 = digest(canonical_source)
    require(binding.get("source_sha256") == source_sha256 == delivery["target"]["source_sha256"], "SOURCE_MAP_DIGEST_MISMATCH")
    require(binding.get("source_revision") == delivery["target"]["revision"], "SOURCE_REVISION_BINDING_MISMATCH")
    image_id = binding.get("image_id")
    require(isinstance(image_id, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", image_id) is not None, "SOURCE_IMAGE_ID_INVALID")

    receipt_name = original_reference(delivery["quality"].get("container_receipt_ref"), payload, "CONTAINER_RECEIPT_REFERENCE_MISSING")
    require(receipt_name == "original/tests/container-receipt.json", "CONTAINER_RECEIPT_REFERENCE_UNSUPPORTED")
    receipt = required_json(payload, receipt_name)
    created = required_json(payload, "original/tests/container-created.json")
    exited = required_json(payload, "original/tests/container-exited.json")
    absence = required_json(payload, "original/tests/container-absence.json")
    upstream = required_json(payload, "original/tests/upstream-receipt.json")
    require(receipt.get("schema") == "d13-container-receipt/v1", "CONTAINER_RECEIPT_SCHEMA_INVALID")
    cid = receipt.get("container_id")
    require(isinstance(cid, str) and re.fullmatch(r"[0-9a-f]{64}", cid) is not None, "CONTAINER_ID_INVALID")
    require(receipt.get("image_id") == image_id and created.get("Image") == image_id and exited.get("Image") == image_id, "CONTAINER_IMAGE_BINDING_MISMATCH")
    require(created.get("Id") == cid == exited.get("Id"), "CONTAINER_INSPECT_ID_MISMATCH")
    require(receipt.get("native_platform_run") is False and delivery.get("cleanup_state") == "cleaned", "CONTAINER_OR_DELIVERY_BOUNDARY_INVALID")
    for inspect in (created, exited):
        config, host, state = inspect.get("Config"), inspect.get("HostConfig"), inspect.get("State")
        require(isinstance(config, dict) and isinstance(host, dict) and isinstance(state, dict), "CONTAINER_INSPECT_SHAPE_INVALID")
        mounts = inspect.get("Mounts")
        require(isinstance(mounts, list) and all(isinstance(mount, dict)
                and mount.get("Type") == "tmpfs" and mount.get("Destination") in {"/tmp", "/work/instance"}
                for mount in mounts), "HOST_OR_UNREGISTERED_MOUNT_PRESENT")
        require(config.get("User") == "65532:65532" and host.get("ReadonlyRootfs") is True
                and host.get("NetworkMode") == "none" and host.get("CapDrop") == ["ALL"]
                and host.get("Privileged") is False and host.get("Binds") in (None, [])
                and host.get("PortBindings") in (None, {})
                and type(host.get("Memory")) is int and host["Memory"] == 512 * 1024 * 1024
                and type(host.get("PidsLimit")) is int and host["PidsLimit"] == 64
                and type(host.get("NanoCpus")) is int and host["NanoCpus"] == 1_000_000_000
                and isinstance(host.get("SecurityOpt"), list) and "no-new-privileges:true" in host["SecurityOpt"], "ACTUAL_CONTAINER_BOUNDARY_MISMATCH")
    require(created["State"].get("Status") == "created" and created["State"].get("Running") is False
            and type(created["State"].get("Pid")) is int and created["State"]["Pid"] == 0, "INITIAL_CONTAINER_INSPECT_NOT_CREATED")
    state = exited["State"]
    require(state.get("Running") is False and type(state.get("Pid")) is int and state["Pid"] == 0
            and state.get("Status") == "exited" and type(state.get("ExitCode")) is int
            and type(state.get("OOMKilled")) is bool, "ACTUAL_CONTAINER_EXIT_NOT_CONFIRMED")
    require(receipt.get("cleanup_state") == "cleaned" and receipt.get("exit_confirmed") is True
            and type(receipt.get("actual_pid_after_exit")) is int and receipt["actual_pid_after_exit"] == state["Pid"]
            and receipt.get("actual_status") == state["Status"] and receipt.get("removed") is True
            and receipt.get("network_mode") == "none" and receipt.get("no_host_mounts") is True
            and receipt.get("no_published_ports") is True, "CONTAINER_CLEANUP_RECEIPT_MISMATCH")
    require(type(receipt.get("container_exit_code")) is int and receipt["container_exit_code"] == state["ExitCode"], "CONTAINER_EXIT_CODE_INSPECT_MISMATCH")
    stderr = absence.get("stderr")
    require(type(absence.get("exit_code")) is int and absence["exit_code"] == 1 and isinstance(stderr, str)
            and re.search(r"no such (?:object|container):\s*" + re.escape(cid) + r"(?:\s|$)", stderr, re.IGNORECASE) is not None,
            "CONTAINER_ABSENCE_NOT_CONFIRMED_FOR_ID")
    require(upstream.get("schema") == "d13-upstream-pytest-receipt/v1"
            and upstream.get("source_before") == source_files and upstream.get("source_after") == source_files,
            "UPSTREAM_SOURCE_CHANGED_OR_RECEIPT_INVALID")
    require(type(upstream.get("uid")) is int and upstream["uid"] == 65532
            and type(upstream.get("gid")) is int and upstream["gid"] == 65532, "ACTUAL_TEST_IDENTITY_MISMATCH")
    require("original/tests/container.stdout" in payload, "RAW_CONTAINER_STDOUT_MISSING")
    raw_upstream = object_json(payload["original/tests/container.stdout"], "RAW_UPSTREAM_RECEIPT_INVALID")
    require(raw_upstream == upstream, "UPSTREAM_RECEIPT_DIFFERS_FROM_RAW_CONTAINER_STDOUT")
    require("original/inputs/installed-environment.json" in payload, "INSTALLED_ENVIRONMENT_ORIGINAL_MISSING")
    installed = json.loads(payload["original/inputs/installed-environment.json"])
    require(isinstance(installed, list) and installed == upstream.get("distributions"), "INSTALLED_ENVIRONMENT_UPSTREAM_MISMATCH")
    component_inventory = [{field: component.get(field) for field in ("name", "version", "requires", "roles")}
                           for component in delivery["security"]["components"]]
    require(component_inventory == installed, "SECURITY_INSTALLED_COMPONENT_DENOMINATOR_MISMATCH")
    require("original/inputs/pypi-install-report.json" in payload, "INSTALL_REPORT_ORIGINAL_MISSING")
    decoded_original(upstream.get("install_report_b64"), payload["original/inputs/pypi-install-report.json"], "INSTALL_REPORT_UPSTREAM_BYTES_MISMATCH")
    for phase in ("collection", "test"):
        record = upstream.get(phase)
        require(isinstance(record, dict) and (record.get("exit_code") is None or type(record.get("exit_code")) is int), "UPSTREAM_PHASE_EXIT_INVALID")
        prefix = "original/tests/" + ("collection-" if phase == "collection" else "")
        for stream in ("stdout", "stderr"):
            name = prefix + stream + ".log"
            require(name in payload, "UPSTREAM_LOG_MISSING:" + name)
            decoded_original(record.get(stream + "_b64"), payload[name], "UPSTREAM_LOG_BYTES_MISMATCH:" + name)
    junit_ref = delivery["quality"]["junit_ref"]
    decoded_original(upstream.get("junit_b64"), payload[junit_ref], "UPSTREAM_JUNIT_BYTES_MISMATCH")
    require(upstream["test"].get("exit_code") == quality["exit_code"]
            and type(upstream["test"].get("exit_code")) is type(quality["exit_code"]), "UPSTREAM_TEST_EXIT_OBSERVATION_MISMATCH")
    require(delivery["quality"].get("collection_exit_code") == upstream["collection"].get("exit_code")
            and type(delivery["quality"].get("collection_exit_code")) is type(upstream["collection"].get("exit_code")), "UPSTREAM_COLLECTION_EXIT_MISMATCH")
    require(type(upstream["collection"].get("exit_code")) is int, "UPSTREAM_COLLECTION_EXIT_MISSING")
    require("deadline_exceeded" not in receipt or type(receipt["deadline_exceeded"]) is bool, "CONTAINER_DEADLINE_FACT_INVALID")
    reason = ("container_error" if receipt.get("deadline_exceeded") or state["OOMKilled"]
              or receipt["container_exit_code"] != upstream["test"]["exit_code"]
              or upstream["collection"]["exit_code"] != 0 else "exited")
    require(quality["exit_reason"] == reason and delivery["quality"].get("exit_reason") == reason, "UPSTREAM_CONTAINER_EXIT_REASON_MISMATCH")
    references = 0
    for review in delivery["security"]["source_review"]:
        refs = review.get("references")
        require(isinstance(refs, list) and bool(refs), "SOURCE_REVIEW_REFERENCES_MISSING")
        for ref in refs:
            require(isinstance(ref, dict), "SOURCE_REVIEW_REFERENCE_INVALID")
            name = member_name(ref.get("path"))
            require(name in source_files and "original/source/" + name in payload, "SOURCE_REVIEW_REFERENCE_FILE_MISSING")
            require(type(ref.get("line")) is int and 1 <= ref["line"] <= len(payload["original/source/" + name].splitlines()), "SOURCE_REVIEW_REFERENCE_LINE_INVALID")
            references += 1
    return {"source_files": len(source_files), "source_sha256": source_sha256,
            "source_revision": binding["source_revision"], "source_review_references": references,
            "container_id": cid, "image_id": image_id, "cleanup_state": "cleaned",
            "actual_exit_code": receipt["container_exit_code"], "exit_and_removal_confirmed_from_originals": True,
            "source_before_and_after_match": True, "identity": {"uid": upstream["uid"], "gid": upstream["gid"]}}


def source_process_check(root, delivery, payload):
    receipt = required_json(payload, "original/security/source-process-receipt.json")
    positive = required_json(payload, "original/security/positive.json")
    analysis = required_json(payload, "original/security/analysis.json")
    require(analysis == delivery["security"], "SECURITY_ANALYSIS_ORIGINAL_MISMATCH")
    require(receipt.get("schema") == "d13-source-process-receipt/v1"
            and receipt.get("all_helpers_exit_confirmed") is True and receipt.get("cleanup_state") == "cleaned"
            and receipt.get("responsibility_retained") is False, "SOURCE_PROCESS_CLEANUP_UNKNOWN")
    require(type(positive.get("established")) is bool and positive["established"] is analysis.get("positive_established")
            and positive.get("credit_toward_project_components") is False, "POSITIVE_GATE_PROJECTION_MISMATCH")
    gate = positive.get("component")
    require(isinstance(gate, dict), "POSITIVE_COMPONENT_ORIGINAL_MISSING")
    seen = set()

    def exchanges_for(row, prefix):
        require(isinstance(row.get("component_id"), str), "SOURCE_COMPONENT_ID_MISSING")
        refs = row.get("network_refs", [])
        require(isinstance(refs, list), "SOURCE_NETWORK_REFERENCES_INVALID")
        if row.get("status") in {"matched", "not_matched"}:
            require(row.get("queried") is True and bool(refs), "COMPONENT_QUERY_ORIGINAL_MISSING")
        if row.get("status") == "not_matched":
            require(row.get("query_complete") is True and row.get("source_failures") == [], "COMPLETE_COMPONENT_QUERY_ORIGINAL_MISSING")
        result = []
        for relative in refs:
            member_name(relative)
            parts = PurePosixPath(relative).parts
            require(len(parts) == 4 and parts[0] == "queries" and parts[1] == row["component_id"]
                    and re.fullmatch(r"[a-z0-9-]{1,64}", parts[2]) is not None and parts[3] == "response.json", "SOURCE_NETWORK_REFERENCE_BINDING_INVALID")
            name = prefix + relative
            require(name not in seen, "SOURCE_NETWORK_REFERENCE_DUPLICATE")
            seen.add(name)
            meta = required_json(payload, name)
            helper = meta.get("helper")
            require(meta.get("schema") == "d6-osv-response/v1" and isinstance(helper, dict)
                    and helper.get("exit_confirmed") is True and type(helper.get("started")) is bool
                    and type(helper.get("timed_out")) is bool and meta.get("raw_snapshot_only") is False,
                    "SOURCE_HELPER_EXIT_UNKNOWN_OR_INVALID")
            if helper["started"]:
                require(type(helper.get("pid")) is int and helper["pid"] > 0 and type(helper.get("exit_code")) is int, "SOURCE_HELPER_PROCESS_FACT_MISSING")
            else:
                require(helper.get("pid") is None and helper.get("exit_code") is None, "SOURCE_HELPER_NOT_STARTED_FACT_CONFLICT")
            parent = str(PurePosixPath(name).parent) + "/"
            require(meta.get("request_ref") == "request.json" and meta.get("body_ref") == "response.raw", "SOURCE_EXCHANGE_ORIGINAL_REFERENCE_INVALID")
            request = required_json(payload, parent + "request.json")
            body_name = parent + "response.raw"
            require(body_name in payload and type(meta.get("bytes")) is int and meta["bytes"] == len(payload[body_name])
                    and meta.get("sha256") == digest(payload[body_name]), "SOURCE_RESPONSE_BYTES_MISMATCH")
            require(request.get("schema") == "d6-osv-request/v1" and request.get("host") == meta.get("endpoint_host") == "api.osv.dev"
                    and request.get("port") == 443 and request.get("tls_verification") is True
                    and request.get("target_access") is False and request.get("retry") is False,
                    "SOURCE_REQUEST_BOUNDARY_INVALID")
            if request.get("path") == "/v1/query":
                query = request.get("body")
                require(request.get("method") == "POST" and isinstance(query, dict)
                        and query.get("package") == {"ecosystem": "PyPI", "name": row.get("name")}
                        and query.get("version") == row.get("version"), "SOURCE_QUERY_COMPONENT_BINDING_MISMATCH")
            else:
                require(request.get("method") == "GET" and request.get("body") is None and isinstance(request.get("path"), str)
                        and re.fullmatch(r"/v1/vulns/[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}", request["path"]) is not None, "SOURCE_DETAIL_REFERENCE_INVALID")
            worker_ref = meta.get("worker_result_ref")
            if worker_ref is not None:
                require(worker_ref == "worker-result.json", "SOURCE_WORKER_REFERENCE_INVALID")
                require(parent + worker_ref in payload, "SOURCE_WORKER_ORIGINAL_MISSING")
                try:
                    worker = object_json(payload[parent + worker_ref], "SOURCE_WORKER_ORIGINAL_INVALID")
                except PackageError:
                    require(meta.get("error") == "RPC_HELPER_RESULT_MISSING" and meta.get("status") is None
                            and meta.get("headers") == {}, "SOURCE_WORKER_RESPONSE_FACT_MISMATCH")
                    worker = None
                if worker is not None:
                    require((worker.get("schema") == "d6-osv-worker-result/v1" or meta.get("error") == "RPC_HELPER_RESULT_MISSING")
                            and worker.get("status") == meta.get("status") and worker.get("headers", {}) == meta.get("headers"), "SOURCE_WORKER_RESPONSE_FACT_MISMATCH")
            else:
                worker = None
                require(parent + "worker-result.json" not in payload, "SOURCE_WORKER_ORIGINAL_UNINDEXED")
            require(type(meta.get("body_complete")) is bool and meta["body_complete"] == (meta.get("error") is None), "SOURCE_RESPONSE_COMPLETENESS_CONFLICT")
            if meta["body_complete"]:
                require(worker is not None and helper["started"] is True and helper["timed_out"] is False
                        and helper["exit_code"] == 0 and worker.get("status") == 200 and worker.get("error") is None
                        and worker.get("body_complete") is True and worker.get("body_truncated") is False
                        and worker.get("declared_content_length") in (None, len(payload[body_name])), "SOURCE_SUCCESS_WITHOUT_COMPLETE_WORKER_ORIGINAL")
                object_json(payload[body_name], "SOURCE_SUCCESS_BODY_INVALID")
            if row.get("status") == "not_matched":
                require(meta["body_complete"] is True, "NOT_MATCHED_WITH_INCOMPLETE_RESPONSE")
            result.append({"component_id": row["component_id"], "label": parts[2], **meta})
        return result

    gate_exchanges = exchanges_for(gate, "original/security/positive/")
    require(positive.get("exchanges") == gate_exchanges, "POSITIVE_EXCHANGE_ORIGINAL_MISMATCH")
    baseline_raw = no_reparse(root / D6_BASELINE).read_bytes()
    require(digest(baseline_raw) == D6_BASELINE_SHA256, "APPROVED_D6_BASELINE_CHANGED")
    frozen = object_json(baseline_raw, "D6_BASELINE_INVALID")
    oracle_path = no_reparse(root / "releases/d6-advisory-0.1.0rc4/oracles/django-initial-v1.json")
    oracle_raw = oracle_path.read_bytes()
    require(frozen.get("files", {}).get("oracles/django-initial-v1.json") == digest(oracle_raw), "FROZEN_D6_ORACLE_CHANGED")
    oracle = object_json(oracle_raw, "D6_ORACLE_INVALID")
    require(positive.get("oracle") == oracle, "POSITIVE_ORACLE_ORIGINAL_MISMATCH")
    if positive["established"]:
        require(gate.get("queried") is True and gate.get("query_complete") is True and bool(gate_exchanges)
                and gate.get("source_failures") == [] and gate.get("name") == oracle["package"]["name"]
                and gate.get("version") == oracle["package"]["version"], "ESTABLISHED_POSITIVE_WITHOUT_COMPLETE_GATE_ORIGINALS")
        matcher_path = no_reparse(root / "releases/d6-advisory-0.1.0rc4/src/d6_advisory/matching.py")
        matcher_raw = matcher_path.read_bytes()
        require(frozen["files"].get("src/d6_advisory/matching.py") == digest(matcher_raw), "FROZEN_D6_MATCHER_CHANGED")
        matcher = types.ModuleType("d13_frozen_d6_matching")
        exec(compile(matcher_raw, str(matcher_path), "exec"), matcher.__dict__)
        expected_id = oracle["expected_advisory_id"]
        query_match, detail_match = False, False
        for exchange in gate_exchanges:
            parent = "original/security/positive/queries/" + gate["component_id"] + "/" + exchange["label"] + "/"
            require(exchange["body_complete"] is True, "ESTABLISHED_POSITIVE_HAS_INCOMPLETE_RESPONSE")
            request = required_json(payload, parent + "request.json")
            body = object_json(payload[parent + "response.raw"], "POSITIVE_RESPONSE_INVALID")
            if request["path"] == "/v1/query":
                candidates = body.get("vulns", [])
                require(isinstance(candidates, list), "POSITIVE_QUERY_CANDIDATES_INVALID")
                query_match |= any(isinstance(candidate, dict) and candidate.get("id") == expected_id
                                   and ((not isinstance(candidate.get("affected"), list) and candidate.get("withdrawn") is None)
                                        or matcher.evaluate_advisory(gate["name"], gate["version"], candidate).get("status") == "match")
                                   for candidate in candidates)
            elif request["path"] == "/v1/vulns/" + expected_id:
                detail_match |= body.get("id") == expected_id and matcher.evaluate_advisory(gate["name"], gate["version"], body).get("status") == "match"
        detail = gate.get("expected_advisory_detail")
        require(query_match and detail_match and isinstance(detail, dict) and detail.get("id") == expected_id
                and detail.get("evaluation", {}).get("status") == "match"
                and any(isinstance(advisory, dict) and advisory.get("id") == expected_id
                        and advisory.get("evaluation", {}).get("status") == "match" for advisory in gate.get("advisories", [])),
                "ESTABLISHED_POSITIVE_NOT_SUPPORTED_BY_ORIGINAL_QUERY_AND_DETAIL")
    expected = list(gate_exchanges)
    for component in analysis["components"]:
        expected.extend(exchanges_for(component, "original/security/"))
    actual_responses = {name for name in payload if name.startswith("original/security/") and name.endswith("/response.json")}
    require(seen == actual_responses, "SOURCE_RESPONSE_COMPLETE_FILE_SET_MISMATCH")
    require(receipt.get("exchanges") == expected and type(analysis.get("source_requests")) is int
            and analysis["source_requests"] == len(expected), "SOURCE_PROCESS_EXCHANGE_SET_OR_COUNT_MISMATCH")
    if positive["established"] is False:
        require(all(row["status"] == "not_executed" and not row.get("network_refs") for row in analysis["components"]), "PROJECT_QUERIES_WITHOUT_ESTABLISHED_POSITIVE")
    return {"cleanup_state": "cleaned", "all_helpers_exit_confirmed": True, "exchanges": len(expected),
            "positive_exchanges": len(gate_exchanges), "raw_response_facts_match": True,
            "observation_basis": "逐项互认冻结D6父进程所留helper退出事实与worker原件；本次回读没有独立观察操作系统进程，不构成独立执行复核。"}


def reports_check(folder, payload):
    require("report.md" in payload, "REPORT_MISSING")
    checked = 0
    reports = [name for name in payload if PurePosixPath(name).name.lower() == "report.md"]
    for name in reports:
        try:
            text = payload[name].decode("utf-8-sig")
        except UnicodeError as exc:
            raise PackageError("REPORT_INVALID_UTF8:" + name) from exc
        for match in [*LINK.finditer(text), *REFERENCE_LINK.finditer(text)]:
            target = match.group(1).removeprefix("<").removesuffix(">")
            parsed = urlsplit(target)
            if parsed.scheme in {"http", "https", "mailto"}:
                continue
            require(not parsed.scheme and not parsed.netloc, "REPORT_NONRELATIVE_FILE_LINK:" + name)
            if not parsed.path:
                continue
            relative = unquote(parsed.path)
            require("\\" not in relative and not PurePosixPath(relative).is_absolute(), "REPORT_UNSAFE_FILE_LINK:" + name)
            destination = (folder / PurePosixPath(name).parent / relative).resolve()
            require(destination.is_relative_to(folder), "REPORT_FILE_LINK_OUTSIDE_PACKAGE:" + name)
            resolved = destination.relative_to(folder).as_posix()
            require(resolved in payload, "REPORT_FILE_LINK_MISSING:" + resolved)
            checked += 1
    return {"reports_checked": len(reports), "relative_links_checked": checked}


def check(root, folder, archive_path):
    root, folder = no_reparse(root).resolve(), no_reparse(folder).resolve()
    require("private" not in (part.lower() for part in folder.parts), "PRIVATE_FOLDER_DENIED")
    payload = payload_from_folder(folder)
    require("delivery.json" in payload, "DELIVERY_MISSING")
    manifest = manifest_check(payload)
    delivery = object_json(payload["delivery.json"], "DELIVERY_INVALID")
    require(delivery.get("schema") == "project-check-delivery/v1", "DELIVERY_SCHEMA_INVALID")
    require(delivery.get("native_platform_run") is False and "formal_verdict" in delivery and delivery["formal_verdict"] is None, "EXTERNAL_RESULT_BOUNDARY_INVALID")
    target = delivery.get("target")
    require(isinstance(target, dict) and isinstance(target.get("revision"), str) and REVISION.fullmatch(target["revision"]) is not None, "TARGET_REVISION_NOT_FULL_COMMIT")
    require(isinstance(target.get("source_sha256"), str) and SHA.fullmatch(target["source_sha256"]) is not None, "TARGET_SOURCE_DIGEST_INVALID")
    quality = quality_check(root, delivery, payload)
    security = security_check(delivery)
    return {"schema": "d13-package-check/v1", "passed": True, "folder": str(folder),
            "archive": str(archive_path), "batch_id": delivery.get("batch_id"),
            "target_revision": target["revision"], "native_platform_run": False, "formal_verdict": None,
            "manifest": manifest, "zip": zip_check(payload, archive_path),
            "quality": quality, "security": security,
            "source_and_cleanup": source_and_cleanup_check(delivery, payload, quality),
            "source_processes": source_process_check(root, delivery, payload),
            "reports": reports_check(folder, payload),
            "limitation": "Readback checks package integrity and frozen JUnit interpretation; it does not execute tests, contact a source, or create a formal verdict."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--folder", type=Path, required=True)
    parser.add_argument("--zip", dest="archive", type=Path)
    args = parser.parse_args()
    archive = args.archive if args.archive else Path(str(args.folder) + ".zip")
    try:
        result = check(args.root, args.folder, archive)
    except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile) as exc:
        result = {"schema": "d13-package-check/v1", "passed": False, "error": type(exc).__name__ + ":" + str(exc)}
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
