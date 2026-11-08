# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Export existing authorized D2 observations as portable report-v2 bundles.

Default mode inspects preparation only. --execute reads the existing database;
it never starts a database, service, target or new Run. --check is offline.
Committed evidence and previous reports are copied/hashed, never rewritten.
"""
from __future__ import annotations
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import sys
import tempfile
from urllib.parse import unquote, urlsplit
from uuid import UUID, uuid4
import zipfile


ROOT = Path(__file__).resolve().parents[2]
RC2_RESULT = ROOT / "runtime/d2/checks/20261022T115053Z-21af56f5/result.json"
SCENARIOS = ("normal", "after-stage", "after-move")
FILE_NAMES = ("request.json", "response.json", "body.sha256", "meta.json")
HEX = re.compile(r"[0-9a-f]{64}\Z")
LINK = re.compile(r"\[[^\]\n]*\]\((?:<([^>\n]+)>|([^\s)\n]+))\)")
DRIVE_PATH = re.compile(r"(?i)\b[a-z]:[\\/]")
FORBIDDEN_KEYS = {"password", "passwd", "private_key", "secret", "token", "access_token",
    "refresh_token", "authorization", "cookie", "dsn", "connection_string", "response_body_b64"}


class ExportError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def now():
    return datetime.now(timezone.utc).isoformat()


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def json_bytes(body):
    return (json.dumps(body, ensure_ascii=False, sort_keys=True, indent=2,
        allow_nan=False) + "\n").encode("utf-8")


def read(path):
    return json.loads(regular(path).read_text(encoding="utf-8"))


def write_new(path, raw):
    path = Path(path)
    regular(path.parent, directory=True)
    try:
        with path.open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    except FileExistsError:
        raise ExportError("REPORT_EXPORT_OVERWRITE_DENIED") from None


def regular(path, *, directory=False, missing=False):
    path = Path(path).absolute()
    for part in [*reversed(path.parents), path]:
        try:
            info = part.lstat()
        except FileNotFoundError:
            if missing:
                continue
            raise ExportError("REPORT_SOURCE_PATH_MISSING") from None
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ExportError("REPORT_LINK_OR_REPARSE_DENIED")
    if not missing and (not path.is_dir() if directory else not path.is_file()):
        raise ExportError("REPORT_SOURCE_PATH_KIND_INVALID")
    return path.resolve(strict=not missing)


def uuid_text(value):
    try:
        if not isinstance(value, str) or str(UUID(value)) != value:
            raise ValueError
        return value
    except (ValueError, TypeError, AttributeError):
        raise ExportError("REPORT_UUID_INVALID") from None


def relative_path(value):
    if not isinstance(value, str) or not value or any(ord(c) < 32 for c in value):
        raise ExportError("REPORT_RELATIVE_PATH_INVALID")
    decoded = unquote(value)
    parsed = urlsplit(decoded)
    if (parsed.scheme or parsed.netloc or parsed.query or parsed.fragment
            or decoded.startswith(("/", "\\")) or "\\" in decoded
            or any(part in {"", ".."} or ":" in part for part in decoded.split("/"))):
        raise ExportError("REPORT_RELATIVE_PATH_INVALID")
    path = PurePosixPath(decoded)
    if path.is_absolute() or ".." in path.parts:
        raise ExportError("REPORT_RELATIVE_PATH_INVALID")
    return path


def credential_free(value):
    if isinstance(value, dict):
        if any(str(key).casefold() in FORBIDDEN_KEYS for key in value):
            raise ExportError("REPORT_CREDENTIAL_MATERIAL_DENIED")
        for child in value.values():
            credential_free(child)
    elif isinstance(value, list):
        for child in value:
            credential_free(child)


def markdown_links(package, markdown):
    """Check navigation, separately from preserved OS paths inside evidence."""
    package = regular(package, directory=True)
    if DRIVE_PATH.search(markdown) or "file://" in markdown.casefold():
        raise ExportError("REPORT_ABSOLUTE_PATH_DENIED")
    links = []
    for match in LINK.finditer(markdown):
        raw = match[1] or match[2]
        relative = relative_path(raw)
        target = regular(package.joinpath(*relative.parts))
        if not target.is_relative_to(package):
            raise ExportError("REPORT_LINK_OUTSIDE_BUNDLE")
        links.append({"href": raw, "relative_path": target.relative_to(package).as_posix()})
    if len(links) != 5:
        raise ExportError("REPORT_EXPECTED_FIVE_EVIDENCE_LINKS")
    return links


def inspect_inputs(result_path):
    result_path = regular(result_path)
    result = read(result_path)
    if result.get("kind") != "d2_controlled_local_acceptance" or result.get("passed") is not True:
        raise ExportError("REPORT_SUCCESSFUL_D2_SOURCE_REQUIRED")
    runs = result.get("runs")
    if not isinstance(runs, list) or len(runs) != 3 or {item.get("scenario") for item in runs} != set(SCENARIOS):
        raise ExportError("REPORT_EXPECTED_THREE_SOURCE_RUNS")
    source_hashes = {str(result_path): sha(result_path)}
    directory = regular(Path(result["evidence_directory"]), directory=True)
    for item in runs:
        uuid_text(item["run_id"])
        uuid_text(item["task_id"])
        source_report = directory / (item["scenario"] + ".report.md")
        source_hashes[str(regular(source_report))] = sha(source_report)
    return result, source_hashes


def expected_evidence(reference, source):
    run_id, task_id = uuid_text(reference.get("run_id")), uuid_text(reference.get("task_id"))
    if reference.get("final_relative_path") != "evidence/" + run_id:
        raise ExportError("REPORT_REFERENCE_PATH_INVALID")
    digest = reference.get("manifest_sha256")
    if not isinstance(digest, str) or not HEX.fullmatch(digest):
        raise ExportError("REPORT_MANIFEST_DIGEST_REQUIRED")
    manifest_path = regular(source / "manifest.json")
    expected = {"evidence/" + run_id + "/manifest.json": {
        "sha256": digest, "size_bytes": manifest_path.stat().st_size}}
    entries = reference.get("files")
    allowed = {task_id + "/" + name for name in FILE_NAMES}
    if not isinstance(entries, list) or len(entries) != 4 or {item.get("path") for item in entries} != allowed:
        raise ExportError("REPORT_EXPECTED_FOUR_EVIDENCE_FILES")
    for entry in entries:
        relative_path(entry["path"])
        if (type(entry.get("size_bytes")) is not int or not 0 <= entry["size_bytes"] <= 131072
                or not isinstance(entry.get("sha256"), str) or not HEX.fullmatch(entry["sha256"])):
            raise ExportError("REPORT_EVIDENCE_METADATA_INVALID")
        expected["evidence/" + run_id + "/" + entry["path"]] = {
            "sha256": entry["sha256"], "size_bytes": entry["size_bytes"]}
    return expected


def verify_bundle(package, expected):
    package = regular(package, directory=True)
    actual = {}
    for path in sorted(package.rglob("*")):
        regular(path, directory=path.is_dir())
        if path.is_file():
            actual[path.relative_to(package).as_posix()] = {"sha256": sha(path), "size_bytes": path.stat().st_size}
    if actual != expected:
        raise ExportError("REPORT_BUNDLE_FILE_SET_OR_DIGEST_MISMATCH")
    markdown = (package / "report.md").read_text(encoding="utf-8")
    if not markdown.startswith("# 检查报告") or "只记录观察，不做质量/安全判定" not in markdown:
        raise ExportError("REPORT_V2_RENDERER_REQUIRED")
    links = markdown_links(package, markdown)
    if {item["relative_path"] for item in links} != set(expected) - {"report.md"}:
        raise ExportError("REPORT_LINK_SET_MISMATCH")
    for name in expected:
        if name.endswith(".json"):
            credential_free(read(package / name))
    return {"files": len(actual), "links": links, "passed": True}


def make_zip(package, path, expected):
    with zipfile.ZipFile(path, mode="x", compression=zipfile.ZIP_DEFLATED) as archive:
        for name in sorted(expected):
            relative_path(name)
            archive.write(package / name, arcname=name)
    with zipfile.ZipFile(path) as archive:
        if set(archive.namelist()) != set(expected) or len(archive.namelist()) != len(expected):
            raise ExportError("REPORT_ZIP_FILE_SET_MISMATCH")
        for item in archive.infolist():
            relative_path(item.filename)
            raw = archive.read(item)
            expected_item = expected[item.filename]
            if len(raw) != expected_item["size_bytes"] or hashlib.sha256(raw).hexdigest() != expected_item["sha256"]:
                raise ExportError("REPORT_ZIP_DIGEST_MISMATCH")


def migration_check(package, archive, expected):
    # Check the resolved owner before TemporaryDirectory's recursive cleanup.
    with tempfile.TemporaryDirectory(prefix="d2-report-v2-") as temporary:
        base = Path(temporary).resolve()
        if base.parent != Path(tempfile.gettempdir()).resolve() or not base.name.startswith("d2-report-v2-"):
            raise ExportError("REPORT_TEMPORARY_ROOT_INVALID")
        relocated = base / "迁移 空间" / "拷贝报告"
        extracted = base / "另一台机器 空间" / "解压报告"
        if not relocated.resolve().is_relative_to(base) or not extracted.resolve().is_relative_to(base):
            raise ExportError("REPORT_TEMPORARY_TARGET_INVALID")
        shutil.copytree(package, relocated)
        copied = verify_bundle(relocated, expected)
        extracted.mkdir(parents=True)
        with zipfile.ZipFile(archive) as zip_file:
            # This is our six-entry archive, checked before extraction.
            for entry in zip_file.infolist():
                rel = relative_path(entry.filename)
                destination = extracted.joinpath(*rel.parts)
                if not destination.resolve().is_relative_to(extracted.resolve()):
                    raise ExportError("REPORT_ZIP_PATH_INVALID")
                destination.parent.mkdir(parents=True, exist_ok=True)
                write_new(destination, zip_file.read(entry))
        unzipped = verify_bundle(extracted, expected)
        return {"copied_to_new_directory": copied["passed"], "zip_extracted_links_valid": unzipped["passed"],
            "path_contains_spaces_and_chinese": True, "temporary_copy_removed_after_check": True}


def database_counts(repo, operator_fingerprint):
    with repo.connect() as c:
        ws, scope = repo.principal(c, operator_fingerprint, "operator")
        rows = c.execute("SELECT kind,count(*) AS n FROM d2.entities WHERE workspace_id=%s AND scope_id=%s GROUP BY kind ORDER BY kind", (ws, scope)).fetchall()
        return {item["kind"]: item["n"] for item in rows}


def execute(result_path, output_root, settings_path, client_path):
    # Dependencies/DB are intentionally imported only for the authorized export.
    sys.path.insert(0, str(working_path(ROOT, 'platform/src')))
    from quality_platform.d2_common import fingerprint
    from quality_platform.d2_control import Repository
    result, source_hashes = inspect_inputs(result_path)
    output_root = regular(output_root, directory=True, missing=True)
    regular(output_root.parent, directory=True)
    if output_root.exists() and any(output_root.iterdir()):
        raise ExportError("REPORT_EXPORT_DIRECTORY_NOT_EMPTY")
    output_root.mkdir(exist_ok=True)
    stage = output_root / (".staging-" + uuid4().hex)
    stage.mkdir()
    audit = {"kind": "d2_report_v2_export", "started_at": now(), "passed": False,
        "new_execution": False, "runtime_AVs_executed": 0, "attestations_issued": 0,
        "D3_status": "not_started", "packages": [],
        "original_sources": source_hashes, "navigation_paths_are_relative": False,
        "preserved_evidence_may_contain_historical_os_paths": True,
        "scope": "Report navigation contains no machine paths. Original evidence bytes retain actual historical OS observations."}
    try:
        settings, client = read(settings_path), read(client_path)
        repo, operator = Repository(settings), fingerprint(client["cert"])
        before = database_counts(repo, operator)
        audit["database_entity_counts_before"] = before
        for item in result["runs"]:
            scenario, run_id = item["scenario"], item["run_id"]
            view = repo.report(operator, run_id)
            if (view.get("observation") is None or view["observation"].get("observation_id") != item["observation_id"]
                    or view.get("verification", {}).get("available") is not True
                    or not isinstance(view.get("run", {}).get("report_context"), dict)):
                raise ExportError("REPORT_AUTHORIZED_COMMITTED_CONTEXT_REQUIRED")
            with repo.connect() as c:
                ws, scope = repo.principal(c, operator, "operator")
                index = c.execute("SELECT i.reference FROM d2.observation_index i JOIN d2.runs r USING(run_id) WHERE r.run_id=%s AND r.workspace_id=%s AND r.scope_id=%s", (run_id, ws, scope)).fetchone()
            if not index:
                raise ExportError("REPORT_COMMITTED_REFERENCE_MISSING")
            reference = index["reference"]
            verified = repo.store.verify(reference)
            if verified.get("available") is not True:
                raise ExportError("REPORT_SOURCE_BYTES_UNAVAILABLE")
            source = regular(verified["evidence_directory"], directory=True)
            expected = expected_evidence(reference, source)
            package = stage / scenario
            package.mkdir()
            evidence = package / "evidence" / run_id
            evidence.mkdir(parents=True)
            for name, metadata in expected.items():
                inside_run = PurePosixPath(name).relative_to("evidence/" + run_id)
                source_path = regular(source.joinpath(*inside_run.parts))
                raw = source_path.read_bytes()
                if len(raw) != metadata["size_bytes"] or hashlib.sha256(raw).hexdigest() != metadata["sha256"]:
                    raise ExportError("REPORT_SOURCE_CHANGED_DURING_COPY")
                source_hashes[str(source_path)] = metadata["sha256"]
                destination = package / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                write_new(destination, raw)
            report_raw = view["markdown"].encode("utf-8")
            write_new(package / "report.md", report_raw)
            expected["report.md"] = {"sha256": hashlib.sha256(report_raw).hexdigest(), "size_bytes": len(report_raw)}
            checked = verify_bundle(package, expected)
            archive = stage / (scenario + ".zip")
            make_zip(package, archive, expected)
            relocation = migration_check(package, archive, expected)
            final, final_archive = output_root / scenario, output_root / (scenario + ".zip")
            if final.exists() or final_archive.exists():
                raise ExportError("REPORT_EXPORT_OVERWRITE_DENIED")
            os.rename(package, final)
            os.rename(archive, final_archive)
            audit["packages"].append({"scenario": scenario, "run_id": run_id,
                "observation_id": item["observation_id"], "directory": str(final), "zip": str(final_archive),
                "zip_sha256": sha(final_archive), "expected_files": expected,
                "validation": checked, "relocation": relocation,
                "source_reference": reference, "report_context": view["run"]["report_context"],
                "source_statement": "Authorized DB Observation/reference and reverified original bytes; no new target execution"})
        after = database_counts(repo, operator)
        audit["database_entity_counts_after"] = after
        audit["database_entities_unchanged"] = before == after
        audit["original_sources"] = source_hashes
        audit["original_reports_and_evidence_unchanged"] = all(sha(Path(path)) == value for path, value in source_hashes.items())
        audit["navigation_paths_are_relative"] = all(p["validation"]["passed"] for p in audit["packages"])
        audit["renderer_sources"] = [{"path": str(ROOT / name), "sha256": sha(ROOT / name)} for name in (
            "platform/src/quality_platform/d2_evidence.py", "platform/src/quality_platform/d2_control.py")]
        audit["passed"] = len(audit["packages"]) == 3 and audit["database_entities_unchanged"] and audit["original_reports_and_evidence_unchanged"] and audit["navigation_paths_are_relative"]
        if not audit["passed"]:
            raise ExportError("REPORT_EXPORT_FINAL_CHECK_FAILED")
        stage.rmdir()  # Empty own staging only; no recursive removal.
    except Exception as exc:
        audit["failure"] = {"code": getattr(exc, "code", "REPORT_EXPORT_FAILED"), "type": type(exc).__name__}
        audit["retained_staging"] = str(stage)
        raise
    finally:
        audit["finished_at"] = now()
        write_new(output_root / "export_audit.json", json_bytes(audit))
    return audit


def check_export(output_root):
    output_root = regular(output_root, directory=True)
    audit = read(output_root / "export_audit.json")
    if audit.get("passed") is not True or len(audit.get("packages", [])) != 3:
        raise ExportError("REPORT_COMPLETED_EXPORT_REQUIRED")
    checked = []
    for item in audit["packages"]:
        if item["scenario"] not in SCENARIOS:
            raise ExportError("REPORT_SCENARIO_INVALID")
        directory, archive = output_root / item["scenario"], output_root / (item["scenario"] + ".zip")
        verified = verify_bundle(directory, item["expected_files"])
        if sha(archive) != item["zip_sha256"]:
            raise ExportError("REPORT_ZIP_CHANGED")
        checked.append({"scenario": item["scenario"], "validation": verified,
            "relocation": migration_check(directory, archive, item["expected_files"])})
    return {"checked": True, "passed": True, "database_contacted": False,
        "services_started": False, "packages": checked}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--execute", action="store_true")
    mode.add_argument("--check", action="store_true")
    parser.add_argument("--result", type=Path, default=RC2_RESULT)
    parser.add_argument("--output-root", type=Path, default=ROOT / "runtime/d2/report-v2")
    parser.add_argument("--settings", type=Path, default=ROOT / "runtime/d2/control-secrets/settings.json")
    parser.add_argument("--client", type=Path, default=ROOT / "runtime/d2/client-secrets/settings.json")
    args = parser.parse_args(argv)
    try:
        if args.execute:
            result = execute(args.result, args.output_root, args.settings, args.client)
            output = {"passed": result["passed"], "packages": len(result["packages"]),
                "new_execution": False, "audit": str(args.output_root / "export_audit.json")}
        elif args.check:
            output = check_export(args.output_root)
        else:
            original, _hashes = inspect_inputs(args.result)
            output = {"mode": "prepare-only", "source_runs": len(original["runs"]),
                "database_contacted": False, "services_started": False, "target_executed": False,
                "output_exists": args.output_root.exists()}
        print(json.dumps(output, ensure_ascii=True))
        return 0
    except Exception as exc:
        print(json.dumps({"passed": False, "error": getattr(exc, "code", "REPORT_EXPORT_FAILED"),
            "error_type": type(exc).__name__}, ensure_ascii=True))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
