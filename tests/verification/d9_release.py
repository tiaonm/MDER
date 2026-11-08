# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Protect named historical bytes and freeze the separately reviewed D9 code.

``check`` reads old sources/releases and writes only a new D9 protection record.
``freeze`` must be invoked explicitly after the final review. It packages code
and operating instructions only: no database, credentials or historical ZIPs.
"""
from __future__ import annotations
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import stat
import sys
import uuid
import zipfile


ROOT = Path(__file__).resolve().parents[2]
VERSION = "0.1.0rc1"
RELEASE_NAME = "product-console-" + VERSION
SOURCE_CATALOG_SHA256 = "f9d90b4fbda2f62214852f495be487bc21d8e9fdae63954ea9090ea1f87fe453"
OLD_RELEASES = (
    ("releases/platform-0.4.0rc7", "runtime/d4/baselines/platform-0.4.0rc7.json",
     "project-portability-baseline/v1", "8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53"),
    ("releases/report-generator-0.5.0rc1", "runtime/d5/baselines/report-generator-0.5.0rc1.json",
     "project-portability-baseline/v1", "24e4975af5af7c35d94f31c8cf6c23a86c9642f8f099eb52599de78744046ab8"),
    ("releases/security-delivery-0.3.1rc1", "runtime/security-delivery/baselines/security-delivery-0.3.1rc1.json",
     "security-merger-baseline/v1", "30c733117dfbd003f9b7122558c1c4a2a4a69f19bbba874f9810e807391d04fb"),
    ("releases/d8-local-0.2.0rc2", "runtime/d8/baselines/d8-local-0.2.0rc2.json",
     "d8-local-baseline/v1", "63144c61402f1c1cee57822eef53ba1d20ab5f20287f8c7e52489937fd7b9f66"),
)
PRODUCT_FILES = (
    "__init__.py", "__main__.py", "environment.py", "history.py", "server.py", "store.py", "sources.json",
    "static/app.js", "static/index.html", "static/style.css",
)
RELEASE_INPUTS = tuple("product_console/" + name for name in PRODUCT_FILES) + (
    "verification/d9_checks.py", "verification/d9_import_existing.py", "verification/d9_release.py",
    "实施记录/D9_运行说明.md",
)


class ReleaseError(ValueError):
    pass


def utc():
    return datetime.now(timezone.utc).isoformat()


def digest(raw):
    return sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def safe_path(root, relative):
    if (not isinstance(relative, str) or not relative or "\\" in relative or ":" in relative
            or relative.startswith("/") or any(part in ("", ".", "..") for part in relative.split("/"))):
        raise ReleaseError("NON_CANONICAL_PATH")
    root = Path(root).resolve()
    candidate = root.joinpath(*relative.split("/"))
    for path in [candidate, *candidate.parents]:
        if path == root:
            break
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ReleaseError("LINK_OR_REPARSE_POINT")
    if not candidate.resolve().is_relative_to(root) or not candidate.is_file():
        raise ReleaseError("MATERIAL_NOT_REGULAR_FILE")
    return candidate


def filemap(root):
    if not root.is_dir():
        raise ReleaseError("RELEASE_DIRECTORY_MISSING")
    result = {}
    for path in sorted(root.rglob("*")):
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ReleaseError("LINK_OR_REPARSE_POINT")
        if path.is_file():
            result[path.relative_to(root).as_posix()] = digest(path.read_bytes())
    return result


def working_source(root, logical):
    # 当前源码读取先定位新目录，再走原safe_path门；旧发布与历史原件仍直接safe_path。
    root = Path(root).resolve()
    return safe_path(root, working_path(root, logical).relative_to(root).as_posix())


def protection(root):
    """Read-only with respect to historical material; return explicit coverage."""
    result = {"schema": "d9-named-material-protection/v1", "started_at": utc(),
              "covered_historical_zip_count": 0, "covered_old_release_file_count": 0,
              "source_catalog": {}, "historical_sources": [], "old_releases": [], "errors": [],
              "coverage_limit": "仅覆盖本记录列明的八个历史ZIP、四个旧基线及对应完整发布集合；不代表所有旧文件。",
              "new_target_runs": 0, "new_security_experiments": 0}
    try:
        raw = working_source(root, "product_console/sources.json").read_bytes()
        if digest(raw) != SOURCE_CATALOG_SHA256:
            raise ReleaseError("APPROVED_SOURCE_CATALOG_CHANGED")
        sources = json.loads(raw.decode("utf-8"))
        if not isinstance(sources, list) or len(sources) != 8 or len({item["id"] for item in sources}) != 8:
            raise ReleaseError("SOURCE_CATALOG_SHAPE")
        result["source_catalog"] = {"path": "product_console/sources.json", "sha256": digest(raw)}
        for source in sources:
            entry = {key: source[key] for key in ("id", "path", "sha256")}
            try:
                package = safe_path(root, source["path"]).read_bytes()
                entry.update(actual_sha256=digest(package), size_bytes=len(package))
                entry["passed"] = entry["actual_sha256"] == entry["sha256"]
                if not entry["passed"]:
                    raise ReleaseError("HISTORICAL_ZIP_CHANGED")
                result["covered_historical_zip_count"] += 1
            except (OSError, ValueError) as exc:
                entry["passed"] = False
                result["errors"].append({"path": source["path"], "code": type(exc).__name__ + ":" + str(exc)})
            result["historical_sources"].append(entry)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        result["errors"].append({"path": "product_console/sources.json", "code": type(exc).__name__ + ":" + str(exc)})
    for release, baseline_path, schema, baseline_digest in OLD_RELEASES:
        entry = {"release": release, "baseline": baseline_path, "baseline_sha256": baseline_digest, "passed": False}
        try:
            raw = safe_path(root, baseline_path).read_bytes()
            if digest(raw) != baseline_digest:
                raise ReleaseError("OLD_BASELINE_CHANGED")
            baseline = json.loads(raw.decode("utf-8"))
            expected = baseline.get("files")
            if baseline.get("schema") != schema or not isinstance(expected, dict) or not expected:
                raise ReleaseError("OLD_BASELINE_SCHEMA")
            for name, value in expected.items():
                safe_path(root, release + "/" + name)
                if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value):
                    raise ReleaseError("OLD_BASELINE_DIGEST_SCHEMA")
            actual = filemap(Path(root) / release)
            entry.update(files=expected, actual_files=actual, file_count=len(expected),
                         complete_file_set_matches=set(actual) == set(expected),
                         all_file_bytes_match=actual == expected)
            if actual != expected:
                raise ReleaseError("OLD_RELEASE_FILE_SET_OR_BYTES_CHANGED")
            entry["passed"] = True
            result["covered_old_release_file_count"] += len(expected)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            result["errors"].append({"path": release, "code": type(exc).__name__ + ":" + str(exc)})
        result["old_releases"].append(entry)
    result.update(passed=not result["errors"], finished_at=utc())
    return result


def save_protection(root, result):
    batch = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    folder = Path(root) / "runtime/d9/protection" / batch
    folder.mkdir(parents=True, exist_ok=False)
    path = folder / "result.json"
    with path.open("xb") as stream:
        stream.write(encoded(result))
    return path


def freeze(root, protection_result, protection_path):
    if not protection_result["passed"]:
        raise ReleaseError("OLD_MATERIAL_PROTECTION_FAILED")
    root = Path(root).resolve()
    release = root / "releases" / RELEASE_NAME
    baseline_path = root / "runtime/d9/baselines" / (RELEASE_NAME + ".json")
    archive_path = root / "releases" / (RELEASE_NAME + ".zip")
    if release.exists() or baseline_path.exists() or archive_path.exists():
        raise ReleaseError("REFUSE_TO_OVERWRITE_EXISTING_RELEASE_OR_BASELINE")
    actual_product = {path.relative_to(working_path(root, 'product_console')).as_posix()
                      for path in (working_path(root, 'product_console')).rglob("*") if path.is_file()
                      and "__pycache__" not in path.parts and path.suffix != ".pyc"}
    if actual_product != set(PRODUCT_FILES):
        raise ReleaseError("PRODUCT_SOURCE_SET_CHANGED")
    payload = {name: working_source(root, name).read_bytes() for name in RELEASE_INPUTS}
    if not re.search(rb'__version__\s*=\s*[\'"]0\.1\.0rc1[\'"]', payload["product_console/__init__.py"]):
        raise ReleaseError("PRODUCT_VERSION_MISMATCH")
    source_map = {name: digest(raw) for name, raw in sorted(payload.items())}
    release.mkdir(parents=False, exist_ok=False)
    for name, raw in payload.items():
        destination = release.joinpath(*name.split("/"))
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open("xb") as stream:
            stream.write(raw)
    if filemap(release) != source_map:
        raise ReleaseError("RELEASE_COPY_CHANGED")
    if any(digest(working_source(root, name).read_bytes()) != source_map[name] for name in source_map):
        raise ReleaseError("WORKING_SOURCE_CHANGED_DURING_FREEZE")
    with zipfile.ZipFile(archive_path, "x", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, raw in sorted(payload.items()):
            archive.writestr(name, raw)
    archive_bytes = archive_path.read_bytes()
    with zipfile.ZipFile(archive_path) as archive:
        if {name: digest(archive.read(name)) for name in archive.namelist()} != source_map:
            raise ReleaseError("RELEASE_ARCHIVE_CHANGED")
    baseline = {"schema": "product-console-baseline/v1", "version": VERSION, "captured_at": utc(),
                "release": release.relative_to(root).as_posix(), "files": source_map,
                "source_file_count": len(source_map), "release_filemap_sha256": digest(canonical(source_map)),
                "archive": archive_path.relative_to(root).as_posix(), "archive_sha256": digest(archive_bytes),
                "protection_record": Path(protection_path).relative_to(root).as_posix(),
                "protection_record_sha256": digest(Path(protection_path).read_bytes()),
                "scope": "独立D9本地单操作者产品登记与历史查询；不是执行工具或正式准入。",
                "package_contents": "仅10个产品源码/静态/来源清单、3个工程工具和运行说明；不含凭据、数据库或历史ZIP副本。",
                "workspace_dependency": "需现有工作区的env/d2、PostgreSQL二进制和八个具名历史ZIP；按随包D9运行说明从工作区根使用。",
                "new_target_runs": 0, "new_security_experiments": 0}
    baseline_path.parent.mkdir(parents=True, exist_ok=True)
    raw = encoded(baseline)
    with baseline_path.open("xb") as stream:
        stream.write(raw)
    with baseline_path.with_suffix(".json.sha256").open("x", encoding="ascii") as stream:
        stream.write(digest(raw) + "  " + baseline_path.name + "\n")
    with archive_path.with_suffix(".zip.sha256").open("x", encoding="ascii") as stream:
        stream.write(digest(archive_bytes) + "  " + archive_path.name + "\n")
    return {"version": VERSION, "release": str(release), "source_files": len(source_map),
            "baseline": str(baseline_path), "baseline_sha256": digest(raw),
            "release_filemap_sha256": baseline["release_filemap_sha256"],
            "archive": str(archive_path), "archive_sha256": digest(archive_bytes)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "freeze"))
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args()
    root = args.root.resolve()
    result = protection(root)
    record = save_protection(root, result)
    response = {"action": args.action, "passed": result["passed"], "protection_record": str(record),
                "historical_zips": result["covered_historical_zip_count"],
                "old_release_files": result["covered_old_release_file_count"], "errors": result["errors"]}
    if args.action == "freeze" and result["passed"]:
        try:
            response["freeze"] = freeze(root, result, record)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            response.update(passed=False, freeze_error=type(exc).__name__ + ":" + str(exc))
    print(json.dumps(response, ensure_ascii=False))
    return 0 if response["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
