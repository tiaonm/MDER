# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Protect named historical material and freeze a separate D10 product release.

check only reads existing material and writes a new protection record. freeze
must be explicitly selected after the final implementation and review. No
database, credentials, npm modules, work files or old evidence are packaged.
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
import sys
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(working_path(ROOT, 'verification')))
from d9_release import canonical, digest, encoded, filemap, protection as d9_protection, safe_path

VERSION = "0.2.0rc1"
NAME = "product-console-" + VERSION
D9_BASELINE = "runtime/d9/baselines/product-console-0.1.0rc1.json"
D9_BASELINE_SHA256 = "b63fb92585081222707b7828fb74332ee632853a9050324ef0872d588f723663"
FRONTEND_ROOT_FILES = (
    "package.json", "package-lock.json", "build.mjs", "build-meta.json",
    "README.md", "THIRD_PARTY_NOTICES.md",
)
ALLOWED_SOURCE_SUFFIXES = {".py", ".js", ".jsx", ".mjs", ".ts", ".tsx", ".css", ".glsl", ".json", ".html", ".txt", ".md"}


class ReleaseError(ValueError):
    pass


def utc():
    return datetime.now(timezone.utc).isoformat()


def safe_working_source(root, logical):
    # 只把当前源码逻辑名映射到新物理位置，再沿原safe_path核普通文件/重解析点。
    # 历史release、baseline及其成员读取不得经过此函数；包内成员名也不由物理位置重命名。
    root = Path(root).resolve()
    physical = working_path(root, logical)
    return safe_path(root, physical.relative_to(root).as_posix())


def protection(root):
    result = d9_protection(root)
    result["schema"] = "d10-named-material-protection/v1"
    result["coverage_limit"] = "仅覆盖八个历史ZIP、四组原执行/报告发布及其基线，加D9冻结产品发布/基线/ZIP；不是全工作区审计。"
    entry = {"baseline": D9_BASELINE, "baseline_sha256": D9_BASELINE_SHA256, "passed": False}
    try:
        raw = safe_path(root, D9_BASELINE).read_bytes()
        if digest(raw) != D9_BASELINE_SHA256:
            raise ReleaseError("D9_BASELINE_CHANGED")
        baseline = json.loads(raw.decode("utf-8"))
        if baseline.get("schema") != "product-console-baseline/v1" or baseline.get("version") != "0.1.0rc1":
            raise ReleaseError("D9_BASELINE_SCHEMA")
        expected = baseline["files"]
        actual = filemap(Path(root) / baseline["release"])
        if actual != expected or len(actual) != 14:
            raise ReleaseError("D9_RELEASE_FILE_SET_OR_BYTES_CHANGED")
        archive = safe_path(root, baseline["archive"])
        archive_raw = archive.read_bytes()
        if digest(archive_raw) != baseline["archive_sha256"]:
            raise ReleaseError("D9_ARCHIVE_CHANGED")
        baseline_sidecar = safe_path(root, D9_BASELINE + ".sha256").read_text(encoding="ascii").strip()
        archive_sidecar = safe_path(root, baseline["archive"] + ".sha256").read_text(encoding="ascii").strip()
        if baseline_sidecar != D9_BASELINE_SHA256 + "  " + Path(D9_BASELINE).name:
            raise ReleaseError("D9_BASELINE_SIDECAR_CHANGED")
        if archive_sidecar != baseline["archive_sha256"] + "  " + archive.name:
            raise ReleaseError("D9_ARCHIVE_SIDECAR_CHANGED")
        with zipfile.ZipFile(archive) as source:
            names = source.namelist()
            if len(names) != len(set(names)) or {name: digest(source.read(name)) for name in names} != expected:
                raise ReleaseError("D9_ARCHIVE_MEMBERS_CHANGED")
        entry.update(passed=True, release=baseline["release"], files=expected,
                     file_count=len(actual), archive=baseline["archive"],
                     archive_sha256=baseline["archive_sha256"], complete_file_set_matches=True,
                     all_file_bytes_match=True, old_digest_sidecars_match=True)
        result["covered_old_release_file_count"] += len(actual)
    except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile) as exc:
        result["errors"].append({"path": D9_BASELINE, "code": type(exc).__name__ + ":" + str(exc)})
    result["d9_product"] = entry
    result.update(passed=not result["errors"], finished_at=utc())
    return result


def save_record(root, category, value):
    folder = Path(root) / "runtime/d10" / category / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8])
    folder.mkdir(parents=True, exist_ok=False)
    path = folder / "result.json"
    with path.open("xb") as output:
        output.write(encoded(value))
    return path


def release_inputs(root):
    root = Path(root).resolve()
    names = set()
    for folder_name in ("product_console", "frontend/src"):
        # 收集新目录中的源码，但返回既有发布配方中的logical成员名。
        folder = working_path(root, folder_name)
        if not folder.is_dir():
            raise ReleaseError("SOURCE_DIRECTORY_MISSING:" + folder_name)
        for path in folder.rglob("*"):
            if "__pycache__" in path.parts or not path.is_file():
                continue
            if path.suffix.lower() not in ALLOWED_SOURCE_SUFFIXES:
                raise ReleaseError("UNEXPECTED_SOURCE_FILE:" + path.relative_to(root).as_posix())
            names.add(folder_name + "/" + path.relative_to(folder).as_posix())
    names.update("frontend/" + name for name in FRONTEND_ROOT_FILES)
    names.update("verification/" + path.name for path in working_path(root, 'verification').glob("d10*.py"))
    names.update("verification/" + path.name for path in working_path(root, 'verification').glob("d10*.mjs"))
    names.add("实施记录/D10_运行说明.md")
    # The borrowed D9 guard is packaged because this tool imports it; its bytes
    # must still match the D9 frozen source, which the check below verifies.
    names.add("verification/d9_release.py")
    names.add("verification/d9_checks.py")
    frozen_d9 = json.loads(safe_path(root, D9_BASELINE).read_text(encoding="utf-8"))
    for borrowed in ("verification/d9_release.py", "verification/d9_checks.py"):
        if digest(safe_working_source(root, borrowed).read_bytes()) != frozen_d9["files"][borrowed]:
            raise ReleaseError("D9_BORROWED_TOOL_SOURCE_CHANGED:" + borrowed)
    for name in names:
        if any(part in {"node_modules", "private", "postgres", "_work", ".git"} for part in name.split("/")):
            raise ReleaseError("PRIVATE_OR_RUNTIME_INPUT_DENIED")
        safe_working_source(root, name)
    return sorted(names)


def freeze(root, protected, protection_path):
    root = Path(root).resolve()
    if not protected["passed"]:
        raise ReleaseError("OLD_MATERIAL_PROTECTION_FAILED")
    release = root / "releases" / NAME
    baseline_path = root / "runtime/d10/baselines" / (NAME + ".json")
    archive_path = root / "releases" / (NAME + ".zip")
    for destination in (release, baseline_path, baseline_path.with_suffix(".json.sha256"),
                        archive_path, archive_path.with_suffix(".zip.sha256")):
        if destination.exists():
            raise ReleaseError("REFUSE_TO_OVERWRITE:" + str(destination))
    payload = {name: safe_working_source(root, name).read_bytes() for name in release_inputs(root)}
    if not re.search(rb'__version__\s*=\s*[\'"]0\.2\.0rc1[\'"]', payload["product_console/__init__.py"]):
        raise ReleaseError("PRODUCT_VERSION_MISMATCH")
    if not {"product_console/static/materials.js", "product_console/static/materials.css"} <= payload.keys():
        raise ReleaseError("COMPILED_MATERIALS_MISSING")
    expected = {name: digest(raw) for name, raw in sorted(payload.items())}
    release.mkdir(exist_ok=False)
    for name, raw in payload.items():
        path = release.joinpath(*name.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as output:
            output.write(raw)
    if filemap(release) != expected:
        raise ReleaseError("RELEASE_COPY_CHANGED")
    if any(digest(safe_working_source(root, name).read_bytes()) != value for name, value in expected.items()):
        raise ReleaseError("WORKING_SOURCE_CHANGED_DURING_FREEZE")
    with zipfile.ZipFile(archive_path, "x", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, raw in sorted(payload.items()):
            archive.writestr(name, raw)
    archive_sha = digest(archive_path.read_bytes())
    with zipfile.ZipFile(archive_path) as archive:
        if {name: digest(archive.read(name)) for name in archive.namelist()} != expected:
            raise ReleaseError("RELEASE_ARCHIVE_CHANGED")
    baseline = {"schema": "product-console-baseline/v2", "version": VERSION, "captured_at": utc(),
                "release": release.relative_to(root).as_posix(), "files": expected,
                "source_file_count": len(expected), "release_filemap_sha256": digest(canonical(expected)),
                "archive": archive_path.relative_to(root).as_posix(), "archive_sha256": archive_sha,
                "protection_record": Path(protection_path).relative_to(root).as_posix(),
                "protection_record_sha256": digest(Path(protection_path).read_bytes()),
                "scope": "D10本地玻璃工作台与产品计划管理；真实WebGL2反射仅在独立材质演示页，不是核心执行或正式准入。",
                "package_contents": "产品源码/同源构建产物、前端完整组件/GLSL/CSS与锁定构建说明、工程工具及运行说明；不含数据库/凭据/node_modules/_work/历史ZIP副本。",
                "workspace_dependency": "需已有工作区Python/独立PostgreSQL与具名历史材料；前端重建依package-lock执行npm ci。",
                "new_target_runs": 0, "new_security_experiments": 0}
    baseline_path.parent.mkdir(parents=True, exist_ok=True)
    baseline_raw = encoded(baseline)
    with baseline_path.open("xb") as output:
        output.write(baseline_raw)
    with baseline_path.with_suffix(".json.sha256").open("x", encoding="ascii") as output:
        output.write(digest(baseline_raw) + "  " + baseline_path.name + "\n")
    with archive_path.with_suffix(".zip.sha256").open("x", encoding="ascii") as output:
        output.write(archive_sha + "  " + archive_path.name + "\n")
    readback = {"schema": "d10-freeze-readback/v1", "version": VERSION, "passed": True,
                "working_equals_release_equals_zip_equals_baseline": True,
                "source_file_count": len(expected), "archive_sha256": archive_sha,
                "baseline_sha256": digest(baseline_raw), "recorded_at": utc()}
    readback_path = save_record(root, "freeze-readback", readback)
    return {"version": VERSION, "release": str(release), "source_files": len(expected),
            "baseline": str(baseline_path), "baseline_sha256": digest(baseline_raw),
            "release_filemap_sha256": baseline["release_filemap_sha256"],
            "archive": str(archive_path), "archive_sha256": archive_sha, "readback": str(readback_path)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "freeze"))
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args()
    root = args.root.resolve()
    protected = protection(root)
    record = save_record(root, "protection", protected)
    response = {"action": args.action, "passed": protected["passed"], "protection_record": str(record),
                "historical_zips": protected["covered_historical_zip_count"],
                "old_release_files": protected["covered_old_release_file_count"], "errors": protected["errors"]}
    if args.action == "freeze" and protected["passed"]:
        try:
            response["freeze"] = freeze(root, protected, record)
        except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile) as exc:
            response.update(passed=False, freeze_error=type(exc).__name__ + ":" + str(exc))
    print(json.dumps(response, ensure_ascii=False))
    return 0 if response["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
