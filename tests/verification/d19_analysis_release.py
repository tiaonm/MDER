# 历史D19发布冻结脚本的自有工作源码；注释维护不执行冻结，不改变版本常量或任何旧发布字节。
"""Append-only D19 product freeze; no services or target execution."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path, PurePosixPath
import uuid
import zipfile

import d14_release as previous

prior = previous.prior
VERSION = "0.11.0rc2"
PRODUCT = "product-console-" + VERSION


# 沿既有输入契约追加固定worker并要求材料分析模块齐备，不由命令行自由扩大发布输入。
def inputs(root):
    selected = previous.inputs(root)
    worker = "tools/d18_imported_tests/worker.py"
    prior.working_source_path(root, worker)
    selected.append(worker)
    if not {"product_console/local_projects.py", "product_console/imported_tests.py", "product_console/material_reviews.py", "product_console/material_analysis.py", "product_console/material_review_plans.py"}.issubset(selected):
        raise prior.ReleaseError("PROJECT_ENVIRONMENT_INPUTS_MISSING")
    return selected


# 先盘点旧发布、基线和运行ZIP保护集合，独占新建快照目录；并不因此证明功能已验收。
def snapshot(root):
    root = prior.no_reparse(root).resolve()
    files = previous.protected_map(root)
    groups = sorted(path.name for path in (root / "releases").iterdir()
                    if path.is_dir() and path.name.lower() not in prior.DENIED_PARTS)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    folder = root / "runtime/d19/protection" / stamp
    prior.no_reparse(folder)
    folder.mkdir(parents=True, exist_ok=False)
    value = {"schema": "d13-protection-snapshot/v1", "created_for": "D19",
             "captured_at": prior.utc(), "root": str(root), "files": files,
             "file_count": len(files), "release_directories": groups,
             "coverage": "Existing public release files, runtime ZIPs and baseline JSON; credential/cache directories excluded."}
    destination = folder / "before.json"
    with destination.open("xb") as output:
        output.write(prior.encoded(value))
    return destination, value


# 先核旧材料保护，再拒绝所有已存在的发布／基线／归档路径；只写新版本位置。
# 打包后分别回读ZIP、发布目录和当前源集合，防止冻结期间源文件变化；这些仍仅为字节一致性。
def freeze(root, snapshot_path):
    root = prior.no_reparse(root).resolve()
    protection = prior.check(root, snapshot_path)
    if not protection["passed"]:
        raise prior.ReleaseError("OLD_MATERIAL_PROTECTION_FAILED")
    release = root / "releases" / PRODUCT
    baseline_path = root / "runtime/d19/baselines" / (PRODUCT + ".json")
    archive_path = root / "releases" / (PRODUCT + ".zip")
    for path in (release, baseline_path, Path(str(baseline_path) + ".sha256"),
                 archive_path, Path(str(archive_path) + ".sha256")):
        prior.no_reparse(path)
        if path.exists():
            raise prior.ReleaseError("REFUSE_TO_OVERWRITE:" + path.relative_to(root).as_posix())
    # 只映射当前来源；包内logical键、旧发布保护和版本门保持原判据。
    payload = {relative: prior.working_source_path(root, relative).read_bytes() for relative in inputs(root)}
    # 脚本固定版本须与源声明精确一致；不自动改源版本或沿旧版本覆盖生成。
    if previous.declared_version(payload["product_console/__init__.py"]) != [VERSION]:
        raise prior.ReleaseError("PRODUCT_VERSION_MISMATCH")
    files = {relative: prior.digest(raw) for relative, raw in sorted(payload.items())}
    sizes = {relative: len(raw) for relative, raw in sorted(payload.items())}
    release.mkdir(parents=True, exist_ok=False)
    for relative, raw in payload.items():
        path = release.joinpath(*PurePosixPath(relative).parts)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as output:
            output.write(raw)
    with zipfile.ZipFile(archive_path, "x", compression=zipfile.ZIP_DEFLATED) as archive:
        for relative, raw in sorted(payload.items()):
            archive.writestr(relative, raw)
    # 从真实归档回读成员集合／摘要，不能只核写入前内存payload。
    with zipfile.ZipFile(archive_path) as archive:
        members = archive.namelist()
        if len(members) != len(set(members)) or {relative: prior.digest(archive.read(relative)) for relative in members} != files:
            raise prior.ReleaseError("ZIP_READBACK_MISMATCH")
    actual = {path.relative_to(release).as_posix(): prior.file_entry(path)
              for path in prior.public_files(release)}
    if actual != {relative: {"sha256": files[relative], "bytes": sizes[relative]} for relative in files}:
        raise prior.ReleaseError("RELEASE_READBACK_MISMATCH")
    # 落盘后再核源集合及每份当前字节，发现并发变化直接拒绝，不重写基线掩盖。
    if set(inputs(root)) != set(files) or any(prior.file_entry(prior.working_source_path(root, relative)) != actual[relative] for relative in files):
        raise prior.ReleaseError("SOURCE_CHANGED_DURING_FREEZE")
    baseline = {"schema": "d19-release-baseline/v1", "version": VERSION,
                "captured_at": prior.utc(), "release_root": release.relative_to(root).as_posix(),
                "files": files, "file_sizes": sizes, "file_count": len(files),
                "payload_bytes": sum(sizes.values()), "archive": archive_path.relative_to(root).as_posix(),
                "archive_sha256": prior.file_entry(archive_path)["sha256"],
                "protection_snapshot": protection["snapshot"],
                "protection_snapshot_sha256": protection["snapshot_sha256"],
                "validation": "Byte agreement only; actual read-only import requires its separate receipt; no new project execution."}
    baseline_path.parent.mkdir(parents=True, exist_ok=True)
    raw = prior.encoded(baseline)
    with baseline_path.open("xb") as output:
        output.write(raw)
    for path, checksum in ((baseline_path, prior.digest(raw)), (archive_path, baseline["archive_sha256"])):
        with Path(str(path) + ".sha256").open("x", encoding="ascii") as output:
            output.write(checksum + "  " + path.name + "\n")
    return {"name": PRODUCT, "release": str(release), "baseline": str(baseline_path),
            "baseline_sha256": prior.digest(raw), "archive": str(archive_path),
            "archive_sha256": baseline["archive_sha256"], "file_count": len(files)}


# snapshot／check／freeze行为显式选择；后两项必须提供具名保护快照，异常如实返回失败。
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("snapshot", "check", "freeze"))
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--snapshot", type=Path)
    args = parser.parse_args()
    if args.action in {"check", "freeze"} and args.snapshot is None:
        parser.error(args.action + " requires --snapshot")
    try:
        if args.action == "snapshot":
            path, value = snapshot(args.root)
            result = {"action": "snapshot", "passed": True, "snapshot": str(path), "protected_files": value["file_count"]}
        elif args.action == "check":
            result = prior.check(args.root, args.snapshot)
        else:
            result = {"action": "freeze", "passed": True, "release": freeze(args.root, args.snapshot)}
    except (OSError, ValueError, KeyError, TypeError, SyntaxError, zipfile.BadZipFile) as exc:
        result = {"action": args.action, "passed": False, "error": type(exc).__name__ + ":" + str(exc)}
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
