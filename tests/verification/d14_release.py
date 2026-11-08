# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Append-only product-console D14 freeze; no service or target interaction."""
from __future__ import annotations
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

import argparse
import ast
from datetime import datetime, timezone
import json
import os
from pathlib import Path, PurePosixPath
import uuid
import zipfile

import d13_release as prior


VERSION = "0.6.0rc1"
PRODUCT = "product-console-" + VERSION


def inputs(root):
    selected = []
    base = working_path(root, 'product_console')
    for path in prior.public_files(base):
        relative = path.relative_to(base)
        if path.suffix.lower() == ".py" or relative.as_posix() == "sources.json" or relative.parts[0] == "static":
            # 采集迁入src的当前包，返回旧logical成员；历史快照中的路径不改。
            selected.append("product_console/" + relative.as_posix())
    for path in prior.public_files(root / "tools/delivery_guard"):
        if path.suffix.lower() == ".py":
            selected.append(path.relative_to(root).as_posix())
    required = {"product_console/__init__.py", "product_console/sources.json",
                "product_console/static/index.html", "tools/delivery_guard/__init__.py",
                "tools/delivery_guard/shape_scan.py", "product_console/project_tests.py"}
    if not required.issubset(selected):
        raise prior.ReleaseError("PRODUCT_INPUTS_INCOMPLETE")
    return sorted(selected)


def protected_map(root):
    result = {path.relative_to(root).as_posix(): prior.file_entry(path)
              for path in prior.public_files(root / "releases")}
    runtime = prior.no_reparse(root / "runtime")
    if runtime.exists():
        for parent, directories, filenames in os.walk(runtime, followlinks=False):
            directories[:] = sorted(name for name in directories if name.lower() not in prior.DENIED_PARTS)
            for name in directories:
                path = Path(parent) / name
                metadata = path.lstat()
                if path.is_symlink() or getattr(metadata, "st_file_attributes", 0) & 0x400:
                    raise prior.ReleaseError("SYMLINK_OR_REPARSE_PATH_DENIED")
            for name in sorted(filenames):
                path = Path(parent) / name
                relative = path.relative_to(root)
                if path.suffix.lower() == ".zip" or (path.suffix.lower() == ".json" and "baselines" in relative.parts[:-1]):
                    prior.no_reparse(path)
                    if not path.is_file():
                        raise prior.ReleaseError("ORDINARY_FILE_REQUIRED")
                    result[relative.as_posix()] = prior.file_entry(path)
    return dict(sorted(result.items()))


def snapshot(root):
    root = prior.no_reparse(root).resolve()
    files = protected_map(root)
    groups = sorted(path.name for path in (root / "releases").iterdir()
                    if path.is_dir() and path.name.lower() not in prior.DENIED_PARTS)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    folder = root / "runtime/d14/protection" / stamp
    prior.no_reparse(folder)
    folder.mkdir(parents=True, exist_ok=False)
    value = {"schema": "d13-protection-snapshot/v1", "created_for": "D14",
             "captured_at": prior.utc(), "root": str(root), "files": files,
             "file_count": len(files), "release_directories": groups,
             "coverage": "Existing public release files, runtime ZIPs and baseline JSON; credential/cache directories excluded."}
    destination = folder / "before.json"
    with destination.open("xb") as output:
        output.write(prior.encoded(value))
    return destination, value


def declared_version(raw):
    tree = ast.parse(raw)
    return [node.value.value for node in tree.body
            if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == "__version__" for target in node.targets)
            and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)]


def freeze(root, snapshot_path):
    root = prior.no_reparse(root).resolve()
    protection = prior.check(root, snapshot_path)
    if not protection["passed"]:
        raise prior.ReleaseError("OLD_MATERIAL_PROTECTION_FAILED")
    release = root / "releases" / PRODUCT
    baseline_path = root / "runtime/d14/baselines" / (PRODUCT + ".json")
    archive_path = root / "releases" / (PRODUCT + ".zip")
    for path in (release, baseline_path, Path(str(baseline_path) + ".sha256"),
                 archive_path, Path(str(archive_path) + ".sha256")):
        prior.no_reparse(path)
        if path.exists():
            raise prior.ReleaseError("REFUSE_TO_OVERWRITE:" + path.relative_to(root).as_posix())
    payload = {relative: prior.working_source_path(root, relative).read_bytes() for relative in inputs(root)}
    if declared_version(payload["product_console/__init__.py"]) != [VERSION]:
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
    with zipfile.ZipFile(archive_path) as archive:
        members = archive.namelist()
        if len(members) != len(set(members)) or {relative: prior.digest(archive.read(relative)) for relative in members} != files:
            raise prior.ReleaseError("ZIP_READBACK_MISMATCH")
    actual = {path.relative_to(release).as_posix(): prior.file_entry(path)
              for path in prior.public_files(release)}
    if actual != {relative: {"sha256": files[relative], "bytes": sizes[relative]} for relative in files}:
        raise prior.ReleaseError("RELEASE_READBACK_MISMATCH")
    if set(inputs(root)) != set(files) or any(prior.file_entry(prior.working_source_path(root, relative)) != actual[relative] for relative in files):
        raise prior.ReleaseError("SOURCE_CHANGED_DURING_FREEZE")
    baseline = {"schema": "d14-release-baseline/v1", "version": VERSION,
                "captured_at": prior.utc(), "release_root": release.relative_to(root).as_posix(),
                "files": files, "file_sizes": sizes, "file_count": len(files),
                "payload_bytes": sum(sizes.values()), "archive": archive_path.relative_to(root).as_posix(),
                "archive_sha256": prior.file_entry(archive_path)["sha256"],
                "protection_snapshot": protection["snapshot"],
                "protection_snapshot_sha256": protection["snapshot_sha256"],
                "validation": "Byte agreement only; execution and cleanup require separate actual receipts."}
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
