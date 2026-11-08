"""Append-only D13 release snapshots and independent, explicit freezes.

Only public release files, runtime ZIPs and baseline JSON are protected. No
credential directory is read, and no service, target or container is contacted.
"""
from __future__ import annotations
from workspace_layout import working_path

import argparse
import ast
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import uuid
import zipfile


PRODUCT = "product-console-0.5.0rc2"
TOOL_PREFIX = "d13-project-checks-"
VERSION_PATTERN = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:rc[1-9][0-9]*)?\Z", re.ASCII)
DENIED_PARTS = {"private", ".git", "__pycache__"}


class ReleaseError(ValueError):
    pass


def no_reparse(path):
    path = Path(path).absolute()
    for candidate in [*reversed(path.parents), path]:
        try:
            metadata = candidate.lstat()
        except FileNotFoundError:
            continue
        if candidate.is_symlink() or getattr(metadata, "st_file_attributes", 0) & 0x400:
            raise ReleaseError("SYMLINK_OR_REPARSE_PATH_DENIED")
    return path


def utc():
    return datetime.now(timezone.utc).isoformat()


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def path_in(root, name):
    if not isinstance(name, str) or "\\" in name:
        raise ReleaseError("UNSAFE_RELATIVE_PATH")
    relative = PurePosixPath(name)
    if relative.is_absolute() or not relative.parts or any(part in {"", ".", ".."} for part in name.split("/")):
        raise ReleaseError("UNSAFE_RELATIVE_PATH")
    if any(part.lower() in DENIED_PARTS for part in relative.parts) or any(":" in part for part in relative.parts):
        raise ReleaseError("PRIVATE_OR_UNSAFE_PATH_DENIED")
    root = no_reparse(root).resolve()
    current = root
    for part in relative.parts:
        current = current / part
        no_reparse(current)
    if not current.resolve().is_relative_to(root):
        raise ReleaseError("PATH_OUTSIDE_ROOT")
    return current


def working_source_path(root, logical):
    # 仅当前发布输入使用新物理布局；原path_in继续承担旧快照/发布的原路径核验。
    # 映射后仍逐级拒绝重解析点与越界，不把迁移当作放宽来源判据。
    root = no_reparse(root).resolve()
    return path_in(root, working_path(root, logical).relative_to(root).as_posix())


def public_files(folder, *, runtime=False):
    """Walk with private/cache directories pruned before their contents read."""
    folder = no_reparse(folder)
    if not folder.exists():
        return
    if folder.is_symlink() or not folder.is_dir():
        raise ReleaseError("ORDINARY_DIRECTORY_REQUIRED:" + folder.name)
    for parent, directories, filenames in os.walk(folder, followlinks=False):
        if not runtime and any(name.lower() in {"private", ".git"} for name in directories):
            raise ReleaseError("PRIVATE_OR_GIT_DIRECTORY_DENIED")
        directories[:] = sorted(name for name in directories if name.lower() not in DENIED_PARTS)
        for name in directories:
            no_reparse(Path(parent) / name)
        for name in sorted(filenames):
            path = Path(parent) / name
            if path.suffix.lower() == ".pyc":
                continue
            no_reparse(path)
            if not path.is_file():
                raise ReleaseError("ORDINARY_FILE_REQUIRED")
            yield path


def file_entry(path):
    hasher = hashlib.sha256()
    count = 0
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            hasher.update(block)
            count += len(block)
    return {"sha256": hasher.hexdigest(), "bytes": count}


def protected_map(root):
    root = no_reparse(root).resolve()
    result = {}
    for path in public_files(root / "releases"):
        result[path.relative_to(root).as_posix()] = file_entry(path)
    for path in public_files(root / "runtime", runtime=True):
        relative = path.relative_to(root)
        if path.suffix.lower() == ".zip" or (path.suffix.lower() == ".json" and "baselines" in relative.parts[:-1]):
            result[relative.as_posix()] = file_entry(path)
    return dict(sorted(result.items()))


def snapshot(root):
    root = no_reparse(root).resolve()
    files = protected_map(root)
    releases = root / "releases"
    groups = sorted(path.name for path in releases.iterdir() if path.is_dir() and path.name.lower() not in DENIED_PARTS) if releases.exists() else []
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    folder = root / "runtime/d13/protection" / stamp
    no_reparse(folder)
    folder.mkdir(parents=True, exist_ok=False)
    value = {"schema": "d13-protection-snapshot/v1", "captured_at": utc(),
             "root": str(root), "files": files, "file_count": len(files),
             "release_directories": groups,
             "coverage": "All release files except Python caches; existing public runtime ZIPs and baseline JSON. Credential directories are excluded."}
    destination = folder / "before.json"
    with destination.open("xb") as output:
        output.write(encoded(value))
    return destination, value


def check(root, snapshot_path):
    root = no_reparse(root).resolve()
    snapshot_path = no_reparse(snapshot_path).resolve()
    if not snapshot_path.is_relative_to(root) or "private" in (part.lower() for part in snapshot_path.parts):
        raise ReleaseError("SNAPSHOT_OUTSIDE_PUBLIC_ROOT")
    before = json.loads(snapshot_path.read_bytes())
    if before.get("schema") != "d13-protection-snapshot/v1" or before.get("root") != str(root):
        raise ReleaseError("SNAPSHOT_SCHEMA_OR_ROOT_MISMATCH")
    expected = before.get("files")
    if not isinstance(expected, dict) or before.get("file_count") != len(expected):
        raise ReleaseError("SNAPSHOT_FILE_MAP_INVALID")
    errors = []
    for name, entry in expected.items():
        try:
            path = path_in(root, name)
            if not path.is_file() or file_entry(path) != entry:
                errors.append({"path": name, "code": "OLD_FILE_MISSING_OR_BYTES_CHANGED"})
        except (OSError, ValueError) as exc:
            errors.append({"path": name, "code": type(exc).__name__})
    for name in before.get("release_directories", []):
        prefix = "releases/" + name + "/"
        folder = path_in(root, "releases/" + name)
        actual = {path.relative_to(root).as_posix() for path in public_files(folder)}
        prior = {name for name in expected if name.startswith(prefix)}
        if not folder.is_dir() or actual != prior:
            errors.append({"path": prefix, "code": "OLD_RELEASE_FILE_SET_CHANGED"})
    return {"schema": "d13-protection-check/v1", "checked_at": utc(), "passed": not errors,
            "snapshot": snapshot_path.relative_to(root).as_posix(),
            "snapshot_sha256": digest(snapshot_path.read_bytes()), "protected_files": len(expected),
            "old_release_file_sets_checked": len(before.get("release_directories", [])), "errors": errors}


def inputs(root, name):
    logical_base = "product_console" if name == PRODUCT else "tools/d13_project_checks"
    base = working_source_path(root, logical_base)
    if not base.is_dir():
        raise ReleaseError("SOURCE_DIRECTORY_MISSING:" + base.relative_to(root).as_posix())
    selected = []
    for path in public_files(base):
        rel = path.relative_to(base)
        if name == PRODUCT:
            include = path.suffix.lower() == ".py" or rel.as_posix() == "sources.json" or rel.parts[0] == "static"
        else:
            include = path.suffix.lower() in {".py", ".json"} or path.name.startswith("Dockerfile")
        if include:
            # 发布成员保留logical名，不能因宿主多一层src而改变原配方。
            selected.append(logical_base + "/" + rel.as_posix())
    if not selected:
        raise ReleaseError("EMPTY_RELEASE_INPUTS")
    if name == PRODUCT:
        guard = root / "tools/delivery_guard"
        if not guard.is_dir():
            raise ReleaseError("CUSTOMER_DELIVERY_GUARD_MISSING")
        for path in public_files(guard):
            if path.suffix.lower() == ".py":
                selected.append(path.relative_to(root).as_posix())
    if name == PRODUCT and "product_console/sources.json" not in selected:
        raise ReleaseError("PRODUCT_SOURCES_MISSING")
    if name == PRODUCT and (not (base / "static").is_dir() or not any(relative.startswith("product_console/static/") for relative in selected)):
        raise ReleaseError("PRODUCT_STATIC_FILES_MISSING")
    if name.startswith(TOOL_PREFIX) and not {"tools/d13_project_checks/profile.json", "tools/d13_project_checks/Dockerfile.prepare", "tools/d13_project_checks/Dockerfile.test"} <= set(selected):
        raise ReleaseError("TOOL_PROFILE_OR_DOCKERFILE_MISSING")
    return sorted(selected)


def destinations(root, name):
    return (root / "releases" / name, root / "runtime/d13/baselines" / (name + ".json"),
            root / "releases" / (name + ".zip"))


def tool_name(root):
    profile_path = path_in(root, "tools/d13_project_checks/profile.json")
    profile = json.loads(profile_path.read_bytes())
    version = profile.get("version")
    if not isinstance(version, str) or VERSION_PATTERN.fullmatch(version) is None:
        raise ReleaseError("TOOL_PROFILE_VERSION_INVALID")
    source_path = path_in(root, "tools/d13_project_checks/run.py")
    tree = ast.parse(source_path.read_bytes(), filename=str(source_path))
    declared = [node.value.value for node in tree.body
                if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == "VERSION" for target in node.targets)
                and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)]
    if declared != [version]:
        raise ReleaseError("TOOL_SOURCE_PROFILE_VERSION_MISMATCH")
    return TOOL_PREFIX + version


def freeze(root, names, snapshot_path=None):
    root = no_reparse(root).resolve()
    protection = check(root, snapshot_path) if snapshot_path else None
    if protection is not None and not protection["passed"]:
        raise ReleaseError("OLD_MATERIAL_PROTECTION_FAILED")
    prepared = []
    for name in names:
        release, baseline_path, archive_path = destinations(root, name)
        for path in (release, baseline_path, Path(str(baseline_path) + ".sha256"), archive_path, Path(str(archive_path) + ".sha256")):
            no_reparse(path)
            if path.exists():
                raise ReleaseError("REFUSE_TO_OVERWRITE:" + path.relative_to(root).as_posix())
        payload = {relative: working_source_path(root, relative).read_bytes() for relative in inputs(root, name)}
        if name == PRODUCT and not re.search(rb"__version__\s*=\s*['\"]0\.5\.0rc2['\"]", payload.get("product_console/__init__.py", b"")):
            raise ReleaseError("PRODUCT_VERSION_MISMATCH")
        prepared.append((name, release, baseline_path, archive_path, payload))
    results = []
    for name, release, baseline_path, archive_path, payload in prepared:
        files = {relative: digest(raw) for relative, raw in sorted(payload.items())}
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
            if len(members) != len(set(members)) or {relative: digest(archive.read(relative)) for relative in members} != files:
                raise ReleaseError("ZIP_READBACK_MISMATCH")
        actual = {path.relative_to(release).as_posix(): file_entry(path) for path in public_files(release)}
        if actual != {relative: {"sha256": files[relative], "bytes": sizes[relative]} for relative in files}:
            raise ReleaseError("RELEASE_READBACK_MISMATCH")
        if set(inputs(root, name)) != set(files) or any(file_entry(working_source_path(root, relative)) != actual[relative] for relative in files):
            raise ReleaseError("SOURCE_CHANGED_DURING_FREEZE")
        baseline = {"schema": "d13-release-baseline/v1", "version": name.removeprefix("product-console-").removeprefix("d13-project-checks-"),
                    "captured_at": utc(), "release_root": release.relative_to(root).as_posix(),
                    "files": files, "file_sizes": sizes, "file_count": len(files),
                    "payload_bytes": sum(sizes.values()), "archive": archive_path.relative_to(root).as_posix(),
                    "archive_sha256": file_entry(archive_path)["sha256"],
                    "protection_snapshot": protection["snapshot"] if protection else None,
                    "protection_snapshot_sha256": protection["snapshot_sha256"] if protection else None,
                    "validation": "Byte agreement only; execution and cleanup require their separate actual receipts."}
        baseline_path.parent.mkdir(parents=True, exist_ok=True)
        raw = encoded(baseline)
        with baseline_path.open("xb") as output:
            output.write(raw)
        for path, checksum in ((baseline_path, digest(raw)), (archive_path, baseline["archive_sha256"])):
            with Path(str(path) + ".sha256").open("x", encoding="ascii") as output:
                output.write(checksum + "  " + path.name + "\n")
        results.append({"name": name, "release": str(release), "baseline": str(baseline_path),
                        "baseline_sha256": digest(raw), "archive": str(archive_path),
                        "archive_sha256": baseline["archive_sha256"], "file_count": len(files)})
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("snapshot", "check", "freeze"))
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--snapshot", type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--tool-only", action="store_true")
    modes.add_argument("--product-only", action="store_true")
    args = parser.parse_args()
    if args.action == "check" and args.snapshot is None:
        parser.error("check requires --snapshot")
    if args.action != "freeze" and (args.tool_only or args.product_only):
        parser.error("freeze mode flags apply only to freeze")
    try:
        if args.action == "snapshot":
            path, value = snapshot(args.root)
            result = {"action": "snapshot", "passed": True, "snapshot": str(path), "protected_files": value["file_count"]}
        elif args.action == "check":
            result = check(args.root, args.snapshot)
        else:
            names = [tool_name(args.root)] if args.tool_only else [PRODUCT] if args.product_only else [tool_name(args.root), PRODUCT]
            result = {"action": "freeze", "passed": True, "releases": freeze(args.root, names, args.snapshot)}
    except (OSError, ValueError, KeyError, TypeError, SyntaxError, zipfile.BadZipFile) as exc:
        result = {"action": args.action, "passed": False, "error": type(exc).__name__ + ":" + str(exc)}
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
