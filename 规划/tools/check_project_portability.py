# 平台不变性辅助门：新建基线和核对是显式不同动作；摘要相等不证明适配通用、YAML安全或目标通过。
"""Freeze/check an unchanged platform release while adapting project YAML inputs.

The baseline must be approved separately. Matching hashes do not establish that
the baseline is generic, YAML is safe, a project runs, or an AV has passed.
Keep runtime outputs and project sources outside the platform release directory.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys


SCHEMA = "project-portability-baseline/v1"
CONFIG_FILES = {"startup.yaml", "business_rules.yaml", "identity_data.yaml"}


# 路径／身份检查专用错误；不会据此发AV或能力凭证。
class GateError(ValueError):
    pass


# lstat先看原路径，拒绝符号链接与Windows重解析点，不沿它跨到别处。
def reject_link(path: Path) -> os.stat_result:
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise GateError(f"LINK_OR_REPARSE_POINT:{path.name}")
    return info


# 入口需真实目录，定位成功不表示目录内容已经冻结。
def directory(path: Path) -> Path:
    reject_link(path)
    if not path.is_dir():
        raise GateError(f"DIRECTORY_REQUIRED:{path.name}")
    return path.resolve(strict=True)


# 排序递归收集全部普通文件，拒绝设备等特殊节点，并要求存在src目录。
def release_files(root: Path) -> list[Path]:
    files = []

    # 先核当前条目类型再递归，不用rglob跨过未审链接。
    def visit(folder: Path) -> None:
        for path in sorted(folder.iterdir()):
            info = reject_link(path)
            if stat.S_ISDIR(info.st_mode):
                visit(path)
            elif stat.S_ISREG(info.st_mode):
                files.append(path)
            else:
                raise GateError(f"REGULAR_FILE_REQUIRED:{path.relative_to(root).as_posix()}")

    visit(root)
    if not (root / "src").is_dir():
        raise GateError("SRC_DIRECTORY_REQUIRED")
    return files


# 每个发布文件都做字节摘要；项目标记仅在src内容／相对路径中匹配，输出编号不回显标记原文。
def snapshot(root: Path, markers: list[str]) -> tuple[dict[str, str], list[dict]]:
    result, hits = {}, []
    for path in release_files(root):
        relative = path.relative_to(root).as_posix()
        data = path.read_bytes()
        result[relative] = hashlib.sha256(data).hexdigest()
        if path.is_relative_to(root / "src"):
            encoding = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
            content = data.decode(encoding, errors="replace").casefold()
            for number, marker in enumerate(markers, 1):
                if marker.casefold() in content or marker.casefold() in relative.casefold():
                    # Do not expose source lines, credentials, or marker contents.
                    hits.append({"path": relative, "marker_number": number})
    return result, hits


# 只允许根目录三类声明式YAML且startup必需；本函数不解析YAML或审查其中命令安全。
def config_errors(root: Path) -> list[str]:
    errors = []
    for path in sorted(root.iterdir()):
        info = reject_link(path)
        if not stat.S_ISREG(info.st_mode) or path.name not in CONFIG_FILES:
            errors.append("CONFIG_PATH_NOT_ALLOWED:" + path.name)
    if not (root / "startup.yaml").is_file():
        errors.append("STARTUP_YAML_REQUIRED")
    return errors


# 基线schema、相对路径与完整SHA都需合法；拒绝绝对路径、父级跳转和Windows盘符。
def read_baseline(path: Path) -> dict[str, str]:
    reject_link(path)
    value = json.loads(path.read_text(encoding="utf-8"))
    if value.get("schema") != SCHEMA or not isinstance(value.get("files"), dict):
        raise GateError("INVALID_BASELINE_SCHEMA")
    files = value["files"]
    for name, digest in files.items():
        if (not isinstance(name, str) or not name or "\\" in name or ":" in name
                or PurePosixPath(name).is_absolute() or ".." in PurePosixPath(name).parts
                or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)):
            raise GateError("INVALID_BASELINE_ENTRY")
    if not any(name.startswith("src/") for name in files):
        raise GateError("BASELINE_SRC_FILES_REQUIRED")
    return files


# freeze以独占创建保留旧基线，check必须给项目标记并核added／removed／changed三类差异。
# 配置目录与平台必须互不包含；门通过只证明本次约定字节及路径条件，不是项目执行结果。
def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("freeze", "check"):
        child = commands.add_parser(command)
        child.add_argument("--platform-root", type=Path, required=True)
        child.add_argument("--baseline", type=Path, required=True)
        child.add_argument("--forbid-marker", action="append", default=[])
        if command == "check":
            child.add_argument("--project-config", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        platform = directory(args.platform_root)
        baseline = args.baseline.resolve()
        if baseline.is_relative_to(platform):
            raise GateError("BASELINE_MUST_BE_OUTSIDE_PLATFORM")
        if any(not marker.strip() for marker in args.forbid_marker):
            raise GateError("EMPTY_MARKER_NOT_ALLOWED")
        if args.command == "check" and not args.forbid_marker:
            raise GateError("CHECK_REQUIRES_FORBIDDEN_MARKERS")
        files, hits = snapshot(platform, args.forbid_marker)
        errors = ["PROJECT_MARKER_FOUND"] if hits else []
        if args.command == "freeze" and not any(name.startswith("src/") for name in files):
            raise GateError("SRC_FILES_REQUIRED")
        result = {"kind": "project_portability_check", "command": args.command,
                  "platform_files_checked": len(files), "marker_hits": hits,
                  "errors": errors}
        if args.command == "freeze":
            if errors:
                raise GateError("PROJECT_MARKER_FOUND")
            value = {"schema": SCHEMA,
                     "captured_at": datetime.now(timezone.utc).isoformat(),
                     "files": files}
            # Exclusive create preserves a previously approved baseline.
            with args.baseline.open("x", encoding="utf-8") as stream:
                json.dump(value, stream, ensure_ascii=False, indent=2)
                stream.write("\n")
        else:
            config = directory(args.project_config)
            if config.is_relative_to(platform) or platform.is_relative_to(config):
                raise GateError("PLATFORM_AND_CONFIG_MUST_BE_SEPARATE")
            errors.extend(config_errors(config))
            expected = read_baseline(args.baseline)
            added = sorted(files.keys() - expected.keys())
            removed = sorted(expected.keys() - files.keys())
            changed = sorted(name for name in files.keys() & expected.keys()
                             if files[name] != expected[name])
            result.update(added=added, removed=removed, changed=changed)
            if added or removed or changed:
                errors.append("PLATFORM_RELEASE_CHANGED")
        result["passed"] = not errors
        result["limitations"] = [
            "Baseline authenticity and generic behavior require separate review.",
            "Configuration paths only: YAML content and command safety are not validated.",
            "No project execution, runtime AV or credential issuance is performed.",
        ]
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        result = {"kind": "project_portability_check", "passed": False,
                  "errors": [str(exc)], "runtime_AVs_executed": 0}
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
