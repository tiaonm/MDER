# 按完整文件集合核冻结版，不以版本字符串或少数抽样文件替代发布身份。
"""Verify the exact release frozen by the planning-owned portability tool."""
from __future__ import annotations

import hashlib
import json
from importlib.metadata import version, PackageNotFoundError
from pathlib import Path
import stat


# 发布校验专用稳定错误码，调用方不需依赖操作系统报错文本。
class ReleaseError(ValueError):
    # 错误码同时作为code属性及ValueError消息，方便CLI安全投影。
    def __init__(self, code):
        self.code = code
        super().__init__(code)


# 逐级lstat拒绝符号链接及Windows重解析点，再核文件／目录类型；不先resolve跨过不可信链接。
def regular_path(path: Path, *, directory=False):
    path = path.absolute()
    for part in [*reversed(path.parents), path]:
        try:
            info = part.lstat()
        except OSError:
            raise ReleaseError("PATH_UNAVAILABLE") from None
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ReleaseError("LINK_OR_REPARSE_POINT_DENIED")
    if directory and not path.is_dir() or not directory and not path.is_file():
        raise ReleaseError("PATH_KIND_INVALID")
    return path.resolve()


# 摘要来自文件实际字节，不取mtime或文件名作版本证明。
def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


# 枚举包含非代码文件在内的完整发布集合；新增文件也会使与基线的字典比较失败。
def release_files(root):
    result = {}
    for path in sorted(root.rglob("*")):
        regular_path(path, directory=path.is_dir())
        if path.is_file():
            result[path.relative_to(root).as_posix()] = digest(path)
    return result


# 基线必须在发布目录外，避免自摘要循环；需合法schema及src条目，再核实际集合完全相等。
def verify_release(root: Path, baseline_path: Path):
    root = regular_path(root, directory=True)
    baseline_path = regular_path(baseline_path)
    if baseline_path.is_relative_to(root):
        raise ReleaseError("BASELINE_MUST_BE_OUTSIDE_RELEASE")
    try:
        baseline = json.loads(baseline_path.read_text(encoding="utf-8-sig"))
        expected = baseline["files"]
        if baseline["schema"] != "project-portability-baseline/v1" or not isinstance(expected, dict):
            raise ValueError
        if not any(name.startswith("src/") for name in expected):
            raise ValueError
    except (KeyError, ValueError, TypeError):
        raise ReleaseError("RELEASE_BASELINE_INVALID") from None
    actual = release_files(root)
    if actual != expected:
        raise ReleaseError("PLATFORM_RELEASE_CHANGED")
    return {"baseline_sha256": digest(baseline_path), "platform_files_checked": len(actual)}


# 按锁中精确版本查已安装分发元数据，缺失／不符直接拒绝；不会自动安装或升级依赖。
def verify_dependencies(root: Path):
    actual = {}
    for line in (root / "requirements.lock").read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        name, required = line.split("==")
        try:
            observed = version(name)
        except PackageNotFoundError:
            raise ReleaseError("PREPARED_DEPENDENCY_MISSING") from None
        if observed != required:
            raise ReleaseError("PREPARED_DEPENDENCY_VERSION_MISMATCH")
        actual[name] = observed
    return actual
