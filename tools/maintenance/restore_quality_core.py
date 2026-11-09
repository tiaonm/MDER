"""核对并按需恢复产品读取的 RC7 质量核心；不启动服务、不执行历史验收。"""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import stat


ROOT = Path(__file__).absolute().parents[2]
VENDOR = Path("tools/vendor/quality-core-0.4.0rc7")
BASELINE = Path("platform-0.4.0rc7.json")
BASELINE_SHA256 = "8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53"
RELEASE = Path("releases/platform-0.4.0rc7")
BASELINE_DEST = Path("runtime/d4/baselines") / BASELINE
CONTRACTS = ("core_dictionary.v0.json", "state_contract.v0.json", "object_write_permissions.v0.json")
MODULES = ("d2_contract.py", "d3_contract.py", "d2_common.py")
MAX_BYTES = 1024 * 1024


def inspect(path: Path, *, directory: bool, missing_ok: bool = False) -> bool:
    """使用 lstat 核对实际节点，不跟随符号链接、junction 或其他重解析点。"""
    try:
        info = path.lstat()
    except FileNotFoundError:
        if missing_ok:
            return False
        raise
    attrs = getattr(info, "st_file_attributes", 0)
    if stat.S_ISLNK(info.st_mode) or attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError(f"REPARSE_PATH: {path}")
    if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)):
        raise ValueError(f"PATH_TYPE_MISMATCH: {path}")
    return True


def path_status(relative: Path, *, missing_ok: bool = False) -> bool:
    """从可信工作区起逐层检查；父目录缺失时绝不跟随其余路径。"""
    if (relative.anchor or not relative.parts
            or any(part in {".", ".."} or ":" in part for part in relative.parts)):
        raise ValueError(f"PATH_ESCAPE: {relative}")
    current = ROOT
    for position, part in enumerate(relative.parts):
        current /= part
        if not inspect(current, directory=position < len(relative.parts) - 1, missing_ok=missing_ok):
            return False
    return True


def read_exact(relative: Path, expected: str) -> bytes:
    """限制读入大小并校验固定 SHA-256，不能以同名文件替代原字节。"""
    path_status(relative)
    with (ROOT / relative).open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if not raw or len(raw) > MAX_BYTES or sha256(raw).hexdigest() != expected:
        raise ValueError(f"FIXED_BYTES_MISMATCH: {relative.as_posix()}")
    return raw


def preflight() -> list[tuple[Path, bytes, str, bool]]:
    """先核全部输入和目标，发现一个冲突则不开始写；基线最后恢复。"""
    if not ROOT.is_absolute() or str(ROOT).startswith(("\\\\", "//")):
        raise ValueError("LOCAL_ROOT_REQUIRED")
    for directory in (*reversed(ROOT.parents), ROOT):
        inspect(directory, directory=True)
    baseline = read_exact(VENDOR / BASELINE, BASELINE_SHA256)
    document = json.loads(baseline)
    if document["schema"] != "project-portability-baseline/v1" or not isinstance(document["files"], dict):
        raise ValueError("BASELINE_FORMAT")
    files = document["files"]
    paths = [(Path("apps/quality/contracts") / name, Path("contracts") / name) for name in CONTRACTS]
    paths += [(VENDOR / "src/quality_platform" / name, Path("src/quality_platform") / name) for name in MODULES]
    values = [(RELEASE / target, read_exact(source, files[target.as_posix()]), files[target.as_posix()])
              for source, target in paths]
    values.append((BASELINE_DEST, baseline, BASELINE_SHA256))
    plan = []
    for target, raw, expected in values:
        present = path_status(target, missing_ok=True)
        if present:
            read_exact(target, expected)
        plan.append((target, raw, expected, present))
    return plan


def restore(target: Path, raw: bytes, expected: str, created: list[str]) -> None:
    """仅创建缺失节点；排他打开拒绝覆盖，并核验落盘。并发冲突立即停止。"""
    if path_status(target, missing_ok=True):
        read_exact(target, expected)
        return
    current = ROOT
    for part in target.parent.parts:
        current /= part
        if not inspect(current, directory=True, missing_ok=True):
            current.mkdir()
            inspect(current, directory=True)
    if path_status(target, missing_ok=True):
        raise ValueError(f"DESTINATION_APPEARED: {target.as_posix()}")
    with (ROOT / target).open("xb") as stream:
        # 一旦创建便记账；即使后续写入失败也报告，不自动删除或覆盖。
        created.append(target.as_posix())
        stream.write(raw)
    read_exact(target, expected)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="仅恢复缺失且已核摘要的固定文件")
    args = parser.parse_args()
    mode = "apply" if args.apply else "verify-only"
    created: list[str] = []
    try:
        plan = preflight()
        if args.apply:
            for target, raw, expected, present in plan:
                if not present:
                    restore(target, raw, expected, created)
            for target, _, expected, _ in plan:
                read_exact(target, expected)
        result = {"ok": True, "mode": mode, "members": len(plan), "created": created,
                  "already_present": [target.as_posix() for target, _, _, present in plan if present],
                  "missing_before": [target.as_posix() for target, _, _, present in plan if not present],
                  "scope": "quality-core-0.4.0rc7-boot-subset-only"}
    except (KeyError, OSError, ValueError) as error:
        result = {"ok": False, "mode": mode, "created": created, "error": str(error)}
    print(json.dumps(result, ensure_ascii=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
