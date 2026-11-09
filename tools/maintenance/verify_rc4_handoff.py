"""只核 0.40.0rc4 交接制品和可选原件的字节；不导入产品、不派发检查。"""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import stat


ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs" / "维护"


def verify_manifest(manifest: Path, root: Path, expected_schema: str) -> int:
    """只允许索引内的普通相对路径，避免从外部证据包跟随连接读取其它位置。"""
    data = json.loads(manifest.read_text(encoding="utf-8"))
    rows = data.get("files")
    if (data.get("schema"), data.get("version")) != (expected_schema, "0.40.0rc4") or not isinstance(rows, list) or not rows:
        raise ValueError("清单格式或版本不符")
    seen = set()
    for row in rows:
        relative, size, digest = row["path"], row["bytes"], row["sha256"]
        parts = relative.split("/")
        if (any(part in ("", ".", "..") for part in parts) or "\\" in relative or ":" in relative
                or relative.casefold() in seen or type(size) is not int or size <= 0
                or not re.fullmatch(r"[0-9a-f]{64}", digest)):
            raise ValueError("清单成员字段无效：" + relative)
        seen.add(relative.casefold())
        path = root
        for part in parts:
            path /= part
            item = path.lstat()
            if (stat.S_ISLNK(item.st_mode) or
                    getattr(item, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                raise ValueError("不接受链接或重解析点：" + relative)
        if not stat.S_ISREG(item.st_mode) or item.st_size != size:
            raise ValueError("文件类型或大小不符：" + relative)
        with path.open("rb") as stream:
            if sha256_stream(stream) != digest:
                raise ValueError("SHA-256 不符：" + relative)
    return len(rows)


def sha256_stream(stream) -> str:
    """以固定缓冲读原字节；不解码日志、不展开或执行原件内容。"""
    checksum = sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        checksum.update(chunk)
    return checksum.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-root", type=Path, help="已由受控渠道取得的证据根，其下保留 runtime/ 相对路径")
    args = parser.parse_args()
    try:
        count = verify_manifest(DOCS / "0.40.0rc4-固定制品.json", ROOT, "mder-handoff-artifacts/1")
        result = {"ok": True, "handoff_members_verified": count, "evidence": "not_checked"}
        if args.evidence_root:
            result["evidence_members_verified"] = verify_manifest(
                DOCS / "0.40.0rc4-验收原件索引.json", args.evidence_root.resolve(strict=True),
                "mder-handoff-evidence-index/1")
            result["evidence"] = "identities_verified"
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 1
    # 只报告身份核验，不给分析能力、历史验收或正式发布打通过标记。
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
